use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, DnsName, PrivateKeyDer, UnixTime, pem::PemObject};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde_json::Value;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use super::TlsError;

struct Identity {
    service: Option<String>,
    certified: Arc<CertifiedKey>,
    not_before: i64,
    not_after: i64,
}

impl Identity {
    fn current(&self, now: UnixTime) -> bool {
        i64::try_from(now.as_secs())
            .is_ok_and(|seconds| (self.not_before..=self.not_after).contains(&seconds))
    }
}

pub(super) struct Identities {
    fallback: Arc<Identity>,
    hosts: BTreeMap<String, Identity>,
}

impl fmt::Debug for Identities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identities")
            .field("named_count", &self.hosts.len())
            .finish_non_exhaustive()
    }
}

impl Identities {
    pub(super) fn initial(
        name: &str,
        chain: &[u8],
        key: &[u8],
        provider: &CryptoProvider,
        now: UnixTime,
    ) -> Result<Self, TlsError> {
        let name = normalize_hostname(name).ok_or(TlsError::Default("invalid default hostname"))?;
        let fallback = import(&name, None, chain, key, provider, now).map_err(TlsError::Default)?;
        Ok(Self {
            fallback: Arc::new(fallback),
            hosts: BTreeMap::new(),
        })
    }

    pub(super) fn replacement(
        &self,
        body: &[u8],
        provider: &CryptoProvider,
        now: UnixTime,
    ) -> Result<Self, TlsError> {
        let envelope: Value = serde_json::from_slice(body).map_err(|_| TlsError::InvalidFeed)?;
        let response = envelope["response"]
            .as_array()
            .ok_or(TlsError::InvalidFeed)?;
        let mut hosts = BTreeMap::new();
        for (index, row) in response.iter().enumerate() {
            let result = (|| {
                let service = row["deliveryservice"]
                    .as_str()
                    .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
                    .ok_or("invalid delivery service")?;
                let name = row["hostname"]
                    .as_str()
                    .and_then(normalize_hostname)
                    .ok_or("invalid hostname")?;
                let certificate = &row["certificate"];
                let chain = decode(certificate["crt"].as_str().ok_or("missing certificate")?)?;
                let key = decode(certificate["key"].as_str().ok_or("missing private key")?)?;
                let identity =
                    import(&name, Some(service.to_owned()), &chain, &key, provider, now)?;
                if hosts.insert(name, identity).is_some() {
                    return Err("duplicate hostname");
                }
                Ok(())
            })();
            result.map_err(|reason| TlsError::Identity { index, reason })?;
        }
        Ok(Self {
            fallback: Arc::clone(&self.fallback),
            hosts,
        })
    }

    pub(super) fn has_service(&self, service: &str, now: UnixTime) -> bool {
        self.hosts
            .values()
            .any(|entry| entry.service.as_deref() == Some(service) && entry.current(now))
    }
}

impl ResolvesServerCert for Identities {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let matched = hello.server_name().and_then(|name| {
            let name = name.to_ascii_lowercase();
            self.hosts.get(&name).or_else(|| {
                let (_, suffix) = name.split_once('.')?;
                self.hosts.get(&format!("*.{suffix}"))
            })
        });
        let selected = matched.unwrap_or(&self.fallback);
        selected
            .current(UnixTime::now())
            .then(|| Arc::clone(&selected.certified))
    }
}

fn decode(text: &str) -> Result<Vec<u8>, &'static str> {
    let encoded: Vec<_> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    STANDARD
        .decode(encoded)
        .map_err(|_| "invalid base64 identity field")
}

fn normalize_hostname(name: &str) -> Option<String> {
    let bare = name.strip_prefix("*.").unwrap_or(name);
    DnsName::try_from(bare).ok()?;
    (!bare.ends_with('.')).then(|| name.to_ascii_lowercase())
}

fn matching_name(alias: &str, subject: &str) -> bool {
    let subject = subject.to_ascii_lowercase();
    alias == subject
        || subject.strip_prefix("*.").is_some_and(|suffix| {
            !alias.starts_with("*.")
                && alias
                    .split_once('.')
                    .is_some_and(|(_, tail)| tail == suffix)
        })
}

fn import(
    name: &str,
    service: Option<String>,
    chain_pem: &[u8],
    key_pem: &[u8],
    provider: &CryptoProvider,
    now: UnixTime,
) -> Result<Identity, &'static str> {
    let chain = CertificateDer::pem_slice_iter(chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid PEM certificate")?;
    if chain.is_empty() {
        return Err("empty certificate chain");
    }
    let certificates = chain
        .iter()
        .map(|der| match parse_x509_certificate(der.as_ref()) {
            Ok(([], certificate)) => Ok(certificate),
            _ => Err("invalid DER certificate"),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let end_entity = &certificates[0];
    let alternative = end_entity
        .subject_alternative_name()
        .map_err(|_| "invalid subject alt name")?;
    let named = match alternative {
        Some(extension) => extension.value.general_names.iter().any(
            |entry| matches!(entry, GeneralName::DNSName(value) if matching_name(name, value)),
        ),
        None => end_entity
            .subject()
            .iter_common_name()
            .any(|entry| entry.as_str().is_ok_and(|value| matching_name(name, value))),
    };
    if !named || end_entity.is_ca() {
        return Err("leaf certificate does not cover the configured hostname");
    }
    for link in certificates.windows(2) {
        let [issued, signer] = link else {
            unreachable!("pairs")
        };
        if !signer.is_ca()
            || issued.issuer() != signer.subject()
            || issued.verify_signature(Some(signer.public_key())).is_err()
        {
            return Err("presented certificate chain is not in issuer order");
        }
    }
    let timestamp = i64::try_from(now.as_secs()).map_err(|_| "invalid certificate clock")?;
    let mut not_before = i64::MIN;
    let mut not_after = i64::MAX;
    for cert in &certificates {
        not_before = not_before.max(cert.validity().not_before.timestamp());
        not_after = not_after.min(cert.validity().not_after.timestamp());
    }
    if !(not_before..=not_after).contains(&timestamp) {
        return Err("certificate chain is outside its validity interval");
    }
    let mut keys = PrivateKeyDer::pem_slice_iter(key_pem);
    let key = keys
        .next()
        .ok_or("missing PEM private key")?
        .map_err(|_| "invalid PEM private key")?;
    if keys.next().is_some() {
        return Err("multiple PEM private keys");
    }
    let certified = CertifiedKey::from_der(chain, key, provider)
        .map_err(|_| "private key does not match the leaf certificate")?;
    certified
        .keys_match()
        .map_err(|_| "private key does not match the leaf certificate")?;
    Ok(Identity {
        service,
        certified: Arc::new(certified),
        not_before,
        not_after,
    })
}
