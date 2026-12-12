//! Accepted HTTPS routing and identity views. Keys stay in memory.

mod identity;
mod listener;

pub use listener::HttpsLoopback;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, RwLock};

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::UnixTime;
use rustls::server::NoServerSessionStorage;
use serde_json::Value;

use crate::compile::opt_bool;
use crate::feeds::{
    Cancellation, FeedKind, OpsClient, Published, Publisher, Reject, ServingView, Transport,
};
use identity::Identities;

#[derive(Debug)]
pub enum TlsError {
    Config(Reject),
    MissingService(String),
    StaleIdentities,
    TooLarge,
    InvalidFeed,
    Poll,
    Default(&'static str),
    Identity { index: usize, reason: &'static str },
    Protocol,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "configuration rejected: {error}"),
            Self::MissingService(service) => {
                write!(f, "missing usable HTTPS identity for {service}")
            }
            Self::StaleIdentities => f.write_str("certificate feed generation is stale"),
            Self::TooLarge => f.write_str("certificate feed exceeds the configured byte limit"),
            Self::InvalidFeed => f.write_str("invalid certificate feed envelope"),
            Self::Poll => f.write_str("certificate poll failed"),
            Self::Default(reason) => write!(f, "invalid default identity: {reason}"),
            Self::Identity { index, reason } => {
                write!(f, "certificate feed entry {index}: {reason}")
            }
            Self::Protocol => f.write_str("TLS protocol configuration failed"),
        }
    }
}

impl std::error::Error for TlsError {}

pub struct IdentitySnapshot {
    generation: u64,
    identities: Arc<Identities>,
    server: Arc<ServerConfig>,
}

impl IdentitySnapshot {
    fn new(
        generation: u64,
        identities: Identities,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Self, TlsError> {
        let identities = Arc::new(identities);
        let mut server = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| TlsError::Protocol)?
            .with_no_client_auth()
            .with_cert_resolver(identities.clone());
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        Ok(Self {
            generation,
            identities,
            server: Arc::new(server),
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn has_service(&self, service: &str, now: UnixTime) -> bool {
        self.identities.has_service(service, now)
    }
}

pub struct HttpsView {
    pub routing: Option<Arc<ServingView>>,
    pub identities: Arc<IdentitySnapshot>,
}

#[derive(Clone)]
pub struct HttpsReader(Arc<RwLock<Arc<HttpsView>>>);

impl HttpsReader {
    pub fn load(&self) -> Arc<HttpsView> {
        Arc::clone(&self.0.read().expect("HTTPS view lock poisoned"))
    }
}

/// The same writer validates both candidate kinds before publishing a combined view.
pub struct HttpsPublisher {
    router: Publisher,
    reader: HttpsReader,
    provider: Arc<CryptoProvider>,
    required: BTreeSet<String>,
}

impl HttpsPublisher {
    pub fn new(
        max_feed_bytes: usize,
        default_name: &str,
        default_chain: &[u8],
        default_key: &[u8],
        now: UnixTime,
    ) -> Result<Self, TlsError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let identities =
            Identities::initial(default_name, default_chain, default_key, &provider, now)?;
        let identities = Arc::new(IdentitySnapshot::new(0, identities, &provider)?);
        let view = Arc::new(HttpsView {
            routing: None,
            identities,
        });
        Ok(Self {
            router: Publisher::new(max_feed_bytes, None),
            reader: HttpsReader(Arc::new(RwLock::new(view))),
            provider,
            required: BTreeSet::new(),
        })
    }

    pub fn reader(&self) -> HttpsReader {
        self.reader.clone()
    }

    pub fn accept_config(
        &mut self,
        body: Vec<u8>,
        accepted_ms: u64,
        now: UnixTime,
    ) -> Result<Published, TlsError> {
        let ticket = self
            .router
            .begin(FeedKind::Config, "config".into(), accepted_ms)
            .map_err(TlsError::Config)?;
        // S3 owns parsing and validation of the routing model. S11 independently
        // checks the first protocol and domain declarations used by CertificateChecker.
        let limit = self.router.max_feed_bytes();
        let required = if body.len() <= limit {
            required_services(&body)
        } else {
            BTreeSet::new()
        };
        let prepared = ticket
            .prepare_config(body, limit)
            .map_err(|error| TlsError::Config(self.router.reject(&ticket, error)))?;
        let identities = self.reader.load().identities.clone();
        if let Err(error) = check_services(&identities, &required, now) {
            self.router
                .reject(&ticket, Reject::Invalid(error.to_string()));
            return Err(error);
        }
        let published = self
            .router
            .commit_config(prepared, accepted_ms)
            .map_err(TlsError::Config)?;
        self.required = required;
        self.publish(identities);
        Ok(published)
    }

    pub fn accept_health(
        &mut self,
        body: Vec<u8>,
        accepted_ms: u64,
    ) -> Result<Published, TlsError> {
        let ticket = self
            .router
            .begin(FeedKind::Health, "health".into(), accepted_ms)
            .map_err(TlsError::Config)?;
        let published = self
            .router
            .commit_health(ticket, body, accepted_ms)
            .map_err(TlsError::Config)?;
        self.publish(self.reader.load().identities.clone());
        Ok(published)
    }

    pub fn refresh_identities(
        &mut self,
        generation: u64,
        body: &[u8],
        now: UnixTime,
    ) -> Result<(), TlsError> {
        if body.len() > self.router.max_feed_bytes() {
            return Err(TlsError::TooLarge);
        }
        let old = &self.reader.load().identities;
        if generation <= old.generation {
            return Err(TlsError::StaleIdentities);
        }
        let identities = old.identities.replacement(body, &self.provider, now)?;
        let snapshot = IdentitySnapshot::new(generation, identities, &self.provider)?;
        check_services(&snapshot, &self.required, now)?;
        self.publish(Arc::new(snapshot));
        Ok(())
    }

    /// Use the same S3 login, cookie renewal, bounds and cancellation contract.
    pub fn poll_identities(
        &mut self,
        generation: u64,
        now: UnixTime,
        ops: &mut OpsClient,
        endpoint: &str,
        transport: &mut impl Transport,
        cancel: &Cancellation,
    ) -> Result<bool, TlsError> {
        let response = ops
            .get(endpoint, transport, cancel)
            .map_err(|_| TlsError::Poll)?;
        if response.status == 304 {
            return Ok(false);
        }
        self.refresh_identities(generation, &response.body, now)?;
        Ok(true)
    }

    fn publish(&self, identities: Arc<IdentitySnapshot>) {
        let view = Arc::new(HttpsView {
            routing: self.router.reader().load(),
            identities,
        });
        *self.reader.0.write().expect("HTTPS view lock poisoned") = view;
    }
}

fn required_services(body: &[u8]) -> BTreeSet<String> {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return BTreeSet::new();
    };
    value["deliveryServices"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, row)| {
            let protocol = row["matchsets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|matchset| matchset["protocol"].as_str())
                .find(|protocol| !protocol.is_empty());
            protocol == Some("HTTP")
                && opt_bool(row["protocol"].get("acceptHttps"), false)
                && row["domains"]
                    .as_array()
                    .is_some_and(|domains| !domains.is_empty())
        })
        .map(|(id, _)| id.clone())
        .collect()
}

fn check_services(
    identities: &IdentitySnapshot,
    required: &BTreeSet<String>,
    now: UnixTime,
) -> Result<(), TlsError> {
    if let Some(name) = required
        .iter()
        .find(|name| !identities.has_service(name, now))
    {
        return Err(TlsError::MissingService(name.clone()));
    }
    Ok(())
}
