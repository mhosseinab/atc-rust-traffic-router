use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeyPair,
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};

use crate::dns::wire::{Name, RData, Record};

use super::{SigningError, Validity};

const RSASHA256: u8 = 8;
pub(super) const DNSKEY: u16 = 48;
pub(super) const RRSIG: u16 = 46;
pub(super) const NSEC: u16 = 47;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    KeySigning,
    ZoneSigning,
}

#[derive(Clone)]
pub struct SigningKey {
    pair: KeyPair,
    pub(super) role: KeyRole,
    pub(super) dnskey: Vec<u8>,
    tag: u16,
}

impl SigningKey {
    pub fn from_pkcs8(role: KeyRole, private_key: &[u8]) -> Result<Self, SigningError> {
        let pair = KeyPair::from_pkcs8(private_key).map_err(|_| SigningError::InvalidKey)?;
        let public = pair.public_key();
        let modulus = public.modulus();
        let modulus = modulus.big_endian_without_leading_zero();
        let exponent = public.exponent();
        let exponent = exponent.big_endian_without_leading_zero();
        let flags: u16 = match role {
            KeyRole::KeySigning => 257,
            KeyRole::ZoneSigning => 256,
        };
        let mut dnskey = flags.to_be_bytes().to_vec();
        dnskey.extend([3, RSASHA256]);
        if let Ok(length) = u8::try_from(exponent.len()) {
            dnskey.push(length);
        } else {
            dnskey.push(0);
            let length = u16::try_from(exponent.len()).map_err(|_| SigningError::InvalidKey)?;
            dnskey.extend(length.to_be_bytes());
        }
        dnskey.extend(exponent);
        dnskey.extend(modulus);
        let sum: u32 = dnskey
            .iter()
            .enumerate()
            .map(|(i, byte)| u32::from(*byte) << if i % 2 == 0 { 8 } else { 0 })
            .sum();
        let tag = (sum + (sum >> 16)) as u16;
        Ok(Self {
            pair,
            role,
            dnskey,
            tag,
        })
    }

    pub fn key_tag(&self) -> u16 {
        self.tag
    }

    pub fn dnskey_rdata(&self) -> &[u8] {
        &self.dnskey
    }

    pub(super) fn sign(
        &self,
        origin: &Name,
        rrset: &[Record],
        window: Validity,
    ) -> Result<Record, SigningError> {
        let first = &rrset[0];
        let rtype = first.data.record_type();
        let labels = first.owner.labels();
        let wildcard = labels.first().is_some_and(|label| label == b"*");
        let labels = (labels.len() - usize::from(wildcard)) as u8;
        let mut data = rtype.to_be_bytes().to_vec();
        data.extend([RSASHA256, labels]);
        data.extend(first.ttl.to_be_bytes());
        data.extend(window.expiration.to_be_bytes());
        data.extend(window.inception.to_be_bytes());
        data.extend(self.tag.to_be_bytes());
        canonical_name(origin, &mut data);
        let mut canonical = data.clone();
        let mut rdatas = rrset
            .iter()
            .map(|record| canonical_data(&record.data))
            .collect::<Result<Vec<_>, _>>()?;
        rdatas.sort_unstable();
        rdatas.dedup();
        for rdata in rdatas {
            canonical_name(&first.owner, &mut canonical);
            canonical.extend(rtype.to_be_bytes());
            canonical.extend(1u16.to_be_bytes());
            canonical.extend(first.ttl.to_be_bytes());
            let length = u16::try_from(rdata.len()).map_err(|_| SigningError::InvalidZone)?;
            canonical.extend(length.to_be_bytes());
            canonical.extend(rdata);
        }
        let mut signature = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                &canonical,
                &mut signature,
            )
            .map_err(|_| SigningError::SigningFailed)?;
        data.extend(signature);
        Ok(opaque(first.owner.clone(), first.ttl, RRSIG, data))
    }
}

pub(super) fn canonical_name(name: &Name, out: &mut Vec<u8>) {
    for label in name.labels() {
        out.push(label.len() as u8);
        out.extend(label.iter().map(u8::to_ascii_lowercase));
    }
    out.push(0);
}

fn canonical_data(data: &RData) -> Result<Vec<u8>, SigningError> {
    let mut out = Vec::new();
    match data {
        RData::A(ip) => out.extend(ip.octets()),
        RData::Aaaa(ip) => out.extend(ip.octets()),
        RData::Cname(name) | RData::Ns(name) => canonical_name(name, &mut out),
        RData::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            canonical_name(mname, &mut out);
            canonical_name(rname, &mut out);
            for number in [serial, refresh, retry, expire, minimum] {
                out.extend(number.to_be_bytes());
            }
        }
        RData::Txt(strings) => {
            for string in strings {
                out.push(u8::try_from(string.len()).map_err(|_| SigningError::InvalidZone)?);
                out.extend(string);
            }
        }
        RData::Opaque { rtype, data } if matches!(*rtype, DNSKEY | NSEC | 43) => out.extend(data),
        RData::Opaque { .. } => return Err(SigningError::InvalidZone),
    }
    Ok(out)
}

pub(super) fn opaque(owner: Name, ttl: u32, rtype: u16, data: Vec<u8>) -> Record {
    Record {
        owner,
        ttl,
        data: RData::Opaque { rtype, data },
    }
}
