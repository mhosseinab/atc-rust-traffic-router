//! Accepted DNSSEC keys, proofs, and challenge records for authoritative zones.

pub mod challenge;
mod crypto;
mod denial;
mod zone;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use crate::dns::{
    wire::{Name, Query, RData, Record, Reply},
    zone::Zone,
};

use challenge::ChallengeSnapshot;
pub use crypto::{KeyRole, SigningKey};
use zone::SignedZone;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Validity {
    pub inception: u32,
    pub expiration: u32,
}

impl Validity {
    fn remaining(self, now: u64) -> Option<u32> {
        let now = u32::try_from(now).ok()?;
        if self.expiration.checked_sub(self.inception)? >= 1 << 31 || now < self.inception {
            return None;
        }
        self.expiration
            .checked_sub(now)
            .filter(|remaining| *remaining > 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningError {
    InvalidKey,
    InvalidZone,
    InvalidValidity,
    StaleGeneration,
    SigningFailed,
}

impl std::fmt::Display for SigningError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::InvalidKey => "invalid DNSSEC signing key set",
            Self::InvalidZone => "invalid or unsupported signed zone records",
            Self::InvalidValidity => "DNSSEC signing window excludes the current time",
            Self::StaleGeneration => {
                "DNSSEC candidate is older than the accepted signing or challenge generation"
            }
            Self::SigningFailed => "DNSSEC signing failed",
        })
    }
}

impl std::error::Error for SigningError {}

pub struct ZoneKeys {
    pub origin: Name,
    pub service: Option<String>,
    pub dnskey_ttl: u32,
    pub keys: Vec<SigningKey>,
}

pub struct SigningStore {
    current: RwLock<Option<Arc<SigningSnapshot>>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl SigningStore {
    pub fn new(clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            current: RwLock::new(None),
            clock: Arc::new(clock),
        }
    }

    pub fn publish(
        &self,
        generation: u64,
        config_generation: u64,
        validity: Validity,
        zones: Vec<ZoneKeys>,
        challenges: Arc<ChallengeSnapshot>,
    ) -> Result<(), SigningError> {
        if validity.remaining((self.clock)()).is_none() {
            return Err(SigningError::InvalidValidity);
        }
        let mut keys = HashMap::new();
        if zones.is_empty() {
            return Err(SigningError::InvalidKey);
        }
        for zone in zones {
            if ![KeyRole::KeySigning, KeyRole::ZoneSigning]
                .into_iter()
                .all(|role| zone.keys.iter().any(|key| key.role == role))
                || keys.insert(zone.origin.clone(), zone).is_some()
            {
                return Err(SigningError::InvalidKey);
            }
        }
        let candidate = Arc::new(SigningSnapshot {
            generation,
            config_generation,
            validity,
            keys,
            challenges,
            cache: Mutex::new(None),
        });
        let mut current = self.current.write().expect("DNSSEC store lock poisoned");
        if current.as_ref().is_some_and(|accepted| {
            accepted.generation >= generation
                || accepted.config_generation > config_generation
                || accepted.challenges.generation() > candidate.challenges.generation()
        }) {
            return Err(SigningError::StaleGeneration);
        }
        *current = Some(candidate);
        Ok(())
    }

    pub fn generation(&self) -> Option<u64> {
        self.current
            .read()
            .expect("DNSSEC store lock poisoned")
            .as_ref()
            .map(|view| view.generation)
    }

    pub(crate) fn pin(&self, config_generation: u64) -> Option<SigningView> {
        let snapshot = self
            .current
            .read()
            .expect("DNSSEC store lock poisoned")
            .clone()?;
        if snapshot.config_generation != config_generation {
            return None;
        }
        snapshot.validity.remaining((self.clock)())?;
        Some(SigningView {
            snapshot,
            clock: Arc::clone(&self.clock),
        })
    }
}

struct CachedZone {
    origin: Name,
    records: Vec<Record>,
    soa: Record,
    signed: Arc<SignedZone>,
}

struct SigningSnapshot {
    generation: u64,
    config_generation: u64,
    validity: Validity,
    keys: HashMap<Name, ZoneKeys>,
    challenges: Arc<ChallengeSnapshot>,
    // Dynamic record content participates in the cache hit. The enclosing
    // snapshot fixes keys, validity, config, and challenges for this entry.
    cache: Mutex<Option<CachedZone>>,
}

pub(crate) struct SigningView {
    snapshot: Arc<SigningSnapshot>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl SigningView {
    pub(crate) fn resolve(&self, mut zone: Zone, query: &Query) -> Reply {
        if self.snapshot.validity.remaining((self.clock)()).is_none() {
            return servfail();
        }
        let Some(keys) = self.snapshot.keys.get(&zone.origin) else {
            return servfail();
        };
        if let Some(service) = &keys.service {
            for challenge in self.snapshot.challenges.records_for(service, &zone.origin) {
                merge_challenge(&mut zone.records, challenge);
            }
        }
        let cached = {
            let cache = self
                .snapshot
                .cache
                .lock()
                .expect("DNSSEC cache lock poisoned");
            cache
                .as_ref()
                .filter(|entry| {
                    entry.origin == zone.origin
                        && entry.records == zone.records
                        && entry.soa == zone.soa
                })
                .map(|entry| Arc::clone(&entry.signed))
        };
        let signed = match cached {
            Some(signed) => signed,
            None => {
                let origin = zone.origin.clone();
                let records = zone.records.clone();
                let soa = zone.soa.clone();
                let Ok(signed) = SignedZone::new(zone, keys, self.snapshot.validity) else {
                    return servfail();
                };
                let signed = Arc::new(signed);
                *self
                    .snapshot
                    .cache
                    .lock()
                    .expect("DNSSEC cache lock poisoned") = Some(CachedZone {
                    origin,
                    records,
                    soa,
                    signed: Arc::clone(&signed),
                });
                signed
            }
        };
        let mut reply = signed.answer(query);
        let Some(remaining) = self.snapshot.validity.remaining((self.clock)()) else {
            return servfail();
        };
        for section in [
            &mut reply.answers,
            &mut reply.authority,
            &mut reply.additional,
        ] {
            for record in section {
                record.ttl = record.ttl.min(remaining);
            }
        }
        reply
    }
}

fn merge_challenge(records: &mut Vec<Record>, mut challenge: Record) {
    // A configured challenge delegation is authoritative at its CNAME owner.
    if records
        .iter()
        .any(|record| record.owner == challenge.owner && matches!(record.data, RData::Cname(_)))
    {
        return;
    }
    let same_set = |record: &&mut Record| {
        record.owner == challenge.owner && record.data.record_type() == challenge.data.record_type()
    };
    let ttl = records
        .iter_mut()
        .filter(same_set)
        .map(|record| record.ttl)
        .fold(challenge.ttl, u32::min);
    let mut present = false;
    for record in records.iter_mut().filter(same_set) {
        record.ttl = ttl;
        present |= record.data == challenge.data;
    }
    if !present {
        challenge.ttl = ttl;
        records.push(challenge);
    }
}

pub(crate) fn servfail() -> Reply {
    Reply {
        rcode: 2,
        ..Reply::default()
    }
}
