//! Accepted Traffic Ops ACME TXT records, separate from the base zone.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use serde_json::Value;

use crate::dns::wire::{Name, RData, Record};

const CHALLENGE_TTL: u32 = 10;

#[derive(Default)]
pub struct ChallengeStore {
    current: RwLock<Arc<ChallengeSnapshot>>,
}

impl ChallengeStore {
    pub fn snapshot(&self) -> Arc<ChallengeSnapshot> {
        Arc::clone(
            &self
                .current
                .read()
                .expect("challenge snapshot lock poisoned"),
        )
    }

    /// The feed lists all current challenges. Build its replacement before publishing it.
    pub fn refresh(&self, generation: u64, bytes: &[u8]) -> Result<(), ChallengeError> {
        let replacement = Arc::new(ChallengeSnapshot {
            generation,
            services: parse_records(bytes)?,
        });
        let mut current = self
            .current
            .write()
            .expect("challenge snapshot lock poisoned");
        if generation <= current.generation {
            return Err(ChallengeError(format!(
                "challenge generation {generation} is not newer than {}",
                current.generation
            )));
        }
        let previous = std::mem::replace(&mut *current, replacement);
        drop(current);
        drop(previous);
        Ok(())
    }
}

#[derive(Default)]
pub struct ChallengeSnapshot {
    generation: u64,
    services: HashMap<String, Vec<Record>>,
}

impl ChallengeSnapshot {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Return the overlay for one service without editing its base records.
    pub fn records_for<'a>(
        &'a self,
        service: &'a str,
        origin: &'a Name,
    ) -> impl Iterator<Item = Record> + 'a {
        self.services
            .get(service)
            .into_iter()
            .flatten()
            .filter(|record| record.owner.is_subdomain_of(origin))
            .cloned()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChallengeError(String);

impl fmt::Display for ChallengeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ChallengeError {}

fn parse_records(bytes: &[u8]) -> Result<HashMap<String, Vec<Record>>, ChallengeError> {
    let feed: Value = serde_json::from_slice(bytes)
        .map_err(|error| ChallengeError(format!("invalid challenge JSON: {error}")))?;
    let rows = feed["response"]
        .as_array()
        .ok_or_else(|| ChallengeError("/response must be an array".into()))?;
    let mut services = HashMap::<String, Vec<Record>>::new();
    for (index, row) in rows.iter().enumerate() {
        let string = |field: &str| {
            row[field].as_str().ok_or_else(|| {
                ChallengeError(format!("/response/{index}/{field} must be a string"))
            })
        };
        let service = string("xmlId")?;
        if service.trim().is_empty() {
            return Err(ChallengeError(format!(
                "/response/{index}/xmlId must be nonempty"
            )));
        }
        let owner = string("fqdn")?
            .parse::<Name>()
            .ok()
            .filter(|owner| !owner.is_root())
            .ok_or_else(|| {
                ChallengeError(format!("/response/{index}/fqdn must be a DNS owner name"))
            })?;
        let value = string("record")?;
        if value.len() > usize::from(u8::MAX) {
            return Err(ChallengeError(format!(
                "/response/{index}/record exceeds one TXT character-string"
            )));
        }
        let records = services.entry(service.into()).or_default();
        if value.is_empty() {
            // Tombstones remove only the challenge overlay at this owner.
            records.retain(|record| record.owner != owner);
        } else {
            let record = Record {
                owner,
                ttl: CHALLENGE_TTL,
                data: RData::Txt(vec![value.as_bytes().to_vec()]),
            };
            if !records.contains(&record) {
                records.push(record);
            }
        }
    }
    Ok(services)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_update_adds_and_removes_only_the_overlay() {
        let store = ChallengeStore::default();
        let origin = "example.test.".parse().unwrap();
        let owner = "_acme-challenge.example.test.".parse().unwrap();
        let sibling: Name = "_acme-challenge.www.example.test.".parse().unwrap();
        let base = [
            Record {
                owner: "www.example.test.".parse().unwrap(),
                ttl: 60,
                data: RData::A("192.0.2.1".parse().unwrap()),
            },
            Record {
                owner,
                ttl: 60,
                data: RData::Txt(vec![b"static".to_vec()]),
            },
        ];
        store
            .refresh(
                1,
                br#"{"response":[
            {"fqdn":"_acme-challenge.example.test.","record":"first","xmlId":"ds"},
            {"fqdn":"_ACME-CHALLENGE.example.test.","record":"first","xmlId":"ds"},
            {"fqdn":"_acme-challenge.example.test.","record":"second","xmlId":"ds"},
            {"fqdn":"_acme-challenge.www.example.test.","record":"keep","xmlId":"ds"},
            {"fqdn":"_acme-challenge.example.test.","record":"other-service","xmlId":"other"},
            {"fqdn":"_acme-challenge.not-example.test.","record":"out-of-zone","xmlId":"ds"}
        ]}"#,
            )
            .unwrap();
        let added = store.snapshot();
        let overlay: Vec<_> = added.records_for("ds", &origin).collect();
        assert_eq!(
            overlay
                .iter()
                .map(|record| (&record.data, record.ttl))
                .collect::<Vec<_>>(),
            [
                (&RData::Txt(vec![b"first".to_vec()]), 10),
                (&RData::Txt(vec![b"second".to_vec()]), 10),
                (&RData::Txt(vec![b"keep".to_vec()]), 10),
            ]
        );

        store
            .refresh(
                2,
                br#"{"response":[
            {"fqdn":"_acme-challenge.example.test.","record":"first","xmlId":"ds"},
            {"fqdn":"_ACME-CHALLENGE.example.test.","record":"","xmlId":"ds"},
            {"fqdn":"_acme-challenge.www.example.test.","record":"keep","xmlId":"ds"},
            {"fqdn":"_acme-challenge.example.test.","record":"other-service","xmlId":"other"}
        ]}"#,
            )
            .unwrap();
        let removed = store.snapshot();
        let records: Vec<_> = base
            .iter()
            .cloned()
            .chain(removed.records_for("ds", &origin))
            .collect();
        assert_eq!(&records[..2], &base);
        assert_eq!(records.len(), 3);
        assert_eq!(records[2].owner, sibling);
        assert_eq!(removed.records_for("other", &origin).count(), 1);
        assert_eq!(added.records_for("ds", &origin).count(), 3);

        // Traffic Ops also deletes finished rows outright.
        store.refresh(3, br#"{"response":[]}"#).unwrap();
        assert_eq!(store.snapshot().records_for("ds", &origin).count(), 0);
        assert_eq!(removed.records_for("ds", &origin).count(), 1);
    }

    #[test]
    fn interrupted_malformed_and_stale_feeds_keep_the_accepted_snapshot() {
        let store = ChallengeStore::default();
        store
            .refresh(
                1,
                br#"{"response":[
            {"fqdn":"_acme-challenge.example.test.","record":"keep","xmlId":"ds"}
        ]}"#,
            )
            .unwrap();
        let accepted = store.snapshot();
        assert!(store.refresh(2, br#"{"response":["#).is_err());
        let malformed = store
            .refresh(
                2,
                br#"{"response":[
            {"fqdn":"_acme-challenge.example.test.","record":"","xmlId":"ds"},
            {"fqdn":".","record":"bad","xmlId":"ds"}
        ]}"#,
            )
            .unwrap_err();
        assert!(malformed.to_string().contains("/response/1/fqdn"));
        assert!(store.refresh(1, br#"{"response":[]}"#).is_err());
        assert!(Arc::ptr_eq(&accepted, &store.snapshot()));
        assert_eq!(accepted.generation(), 1);
        assert_eq!(
            accepted
                .records_for("ds", &"example.test.".parse().unwrap())
                .count(),
            1
        );
    }
}
