use std::collections::{HashMap, HashSet};

use crate::dns::{
    answer,
    wire::{Name, Query, RData, Record, Reply},
    zone::Zone,
};

use super::crypto::{DNSKEY, KeyRole, NSEC, RRSIG, opaque};
use super::denial::{closest_encloser, covering, nsec_chain, wildcard};
use super::{SigningError, Validity, ZoneKeys, servfail};

type Rrset = (Name, u16);

pub(super) struct SignedZone {
    zone: Zone,
    nsec: Vec<Record>,
    signatures: HashMap<Rrset, Vec<Record>>,
}

impl SignedZone {
    pub fn new(mut zone: Zone, keys: &ZoneKeys, validity: Validity) -> Result<Self, SigningError> {
        if zone.records.iter().any(|record| {
            !record.owner.is_subdomain_of(&zone.origin)
                || matches!(record.data.record_type(), DNSKEY | NSEC | RRSIG)
        }) {
            return Err(SigningError::InvalidZone);
        }
        let RData::Soa { minimum, .. } = zone.soa.data else {
            return Err(SigningError::InvalidZone);
        };
        zone.records.extend(keys.keys.iter().map(|key| {
            opaque(
                zone.origin.clone(),
                keys.dnskey_ttl,
                DNSKEY,
                key.dnskey.clone(),
            )
        }));
        let nsec = nsec_chain(&zone.records, minimum);
        let mut rrsets: HashMap<Rrset, Vec<Record>> = HashMap::new();
        for record in zone.records.iter().chain(&nsec) {
            let rrset = rrsets
                .entry((record.owner.clone(), record.data.record_type()))
                .or_default();
            if rrset.first().is_some_and(|first| first.ttl != record.ttl) {
                return Err(SigningError::InvalidZone);
            }
            if !rrset.contains(record) {
                rrset.push(record.clone());
            }
        }
        let signatures = rrsets
            .into_iter()
            .map(|(key, records)| {
                let role = if key.1 == DNSKEY {
                    KeyRole::KeySigning
                } else {
                    KeyRole::ZoneSigning
                };
                let signatures = keys
                    .keys
                    .iter()
                    .filter(|key| key.role == role)
                    .map(|key| key.sign(&zone.origin, &records, validity))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((key, signatures))
            })
            .collect::<Result<_, SigningError>>()?;
        Ok(Self {
            zone,
            nsec,
            signatures,
        })
    }

    pub fn answer(&self, query: &Query) -> Reply {
        let secure = query.do_bit || matches!(query.question.qtype, 24 | RRSIG);
        let mut zone = self.zone.clone();
        if (query.lookup_type() == NSEC || (secure && query.lookup_type() == 255))
            && let Some(nsec) = self
                .nsec
                .iter()
                .find(|record| record.owner == query.question.name)
        {
            // Generated NSEC owners are exact even when the data owner is a wildcard.
            zone.records.push(nsec.clone());
        }
        let mut reply = answer(query, zone, |_| None);
        if !secure {
            return reply;
        }
        let Some(proofs) = self.negative_proofs(query, &reply) else {
            return servfail();
        };
        if let Some(soa) = reply
            .authority
            .iter_mut()
            .find(|record| record.data.record_type() == 6)
        {
            soa.ttl = self.zone.soa.ttl;
        }
        let mut authority = proofs;
        authority.append(&mut reply.authority);
        reply.authority = authority;

        for section in [
            &mut reply.answers,
            &mut reply.authority,
            &mut reply.additional,
        ] {
            let records = std::mem::take(section);
            let mut rrsets = HashSet::new();
            for record in &records {
                let key = (record.owner.clone(), record.data.record_type());
                if !rrsets.insert(key.clone()) {
                    continue;
                }
                section.extend(
                    records
                        .iter()
                        .filter(|r| r.owner == key.0 && r.data.record_type() == key.1)
                        .cloned(),
                );
                let Some(signatures) = self.signatures.get(&key).or_else(|| {
                    let (parent, _) =
                        closest_encloser(&self.zone.origin, &self.zone.records, &key.0)?;
                    self.signatures.get(&(wildcard(&parent)?, key.1))
                }) else {
                    return servfail();
                };
                section.extend(signatures.iter().cloned().map(|mut signed| {
                    signed.owner = key.0.clone();
                    signed
                }));
            }
        }
        reply
    }

    fn negative_proofs(&self, query: &Query, reply: &Reply) -> Option<Vec<Record>> {
        let qname = &query.question.name;
        let mut proofs = Vec::new();
        let mut add = |proof: Record| {
            if !proofs.contains(&proof) {
                proofs.push(proof)
            }
        };
        let negative = reply
            .authority
            .iter()
            .any(|record| record.data.record_type() == 6);
        // A CNAME changes the name whose existence the negative answer describes.
        let final_name = reply
            .answers
            .iter()
            .rev()
            .find_map(|record| match &record.data {
                RData::Cname(target) => Some(target),
                _ => None,
            })
            .unwrap_or(qname);
        if negative {
            if let Some(exact) = self.nsec.iter().find(|record| &record.owner == final_name) {
                add(exact.clone());
            } else if self
                .zone
                .records
                .iter()
                .any(|record| record.owner.is_subdomain_of(final_name))
            {
                // Empty nonterminal. The following owner in the covering interval is a descendant.
                add(covering(&self.nsec, final_name)?);
            } else {
                let (parent, next) =
                    closest_encloser(&self.zone.origin, &self.zone.records, final_name)?;
                add(covering(&self.nsec, &next)?);
                let wildcard_name = wildcard(&parent)?;
                match self
                    .nsec
                    .iter()
                    .find(|record| record.owner == wildcard_name)
                {
                    Some(exact) if reply.rcode == 0 => add(exact.clone()),
                    _ => add(covering(&self.nsec, &wildcard_name)?),
                }
            }
        }
        // Every expanded positive RRset needs a proof that its next closer name is absent.
        for record in &reply.answers {
            let key = (record.owner.clone(), record.data.record_type());
            if !self.signatures.contains_key(&key) {
                let (_, next) =
                    closest_encloser(&self.zone.origin, &self.zone.records, &record.owner)?;
                add(covering(&self.nsec, &next)?);
            }
        }
        Some(proofs)
    }
}
