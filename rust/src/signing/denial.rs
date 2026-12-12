use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::dns::wire::{Name, Record};

use super::crypto::{NSEC, RRSIG, canonical_name, opaque};

pub(super) fn nsec_chain(records: &[Record], ttl: u32) -> Vec<Record> {
    let mut owners: HashMap<Name, BTreeSet<u16>> = HashMap::new();
    for record in records {
        owners
            .entry(record.owner.clone())
            .or_default()
            .insert(record.data.record_type());
    }
    let mut owners: Vec<_> = owners.into_iter().collect();
    owners.sort_by(|(a, _), (b, _)| canonical_cmp(a, b));
    owners
        .iter()
        .zip(owners.iter().cycle().skip(1))
        .map(|((owner, types), (next, _))| {
            let mut data = Vec::new();
            canonical_name(next, &mut data);
            encode_type_bitmap(types.iter().copied().chain([NSEC, RRSIG]), &mut data);
            opaque(owner.clone(), ttl, NSEC, data)
        })
        .collect()
}

fn encode_type_bitmap(types: impl Iterator<Item = u16>, out: &mut Vec<u8>) {
    let mut windows: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    for rtype in types {
        let [window, bit] = rtype.to_be_bytes();
        let byte = usize::from(bit / 8);
        let bitmap = windows.entry(window).or_default();
        bitmap.resize(bitmap.len().max(byte + 1), 0);
        bitmap[byte] |= 0x80 >> (bit % 8);
    }
    for (window, bitmap) in windows {
        out.extend([window, bitmap.len() as u8]);
        out.extend(bitmap);
    }
}

fn canonical_cmp(left: &Name, right: &Name) -> Ordering {
    let mut left = left.labels().iter().rev();
    let mut right = right.labels().iter().rev();
    loop {
        match (left.next(), right.next()) {
            (Some(a), Some(b)) => {
                let order = a
                    .iter()
                    .map(u8::to_ascii_lowercase)
                    .cmp(b.iter().map(u8::to_ascii_lowercase));
                if order != Ordering::Equal {
                    return order;
                }
            }
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        }
    }
}

pub(super) fn covering(chain: &[Record], name: &Name) -> Option<Record> {
    if chain.iter().any(|record| record.owner == *name) {
        return None;
    }
    Some(
        chain
            .iter()
            .rev()
            .find(|record| canonical_cmp(&record.owner, name).is_lt())
            .or_else(|| chain.last())?
            .clone(),
    )
}

pub(super) fn closest_encloser(
    origin: &Name,
    records: &[Record],
    name: &Name,
) -> Option<(Name, Name)> {
    let mut next_closer = name.clone();
    while let Some(parent) = next_closer
        .parent()
        .filter(|parent| parent.is_subdomain_of(origin))
    {
        if records
            .iter()
            .any(|record| record.owner.is_subdomain_of(&parent))
        {
            return Some((parent, next_closer));
        }
        next_closer = parent;
    }
    None
}

pub(super) fn wildcard(parent: &Name) -> Option<Name> {
    format!("*.{parent}").parse().ok()
}
