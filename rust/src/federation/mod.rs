use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

use serde_json::{Value, json};

#[derive(Debug, PartialEq, Eq)]
pub struct FederationRecord {
    pub cname: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, Default)]
pub struct FederationSnapshot {
    generation: u64,
    services: Arc<HashMap<String, Vec<Mapping>>>,
}

impl FederationSnapshot {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Select the first matching mapping in the first entry for this service.
    pub fn find(&self, service: &str, address: IpAddr) -> Option<&FederationRecord> {
        self.services.get(service)?.iter().find_map(|mapping| {
            let matches = match address {
                IpAddr::V4(address) => mapping.v4.contains(u32::from(address).into()),
                IpAddr::V6(address) => mapping.v6.contains(address.into()),
            };
            matches.then_some(&mapping.record)
        })
    }
    /// Publish only the configured network that matched the diagnostic lookup.
    pub(crate) fn describe(&self, address: IpAddr) -> Option<Value> {
        let (key, numeric) = match address {
            IpAddr::V4(address) => ("resolve4", u128::from(u32::from(address))),
            IpAddr::V6(address) => ("resolve6", u128::from(address)),
        };
        let mut services: Vec<_> = self.services.iter().collect();
        services.sort_unstable_by_key(|(id, _)| id.as_str());
        let matches: Vec<_> = services
            .into_iter()
            .filter_map(|(id, mappings)| {
                let mut found = false;
                let filtered: Vec<_> = mappings
                    .iter()
                    .map(|mapping| {
                        let mut row =
                            json!({"cname": mapping.record.cname, "ttl": mapping.record.ttl});
                        let ranges = if address.is_ipv4() {
                            &mapping.v4
                        } else {
                            &mapping.v6
                        };
                        if let Some((start, end)) = ranges.matching(numeric) {
                            found = true;
                            let width = if address.is_ipv4() { 32 } else { 128 };
                            let length = width - (start ^ end).count_ones();
                            // CidrAddress.includesAddress requires a broader mask than
                            // the input address. Exact host matches identify the federation
                            // but do not appear in the filtered prefix fields.
                            if length < width {
                                let network = if address.is_ipv4() {
                                    Ipv4Addr::from(start as u32).to_string()
                                } else {
                                    Ipv6Addr::from(start)
                                        .segments()
                                        .iter()
                                        .map(|part| format!("{part:x}"))
                                        .collect::<Vec<_>>()
                                        .join(":")
                                };
                                row[key] = json!([format!("/{network}/{length}")]);
                            }
                        }
                        row
                    })
                    .collect();
                found.then(|| json!({"deliveryService": id, "federationMappings": filtered}))
            })
            .collect();
        (!matches.is_empty()).then(|| json!(matches))
    }
}

#[derive(Default)]
pub struct FederationStore {
    current: RwLock<FederationSnapshot>,
}

impl FederationStore {
    pub fn snapshot(&self) -> FederationSnapshot {
        self.current
            .read()
            .expect("federation lock poisoned")
            .clone()
    }

    /// Parse a complete candidate outside the serving lock. Failed or stale
    /// updates leave the last accepted snapshot available to readers.
    pub fn refresh(&self, generation: u64, bytes: &[u8]) -> Result<bool, FederationError> {
        if generation <= self.snapshot().generation {
            return Ok(false);
        }
        let replacement = FederationSnapshot {
            generation,
            services: Arc::new(parse_feed(bytes)?),
        };
        let mut current = self.current.write().expect("federation lock poisoned");
        if generation <= current.generation {
            return Ok(false);
        }
        let previous = std::mem::replace(&mut *current, replacement);
        drop(current);
        drop(previous);
        Ok(true)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct FederationError(String);

impl fmt::Display for FederationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for FederationError {}

#[derive(Debug)]
struct Mapping {
    record: FederationRecord,
    v4: Ranges,
    v6: Ranges,
}

fn parse_feed(bytes: &[u8]) -> Result<HashMap<String, Vec<Mapping>>, FederationError> {
    let feed: Value = serde_json::from_slice(bytes)
        .map_err(|error| FederationError(format!("invalid federation JSON: {error}")))?;
    let entries = feed["response"]
        .as_array()
        .ok_or_else(|| FederationError("/response must be an array".into()))?;
    let mut services = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let path = format!("/response/{index}");
        let service = required_string(entry, "deliveryService", &path)?;
        let mappings = entry["mappings"]
            .as_array()
            .ok_or_else(|| FederationError(format!("{path}/mappings must be an array")))?;
        let mappings = mappings
            .iter()
            .enumerate()
            .map(|(index, mapping)| parse_mapping(mapping, &format!("{path}/mappings/{index}")))
            .collect::<Result<Vec<_>, _>>()?;
        services.entry(service.to_owned()).or_insert(mappings);
    }
    Ok(services)
}

fn parse_mapping(value: &Value, path: &str) -> Result<Mapping, FederationError> {
    let cname = required_string(value, "cname", path)?.to_owned();
    let ttl = value["ttl"]
        .as_i64()
        .or_else(|| value["ttl"].as_str()?.trim().parse().ok())
        .and_then(|ttl| i32::try_from(ttl).ok())
        .and_then(|ttl| u32::try_from(ttl).ok())
        .ok_or_else(|| FederationError(format!("{path}/ttl must be a nonnegative Java int")))?;
    Ok(Mapping {
        record: FederationRecord { cname, ttl },
        v4: Ranges::from_field(value, "resolve4", path, true)?,
        v6: Ranges::from_field(value, "resolve6", path, false)?,
    })
}

fn required_string<'a>(
    value: &'a Value,
    key: &str,
    path: &str,
) -> Result<&'a str, FederationError> {
    value[key]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| FederationError(format!("{path}/{key} must be a nonempty string")))
}

#[derive(Debug, Default)]
struct Ranges(BTreeMap<u128, u128>);

impl Ranges {
    fn from_field(
        value: &Value,
        key: &str,
        path: &str,
        ipv4: bool,
    ) -> Result<Self, FederationError> {
        let field = &value[key];
        if field.is_null() {
            return Ok(Self::default());
        }
        let addresses = field
            .as_array()
            .ok_or_else(|| FederationError(format!("{path}/{key} must be an array")))?;
        let mut ranges = Self::default();
        for (start, end) in addresses
            .iter()
            .filter_map(|value| address_range(value.as_str()?, ipv4))
        {
            // Java's CIDR set treats overlapping prefixes as equal, keeping
            // whichever prefix was inserted first within this mapping.
            if !ranges.contains(start) && ranges.0.range(start..=end).next().is_none() {
                ranges.0.insert(start, end);
            }
        }
        Ok(ranges)
    }

    fn contains(&self, address: u128) -> bool {
        self.matching(address).is_some()
    }

    fn matching(&self, address: u128) -> Option<(u128, u128)> {
        let (&start, &end) = self.0.range(..=address).next_back()?;
        (address <= end).then_some((start, end))
    }
}

fn address_range(text: &str, ipv4: bool) -> Option<(u128, u128)> {
    let (host, length) = text
        .split_once('/')
        .map_or((text, None), |(host, length)| (host, Some(length)));
    let (address, width) = match host.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(address) if ipv4 => (u128::from(u32::from(address)), 32),
        IpAddr::V6(address) if !ipv4 => (u128::from(address), 128),
        _ => return None,
    };
    let length = match length {
        Some(length) => length.trim().parse::<u32>().ok()?,
        None => width,
    };
    let host_bits = width.checked_sub(length)?;
    let host_mask = u128::MAX.checked_shr(128 - host_bits).unwrap_or_default();
    Some((address & !host_mask, address | host_mask))
}

#[cfg(test)]
mod tests;
