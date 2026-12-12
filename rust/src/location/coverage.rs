use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use serde_json::Value;

use super::Coordinates;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageKind {
    Regular,
    Deep,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prefix {
    network: IpAddr,
    length: u8,
}

impl fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.length)
    }
}

impl Prefix {
    fn parse(value: &Value, v4: bool) -> Option<Self> {
        let text = value.as_str()?;
        let (network, length) = text
            .split_once('/')
            .unwrap_or((text, if v4 { "32" } else { "128" }));
        let address: IpAddr = network.trim().parse().ok()?;
        let length: u8 = length.trim().parse().ok()?;
        if address.is_ipv4() != v4 || length > if v4 { 32 } else { 128 } {
            return None;
        }
        let network = match address {
            IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from(mask(
                u32::from(address).into(),
                32 - length,
            ) as u32)),
            IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from(mask(address.into(), 128 - length))),
        };
        Some(Self { network, length })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CoverageMatch {
    pub prefix: Prefix,
    pub location: String,
    pub coordinates: Option<Coordinates>,
    pub deep_caches: Option<Arc<[String]>>,
}

#[derive(Debug, Default)]
pub struct CoverageTable {
    v4: BTreeMap<u8, HashMap<u128, CoverageMatch>>,
    v6: BTreeMap<u8, HashMap<u128, CoverageMatch>>,
}

#[derive(Debug)]
pub struct CoverageError(String);

impl fmt::Display for CoverageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for CoverageError {}

impl CoverageTable {
    pub fn from_slice(bytes: &[u8], kind: CoverageKind) -> Result<Self, CoverageError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|error| CoverageError(error.to_string()))?;
        Self::from_value(&value, kind)
    }

    pub fn from_value(value: &Value, kind: CoverageKind) -> Result<Self, CoverageError> {
        let section = match kind {
            CoverageKind::Regular => "coverageZones",
            CoverageKind::Deep => "deepCoverageZones",
        };
        let zones = value
            .get(section)
            .and_then(Value::as_object)
            .ok_or_else(|| CoverageError(format!("/{section} must be an object")))?;
        let mut table = Self::default();
        for (location, group) in zones {
            let path = format!("/{section}/{location}");
            let group = group
                .as_object()
                .ok_or_else(|| CoverageError(format!("{path} must be an object")))?;
            let coordinates = group
                .get("coordinates")
                .filter(|value| !value.is_null())
                .map(|value| {
                    let latitude = value.get("latitude").and_then(super::number);
                    let longitude = value.get("longitude").and_then(super::number);
                    latitude
                        .zip(longitude)
                        .and_then(|(lat, lon)| Coordinates::new(lat, lon))
                        .ok_or_else(|| {
                            CoverageError(format!(
                                "{path}/coordinates must contain valid latitude and longitude"
                            ))
                        })
                })
                .transpose()?;
            let deep_caches = if kind == CoverageKind::Deep {
                group
                    .get("caches")
                    .filter(|value| !value.is_null())
                    .map(|value| {
                        let caches = value.as_array().ok_or_else(|| {
                            CoverageError(format!("{path}/caches must be an array"))
                        })?;
                        let mut unique = std::collections::HashSet::new();
                        let mut result = Vec::new();
                        for entry in caches {
                            let name = entry.as_str().ok_or_else(|| {
                                CoverageError(format!("{path}/caches must contain cache IDs"))
                            })?;
                            if !name.is_empty() && unique.insert(name) {
                                result.push(name.to_owned());
                            }
                        }
                        Ok(Arc::from(result))
                    })
                    .transpose()?
            } else {
                None
            };
            for (key, v4) in [("network", true), ("network6", false)] {
                let Some(networks) = group.get(key).filter(|value| !value.is_null()) else {
                    continue;
                };
                let networks = networks
                    .as_array()
                    .ok_or_else(|| CoverageError(format!("{path}/{key} must be an array")))?;
                for (index, value) in networks.iter().enumerate() {
                    let prefix = Prefix::parse(value, v4).ok_or_else(|| {
                        CoverageError(format!(
                            "{path}/{key}/{index} must be a valid CIDR for its address family"
                        ))
                    })?;
                    let entry = || CoverageMatch {
                        prefix,
                        location: location.clone(),
                        coordinates,
                        deep_caches: deep_caches.clone(),
                    };
                    // NetworkNode keeps the first mapping for duplicate normalized prefixes.
                    let (table, key) = match prefix.network {
                        IpAddr::V4(ip) => (&mut table.v4, u32::from(ip).into()),
                        IpAddr::V6(ip) => (&mut table.v6, ip.into()),
                    };
                    table
                        .entry(prefix.length)
                        .or_default()
                        .entry(key)
                        .or_insert_with(entry);
                }
            }
        }
        Ok(table)
    }

    pub fn lookup(&self, address: IpAddr) -> Option<&CoverageMatch> {
        let (table, address, width) = match address {
            IpAddr::V4(address) => (&self.v4, u32::from(address).into(), 32),
            IpAddr::V6(address) => (&self.v6, address.into(), 128),
        };
        table
            .iter()
            .rev()
            .find_map(|(&length, entries)| entries.get(&mask(address, width - length)))
    }
}

fn mask(address: u128, host_bits: u8) -> u128 {
    if host_bits == 128 {
        0
    } else {
        address >> host_bits << host_bits
    }
}
