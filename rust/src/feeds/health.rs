use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheHealth {
    pub available: bool,
    pub ipv4: bool,
    pub ipv6: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceHealth {
    pub available: bool,
    pub disabled_locations: BTreeSet<String>,
}

#[derive(Debug)]
pub(crate) struct HealthSnapshot {
    pub caches: BTreeMap<String, CacheHealth>,
    pub services: BTreeMap<String, ServiceHealth>,
}

impl HealthSnapshot {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let wire: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        let cache_entries = section(&wire, "caches")?;
        let service_entries = section(&wire, "deliveryServices")?;
        let mut caches = BTreeMap::new();
        for (id, value) in cache_entries {
            let path = format!("/caches/{id}");
            if !value.is_object() {
                return Err(format!("{path}: expected a cache health object"));
            }
            caches.insert(
                id.clone(),
                CacheHealth {
                    available: flag(value, "isAvailable", &path)?,
                    ipv4: flag(value, "ipv4Available", &path)?,
                    ipv6: flag(value, "ipv6Available", &path)?,
                },
            );
        }
        let mut services = BTreeMap::new();
        for (id, value) in service_entries {
            let path = format!("/deliveryServices/{id}");
            if !value.is_object() {
                return Err(format!("{path}: expected a delivery service health object"));
            }
            let mut locations = BTreeSet::new();
            if let Some(value) = value
                .get("disabledLocations")
                .filter(|value| !value.is_null())
            {
                let items = value
                    .as_array()
                    .ok_or_else(|| format!("{path}/disabledLocations: expected an array"))?;
                for item in items {
                    let location = item.as_str().ok_or_else(|| {
                        format!("{path}/disabledLocations: expected location identifiers")
                    })?;
                    locations.insert(location.to_owned());
                }
            }
            services.insert(
                id.clone(),
                ServiceHealth {
                    available: flag(value, "isAvailable", &path)?,
                    disabled_locations: locations,
                },
            );
        }
        Ok(Self { caches, services })
    }
}

fn section<'a>(wire: &'a Value, name: &str) -> Result<&'a serde_json::Map<String, Value>, String> {
    wire.get(name)
        .and_then(Value::as_object)
        .ok_or_else(|| format!("/{name}: expected an object"))
}

fn flag(value: &Value, name: &str, path: &str) -> Result<bool, String> {
    let Some(value) = value.get(name) else {
        return Ok(true);
    };
    match value {
        Value::Null => Ok(true),
        Value::Bool(value) => Ok(*value),
        Value::String(value) if value.trim() == "true" => Ok(true),
        Value::String(value) if value.trim() == "false" => Ok(false),
        Value::Number(value) if value.is_i64() || value.is_u64() => Ok(value.as_i64() != Some(0)),
        _ => Err(format!("{path}/{name}: expected a health flag")),
    }
}
