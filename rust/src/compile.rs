use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::Value;

use crate::model::{
    Cache, CompiledConfig, DeliveryService, Localization, Location, Object, Topology, WireConfig,
};
use crate::request_match::{Clause, MatchIndex, Matcher, Target, compile_pattern};

#[derive(Debug)]
pub struct ConfigError {
    pub generation: Option<u64>,
    pub path: String,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(generation) = self.generation {
            write!(out, "config generation {generation} ")?;
        }
        write!(out, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for ConfigError {}

type Result<T> = std::result::Result<T, ConfigError>;

pub fn compile(wire: WireConfig) -> Result<CompiledConfig> {
    let source = &wire.0;
    let generation = source
        .get("stats")
        .and_then(|stats| stats.get("date"))
        .and_then(|date| {
            date.as_u64()
                .or_else(|| date.as_str().and_then(|text| text.parse().ok()))
        })
        .ok_or_else(|| error("/stats/date", "expected a snapshot timestamp"))?;
    compile_config(wire, generation).map_err(|mut issue| {
        issue.generation = Some(generation);
        issue
    })
}

fn compile_config(wire: WireConfig, generation: u64) -> Result<CompiledConfig> {
    let source = &wire.0;
    for name in ["config", "monitors", "contentRouters"] {
        object_at(source, name, "")?;
    }
    if source
        .get("trafficRouterLocations")
        .is_some_and(|value| !value.is_null())
    {
        object_at(source, "trafficRouterLocations", "")?;
    }

    let mut locations = compile_locations(object_at(source, "edgeLocations", "")?)?;
    let topologies = compile_topologies(source.get("topologies"), &locations)?;
    let config = object_at(source, "config", "")?;
    let (services, matches) = compile_services(
        object_at(source, "deliveryServices", "")?,
        &topologies,
        opt_bool(config.get("confighandler.regex.superhack.enabled"), true),
    )?;
    let mut caches = compile_caches(
        object_at(source, "contentServers", "")?,
        &services,
        &mut locations,
    )?;
    apply_topologies(&services, &topologies, &locations, &matches, &mut caches);
    Ok(CompiledConfig {
        generation,
        wire,
        services,
        caches,
        locations,
        topologies,
        matches,
    })
}

fn compile_locations(source: &Object) -> Result<BTreeMap<String, Location>> {
    let mut locations = BTreeMap::new();
    for (id, value) in source {
        let path = join("/edgeLocations", id);
        let location = object(Some(value), &path)?;
        let backup = location.get("backupLocations").and_then(Value::as_object);
        let backup_list = backup.and_then(|value| value.get("list"));
        let backups = backup_list
            .and_then(Value::as_array)
            .map(|values| values.iter().map(java_text).collect())
            .unwrap_or_default();
        let fallback_to_closest = match (backup, backup_list) {
            (Some(backup), Some(_)) => opt_bool(backup.get("fallbackToClosest"), false),
            _ => true,
        };
        let mut localization: BTreeSet<_> = location
            .get("localizationMethods")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|method| match method.as_str() {
                Some("CZ") => Some(Localization::CoverageZone),
                Some("DEEP_CZ") => Some(Localization::DeepCoverageZone),
                Some("GEO") => Some(Localization::Geography),
                _ => None,
            })
            .collect();
        if localization.is_empty() {
            localization.extend([
                Localization::CoverageZone,
                Localization::DeepCoverageZone,
                Localization::Geography,
            ]);
        }
        let coordinate = |key| {
            location
                .get(key)
                .map(|value| {
                    value
                        .as_f64()
                        .or_else(|| value.as_str().and_then(|value| value.trim().parse().ok()))
                        .unwrap_or(0.0)
                })
                .ok_or_else(|| error(join(&path, key), "missing coordinate"))
        };
        locations.insert(
            id.clone(),
            Location {
                latitude: coordinate("latitude")?,
                longitude: coordinate("longitude")?,
                localization,
                caches: Vec::new(),
                backups,
                fallback_to_closest,
            },
        );
    }
    // Java skips unavailable entries while trying backups. Retain the wire
    // list for inspection and resolve only the locations this snapshot knows.
    for location in locations.values_mut() {
        location
            .backups
            .retain(|backup| source.contains_key(backup));
    }
    Ok(locations)
}

fn compile_topologies(
    source: Option<&Value>,
    locations: &BTreeMap<String, Location>,
) -> Result<BTreeMap<String, Topology>> {
    let mut topologies = BTreeMap::new();
    let Some(source) = source.filter(|value| !value.is_null()) else {
        return Ok(topologies);
    };
    for (id, value) in object(Some(source), "/topologies")? {
        let path = join("/topologies", id);
        let topology = object(Some(value), &path)?;
        let nodes = path + "/nodes";
        let paths = array(topology.get("nodes"), &nodes)?;
        let mut members = Vec::new();
        for (index, location) in paths.iter().enumerate() {
            let member = format!("{nodes}/{index}");
            let location = text(Some(location), &member)?;
            if !locations.contains_key(location) {
                return Err(error(member, format!("unknown location {location:?}")));
            }
            members.push(location.to_owned());
        }
        topologies.insert(id.clone(), Topology { locations: members });
    }
    Ok(topologies)
}

fn compile_services(
    source: &Object,
    topologies: &BTreeMap<String, Topology>,
    rewrite_prefix: bool,
) -> Result<(BTreeMap<String, DeliveryService>, MatchIndex)> {
    let mut services = BTreeMap::new();
    let mut index = MatchIndex::default();
    let mut retained_empty = false;
    for (id, value) in source {
        let path = join("/deliveryServices", id);
        let service = object(Some(value), &path)?;
        let matches = array(service.get("matchsets"), &format!("{path}/matchsets"))?;
        let routing_name =
            text(service.get("routingName"), &format!("{path}/routingName"))?.to_lowercase();
        let domain = optional_domain(service, &path)?;
        let topology = service
            .get("topology")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        if let Some(topology) = &topology
            && !topologies.contains_key(topology)
        {
            return Err(error(
                format!("{path}/topology"),
                format!("unknown topology {topology:?}"),
            ));
        }
        let coverage = service
            .get("coverageZoneOnly")
            .ok_or_else(|| error(format!("{path}/coverageZoneOnly"), "missing coverage mode"))?;
        let protocol = service.get("protocol").and_then(Value::as_object);
        let dns = matches
            .iter()
            .any(|entry| entry.get("protocol").and_then(Value::as_str) == Some("DNS"));
        let domain_key = domain.as_deref().unwrap_or("null");
        index
            .fqdns
            .insert(format!("{routing_name}.{domain_key}"), id.clone());
        index.fqdns.insert(format!("_.{domain_key}"), id.clone());
        services.insert(
            id.clone(),
            DeliveryService {
                routing_name,
                domain,
                dns,
                topology,
                required_capabilities: string_set(service.get("requiredCapabilities")),
                accept_http: opt_bool(
                    protocol.and_then(|protocol| protocol.get("acceptHttp")),
                    true,
                ),
                accept_https: opt_bool(
                    protocol.and_then(|protocol| protocol.get("acceptHttps")),
                    false,
                ),
                redirect_to_https: opt_bool(
                    protocol.and_then(|protocol| protocol.get("redirectToHttps")),
                    false,
                ),
                append_query_string: opt_bool(service.get("appendQueryString"), true),
                coverage_zone_only: opt_bool(Some(coverage), false),
                ipv6_routing: opt_bool(service.get("ip6RoutingEnabled"), false),
            },
        );

        for (position, value) in matches.iter().enumerate() {
            let entry = format!("{path}/matchsets/{position}");
            let matcher = compile_matcher(value, &entry, id, rewrite_prefix && position == 0)?;
            // Java inserts each empty group before populating it. That appends it after all
            // populated groups, while a previously retained empty group rejects the insertion.
            if !retained_empty {
                retained_empty = matcher.clauses.is_empty();
                index.ordered.push(matcher);
            }
        }
    }
    Ok((services, index))
}

fn optional_domain(service: &Object, path: &str) -> Result<Option<String>> {
    let Some(domains) = service.get("domains") else {
        return Ok(None);
    };
    let path = format!("{path}/domains/0");
    let domain = domains.as_array().and_then(|entries| entries.first());
    Ok(Some(text(domain, &path)?.to_owned()))
}

fn compile_matcher(value: &Value, path: &str, id: &str, rewrite: bool) -> Result<Matcher> {
    let entry = object(Some(value), path)?;
    text(entry.get("protocol"), &format!("{path}/protocol"))?;
    let entries = array(entry.get("matchlist"), &format!("{path}/matchlist"))?;
    let mut clauses = Vec::new();
    for (i, value) in entries.iter().enumerate() {
        let path = format!("{path}/matchlist/{i}");
        let clause = object(Some(value), &path)?;
        let target_path = format!("{path}/target");
        let target = match text(clause.get("match-type"), &format!("{path}/match-type"))? {
            "HOST" => Target::Host,
            "PATH" => Target::Path,
            "HEADER" => {
                let name = text(clause.get("target"), &target_path)?;
                if name.is_empty() {
                    return Err(error(target_path, "header name is empty"));
                }
                Target::Header(name.to_owned())
            }
            name => {
                return Err(error(
                    format!("{path}/match-type"),
                    format!("unknown match type {name:?}"),
                ));
            }
        };
        let regex_path = format!("{path}/regex");
        let original = text(clause.get("regex"), &regex_path)?;
        let rewritten;
        let mut pattern = original;
        if rewrite
            && i == 0
            && target == Target::Host
            && let Some(remainder) = original.strip_prefix(r".*\.")
        {
            rewritten = format!(r"(.*\.|^){remainder}");
            pattern = &rewritten;
        }
        if !pattern
            .bytes()
            .any(|ch| ch.is_ascii_alphanumeric() || b"_-./".contains(&ch))
        {
            return Err(error(
                regex_path,
                format!("no Java match priority segment in {original:?}"),
            ));
        }
        let regex = compile_pattern(pattern)
            .map_err(|reason| error(regex_path, format!("pattern {original:?}: {reason}")))?;
        clauses.push(Clause {
            target,
            regex,
            pattern: pattern.to_owned(),
        });
    }
    Ok(Matcher {
        service: id.to_owned(),
        clauses,
    })
}

fn compile_caches(
    source: &Object,
    services: &BTreeMap<String, DeliveryService>,
    locations: &mut BTreeMap<String, Location>,
) -> Result<BTreeMap<String, Cache>> {
    let mut caches = BTreeMap::new();
    for (id, value) in source {
        let path = join("/contentServers", id);
        let cache = object(Some(value), &path)?;
        let location_path = format!("{path}/locationId");
        let location = text(cache.get("locationId"), &location_path)?;
        let membership = locations
            .get_mut(location)
            .ok_or_else(|| error(location_path, format!("unknown location {location:?}")))?;
        let port_value = cache
            .get("port")
            .ok_or_else(|| error(format!("{path}/port"), "missing port"))?;
        let port = opt_int(Some(port_value), 0);
        let port =
            u16::try_from(port).map_err(|_| error(format!("{path}/port"), "invalid port"))?;
        let delivery_services = assignments(cache, services, &path)?;
        let candidate = Cache {
            location: location.to_owned(),
            fqdn: text(cache.get("fqdn"), &format!("{path}/fqdn"))?.to_owned(),
            status: cache
                .get("status")
                .and_then(Value::as_str)
                .map(str::to_owned),
            hash_id: cache
                .get("hashId")
                .and_then(Value::as_str)
                .unwrap_or(id)
                .to_owned(),
            hash_count: opt_int(cache.get("hashCount"), 0),
            port,
            ipv4: text(cache.get("ip"), &format!("{path}/ip"))?.to_owned(),
            ipv6: cache.get("ip6").and_then(Value::as_str).map(str::to_owned),
            capabilities: string_set(cache.get("capabilities")),
            delivery_services,
        };
        membership.caches.push(id.clone());
        caches.insert(id.clone(), candidate);
    }
    Ok(caches)
}

fn apply_topologies(
    services: &BTreeMap<String, DeliveryService>,
    topologies: &BTreeMap<String, Topology>,
    locations: &BTreeMap<String, Location>,
    index: &MatchIndex,
    caches: &mut BTreeMap<String, Cache>,
) {
    for (id, service) in services {
        let (Some(topology), Some(domain)) = (&service.topology, &service.domain) else {
            continue;
        };
        let expected = if service.dns {
            format!("{}.{domain}", service.routing_name)
        } else {
            domain.clone()
        };
        let remap = index
            .patterns_for(id)
            .filter_map(|pattern| {
                if !pattern.contains(".*") {
                    return (pattern == expected).then_some(false);
                }
                let host_label = pattern
                    .strip_prefix(r"(.*\.|^)")
                    .or_else(|| pattern.strip_prefix(r".*\."))
                    .unwrap_or(pattern)
                    .replace(r"\..*", "");
                let tld = domain
                    .split_once('.')
                    .map_or(domain.as_str(), |(_, suffix)| suffix);
                let host = format!("{host_label}.{tld}");
                let host = if service.dns {
                    format!("{}.{host}", service.routing_name)
                } else {
                    host
                };
                (host == expected).then_some(!service.dns)
            })
            .last();
        let Some(prefix_cache) = remap else {
            continue;
        };
        for location in &topologies[topology].locations {
            for cache_id in &locations[location].caches {
                let cache = caches
                    .get_mut(cache_id)
                    .expect("cache was indexed when compiling");
                if service.supports(cache) {
                    let host = if prefix_cache {
                        format!("{cache_id}.{expected}")
                    } else {
                        expected.clone()
                    };
                    cache.delivery_services.insert(id.clone(), host);
                }
            }
        }
    }
}

fn assignments(
    cache: &Object,
    services: &BTreeMap<String, DeliveryService>,
    path: &str,
) -> Result<BTreeMap<String, String>> {
    let mut assignments = BTreeMap::new();
    if let Some(references) = cache.get("deliveryServices").and_then(Value::as_object) {
        for (service, names) in references {
            let path = join(&format!("{path}/deliveryServices"), service);
            let (fqdn, fqdn_path) = match names {
                Value::Array(values) => {
                    let Some(primary) = values.first() else {
                        continue;
                    };
                    (java_text(primary), format!("{path}/0"))
                }
                value => (value.to_string(), path.clone()),
            };
            if !services.contains_key(service) {
                return Err(error(path, format!("unknown delivery service {service:?}")));
            }
            if !fqdn.contains('.') {
                return Err(error(
                    fqdn_path,
                    format!("invalid cache FQDN {fqdn:?}, expected a dot"),
                ));
            }
            assignments.insert(service.clone(), fqdn);
        }
    }
    Ok(assignments)
}

fn object_at<'a>(parent: &'a Object, name: &str, path: &str) -> Result<&'a Object> {
    object(parent.get(name), &join(path, name))
}

fn object<'a>(value: Option<&'a Value>, path: &str) -> Result<&'a Object> {
    value
        .and_then(Value::as_object)
        .ok_or_else(|| error(path, "expected object"))
}

fn array<'a>(value: Option<&'a Value>, path: &str) -> Result<&'a [Value]> {
    value
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| error(path, "expected array"))
}

fn text<'a>(value: Option<&'a Value>, path: &str) -> Result<&'a str> {
    value
        .and_then(Value::as_str)
        .ok_or_else(|| error(path, "expected string"))
}

fn string_set(value: Option<&Value>) -> BTreeSet<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(java_text)
        .filter(|text| !text.is_empty())
        .collect()
}

fn java_text(value: &Value) -> String {
    match value {
        Value::Array(_) | Value::Object(_) => String::new(),
        Value::String(value) => value.clone(),
        value => value.to_string(),
    }
}

pub(crate) fn opt_bool(value: Option<&Value>, default: bool) -> bool {
    match value {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) if value.trim() == "true" => true,
        Some(Value::String(value)) if value.trim() == "false" => false,
        Some(Value::Number(value)) if value.is_i64() || value.is_u64() => value
            .as_i64()
            .map_or_else(|| value.as_u64() != Some(0), |value| value != 0),
        _ => default,
    }
}

fn opt_int(value: Option<&Value>, default: i32) -> i32 {
    match value {
        Some(Value::Bool(value)) => i32::from(*value),
        Some(Value::Number(value)) if value.is_i64() => value.as_i64().unwrap() as i32,
        Some(Value::Number(value)) if value.is_u64() => value.as_u64().unwrap() as i32,
        Some(Value::Number(value)) => value.as_f64().map_or(default, |value| value as i32),
        Some(Value::String(value)) => {
            let text = value.trim();
            let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
            if digits.bytes().all(|byte| byte.is_ascii_digit()) {
                text.parse().unwrap_or(default)
            } else {
                text.parse::<f64>().map_or(default, |value| value as i32)
            }
        }
        _ => default,
    }
}

fn join(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn error(path: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError {
        generation: None,
        path: path.into(),
        message: message.into(),
    }
}
