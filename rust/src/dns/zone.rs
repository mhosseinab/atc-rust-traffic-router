use std::net::IpAddr;

use serde_json::Value;

use crate::location::Coordinates;
use crate::model::{CompiledConfig, DeliveryService};

use super::wire::{Name, RData, Record};

pub(super) const A: u16 = 1;
pub(super) const NS: u16 = 2;
pub(super) const CNAME: u16 = 5;
pub(super) const DS: u16 = 43;
pub(super) const AAAA: u16 = 28;
pub(super) const ANY: u16 = 255;

pub(super) struct Catalog {
    pub top: Option<Name>,
    pub signed: bool,
    pub zones: Vec<Zone>,
    pub routers: Vec<Router>,
    pub edge_dns: bool,
    pub edge_http: bool,
}

pub(super) struct Router {
    pub id: String,
    pub fqdn: Option<Name>,
    pub ipv4: Option<IpAddr>,
    pub ipv6: Option<IpAddr>,
    pub location: Option<(String, Coordinates)>,
}

#[derive(Clone)]
pub(crate) struct Zone {
    pub origin: Name,
    pub soa: Record,
    pub records: Vec<Record>,
    pub routing: Option<Name>,
}

pub(super) enum Lookup {
    Found(Vec<Record>),
    Alias(Record),
    NoData,
    Missing,
}

impl Zone {
    pub(super) fn lookup(&self, name: &Name, qtype: u16) -> Lookup {
        let records = self.rrsets(name, qtype);
        if !matches!(records, Lookup::Missing) {
            return records;
        }
        let mut ancestor = name.parent();
        while let Some(parent) = ancestor {
            if parent == self.origin || self.name_exists(&parent) {
                if let Some(wildcard) = child("*", &parent) {
                    return match self.rrsets(&wildcard, qtype) {
                        Lookup::Found(mut records) => {
                            for record in &mut records {
                                record.owner = name.clone();
                            }
                            Lookup::Found(records)
                        }
                        Lookup::Alias(mut record) => {
                            record.owner = name.clone();
                            Lookup::Alias(record)
                        }
                        other => other,
                    };
                }
                break;
            }
            ancestor = parent.parent();
        }
        Lookup::Missing
    }

    fn name_exists(&self, name: &Name) -> bool {
        self.records.iter().any(|r| r.owner.is_subdomain_of(name))
    }

    fn rrsets(&self, name: &Name, qtype: u16) -> Lookup {
        let mut records: Vec<_> = self
            .records
            .iter()
            .filter(|r| &r.owner == name)
            .cloned()
            .collect();
        if records.is_empty() {
            return if self.name_exists(name) {
                Lookup::NoData
            } else {
                Lookup::Missing
            };
        }
        if qtype == ANY {
            records.sort_by_key(|record| record.data.record_type());
            return Lookup::Found(records);
        }
        if qtype != CNAME
            && let Some(alias) = records.iter().find(|r| matches!(r.data, RData::Cname(_)))
        {
            return Lookup::Alias(alias.clone());
        }
        records.retain(|r| r.data.record_type() == qtype);
        if records.is_empty() {
            Lookup::NoData
        } else {
            Lookup::Found(records)
        }
    }

    pub fn negative_soa(&self) -> Record {
        let mut soa = self.soa.clone();
        if let RData::Soa { minimum, .. } = soa.data {
            soa.ttl = minimum;
        }
        soa
    }
}

impl Catalog {
    pub fn compile(config: &CompiledConfig, local_router: &str) -> Self {
        let settings = config.wire.get("config").unwrap_or(&Value::Null);
        let top = settings["domain_name"].as_str().and_then(name);
        let routers = routers(config);
        let signed = flag(&settings["dnssec.enabled"]);
        let edge_routers = routers.iter().any(|router| router.location.is_some());
        let mut declarations = Vec::new();
        if let Some(origin) = &top {
            declarations.push((origin.clone(), None));
            for (id, service) in &config.services {
                if let Some(domain) = service.domain.as_deref().and_then(|d| qualify(d, origin))
                    && domain.is_subdomain_of(origin)
                    && domain != *origin
                {
                    declare(&mut declarations, domain, id);
                }
            }
            // Traffic Ops can supply a domain through a cache assignment as
            // well as in the delivery service's own domain field.
            for cache in config.caches.values() {
                for (id, fqdn) in &cache.delivery_services {
                    if let Some(domain) = name(fqdn).and_then(|host| host.parent())
                        && domain != *origin
                        && domain.is_subdomain_of(origin)
                    {
                        declare(&mut declarations, domain, id);
                    }
                }
            }
        }
        let edge_http = edge_routers && flag(&settings["edge.http.routing"]);
        let zones = declarations
            .into_iter()
            .filter_map(|(origin, id)| {
                build_zone(
                    config,
                    settings,
                    origin,
                    id,
                    &routers,
                    local_router,
                    edge_http,
                )
            })
            .collect();
        Self {
            top,
            signed,
            zones,
            routers,
            edge_dns: edge_routers && flag(&settings["edge.dns.routing"]),
            edge_http,
        }
    }

    pub fn zone(&self, name: &Name, qtype: u16) -> Option<&Zone> {
        let parent = (qtype == DS).then(|| name.parent()).flatten();
        let target = parent.as_ref().unwrap_or(name);
        self.zones
            .iter()
            .filter(|zone| target.is_subdomain_of(&zone.origin))
            .max_by_key(|zone| zone.origin.to_string().len())
    }

    pub fn ecs_enabled(&self, config: &CompiledConfig, question: &Name) -> bool {
        let settings = config.wire.get("config").unwrap_or(&Value::Null);
        if flag(&settings["ecsEnable"]) {
            return true;
        }
        let Some(top) = &self.top else {
            return false;
        };
        let question = question.to_string();
        config.services.iter().any(|(id, service)| {
            flag(&props(config, id)["ecsEnabled"])
                && service
                    .domain
                    .as_deref()
                    .and_then(|d| qualify(d, top))
                    .is_some_and(|domain| {
                        question
                            .trim_end_matches('.')
                            .contains(domain.to_string().trim_end_matches('.'))
                    })
        })
    }
}

fn declare(zones: &mut Vec<(Name, Option<String>)>, origin: Name, id: &str) {
    if let Some((_, service)) = zones.iter_mut().find(|(name, _)| *name == origin) {
        *service = Some(id.to_string());
    } else {
        zones.push((origin, Some(id.to_string())));
    }
}

fn build_zone(
    config: &CompiledConfig,
    settings: &Value,
    origin: Name,
    id: Option<String>,
    routers: &[Router],
    local_router: &str,
    edge_http: bool,
) -> Option<Zone> {
    let source = id.as_deref().map_or(settings, |id| props(config, id));
    let service = id.as_deref().and_then(|id| config.services.get(id));
    let routing = service.and_then(|service| child(&service.routing_name, &origin));
    let local = routers.iter().find(|router| router.id == local_router);
    let mname = if id.is_none() {
        local
            .and_then(|router| router.fqdn.clone())
            .or_else(|| child(local_router, &origin))?
    } else {
        child(local_router, &origin.parent()?)?
    };
    let soa = soa(config.generation, settings, source, mname, &origin)?;
    let mut records = vec![soa.clone()];
    for router in routers {
        let ns = if id.is_none() {
            router.fqdn.clone().or_else(|| child(&router.id, &origin))
        } else {
            origin
                .parent()
                .and_then(|parent| child(&router.id, &parent))
        };
        if let Some(target) = ns {
            add(
                &mut records,
                &origin,
                ttl(source, "NS", 60),
                RData::Ns(target),
            );
        }
        if let Some(owner) = child(&router.id, &origin) {
            push_addresses(
                &mut records,
                &owner,
                router.ipv4,
                router.ipv6,
                service.is_none_or(|ds| ds.ipv6_routing),
                source,
                60,
            );
        }
        if let Some((ds, owner)) = service.zip(routing.as_ref())
            && !ds.dns
            && !edge_http
        {
            push_addresses(
                &mut records,
                owner,
                router.ipv4,
                router.ipv6,
                ds.ipv6_routing,
                source,
                60,
            );
        }
    }
    if let Some((id, ds)) = id.as_deref().zip(service) {
        add_assigned_caches(
            config,
            id,
            ds,
            &origin,
            routing.as_ref(),
            source,
            &mut records,
        );
        add_static_entries(&mut records, &origin, source);
    }
    Some(Zone {
        origin,
        soa,
        records,
        routing,
    })
}

fn add_assigned_caches(
    config: &CompiledConfig,
    id: &str,
    service: &DeliveryService,
    origin: &Name,
    routing: Option<&Name>,
    source: &Value,
    records: &mut Vec<Record>,
) {
    for cache in config.caches.values() {
        let Some(host) = cache.delivery_services.get(id).and_then(|host| name(host)) else {
            continue;
        };
        if host.parent().as_ref() != Some(origin) || (service.dns && routing == Some(&host)) {
            continue;
        }
        push_addresses(
            records,
            &host,
            addr(&cache.ipv4),
            cache.ipv6.as_deref().and_then(addr),
            service.ipv6_routing,
            source,
            60,
        );
    }
}

fn add_static_entries(records: &mut Vec<Record>, origin: &Name, source: &Value) {
    for entry in source["staticDnsEntries"].as_array().into_iter().flatten() {
        let (Some(kind), Some(host), Some(value)) = (
            entry["type"].as_str(),
            entry["name"].as_str(),
            entry["value"].as_str(),
        ) else {
            continue;
        };
        let Some(owner) = child(host, origin) else {
            continue;
        };
        let kind = kind.to_ascii_uppercase();
        let data = match kind.as_str() {
            "A" => value.parse().ok().map(RData::A),
            "AAAA" => value.parse().ok().map(RData::Aaaa),
            "CNAME" if value.ends_with('.') => name(value).map(RData::Cname),
            "TXT" if value.len() <= 255 => Some(RData::Txt(vec![value.as_bytes().to_vec()])),
            _ => None,
        };
        if let Some(data) = data {
            let record_ttl = number(&entry["ttl"])
                .filter(|ttl| *ttl != 0)
                .unwrap_or_else(|| ttl(source, &kind, 60));
            add(records, &owner, record_ttl, data);
        }
    }
}

fn soa(
    generation: u64,
    settings: &Value,
    source: &Value,
    mname: Name,
    origin: &Name,
) -> Option<Record> {
    let defaults = &source["soa"];
    let admin = defaults["admin"].as_str().unwrap_or("traffic_ops");
    let rname = if admin.contains('@') {
        name(&admin.replace('@', "."))?
    } else {
        child(admin, origin)?
    };
    Some(Record {
        owner: origin.clone(),
        ttl: ttl(source, "SOA", 86400),
        data: RData::Soa {
            mname,
            rname,
            serial: number(&defaults["serial"]).unwrap_or_else(|| utc_serial(generation)),
            refresh: number(&defaults["refresh"]).unwrap_or(28800),
            retry: number(&defaults["retry"]).unwrap_or(7200),
            expire: number(&defaults["expire"]).unwrap_or(604800),
            // initZoneCache passes the already-unwrapped settings to a
            // helper that looks for another config object. Pinned Java uses
            // 900 when that second object is absent.
            minimum: number(&settings["config"]["soa"]["minimum"]).unwrap_or(900),
        },
    })
}

// ZoneUtils serializes the accepted Unix timestamp as yyyyMMddHH in the UTC lab.
fn utc_serial(seconds: u64) -> u32 {
    let days = i64::try_from(seconds / 86400).unwrap_or(i64::MAX - 719468) + 719468;
    let era = days / 146097;
    let day = days % 146097;
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let year_day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * year_day + 2) / 153;
    let day = year_day - (153 * month + 2) / 5 + 1;
    let month = month + if month < 10 { 3 } else { -9 };
    let year = year + era * 400 + i64::from(month <= 2);
    u32::try_from(year * 1_000_000 + month * 10_000 + day * 100 + (seconds % 86400 / 3600) as i64)
        .unwrap_or(seconds as u32)
}

fn routers(config: &CompiledConfig) -> Vec<Router> {
    let positions = config
        .wire
        .get("trafficRouterLocations")
        .unwrap_or(&Value::Null);
    config
        .wire
        .get("contentRouters")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(id, value)| {
            let status = value["status"].as_str()?;
            if matches!(status, "OFFLINE" | "ADMIN_DOWN") {
                return None;
            }
            let location = if matches!(status, "ONLINE" | "REPORTED") {
                value["location"].as_str().and_then(|id| {
                    let position = &positions[id];
                    Coordinates::new(
                        decimal(&position["latitude"])?,
                        decimal(&position["longitude"])?,
                    )
                    .map(|coords| (id.to_owned(), coords))
                })
            } else {
                None
            };
            Some(Router {
                id: id.clone(),
                fqdn: value["fqdn"].as_str().and_then(name),
                ipv4: value["ip"].as_str().and_then(addr),
                ipv6: value["ip6"].as_str().and_then(addr),
                location,
            })
        })
        .collect()
}

pub(super) fn name(text: &str) -> Option<Name> {
    (!text.is_empty()).then(|| text.parse().ok()).flatten()
}

pub(super) fn child(label: &str, domain: &Name) -> Option<Name> {
    name(&format!("{}.{domain}", label.trim_end_matches('.')))
}

fn qualify(text: &str, top: &Name) -> Option<Name> {
    text.strip_suffix('+')
        .map_or_else(|| name(text), |prefix| child(prefix, top))
}

pub(super) fn props<'a>(config: &'a CompiledConfig, id: &str) -> &'a Value {
    config
        .wire
        .get("deliveryServices")
        .map_or(&Value::Null, |services| &services[id])
}

pub(super) fn flag(value: &Value) -> bool {
    value
        .as_bool()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .or_else(|| value.as_i64().map(|number| number != 0))
        .unwrap_or(false)
}

pub(super) fn number(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|n| n.try_into().ok())
        .or_else(|| value.as_str()?.parse().ok())
}

fn decimal(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_str()?.parse().ok())
}

pub(super) fn ttl(source: &Value, kind: &str, fallback: u32) -> u32 {
    number(&source["ttls"][kind]).unwrap_or(fallback)
}

pub(super) fn addr(text: &str) -> Option<IpAddr> {
    text.split('/').next()?.parse().ok()
}

pub(super) fn add(records: &mut Vec<Record>, owner: &Name, ttl: u32, data: RData) {
    if records
        .iter()
        .any(|record| &record.owner == owner && record.data == data)
    {
        return;
    }
    records.push(Record {
        owner: owner.clone(),
        ttl,
        data,
    });
}

pub(super) fn push_addresses(
    records: &mut Vec<Record>,
    owner: &Name,
    ipv4: Option<IpAddr>,
    ipv6: Option<IpAddr>,
    use_ipv6: bool,
    source: &Value,
    fallback: u32,
) {
    if let Some(IpAddr::V4(address)) = ipv4 {
        add(
            records,
            owner,
            ttl(source, "A", fallback),
            RData::A(address),
        );
    }
    if use_ipv6 && let Some(IpAddr::V6(address)) = ipv6 {
        add(
            records,
            owner,
            ttl(source, "AAAA", fallback),
            RData::Aaaa(address),
        );
    }
}
