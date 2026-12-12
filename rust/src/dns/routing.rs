use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;

use serde_json::Value;

use crate::federation::FederationSnapshot;
use crate::feeds::ServingView;
use crate::hash::{Candidate, Dispersion, rank, select};
use crate::location::{Coordinates, LocationDecision, LocationResolver};
use crate::model::{CompiledConfig, DeliveryService};
use crate::request_match::Request;

use super::DnsRoute;
use super::wire::{Name, Query, RData, Record};
use super::zone::{
    AAAA, Catalog, NS, Router, Zone, add, addr, child, flag, name, number, props, push_addresses,
};

pub(super) struct RoutedZone<'a> {
    pub zone: Zone,
    pub route: DnsRoute,
    pub candidates: Vec<String>,
    pub service: Option<&'a str>,
    pub location: Option<String>,
    pub assembled: bool,
}

pub(super) fn select_zone<'a>(
    view: &'a ServingView,
    catalog: &Catalog,
    resolver: &LocationResolver<'_>,
    federation: &FederationSnapshot,
    static_zone: &Zone,
    query: &Query,
) -> RoutedZone<'a> {
    let mut result = RoutedZone {
        zone: static_zone.clone(),
        route: DnsRoute::Static,
        candidates: Vec::new(),
        service: None,
        location: None,
        assembled: false,
    };
    if !catalog.edge_dns && existing_answer(static_zone, query) {
        return result;
    }
    let config = view.config();
    let settings = config.wire.get("config").unwrap_or(&Value::Null);
    let question = &query.question.name;
    let host = question.to_string();
    let request = Request {
        host: host.trim_end_matches('.').into(),
        http: None,
    };
    let service_id = config.matches.decide(&request).service;
    let service = service_id.and_then(|id| config.services.get(id).map(|service| (id, service)));
    result.service = service.map(|(id, _)| id);
    let edge = service.filter(|(_, ds)| {
        ds.dns
            && request
                .host
                .split('.')
                .next()
                .is_some_and(|label| label.eq_ignore_ascii_case(&ds.routing_name))
    });
    if let Some((id, delivery_service)) = edge {
        let owner = child(&delivery_service.routing_name, &static_zone.origin);
        if let Some(owner) = owner {
            let records = edge_records(
                view,
                resolver,
                federation,
                query,
                id,
                delivery_service,
                &owner,
            );
            result.route = records.route;
            result.candidates = records.candidates;
            result.location = records.location;
            result.assembled = true;
            // Dynamic A/AAAA replace this routing name. Federation bypasses
            // router selection and thus keeps the default static NS RRset.
            result.zone.records.retain(|record| {
                record.owner != owner || !matches!(record.data, RData::A(_) | RData::Aaaa(_))
            });
            for record in records.records {
                add(
                    &mut result.zone.records,
                    &record.owner,
                    record.ttl,
                    record.data,
                );
            }
        }
    }
    if result.route != DnsRoute::Federation && (catalog.edge_dns || catalog.edge_http) {
        let coordinates = resolver.dns_router_coordinates(view, service_id, query.client);
        let routers = pick_routers(config, catalog, &static_zone.origin, coordinates);
        if catalog.edge_dns {
            result.assembled = true;
            replace_ns(
                &mut result.zone,
                catalog,
                &routers,
                service_id.map(|id| props(config, id)),
                settings,
            );
        }
        if catalog.edge_http
            && let Some((id, delivery_service)) = service
            && !delivery_service.dns
            && let Some(owner) = child(&delivery_service.routing_name, &static_zone.origin)
        {
            result.assembled = true;
            let settings = props(config, id);
            let limit = number(&settings["maxDnsIpsForLocation"])
                .filter(|n| *n != 0)
                .unwrap_or_else(|| edge_limit(config, "edge.http.limit"));
            for router in routers.into_iter().take(limit as usize) {
                push_addresses(
                    &mut result.zone.records,
                    &owner,
                    router.ipv4,
                    router.ipv6,
                    delivery_service.ipv6_routing,
                    settings,
                    0,
                );
            }
            result.route = DnsRoute::Routers;
        } else if result.route == DnsRoute::Static && catalog.edge_dns {
            result.route = DnsRoute::Routers;
        }
    } else if result.route == DnsRoute::Static && static_zone.routing.as_ref() == Some(question) {
        result.route = DnsRoute::Routers;
    }
    result
}

fn existing_answer(zone: &Zone, query: &Query) -> bool {
    matches!(
        zone.lookup(&query.question.name, query.lookup_type()),
        super::zone::Lookup::Found(_)
    )
}

struct EdgeRecords {
    records: Vec<Record>,
    candidates: Vec<String>,
    location: Option<String>,
    route: DnsRoute,
}

fn edge_records(
    view: &ServingView,
    resolver: &LocationResolver<'_>,
    federation: &FederationSnapshot,
    query: &Query,
    id: &str,
    service: &DeliveryService,
    owner: &Name,
) -> EdgeRecords {
    let config = view.config();
    let consistent = config
        .wire
        .get("config")
        .is_some_and(|settings| flag(&settings["consistent.dns.routing"]));
    let props = props(config, id);
    let fail = || EdgeRecords {
        records: failure(props, owner, &query.question.name),
        candidates: Vec::new(),
        location: None,
        route: DnsRoute::Failure,
    };
    if view.service_available(id) == Some(false) {
        return fail();
    }
    let ipv4 = query.lookup_type() != AAAA;
    let Some(mut found) = resolver.dns_coverage(view, id, query.client, ipv4) else {
        return fail();
    };
    if !found.candidates.is_empty() {
        return from_caches(
            config,
            (service, props),
            consistent,
            query,
            owner,
            found,
            DnsRoute::Coverage,
        );
    }
    if service.coverage_zone_only {
        return fail();
    }
    if let Some(federated) = federation.find(id, query.client)
        && let Some(target) = name(&federated.cname)
    {
        return EdgeRecords {
            records: vec![Record {
                owner: query.question.name.clone(),
                ttl: federated.ttl,
                data: RData::Cname(target),
            }],
            candidates: Vec::new(),
            location: None,
            route: DnsRoute::Federation,
        };
    }
    resolver.dns_geography(view, id, query.client, ipv4, &mut found);
    if found.candidates.is_empty() {
        return fail();
    }
    from_caches(
        config,
        (service, props),
        consistent,
        query,
        owner,
        found,
        DnsRoute::Geography,
    )
}

fn from_caches(
    config: &CompiledConfig,
    service: (&DeliveryService, &Value),
    consistent: bool,
    query: &Query,
    owner: &Name,
    selection: LocationDecision,
    route: DnsRoute,
) -> EdgeRecords {
    let (service, props) = service;
    let LocationDecision {
        mut candidates,
        location,
        ..
    } = selection;
    let limit = number(&props["maxDnsIpsForLocation"]).unwrap_or(0);
    let sampler = RandomState::new();
    if limit > 0 && consistent {
        let placements: Vec<_> = candidates
            .iter()
            .filter_map(|id| {
                config
                    .caches
                    .get(id)
                    .map(|cache| Candidate::from_hash_id(id, &cache.hash_id, cache.hash_count, 0))
            })
            .collect();
        // ZoneManager supplies the name without its root dot to Request.setHostname,
        // which lowercases it before TrafficRouter ranks the caches.
        let mut fqdn = query.question.name.to_string();
        fqdn.make_ascii_lowercase();
        let hostname = fqdn.strip_suffix('.').expect("DNS names are absolute");
        let selected = rank(&placements, Some(hostname)).ok().and_then(|ranked| {
            select(&ranked, Some(Dispersion::from_service(props)), |max| {
                (sampler.hash_one(max) % max as u64) as usize
            })
            .ok()
        });
        if let Some(selected) = selected {
            candidates = selected
                .into_iter()
                .map(|ranked| ranked.candidate.id.clone())
                .collect();
        } else {
            candidates.truncate(limit as usize);
        }
    } else if limit > 0 && candidates.len() > limit as usize {
        candidates.sort_by_cached_key(|candidate| sampler.hash_one(candidate));
        candidates.truncate(limit as usize);
    }
    let mut records = Vec::new();
    for id in &candidates {
        if let Some(cache) = config.caches.get(id) {
            push_addresses(
                &mut records,
                owner,
                addr(&cache.ipv4),
                cache.ipv6.as_deref().and_then(addr),
                service.ipv6_routing,
                props,
                0,
            );
        }
    }
    EdgeRecords {
        records,
        candidates,
        location,
        route,
    }
}

fn failure(props: &Value, owner: &Name, question: &Name) -> Vec<Record> {
    let dns = &props["bypassDestination"]["DNS"];
    let Some(ttl) = number(&dns["ttl"]) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    if dns.get("ip").is_some() || dns.get("ip6").is_some() {
        if let Some(IpAddr::V4(address)) = dns["ip"].as_str().and_then(addr) {
            add(&mut records, owner, ttl, RData::A(address));
        }
        if let Some(IpAddr::V6(address)) = dns["ip6"].as_str().and_then(addr) {
            add(&mut records, owner, ttl, RData::Aaaa(address));
        }
    } else if let Some(target) = dns["cname"].as_str().and_then(name) {
        add(&mut records, question, ttl, RData::Cname(target));
    }
    records
}

fn pick_routers<'a>(
    config: &CompiledConfig,
    catalog: &'a Catalog,
    origin: &Name,
    coordinates: Option<Coordinates>,
) -> Vec<&'a Router> {
    let mut groups: Vec<(Coordinates, Vec<&Router>)> = Vec::new();
    for router in &catalog.routers {
        if let Some((_, position)) = &router.location {
            if let Some((_, group)) = groups.iter_mut().find(|(other, _)| other == position) {
                group.push(router);
            } else {
                groups.push((*position, vec![router]));
            }
        }
    }
    let key = origin.to_string();
    let hash_count = config
        .wire
        .get("hashCount")
        .and_then(number)
        .and_then(|n| i32::try_from(n).ok())
        .unwrap_or(0);
    for (_, group) in &mut groups {
        let placements: Vec<_> = group
            .iter()
            .map(|node| Candidate::from_hash_id(&node.id, &node.id, hash_count, 0))
            .collect();
        if let Ok(order) = rank(&placements, Some(key.trim_end_matches('.'))) {
            *group = order
                .iter()
                .filter_map(|ranked| {
                    group
                        .iter()
                        .find(|node| node.id == ranked.candidate.id)
                        .copied()
                })
                .collect();
        }
    }
    if let Some(coordinates) = coordinates {
        return groups
            .into_iter()
            .min_by(|(a, _), (b, _)| {
                coordinates
                    .distance_from(*a)
                    .total_cmp(&coordinates.distance_from(*b))
            })
            .map_or_else(Vec::new, |(_, group)| group);
    }
    // Java takes one router per location in each round when coordinates are unknown.
    let max = groups
        .iter()
        .map(|(_, group)| group.len())
        .max()
        .unwrap_or(0);
    let limit = edge_limit(config, "edge.dns.limit").max(edge_limit(config, "edge.http.limit"));
    let limit = if limit == 0 {
        usize::MAX
    } else {
        limit as usize
    };
    (0..max)
        .flat_map(|index| {
            groups
                .iter()
                .filter_map(move |(_, group)| group.get(index).copied())
        })
        .take(limit)
        .collect()
}

fn edge_limit(config: &CompiledConfig, key: &str) -> u32 {
    config
        .wire
        .get("config")
        .and_then(|settings| number(&settings[key]))
        .unwrap_or(4)
}

fn replace_ns(
    zone: &mut Zone,
    catalog: &Catalog,
    routers: &[&Router],
    props: Option<&Value>,
    settings: &Value,
) {
    let limit = number(&settings["edge.dns.limit"]).unwrap_or(4);
    let ttl = props
        .and_then(|props| number(&props["ttls"]["NS"]))
        .unwrap_or_else(|| number(&settings["ttls"]["NS"]).unwrap_or(3600));
    let mut replacement = Vec::new();
    for router in routers.iter().take(limit as usize) {
        let target = catalog
            .top
            .as_ref()
            .filter(|top| **top != zone.origin)
            .and_then(|top| child(&router.id, top))
            .or_else(|| router.fqdn.clone());
        if let Some(target) = target {
            add(&mut replacement, &zone.origin, ttl, RData::Ns(target));
        }
    }
    if !replacement.is_empty() {
        zone.records
            .retain(|record| record.data.record_type() != NS || record.owner != zone.origin);
        zone.records.extend(replacement);
    }
}
