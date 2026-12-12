use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;

use serde_json::{Map, Value, json};

use crate::feeds::ServingView;
use crate::hash::{AffinityKey, Candidate, Dispersion, decode_form, rank_candidates, select};
use crate::http::wire::{WireRequest, WireResponse};
use crate::location::{LocationResolver, java_map_order};
use crate::steering::SteeringSnapshot;

use super::{export, framework_error, json_response, method_not_allowed, options};

const SERVICE: &str = "deliveryServiceId";
const REQUEST_PATH: &str = "requestPath";
const MAX_REGEX_PATH_LENGTH: usize = 28;

#[derive(Clone, Copy)]
pub(super) enum ConfiguredRoute<'a> {
    HashCache(Placement),
    HashService,
    PatternRegex,
    PatternService,
    CoverageLocation { deep: bool },
    CoverageCaches,
    DeliveryMatch,
    LocationCaches(&'a str),
    Locations,
    AllLocationCaches,
    Steering,
}

#[derive(Clone, Copy)]
pub(super) enum Placement {
    Coverage,
    Deep,
    Geography,
    Steering,
}

impl<'a> ConfiguredRoute<'a> {
    pub(super) fn parse(path: &'a str) -> Option<Self> {
        Some(match path.trim_end_matches('/') {
            "/crs/consistenthash/cache/coveragezone" => Self::HashCache(Placement::Coverage),
            "/crs/consistenthash/cache/deep/coveragezone" => Self::HashCache(Placement::Deep),
            "/crs/consistenthash/cache/geolocation" => Self::HashCache(Placement::Geography),
            "/crs/consistenthash/cache/coveragezone/steering" => {
                Self::HashCache(Placement::Steering)
            }
            "/crs/consistenthash/deliveryservice" => Self::HashService,
            "/crs/consistenthash/patternbased/regex" => Self::PatternRegex,
            "/crs/consistenthash/patternbased/deliveryservice" => Self::PatternService,
            "/crs/coveragezone/cachelocation" => Self::CoverageLocation { deep: false },
            "/crs/deepcoveragezone/cachelocation" => Self::CoverageLocation { deep: true },
            "/crs/coveragezone/caches" => Self::CoverageCaches,
            "/crs/deliveryservices" => Self::DeliveryMatch,
            "/crs/locations" => Self::Locations,
            "/crs/locations/caches" => Self::AllLocationCaches,
            "/crs/steering" => Self::Steering,
            path => {
                let location = path
                    .strip_prefix("/crs/locations/")?
                    .strip_suffix("/caches")?;
                if location.is_empty() || location.contains('/') {
                    return None;
                }
                Self::LocationCaches(location)
            }
        })
    }

    pub(super) fn method_allowed(self, method: &str) -> bool {
        !self.locations_only() || matches!(method, "GET" | "HEAD" | "OPTIONS")
    }

    fn locations_only(self) -> bool {
        matches!(
            self,
            Self::Locations | Self::LocationCaches(_) | Self::AllLocationCaches
        )
    }

    pub(super) fn options(self) -> WireResponse {
        options(if self.locations_only() {
            "GET,HEAD,OPTIONS"
        } else {
            "GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS"
        })
    }

    pub(super) fn respond(
        self,
        request: &WireRequest,
        view: &ServingView,
        locations: &LocationResolver<'_>,
        steering: &SteeringSnapshot,
        certificate_ready: impl Fn(&str) -> bool,
    ) -> WireResponse {
        if request.method == "OPTIONS" {
            return self.options();
        }
        if !self.method_allowed(&request.method) {
            return method_not_allowed("GET, HEAD");
        }
        let params = Parameters(request.query.as_deref().unwrap_or_default());
        let Some(params) = params.required(self.params()) else {
            return framework_error(400);
        };
        match (self, params.as_slice()) {
            (Self::HashCache(placement), [ip, service, path]) => {
                hash_cache(view, locations, steering, placement, ip, service, path)
            }
            (Self::HashService, [service, path]) => {
                match selected_service(view, steering, service, path) {
                    Some((id, regex)) => {
                        json_response(export::service(view, id, regex, certificate_ready(id)))
                    }
                    None => hash_miss(),
                }
            }
            (Self::PatternRegex, [regex, path]) => pattern_regex(regex, path),
            (Self::PatternService, [service, path]) => {
                let Some(props) = service_properties(view, service) else {
                    return framework_error(500);
                };
                json_response(json!({
                    "requestPath": path, "deliveryServiceId": service,
                    "resultingPathToConsistentHash": path_key(props, path, None)
                }))
            }
            (Self::CoverageLocation { deep }, [ip, service]) => {
                coverage_location(view, locations, ip, service, deep)
            }
            (Self::CoverageCaches, [service, location]) => {
                let caches = locations.ops_caches(view, service, location);
                if caches.is_empty() {
                    WireResponse::empty(404)
                } else {
                    json_response(Value::Array(
                        caches.iter().map(|id| export::cache(view, id)).collect(),
                    ))
                }
            }
            (Self::DeliveryMatch, [url]) => delivery_match(view, request, url),
            (Self::LocationCaches(id), []) if view.config().locations.contains_key(id) => {
                json_response(json!({"caches": export::location_cache_models(view, id)}))
            }
            (Self::LocationCaches(_), []) => framework_error(500),
            (Self::Locations, []) => {
                let ids: Vec<_> = view.config().locations.keys().collect();
                json_response(json!({"locations": ids}))
            }
            (Self::AllLocationCaches, []) => {
                let rows: Map<_, _> = view
                    .config()
                    .locations
                    .keys()
                    .map(|id| {
                        (
                            id.clone(),
                            Value::Array(export::location_cache_models(view, id)),
                        )
                    })
                    .collect();
                json_response(json!({"locations": rows}))
            }
            (Self::Steering, []) => json_response(export::steering(steering)),
            _ => unreachable!("checked route parameter count"),
        }
    }

    fn params(self) -> &'static [&'static str] {
        match self {
            Self::HashCache(_) => &["ip", SERVICE, REQUEST_PATH],
            Self::HashService | Self::PatternService => &[SERVICE, REQUEST_PATH],
            Self::PatternRegex => &["regex", REQUEST_PATH],
            Self::CoverageLocation { .. } => &["ip", SERVICE],
            Self::CoverageCaches => &[SERVICE, "cacheLocationId"],
            Self::DeliveryMatch => &["url"],
            _ => &[],
        }
    }
}

pub(super) struct Parameters<'a>(pub(super) &'a str);

impl Parameters<'_> {
    pub(super) fn get(&self, name: &str) -> Option<String> {
        self.0
            .split('&')
            .find_map(|parameter| {
                let (key, value) = parameter.split_once('=').unwrap_or((parameter, ""));
                (decode_form(key).ok().as_deref() == Some(name)).then_some(value)
            })
            .and_then(|value| decode_form(value).ok())
    }

    fn required(&self, names: &[&str]) -> Option<Vec<String>> {
        names.iter().map(|name| self.get(name)).collect()
    }
}

fn hash_miss() -> WireResponse {
    WireResponse {
        status: 404,
        headers: vec![(
            "Content-Type".to_owned(),
            "text/plain;charset=ISO-8859-1".to_owned(),
        )],
        body: b"{}".to_vec(),
    }
}

fn pattern_regex(regex: &str, path: &str) -> WireResponse {
    if path.encode_utf16().count() > MAX_REGEX_PATH_LENGTH {
        let mut response = json_response(json!({
            "Bad Input": format!("Request Path length is restricted by API to {MAX_REGEX_PATH_LENGTH} characters")
        }));
        response.status = 400;
        return response;
    }
    let key = AffinityKey::new(Some(regex), [])
        .ok()
        .and_then(|key| key.extract(path, None).ok())
        .unwrap_or_else(|| path.to_owned());
    json_response(json!({
        "requestPath": path, "consistentHashRegex": regex, "resultingPathToConsistentHash": key
    }))
}

fn delivery_match(view: &ServingView, request: &WireRequest, url: &str) -> WireResponse {
    let Ok(url) = decode_form(url) else {
        return WireResponse::empty(400);
    };
    match crate::http::ops_match_url(view, request, &url) {
        Ok(Some(id)) => json_response(json!({"id": id})),
        Ok(None) => WireResponse::empty(404),
        Err(()) => WireResponse::empty(400),
    }
}

fn coverage_location(
    view: &ServingView,
    locations: &LocationResolver<'_>,
    ip: &str,
    service: &str,
    deep: bool,
) -> WireResponse {
    let Ok(ip) = ip.parse() else {
        return WireResponse::empty(404);
    };
    if !view.config().services.contains_key(service) && locations.ops_has_prefix(ip, deep) {
        return framework_error(500);
    }
    let Some(decision) = locations.ops_coverage(view, service, ip, deep) else {
        return WireResponse::empty(404);
    };
    let (Some(id), Some(coordinates)) = (decision.location, decision.result_coordinates) else {
        return WireResponse::empty(404);
    };
    let members = if deep {
        let mut caches: Vec<_> = decision
            .deep_match
            .as_ref()
            .and_then(|matched| matched.deep_caches.as_deref())
            .into_iter()
            .flatten()
            .map(String::as_str)
            .filter(|id| view.config().caches.contains_key(*id))
            .collect();
        java_map_order(&mut caches);
        caches
    } else {
        export::location_members(view, &id)
    };
    json_response(export::group(view, &id, &members, coordinates))
}

fn hash_cache(
    view: &ServingView,
    locations: &LocationResolver<'_>,
    steering: &SteeringSnapshot,
    placement: Placement,
    ip: &str,
    service: &str,
    path: &str,
) -> WireResponse {
    let Ok(address) = ip.parse::<IpAddr>() else {
        return hash_miss();
    };
    let (service, inherited) = if matches!(placement, Placement::Steering) {
        let Some(selection) = selected_service(view, steering, service, path) else {
            return hash_miss();
        };
        selection
    } else {
        (service, None)
    };
    let Some(props) = service_properties(view, service) else {
        return hash_miss();
    };
    let eligibility = if matches!(placement, Placement::Geography) {
        locations.ops_geography(view, service, address)
    } else {
        locations
            .ops_coverage(view, service, address, matches!(placement, Placement::Deep))
            .filter(|decision| {
                !decision.location.as_ref().is_some_and(|id| {
                    view.service_health(service)
                        .is_some_and(|health| health.disabled_locations.contains(id))
                })
            })
    };
    let Some(eligibility) = eligibility else {
        return hash_miss();
    };
    let key = path_key(props, path, inherited);
    let candidates: Vec<_> = eligibility
        .candidates
        .iter()
        .map(|id| {
            let cache = &view.config().caches[id];
            Candidate::from_hash_id(id, &cache.hash_id, cache.hash_count, 0)
        })
        .collect();
    match winner(&candidates.iter().collect::<Vec<_>>(), props, &key) {
        Some(id) => json_response(export::cache(view, id)),
        None => hash_miss(),
    }
}

fn selected_service<'a>(
    view: &'a ServingView,
    steering: &'a SteeringSnapshot,
    service: &'a str,
    path: &str,
) -> Option<(&'a str, Option<&'a str>)> {
    let props = service_properties(view, service)?;
    let Some(entry) = steering.get(service) else {
        return Some((service, None));
    };
    if let Some(target) = entry
        .path_bypass(path)
        .filter(|id| view.config().services.contains_key(*id))
    {
        return Some((target, None));
    }
    let candidates: Vec<_> = entry
        .targets()
        .iter()
        .filter(|target| view.config().services.contains_key(target.id()))
        .map(|target| &target.placement)
        .collect();
    let key = path_key(props, path, None);
    let inherited = props["consistentHashRegex"]
        .as_str()
        .filter(|regex| !regex.is_empty());
    Some((winner(&candidates, props, &key)?, inherited))
}

fn service_properties<'a>(view: &'a ServingView, service: &str) -> Option<&'a Value> {
    view.config().wire.get("deliveryServices")?.get(service)
}

fn path_key(props: &Value, path: &str, inherited: Option<&str>) -> String {
    let key = if let Some(regex) = inherited {
        AffinityKey::new(Some(regex), [])
    } else {
        AffinityKey::from_service(props)
    };
    key.map_or_else(
        |_| path.to_owned(),
        |key| key.extract(path, None).expect("path-only extraction"),
    )
}

fn winner<'a>(candidates: &[&'a Candidate], props: &Value, key: &str) -> Option<&'a str> {
    let ranked = rank_candidates(candidates.iter().copied(), Some(key)).ok()?;
    let random = RandomState::new();
    let mut draw_index = 0u64;
    let selected = select(&ranked, Some(Dispersion::from_service(props)), |upper| {
        draw_index += 1;
        (random.hash_one(draw_index) % upper as u64) as usize
    })
    .ok()?;
    selected
        .first()
        .map(|selected| selected.candidate.id.as_str())
}
