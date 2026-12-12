//! Offline single-route HTTP decisions using one accepted serving view.

mod steering;
mod url;
pub mod wire;

pub use steering::{SteeredDecision, SteeringAttempt, SteeringContext, decide_with_steering};

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::{Value, json};

use crate::feeds::ServingView;
use crate::hash::{AffinityKey, Candidate, Dispersion, placement_hash, rank, select};
use crate::location::{
    Coordinates, LocationDecision, LocationMiss, LocationResolver, LocationSource, RequestGeography,
};
use crate::model::{Cache, DeliveryService};
use crate::request_match::{HttpTarget, Request};

pub struct HttpRequest {
    matcher: Request,
    raw_uri: String,
    requested_url: String,
    secure: bool,
    client_ip: IpAddr,
}

impl HttpRequest {
    pub fn from_json(value: &Value) -> Result<Self, String> {
        let matcher = Request::from_json(&json!({
            "host": value["host"],
            "http": {
                "path": value["path"],
                "query": value["query"],
                "headers": value.get("headers").cloned().unwrap_or_else(|| json!({})),
            },
        }))?;
        let raw_uri = value["raw_uri"]
            .as_str()
            .ok_or("request.raw_uri must be a string")?;
        let target = matcher.http.as_ref().expect("constructed an HTTP target");
        url::validate_target(raw_uri, target.query.as_deref())?;
        let secure = value["secure"]
            .as_bool()
            .ok_or("request.secure must be a boolean")?;
        let client_ip = value["client_ip"]
            .as_str()
            .and_then(|client| client.parse().ok())
            .ok_or("request.client_ip must be an IPv4 or IPv6 address")?;
        let requested_url = match value.get("requested_url") {
            Some(value) => {
                let url = value
                    .as_str()
                    .ok_or("request.requested_url must be a string")?;
                let target = url::redirect_target(url)?;
                if target.query.is_some() || url.contains('#') {
                    return Err("request.requested_url cannot include a query or fragment".into());
                }
                url.to_owned()
            }
            None => format!(
                "{}://{}{raw_uri}",
                if secure { "https" } else { "http" },
                matcher.host
            ),
        };
        Ok(Self {
            matcher,
            raw_uri: raw_uri.to_owned(),
            requested_url,
            secure,
            client_ip,
        })
    }

    fn target(&self) -> &HttpTarget {
        self.matcher
            .http
            .as_ref()
            .expect("constructed an HTTP target")
    }
}

#[derive(Debug)]
pub struct HttpDecision {
    pub config_generation: u64,
    pub health_generation: u64,
    pub delivery_service: Option<String>,
    pub routed_delivery_service: Option<String>,
    pub reason: &'static str,
    pub detail: Option<&'static str>,
    pub effective_client_ip: IpAddr,
    pub eligible: Vec<String>,
    pub ranked: Vec<String>,
    pub key: Option<String>,
    pub hash_bits: Option<String>,
    pub winner: Option<String>,
    pub result_url: Option<String>,
    pub response: HttpResponse,
    pub geo_redirect: Option<GeoRedirectTrace>,
}

#[derive(Debug)]
pub struct GeoRedirectTrace {
    pub url_type: &'static str,
    pub retry_location: Option<Coordinates>,
    pub provider_lookups: u32,
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub content_type: Option<String>,
    pub headers: BTreeMap<String, Vec<String>>,
    header_order: Vec<String>,
    pub body: String,
}

impl HttpDecision {
    pub fn to_json(&self) -> Value {
        let mut result = json!({
            "config_generation": self.config_generation,
            "health_generation": self.health_generation,
            "delivery_service": self.delivery_service,
            "routed_delivery_service": self.routed_delivery_service,
            "reason": self.reason,
            "detail": self.detail,
            "effective_client_ip": self.effective_client_ip.to_string(),
            "eligible": self.eligible,
            "ranked": self.ranked,
            "key": self.key,
            "hash_bits": self.hash_bits,
            "winner": self.winner,
            "result_url": self.result_url,
            "status": self.response.status,
            "location": self.response.location,
            "content_type": self.response.content_type,
            "headers": self.response.headers,
            "body": self.response.body,
        });
        if let Some(trace) = &self.geo_redirect {
            result["geo_redirect_url_type"] = json!(trace.url_type);
            result["geo_retry_location"] = json!(trace.retry_location.map(|coordinates| json!({
                "latitude": coordinates.latitude, "longitude": coordinates.longitude,
            })));
            result["geo_provider_lookups"] = json!(trace.provider_lookups);
        }
        result
    }
}

/// Certificate readiness and shuffle sampling belong to the caller. The offline
/// CLI has no certificates, and never derives client identity from headers or query.
pub fn decide(
    view: &ServingView,
    resolver: &LocationResolver<'_>,
    request: &HttpRequest,
    certificate_ready: impl FnOnce(&str) -> bool,
    draw: impl FnMut(usize) -> usize,
) -> Result<HttpDecision, String> {
    let matched = view.config().matches.decide(&request.matcher).service;
    decide_single(
        view,
        resolver,
        request,
        SingleOptions {
            matched,
            ..SingleOptions::default()
        },
        certificate_ready,
        draw,
        &mut steering::RouteTrace::default(),
    )
}

#[derive(Default)]
struct SingleOptions<'a> {
    matched: Option<&'a str>,
    regex_override: Option<&'a Value>,
    context: Option<&'a SteeringContext<'a>>,
}

fn initial_decision(
    view: &ServingView,
    request: &HttpRequest,
    matched: Option<&str>,
) -> HttpDecision {
    HttpDecision {
        config_generation: view.config_stamp().generation,
        health_generation: view.health_stamp().generation,
        delivery_service: matched.map(str::to_owned),
        routed_delivery_service: None,
        reason: "DS_MISS",
        detail: Some("DS_NOT_FOUND"),
        effective_client_ip: request.client_ip,
        eligible: Vec::new(),
        ranked: Vec::new(),
        key: None,
        hash_bits: None,
        winner: None,
        result_url: None,
        response: HttpResponse::unavailable(),
        geo_redirect: None,
    }
}

fn decide_single(
    view: &ServingView,
    resolver: &LocationResolver<'_>,
    request: &HttpRequest,
    options: SingleOptions<'_>,
    certificate_ready: impl FnOnce(&str) -> bool,
    draw: impl FnMut(usize) -> usize,
    trace: &mut steering::RouteTrace,
) -> Result<HttpDecision, String> {
    let Some(service_id) = options.matched else {
        return Ok(initial_decision(view, request, None));
    };
    let config = view.config();
    let mut decision = initial_decision(view, request, Some(service_id));
    let service = &config.services[service_id];
    let props = &config
        .wire
        .get("deliveryServices")
        .expect("compiled delivery services")[service_id];
    let geo_redirect = props["geoLimitRedirectURL"]
        .as_str()
        .filter(|url| !url.is_empty())
        .map(|url| (url, geo_redirect(view, service_id, url)));
    decision.geo_redirect = geo_redirect.map(|(_, redirect)| GeoRedirectTrace {
        url_type: redirect.url_type(),
        retry_location: None,
        provider_lookups: 0,
    });
    if tls_mismatch(request, service, props) {
        decision.reason = "ERROR";
        decision.detail = Some("DS_TLS_MISMATCH");
        return Ok(decision);
    }

    let https = use_https(request, service, props, || certificate_ready(service_id));
    let append_query = service.append_query_string;
    trace.route_status = Some(0);
    let available = view.service_available(service_id) == Some(true);
    decision.routed_delivery_service = available.then(|| service_id.to_owned());
    decision.detail = None;
    if available {
        route_available(
            &mut decision,
            view,
            resolver,
            request,
            ServiceRoute {
                id: service_id,
                props,
                https,
                append_query,
                geo_redirect,
                options,
            },
            draw,
            trace,
        )?;
    }
    if decision.result_url.is_none() {
        if let Some(status) = trace.route_status.filter(|code| *code != 0) {
            decision.response.status = status;
            return Ok(decision);
        }
        decision.result_url = failure_url(&mut decision, request, props, https, append_query)?;
    }
    if let Some(location) = decision.result_url.take() {
        let location = output_url(view, location)?;
        decision.response = HttpResponse::success(&location, request, available.then_some(props))?;
        decision.result_url = Some(location);
    }
    Ok(decision)
}

struct ServiceRoute<'a> {
    id: &'a str,
    props: &'a Value,
    https: bool,
    append_query: bool,
    geo_redirect: Option<(&'a str, GeoRedirect)>,
    options: SingleOptions<'a>,
}

fn route_available(
    decision: &mut HttpDecision,
    view: &ServingView,
    resolver: &LocationResolver<'_>,
    request: &HttpRequest,
    route: ServiceRoute<'_>,
    draw: impl FnMut(usize) -> usize,
    route_trace: &mut steering::RouteTrace,
) -> Result<(), String> {
    let ServiceRoute {
        id: service_id,
        props,
        https,
        append_query,
        geo_redirect,
        options,
    } = route;
    let mut geography = RequestGeography::default();
    let mut placement = resolver
        .resolve_http_in_request(view, service_id, request.client_ip, true, &mut geography)
        .expect("matched an available delivery service");
    let mut geo_retry = false;
    if let Some(trace) = decision.geo_redirect.as_mut() {
        trace.provider_lookups = placement.geo_provider_lookups;
        if placement.miss == Some(LocationMiss::GeographicRedirect) {
            let (configured, redirect) = geo_redirect.expect("redirect configured");
            match redirect {
                GeoRedirect::External => {
                    decision.reason = "GEO_REDIRECT";
                    decision.result_url = Some(url::normalize_scheme(configured));
                    if options.context.is_some() {
                        route_trace.attempt(service_id, true, &placement, decision.reason, None);
                    }
                    return Ok(());
                }
                GeoRedirect::Invalid => placement.miss = Some(LocationMiss::NoGeographicCache),
                GeoRedirect::SameService => {
                    geo_retry = true;
                    resolver.retry_http_geo_redirect(
                        view,
                        service_id,
                        request.client_ip,
                        &mut placement,
                    );
                    trace.provider_lookups = placement.geo_provider_lookups;
                    trace.retry_location = placement.client_coordinates;
                }
            }
        }
    }
    let mut hash_props;
    let affinity = if let Some(regex) = options.regex_override {
        hash_props = props.clone();
        hash_props["consistentHashRegex"] = regex.clone();
        &hash_props
    } else {
        props
    };
    apply_placement(decision, &placement, props, geo_retry, true);
    if placement.candidates.is_empty() {
        if options.context.is_some() {
            route_trace.attempt(service_id, true, &placement, decision.reason, None);
        }
        return Ok(());
    }
    if options.context.is_none()
        && (flag(&props["anonymousBlockingEnabled"]) || flag(&props["regionalGeoBlocking"]))
    {
        return Err("the selected delivery service requires HTTP policy support (S7)".into());
    }
    let target = request.target();
    let key = affinity_key(affinity, &target.path, target.query.as_deref())?;
    if options.context.is_some() {
        route_trace.attempt(
            service_id,
            true,
            &placement,
            decision.reason,
            Some(key.clone()),
        );
    }
    let (cache_id, ranked) = choose_cache(view, props, &placement.candidates, &key, draw)?;
    let cache = &view.config().caches[&cache_id];
    decision.eligible = placement.candidates;
    decision.ranked = ranked;
    decision.hash_bits = Some(format!("{:016x}", placement_hash(Some(&key)).to_bits()));
    decision.key = Some(key);
    decision.winner = Some(cache_id);
    if let Some(context) = options.context
        && steering::apply_single_policy(
            steering::RouteInputs {
                view,
                resolver,
                request,
                context,
            },
            decision,
            route_trace,
            service_id,
            https,
            cache,
            &mut geography,
        )?
    {
        return Ok(());
    }
    decision.result_url = Some(cache_url(
        request,
        cache,
        service_id,
        props,
        https,
        append_query,
        None,
    )?);
    Ok(())
}

fn tls_mismatch(request: &HttpRequest, service: &DeliveryService, props: &Value) -> bool {
    (request.secure && !flag(&props["sslEnabled"])) || (!request.secure && !service.accept_http)
}

fn use_https(
    request: &HttpRequest,
    service: &DeliveryService,
    props: &Value,
    certificate_ready: impl FnOnce() -> bool,
) -> bool {
    (request.secure || service.redirect_to_https)
        && service.accept_https
        && flag(&props["sslEnabled"])
        && certificate_ready()
}

fn affinity_key(props: &Value, path: &str, query: Option<&str>) -> Result<String, String> {
    AffinityKey::from_service(props)
        .map_err(|error| error.to_string())?
        .extract(path, query)
        .map_err(|error| error.to_string())
}

fn choose_cache(
    view: &ServingView,
    props: &Value,
    ids: &[String],
    key: &str,
    draw: impl FnMut(usize) -> usize,
) -> Result<(String, Vec<String>), String> {
    let candidates: Vec<_> = ids
        .iter()
        .map(|id| {
            let cache = &view.config().caches[id];
            Candidate::from_hash_id(id, &cache.hash_id, cache.hash_count, 0)
        })
        .collect();
    let ranked = rank(&candidates, Some(key)).map_err(|error| error.to_string())?;
    let selected = select(&ranked, Some(Dispersion::from_service(props)), draw)
        .map_err(|error| error.to_string())?;
    let winner = selected
        .first()
        .ok_or("delivery-service dispersion selected no cache")?;
    let limited = ranked
        .iter()
        .take(selected.len())
        .map(|entry| entry.candidate.id.clone())
        .collect();
    Ok((winner.candidate.id.clone(), limited))
}

fn apply_placement(
    decision: &mut HttpDecision,
    placement: &LocationDecision,
    props: &Value,
    geo_retry: bool,
    deep: bool,
) {
    if let Some(source) = placement
        .source
        .filter(|_| !placement.candidates.is_empty())
    {
        decision.reason = match source {
            LocationSource::DeepCoverage => "DEEP_CZ",
            LocationSource::Geography if geo_retry => "GEO_REDIRECT",
            LocationSource::Geography if placement.geography_uses_service_override => "GEO_DS",
            LocationSource::Geography => "GEO",
            _ => "CZ",
        };
        if matches!(
            source,
            LocationSource::Backup | LocationSource::ClosestCoverage
        ) && !(deep
            && props["deepCachingType"]
                .as_str()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("ALWAYS")))
        {
            decision.detail = Some("DS_CZ_BACKUP_CG");
        }
    } else {
        match placement.miss {
            Some(LocationMiss::CoverageOnly) => {
                decision.reason = "MISS";
                decision.detail = Some("DS_CZ_ONLY");
            }
            Some(LocationMiss::NoClientCoordinates | LocationMiss::GeographicLimit) => {
                decision.detail = Some("DS_CLIENT_GEO_UNSUPPORTED");
            }
            Some(LocationMiss::NoGeographicCache) => {
                decision.reason = if geo_retry { "MISS" } else { "GEO" };
                decision.detail = Some("GEO_NO_CACHE_FOUND");
            }
            _ => {}
        }
    }
}

fn output_url(view: &ServingView, location: String) -> Result<String, String> {
    if view
        .config()
        .wire
        .get("config")
        .is_some_and(|value| flag(&value["strip.special.query.params"]))
    {
        url::strip_special_query(&location)
    } else {
        Ok(location)
    }
}

fn failure_url(
    decision: &mut HttpDecision,
    request: &HttpRequest,
    props: &Value,
    https: bool,
    append_query: bool,
) -> Result<Option<String>, String> {
    let bypass = &props["bypassDestination"]["HTTP"];
    let Some(host) = bypass["fqdn"].as_str() else {
        decision.reason = "MISS";
        decision.detail = Some("DS_NO_BYPASS");
        return Ok(None);
    };
    let port = match bypass.get("port") {
        Some(port) => parse_port(port)?,
        None => url::default_port(request.secure),
    };
    decision.reason = "DS_REDIRECT";
    url::build(https, host, port, request, append_query).map(Some)
}

fn cache_url(
    request: &HttpRequest,
    cache: &Cache,
    service_id: &str,
    props: &Value,
    https: bool,
    append_query: bool,
    alternate: Option<&str>,
) -> Result<String, String> {
    let host = &cache.delivery_services[service_id];
    let port = if https {
        url::default_port(true)
    } else {
        cache.port
    };
    if let Some(path) = alternate {
        return url::build_alternate(https, host, port, path);
    }
    if props["transInfoType"]
        .as_str()
        .is_some_and(|kind| kind != "NONE")
    {
        return Err("the selected delivery service requires encrypted transInfo".into());
    }
    url::build(https, host, port, request, append_query)
}

#[derive(Clone, Copy)]
enum GeoRedirect {
    External,
    SameService,
    Invalid,
}

impl GeoRedirect {
    fn url_type(self) -> &'static str {
        match self {
            Self::External => "NOT_DS_URL",
            Self::SameService => "DS_URL",
            Self::Invalid => "INVALID_URL",
        }
    }
}

fn geo_redirect(view: &ServingView, service_id: &str, configured: &str) -> GeoRedirect {
    if !configured.contains("://") {
        return GeoRedirect::SameService;
    }
    let Ok(url) = url::redirect_target(configured) else {
        return GeoRedirect::Invalid;
    };
    let target = Request {
        host: url.host.to_owned(),
        http: Some(HttpTarget {
            path: url.path.to_owned(),
            query: url.query.map(str::to_owned),
            headers: BTreeMap::new(),
        }),
    };
    if view.config().matches.decide(&target).service == Some(service_id) {
        GeoRedirect::SameService
    } else {
        GeoRedirect::External
    }
}

fn flag(value: &Value) -> bool {
    match value {
        Value::Bool(value) => *value,
        Value::String(value) => value.trim() == "true",
        Value::Number(value) if value.is_i64() || value.is_u64() => value
            .as_i64()
            .map_or_else(|| value.as_u64() != Some(0), |value| value != 0),
        _ => false,
    }
}

fn parse_port(value: &Value) -> Result<u16, String> {
    value
        .as_u64()
        .and_then(|port| port.try_into().ok())
        .or_else(|| value.as_str().and_then(|port| port.trim().parse().ok()))
        .ok_or_else(|| "invalid HTTP bypass port".into())
}

impl HttpResponse {
    fn unavailable() -> Self {
        Self {
            status: 503,
            location: None,
            content_type: None,
            headers: BTreeMap::new(),
            header_order: Vec::new(),
            body: String::new(),
        }
    }

    fn success(
        location: &str,
        request: &HttpRequest,
        props: Option<&Value>,
    ) -> Result<Self, String> {
        let mut response = Self::with_headers(props)?;
        let query = request.target().query.as_deref();
        let locations = url::parameter(query, b"trred")
            .is_some_and(|value| value.eq_ignore_ascii_case(b"false"));
        let single = url::parameter(query, b"format").as_deref() == Some(b"json");
        if locations || single {
            response.status = 200;
            response.content_type = Some("application/json".into());
            response.set_header("Content-Type", "application/json");
            let quoted = json!(location);
            response.body = if locations {
                format!("{{\"locations\":[{quoted}]}}\n")
            } else {
                format!("{{\"location\": {quoted} }}\n")
            };
        } else {
            response.status = 302;
            response.location = Some(location.to_owned());
            response.set_header("Location", location);
        }
        Ok(response)
    }

    fn with_headers(props: Option<&Value>) -> Result<Self, String> {
        let mut response = Self::unavailable();
        if let Some(headers) = props.and_then(|props| props["responseHeaders"].as_object()) {
            // Java HashMap iterates by bucket, retaining insertion order inside a list bin.
            let mut names: Vec<_> = headers.keys().collect();
            let mut buckets = 16;
            while names.len() > buckets * 3 / 4 {
                buckets *= 2;
            }
            names.sort_by_key(|name| {
                let hash = name.bytes().fold(0u32, |hash, byte| {
                    hash.wrapping_mul(31).wrapping_add(u32::from(byte))
                });
                (hash ^ (hash >> 16)) as usize & (buckets - 1)
            });
            for name in names {
                let value = &headers[name];
                let value = value
                    .as_str()
                    .ok_or("response header value must be a string")?;
                if name.is_empty()
                    || !name.bytes().all(is_header_name_byte)
                    || value.chars().any(|ch| ch.is_control() && ch != '\t')
                {
                    return Err("invalid configured response header".into());
                }
                if name.eq_ignore_ascii_case("Content-Type") {
                    response.content_type = Some(value.to_owned());
                } else if name.eq_ignore_ascii_case("Location") {
                    response.location.get_or_insert_with(|| value.to_owned());
                }
                response.header_order.push(name.clone());
                response
                    .headers
                    .entry(name.clone())
                    .or_default()
                    .push(value.to_owned());
            }
        }
        Ok(response)
    }

    fn multi(locations: &[String], request: &HttpRequest, props: &Value) -> Result<Self, String> {
        let mut response = Self::with_headers(Some(props))?;
        response.content_type = Some("application/json".into());
        response.set_header("Content-Type", "application/json");
        response.body = format!("{}\n", json!({"locations": locations}));
        let json_only = url::parameter(request.target().query.as_deref(), b"trred")
            .is_some_and(|value| value.eq_ignore_ascii_case(b"false"));
        response.status = if json_only { 200 } else { 302 };
        if !json_only && let Some(location) = locations.first() {
            response.location = Some(location.clone());
            response.set_header("Location", location);
        }
        Ok(response)
    }

    fn set_header(&mut self, name: &str, value: &str) {
        let mut existing_slot = false;
        self.header_order.retain(|key| {
            if !key.eq_ignore_ascii_case(name) {
                return true;
            }
            // Tomcat replaces Location in the first existing wire slot.
            if name == "Location" && !existing_slot {
                existing_slot = true;
                return true;
            }
            false
        });
        if !existing_slot {
            self.header_order.push(name.to_owned());
        }
        self.headers
            .retain(|key, _| !key.eq_ignore_ascii_case(name));
        self.headers.insert(name.to_owned(), vec![value.to_owned()]);
    }
}

fn is_header_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

pub(crate) fn ops_match_url<'a>(
    view: &'a ServingView,
    request: &wire::WireRequest,
    input: &str,
) -> Result<Option<&'a str>, ()> {
    // java.net.URL accepts FTP as well as HTTP(S); this lookup never connects.
    let normalized;
    let input = match input.split_once(':') {
        Some((scheme, tail)) if scheme.eq_ignore_ascii_case("ftp") => {
            normalized = format!("http:{tail}");
            &normalized
        }
        Some((scheme, tail)) if scheme.eq_ignore_ascii_case("file") && !tail.starts_with("//") => {
            return Ok(None);
        }
        _ => input,
    };
    let url = url::redirect_target(input).map_err(|_| ())?;
    let request = request.route_request().map_err(|_| ())?;
    let matched = view.config().matches.decide(&Request {
        host: url.host.to_owned(),
        http: Some(HttpTarget {
            path: url.path.to_owned(),
            query: url.query.map(str::to_owned),
            headers: request.matcher.http.expect("HTTP target").headers,
        }),
    });
    Ok(matched.service)
}

pub(crate) fn ops_geo_redirect(view: &ServingView, id: &str) -> (Option<String>, &'static str) {
    let configured = view
        .config()
        .wire
        .get("deliveryServices")
        .and_then(|services| services[id]["geoLimitRedirectURL"].as_str())
        .filter(|url| !url.is_empty());
    let Some(configured) = configured else {
        return (None, "INVALID_URL");
    };
    let kind = geo_redirect(view, id, configured).url_type();
    let file = url::redirect_target(configured).map_or_else(
        |_| configured.to_owned(),
        |target| {
            target.query.map_or_else(
                || target.path.to_owned(),
                |query| format!("{}?{query}", target.path),
            )
        },
    );
    (Some(file), kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_location_is_preserved_in_json_and_replaced_on_redirect() {
        let destination = "http://cache.example.test/stuff";
        let custom = "https://example.test/custom";
        let props = json!({"responseHeaders": {"lOcAtIoN": custom}});
        let mut input = json!({
            "host": "router.example.test",
            "path": "/stuff",
            "raw_uri": "/stuff",
            "query": "format=json",
            "secure": false,
            "client_ip": "192.0.2.9",
        });
        let request = HttpRequest::from_json(&input).unwrap();
        let json_response = HttpResponse::success(destination, &request, Some(&props)).unwrap();
        assert_eq!(json_response.status, 200);
        assert_eq!(json_response.location.as_deref(), Some(custom));
        assert_eq!(json_response.headers["lOcAtIoN"], [custom]);
        assert!(json_response.body.contains(destination));

        input["query"] = Value::Null;
        let request = HttpRequest::from_json(&input).unwrap();
        let redirect = HttpResponse::success(destination, &request, Some(&props)).unwrap();
        assert_eq!(redirect.status, 302);
        assert_eq!(redirect.location.as_deref(), Some(destination));
        assert_eq!(redirect.headers["Location"], [destination]);
        assert!(!redirect.headers.contains_key("lOcAtIoN"));
    }
}
