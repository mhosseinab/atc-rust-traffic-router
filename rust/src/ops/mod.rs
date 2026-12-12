//! Management connector endpoints and redacted routing telemetry.

mod export;
pub mod metrics;
mod routes;

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde_json::{Value, json};

use crate::dns::wire::{DnsRejection, Transport};
use crate::dns::{DnsObservation, DnsObserver, DnsOutcome, DnsRoute};
use crate::federation::FederationStore;
use crate::feeds::{ServingView, SnapshotReader};
use crate::http::wire::{LoopbackServer, WireCompletion, WireRequest, WireResponse};
use crate::http::{SteeringContext, decide_with_steering};
use crate::location::{CoverageTable, GeoProvider, LocationResolver};
use crate::policy::{AnonymousProvider, PolicyView};
use crate::steering::SteeringStore;

use metrics::{Completion, Detail, Metrics, Outcome, Protocol, ZoneKind, ZoneOutcome};
use routes::{ConfiguredRoute, Parameters};

pub struct Operations {
    reader: SnapshotReader,
    regular: Arc<CoverageTable>,
    deep: Arc<CoverageTable>,
    geo: Arc<dyn GeoProvider>,
    named_geo: BTreeMap<String, Arc<dyn GeoProvider>>,
    anonymous: Option<Arc<dyn AnonymousProvider>>,
    steering: Arc<SteeringStore>,
    federation: Arc<FederationStore>,
    listener_ready: AtomicBool,
    metrics: Arc<Metrics>,
}

impl Operations {
    pub fn new(
        reader: SnapshotReader,
        regular: Arc<CoverageTable>,
        deep: Arc<CoverageTable>,
        geo: Arc<dyn GeoProvider>,
        steering: Arc<SteeringStore>,
        federation: Arc<FederationStore>,
    ) -> Self {
        Self {
            reader,
            regular,
            deep,
            geo,
            named_geo: BTreeMap::new(),
            anonymous: None,
            steering,
            federation,
            listener_ready: AtomicBool::new(false),
            metrics: Arc::new(Metrics::default()),
        }
    }

    pub fn with_geolocation_provider(
        mut self,
        name: String,
        provider: Arc<dyn GeoProvider>,
    ) -> Self {
        self.named_geo.insert(name, provider);
        self
    }

    pub fn with_anonymous_provider(mut self, provider: Arc<dyn AnonymousProvider>) -> Self {
        self.anonymous = Some(provider);
        self
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// The listener owner reports transitions after start, failure or recovery.
    pub fn set_listener_ready(&self, ready: bool) {
        self.listener_ready.store(ready, Ordering::Release);
    }

    /// The static whitelist is forwarded to the existing downstream handler.
    pub fn bind_http(
        self: &Arc<Self>,
        policy: PolicyView,
        certificate_ready: impl Fn(&str) -> bool + Send + Sync + 'static,
        draw: impl Fn(usize) -> usize + Send + Sync + 'static,
        downstream: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
    ) -> io::Result<LoopbackServer> {
        self.bind_http_with_reuse_port(None, policy, certificate_ready, draw, downstream)
    }

    /// Use a shared HTTP routing port on Linux when a port is supplied.
    pub fn bind_http_with_reuse_port(
        self: &Arc<Self>,
        shared_port: Option<NonZeroU16>,
        policy: PolicyView,
        certificate_ready: impl Fn(&str) -> bool + Send + Sync + 'static,
        draw: impl Fn(usize) -> usize + Send + Sync + 'static,
        downstream: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
    ) -> io::Result<LoopbackServer> {
        let routing = Arc::clone(self);
        let management = Arc::clone(self);
        let observed = Arc::clone(self);
        let certificate_ready = Arc::new(certificate_ready);
        let management_certificate = Arc::clone(&certificate_ready);
        LoopbackServer::bind_observed_with_reuse_port(
            shared_port,
            move |wire| {
                let view = routing.reader.load();
                routing.route(
                    wire,
                    Protocol::Http,
                    view.as_deref(),
                    &policy,
                    &*certificate_ready,
                    &draw,
                )
            },
            move |wire| match wire.path.as_str() {
                "/crs" | "/readyz" => management.handle(wire, &*management_certificate),
                path if path.starts_with("/crs/") => {
                    management.handle(wire, &*management_certificate)
                }
                _ => downstream(wire),
            },
            move |kind, elapsed| {
                let view = observed.reader.load();
                let (outcome, detail) = match kind {
                    WireCompletion::StaticBypass => (Outcome::Bypass, Some(Detail::Bypass)),
                    WireCompletion::Invalid => (Outcome::Invalid, Some(Detail::InvalidRequest)),
                    WireCompletion::Timeout => (Outcome::Timeout, Some(Detail::ReadTimeout)),
                };
                observed.metrics.complete(
                    Completion::early(Protocol::Http, outcome, detail, view.as_deref()),
                    elapsed,
                );
            },
        )
    }

    pub fn route(
        &self,
        wire: &WireRequest,
        protocol: Protocol,
        view: Option<&ServingView>,
        policy: &PolicyView,
        certificate_ready: impl Fn(&str) -> bool,
        draw: impl Fn(usize) -> usize,
    ) -> WireResponse {
        let started = Instant::now();
        let finish = |outcome, detail| {
            self.metrics.complete(
                Completion::early(protocol, outcome, detail, view),
                started.elapsed(),
            );
        };
        let request = match wire.route_request() {
            Ok(request) => request,
            Err(_) => {
                finish(Outcome::Invalid, Some(Detail::InvalidRequest));
                return WireResponse::empty(400);
            }
        };
        let Some(view) = view else {
            finish(Outcome::Unavailable, Some(Detail::ViewUnavailable));
            return WireResponse::empty(503);
        };
        self.metrics.observe(view);
        let steering = self.steering.snapshot();
        let resolver = LocationResolver::new(&self.regular, &self.deep, self.geo.as_ref());
        let context = SteeringContext {
            steering: &steering,
            policy,
            anonymous: self.anonymous.as_deref(),
        };
        match decide_with_steering(view, &resolver, &request, &context, certificate_ready, draw) {
            Ok(decision) => {
                let mut chain = decision
                    .delivery_service_chain
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                if chain.is_empty() {
                    chain.extend(decision.http.delivery_service.as_deref());
                }
                let location = decision
                    .http
                    .winner
                    .as_ref()
                    .and_then(|winner| view.config().caches.get(winner))
                    .map(|cache| cache.location.as_str());
                let outcome = Outcome::from_http(decision.http.reason);
                let detail = Detail::from_http(decision.http.detail, outcome);
                self.metrics.complete(
                    Completion::routing(protocol, outcome, detail, view, &chain, location),
                    started.elapsed(),
                );
                decision.http.response.into()
            }
            Err(_) => {
                finish(Outcome::Error, Some(Detail::RoutingError));
                WireResponse::empty(500)
            }
        }
    }

    fn handle(&self, wire: &WireRequest, certificate_ready: impl Fn(&str) -> bool) -> WireResponse {
        let (view, checks) = self.reader.load_with_checks();
        if let Some(view) = view.as_deref() {
            self.metrics.observe(view);
        }
        let path = wire.path.trim_end_matches('/');
        match path {
            "/readyz" | "/crs/stats" if wire.method == "OPTIONS" => options("GET,HEAD,OPTIONS"),
            "/readyz" if !get_or_head(wire) => method_not_allowed("GET, HEAD"),
            "/readyz" => {
                let ready = view.is_some() && self.listener_ready.load(Ordering::Acquire);
                let mut response = json_response(json!({"ready": ready}));
                response.status = if ready { 200 } else { 503 };
                response
            }
            "/crs/stats" if !get_or_head(wire) => method_not_allowed("GET, HEAD"),
            "/crs/stats" => {
                let mut stats = self.metrics.stats(view.as_deref());
                for (field, checked_ms) in ["lastConfigCheck", "lastCacheStateCheck"]
                    .into_iter()
                    .zip(checks)
                {
                    if let Some(time) = checked_ms {
                        stats["stats"]["updateTracker"][field] = json!(time);
                    }
                }
                json_response(stats)
            }
            "/crs/stats/zones/caches"
            | "/crs/stats/zones/caches/static"
            | "/crs/stats/zones/caches/dynamic"
                if wire.method == "OPTIONS" =>
            {
                options("GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS")
            }
            "/crs/stats/zones/caches" => json_response(self.metrics.zones(None)),
            "/crs/stats/zones/caches/static" => {
                json_response(self.metrics.zones(Some(ZoneKind::Static)))
            }
            "/crs/stats/zones/caches/dynamic" => {
                json_response(self.metrics.zones(Some(ZoneKind::Dynamic)))
            }
            _ => {
                if let Some(ip) = path
                    .strip_prefix("/crs/stats/ip/")
                    .filter(|ip| !ip.is_empty() && !ip.contains('/'))
                {
                    if wire.method == "OPTIONS" {
                        return options("GET,HEAD,OPTIONS");
                    }
                    if !get_or_head(wire) {
                        return method_not_allowed("GET, HEAD");
                    }
                    return self.ip_stats(ip, wire.query.as_deref(), view.as_deref());
                }
                let Some(route) = ConfiguredRoute::parse(path) else {
                    return framework_error(404);
                };
                if wire.method == "OPTIONS" {
                    return route.options();
                }
                if !route.method_allowed(&wire.method) {
                    return method_not_allowed("GET, HEAD");
                }
                let Some(view) = view.as_deref() else {
                    return framework_error(503);
                };
                let locations = LocationResolver::new(&self.regular, &self.deep, self.geo.as_ref());
                route.respond(
                    wire,
                    view,
                    &locations,
                    &self.steering.snapshot(),
                    certificate_ready,
                )
            }
        }
    }

    fn ip_stats(&self, ip: &str, query: Option<&str>, view: Option<&ServingView>) -> WireResponse {
        let Some(view) = view else {
            return framework_error(503);
        };
        let parsed = ip.parse::<IpAddr>().ok();
        let provider = Parameters(query.unwrap_or_default())
            .get("geolocationProvider")
            .filter(|name| !name.is_empty());
        let provider = self
            .named_geo
            .get(provider.as_deref().unwrap_or("maxmindGeolocationService"))
            .unwrap_or(&self.geo);
        let geo = match parsed {
            Some(ip) => provider
                .lookup(ip)
                .ok()
                .flatten()
                .as_ref()
                .map(geo_properties),
            None => Some(json!(format!(
                "org.apache.traffic_control.traffic_router.geolocation.GeolocationException: Caught exception while attempting to determine location: {ip}"
            ))),
        };
        let coverage = parsed
            .and_then(|ip| self.regular.lookup(ip))
            .and_then(|entry| {
                let coordinates = view
                    .config()
                    .locations
                    .get(&entry.location)
                    .and_then(|location| {
                        crate::location::Coordinates::new(location.latitude, location.longitude)
                    })
                    .or(entry.coordinates)?;
                let mut item = geo_properties(&crate::location::GeoRecord::at(coordinates));
                item["id"] = json!(entry.location);
                Some(item)
            });
        let deep = parsed.and_then(|ip| self.deep.lookup(ip)).map(|entry| {
            let coordinates = entry.coordinates.unwrap_or_else(|| {
                crate::location::Coordinates::new(0.0, 0.0).expect("valid coordinates")
            });
            let caches = entry.deep_caches.as_deref().unwrap_or_default();
            let mut properties = geo_properties(&crate::location::GeoRecord::at(coordinates));
            properties["id"] = json!(format!("deep.{}", entry.location));
            json!({"properties": properties, "caches": caches})
        });
        let federation = parsed.and_then(|ip| self.federation.snapshot().describe(ip));
        let miss = || json!("not found");
        let mut response = json_response(json!({
            "requestIp": ip,
            "locationByGeo": geo.unwrap_or_else(miss),
            "locationByFederation": federation.unwrap_or_else(miss),
            "locationByCoverageZone": coverage.unwrap_or_else(miss),
            "locationByDeepCoverageZone": deep.unwrap_or_else(miss),
        }));
        // The pinned framework adds its download protection header to
        // dotted diagnostic paths, which can read like a file extension.
        if ip.contains('.') {
            response
                .headers
                .push(("Content-Disposition".into(), "inline;filename=f.txt".into()));
        }
        response
    }
}

impl DnsObserver for Operations {
    fn completed(&self, observation: DnsObservation<'_>) {
        let protocol = match observation.transport {
            Transport::Udp => Protocol::DnsUdp,
            Transport::Tcp => Protocol::DnsTcp,
        };
        let (outcome, detail) = match observation.outcome {
            DnsOutcome::Resolved(DnsRoute::Unavailable) => {
                (Outcome::Unavailable, Some(Detail::ViewUnavailable))
            }
            DnsOutcome::Resolved(route) => (Outcome::from_dns(route), None),
            DnsOutcome::Rejected(DnsRejection::UnsupportedClass) => {
                (Outcome::Refused, Some(Detail::InvalidRequest))
            }
            DnsOutcome::Rejected(DnsRejection::Timeout) => {
                (Outcome::Timeout, Some(Detail::ReadTimeout))
            }
            DnsOutcome::Rejected(DnsRejection::Capacity) => {
                (Outcome::Unavailable, Some(Detail::ListenerUnavailable))
            }
            DnsOutcome::Rejected(_) => (Outcome::Invalid, Some(Detail::InvalidRequest)),
        };
        let event = if let Some(view) = observation.view {
            self.metrics.observe(view);
            let chain = observation.service.as_slice();
            Completion::routing(protocol, outcome, detail, view, chain, observation.location)
        } else {
            Completion::early(protocol, outcome, detail, None)
        };
        if let Some(hit) = observation.catalog_hit {
            self.metrics.zone_lookup(
                ZoneKind::Static,
                if hit {
                    ZoneOutcome::Hit
                } else {
                    ZoneOutcome::Loaded
                },
                observation.elapsed,
            );
        }
        if observation.assembled {
            self.metrics.zone_lookup(
                ZoneKind::Dynamic,
                if outcome == Outcome::Unavailable {
                    ZoneOutcome::Failed
                } else {
                    ZoneOutcome::Loaded
                },
                observation.elapsed,
            );
        }
        self.metrics.complete(event, observation.elapsed);
    }
}

fn geo_properties(record: &crate::location::GeoRecord) -> Value {
    let coordinate = |value: f64| {
        if value.fract() == 0.0 {
            format!("{value:.1}")
        } else {
            value.to_string()
        }
    };
    json!({
        "city": record.city,
        "countryCode": record.country_code,
        "latitude": coordinate(record.coordinates.latitude),
        "postalCode": record.postal_code,
        "countryName": record.country_name,
        "longitude": coordinate(record.coordinates.longitude),
    })
}

fn get_or_head(wire: &WireRequest) -> bool {
    matches!(wire.method.as_str(), "GET" | "HEAD")
}

fn json_response(value: Value) -> WireResponse {
    WireResponse {
        status: 200,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::to_vec(&value).expect("JSON value serializes"),
    }
}

fn framework_error(status: u16) -> WireResponse {
    let phrase = match status {
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    WireResponse {
        status,
        headers: vec![
            ("Content-Type".into(), "text/html;charset=utf-8".into()),
            ("Content-Language".into(), "en".into()),
        ],
        body: format!("<!doctype html><title>HTTP Status {status} – {phrase}</title><h1>HTTP Status {status} – {phrase}</h1>").into_bytes(),
    }
}

fn method_not_allowed(allow: &str) -> WireResponse {
    let mut response = framework_error(405);
    response.headers.insert(0, ("Allow".into(), allow.into()));
    response
}

fn options(allow: &str) -> WireResponse {
    let mut response = WireResponse::empty(200);
    response.headers.push(("Allow".into(), allow.into()));
    response
}
