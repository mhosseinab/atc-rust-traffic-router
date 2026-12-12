//! Management counters and bounded, redacted request completions.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::dns::DnsRoute;
use crate::feeds::ServingView;

const MAX_ROUTE_LABELS: usize = 512;
const MAX_CHAIN_ENTRIES: usize = 32;
const MAX_COMPLETIONS: usize = 128;
const UNATTRIBUTED: &str = "null";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Http,
    Https,
    DnsUdp,
    DnsTcp,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::DnsUdp => "dns_udp",
            Self::DnsTcp => "dns_tcp",
        }
    }

    fn is_dns(self) -> bool {
        matches!(self, Self::DnsUdp | Self::DnsTcp)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Coverage,
    DeepCoverage,
    Geography,
    GeographicService,
    GeographicRedirect,
    Static,
    Federation,
    Bypass,
    Miss,
    ServiceMiss,
    RegionalDenied,
    RegionalAlternate,
    AnonymousBlocked,
    Refused,
    Invalid,
    Timeout,
    Unavailable,
    Error,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Coverage => "CZ",
            Self::DeepCoverage => "DEEP_CZ",
            Self::Geography => "GEO",
            Self::GeographicService => "GEO_DS",
            Self::GeographicRedirect => "GEO_REDIRECT",
            Self::Static => "STATIC_ROUTE",
            Self::Federation => "FED",
            Self::Bypass => "DS_REDIRECT",
            Self::Miss => "MISS",
            Self::ServiceMiss => "DS_MISS",
            Self::RegionalDenied => "RGDENY",
            Self::RegionalAlternate => "RGALT",
            Self::AnonymousBlocked => "ANON_BLOCK",
            Self::Refused => "REFUSED",
            Self::Invalid => "INVALID",
            Self::Timeout => "TIMEOUT",
            Self::Unavailable => "UNAVAILABLE",
            Self::Error => "ERROR",
        }
    }

    pub fn from_http(reason: &str) -> Self {
        match reason {
            "CZ" => Self::Coverage,
            "DEEP_CZ" => Self::DeepCoverage,
            "GEO" => Self::Geography,
            "GEO_DS" => Self::GeographicService,
            "GEO_REDIRECT" => Self::GeographicRedirect,
            "STATIC_ROUTE" => Self::Static,
            "FED" => Self::Federation,
            "DS_REDIRECT" => Self::Bypass,
            "MISS" => Self::Miss,
            "DS_MISS" => Self::ServiceMiss,
            "RGDENY" => Self::RegionalDenied,
            "RGALT" => Self::RegionalAlternate,
            "ANON_BLOCK" => Self::AnonymousBlocked,
            _ => Self::Error,
        }
    }

    pub fn from_dns(route: DnsRoute) -> Self {
        match route {
            DnsRoute::Coverage => Self::Coverage,
            DnsRoute::Geography => Self::Geography,
            DnsRoute::Federation => Self::Federation,
            DnsRoute::Static | DnsRoute::Routers => Self::Static,
            DnsRoute::Failure => Self::Miss,
            DnsRoute::Refused => Self::Refused,
            DnsRoute::Unavailable => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Detail {
    ServiceNotFound,
    TlsMismatch,
    NoBypass,
    Bypass,
    CoverageOnly,
    ClientGeographyUnsupported,
    GeographyNoCache,
    RegionalNoRule,
    RegionalAlternateWithoutCache,
    RegionalAlternateWithCache,
    BackupCacheGroup,
    InvalidRoutingName,
    LocalizedDns,
    InvalidRequest,
    ReadTimeout,
    ViewUnavailable,
    ListenerUnavailable,
    RoutingError,
}

impl Detail {
    pub fn label(self) -> &'static str {
        match self {
            Self::ServiceNotFound => "DS_NOT_FOUND",
            Self::TlsMismatch => "DS_TLS_MISMATCH",
            Self::NoBypass => "DS_NO_BYPASS",
            Self::Bypass => "DS_BYPASS",
            Self::CoverageOnly => "DS_CZ_ONLY",
            Self::ClientGeographyUnsupported => "DS_CLIENT_GEO_UNSUPPORTED",
            Self::GeographyNoCache => "GEO_NO_CACHE_FOUND",
            Self::RegionalNoRule => "REGIONAL_GEO_NO_RULE",
            Self::RegionalAlternateWithoutCache => "REGIONAL_GEO_ALTERNATE_WITHOUT_CACHE",
            Self::RegionalAlternateWithCache => "REGIONAL_GEO_ALTERNATE_WITH_CACHE",
            Self::BackupCacheGroup => "DS_CZ_BACKUP_CG",
            Self::InvalidRoutingName => "DS_INVALID_ROUTING_NAME",
            Self::LocalizedDns => "LOCALIZED_DNS",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::ReadTimeout => "READ_TIMEOUT",
            Self::ViewUnavailable => "VIEW_UNAVAILABLE",
            Self::ListenerUnavailable => "LISTENER_UNAVAILABLE",
            Self::RoutingError => "ROUTING_ERROR",
        }
    }

    pub fn from_http(detail: Option<&str>, outcome: Outcome) -> Option<Self> {
        match detail {
            Some("DS_NOT_FOUND") => Some(Self::ServiceNotFound),
            Some("DS_TLS_MISMATCH") => Some(Self::TlsMismatch),
            Some("DS_NO_BYPASS") => Some(Self::NoBypass),
            Some("DS_BYPASS") => Some(Self::Bypass),
            Some("DS_CZ_ONLY") => Some(Self::CoverageOnly),
            Some("DS_CLIENT_GEO_UNSUPPORTED") => Some(Self::ClientGeographyUnsupported),
            Some("GEO_NO_CACHE_FOUND") => Some(Self::GeographyNoCache),
            Some("REGIONAL_GEO_NO_RULE") => Some(Self::RegionalNoRule),
            Some("REGIONAL_GEO_ALTERNATE_WITHOUT_CACHE") => {
                Some(Self::RegionalAlternateWithoutCache)
            }
            Some("REGIONAL_GEO_ALTERNATE_WITH_CACHE") => Some(Self::RegionalAlternateWithCache),
            Some("DS_CZ_BACKUP_CG") => Some(Self::BackupCacheGroup),
            _ if outcome == Outcome::Bypass => Some(Self::Bypass),
            _ => None,
        }
    }
}

/// A log entry can only contain bounded outcomes, accepted generations, and
/// identifiers that occur in the accepted configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Completion {
    pub protocol: Protocol,
    pub outcome: Outcome,
    pub detail: Option<Detail>,
    pub config_generation: Option<u64>,
    pub health_generation: Option<u64>,
    delivery_service_chain: Vec<String>,
    location: Option<String>,
    route_label: Option<String>,
}

impl Completion {
    pub fn with_generations(
        protocol: Protocol,
        outcome: Outcome,
        detail: Option<Detail>,
        config_generation: Option<u64>,
        health_generation: Option<u64>,
    ) -> Self {
        Self {
            protocol,
            outcome,
            detail,
            config_generation,
            health_generation,
            delivery_service_chain: Vec::new(),
            location: None,
            route_label: None,
        }
    }

    pub fn early(
        protocol: Protocol,
        outcome: Outcome,
        detail: Option<Detail>,
        view: Option<&ServingView>,
    ) -> Self {
        Self::with_generations(
            protocol,
            outcome,
            detail,
            view.map(|view| view.config_stamp().generation),
            view.map(|view| view.health_stamp().generation),
        )
    }

    pub fn routing(
        protocol: Protocol,
        outcome: Outcome,
        detail: Option<Detail>,
        view: &ServingView,
        delivery_service_chain: &[&str],
        location: Option<&str>,
    ) -> Self {
        let config = view.config();
        let mut event = Self::early(protocol, outcome, detail, Some(view));
        event.delivery_service_chain = delivery_service_chain
            .iter()
            .take(MAX_CHAIN_ENTRIES)
            .copied()
            .filter(|id| safe_identifier(id) && config.services.contains_key(*id))
            .map(str::to_owned)
            .collect();
        event.location = location
            .filter(|id| safe_identifier(id) && config.locations.contains_key(*id))
            .map(str::to_owned);
        event.route_label = event
            .delivery_service_chain
            .first()
            .and_then(|id| config.services.get(id))
            .and_then(|service| {
                let domain = service.domain.as_deref()?;
                route_label(&service.routing_name, domain)
            });
        event
    }

    pub fn to_json(&self) -> Value {
        json!({
            "protocol": self.protocol.label(),
            "result": self.outcome.label(),
            "detail": self.detail.map(Detail::label),
            "config_generation": self.config_generation,
            "health_generation": self.health_generation,
            "delivery_service_chain": self.delivery_service_chain,
            "location": self.location,
        })
    }
}

fn safe_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 253
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn route_label(routing_name: &str, domain: &str) -> Option<String> {
    let name = format!("{routing_name}.{domain}");
    safe_identifier(&name).then_some(name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum UpdateKind {
    Config,
    Health,
    Coverage,
    DeepCoverage,
    Geography,
    Federation,
    Steering,
    Certificates,
    CertificateFetch,
    CertificateFetchSuccess,
    Challenge,
}

impl UpdateKind {
    fn check_field(self) -> &'static str {
        match self {
            Self::Config => "lastConfigCheck",
            Self::Health => "lastCacheStateCheck",
            Self::Coverage => "lastNetworkUpdaterCheck",
            Self::DeepCoverage => "lastDeepNetworkUpdaterCheck",
            Self::Geography => "lastGeolocationDatabaseUpdaterCheck",
            Self::Federation => "lastFederationsWatcherCheck",
            Self::Steering => "lastSteeringWatcherCheck",
            Self::Certificates => "lastHttpsCertificatesCheck",
            Self::CertificateFetch => "lastHttpsCertificatesFetchAttempt",
            Self::CertificateFetchSuccess => "lastHttpsCertificatesFetchSuccess",
            Self::Challenge => "lastLetsEncryptDnsChallengeWatcherCheck",
        }
    }

    fn change_field(self) -> Option<&'static str> {
        match self {
            Self::Config => Some("lastConfigChange"),
            Self::Health => Some("lastCacheStateChange"),
            Self::Coverage => Some("lastNetworkUpdaterUpdate"),
            Self::DeepCoverage => Some("lastDeepNetworkUpdaterUpdate"),
            Self::Geography => Some("lastGeolocationDatabaseUpdaterUpdate"),
            Self::Federation => Some("lastFederationsWatcherUpdate"),
            Self::Steering => Some("lastSteeringWatcherUpdate"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneKind {
    Static,
    Dynamic,
}

impl ZoneKind {
    fn slot(self) -> usize {
        match self {
            Self::Static => 0,
            Self::Dynamic => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneOutcome {
    Hit,
    Loaded,
    Failed,
}

#[derive(Default)]
struct ZoneCounts {
    hits: u64,
    loads: u64,
    failed: u64,
    evictions: u64,
    load_time_ns: u64,
}

impl ZoneCounts {
    fn record(&mut self, outcome: ZoneOutcome, elapsed: Duration) {
        let count = match outcome {
            ZoneOutcome::Hit => &mut self.hits,
            ZoneOutcome::Loaded => &mut self.loads,
            ZoneOutcome::Failed => &mut self.failed,
        };
        *count = count.saturating_add(1);
        if outcome != ZoneOutcome::Hit {
            self.load_time_ns = self.load_time_ns.saturating_add(as_u64(elapsed.as_nanos()));
        }
    }

    fn to_json(&self) -> Value {
        let loads = self.loads.saturating_add(self.failed);
        let requests = self.hits.saturating_add(loads);
        json!({
            "requestCount": requests,
            "evictionCount": self.evictions,
            "totalLoadTime": self.load_time_ns,
            "averageLoadPenalty": fraction(self.load_time_ns, loads, 0.0),
            "hitCount": self.hits,
            "loadSuccessCount": self.loads,
            "missRate": fraction(loads, requests, 0.0),
            "loadExceptionRate": fraction(self.failed, loads, 0.0),
            "hitRate": fraction(self.hits, requests, 1.0),
            "missCount": loads,
            "loadCount": loads,
            "loadExceptionCount": self.failed,
        })
    }
}

fn fraction(numerator: u64, denominator: u64, empty: f64) -> f64 {
    if denominator == 0 {
        empty
    } else {
        numerator as f64 / denominator as f64
    }
}

fn as_u64(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[derive(Default)]
struct Tallies {
    coverage: u64,
    geography: u64,
    deep: u64,
    misses: u64,
    redirects: u64,
    errors: u64,
    static_routes: u64,
    federation: u64,
    regional_denials: u64,
    regional_alternates: u64,
}

impl Tallies {
    fn record(&mut self, outcome: Outcome) {
        let count = match outcome {
            Outcome::Coverage => &mut self.coverage,
            Outcome::Geography => &mut self.geography,
            Outcome::DeepCoverage => &mut self.deep,
            Outcome::Miss => &mut self.misses,
            Outcome::Bypass => &mut self.redirects,
            Outcome::Error
            | Outcome::Refused
            | Outcome::Invalid
            | Outcome::Timeout
            | Outcome::Unavailable => &mut self.errors,
            Outcome::Static => &mut self.static_routes,
            Outcome::Federation => &mut self.federation,
            Outcome::RegionalDenied => &mut self.regional_denials,
            Outcome::RegionalAlternate => &mut self.regional_alternates,
            _ => return,
        };
        *count = count.saturating_add(1);
    }

    fn to_json(&self) -> Value {
        json!({
            "czCount": self.coverage,
            "geoCount": self.geography,
            "deepCzCount": self.deep,
            "missCount": self.misses,
            "dsrCount": self.redirects,
            "errCount": self.errors,
            "staticRouteCount": self.static_routes,
            "fedCount": self.federation,
            "regionalDeniedCount": self.regional_denials,
            "regionalAlternateCount": self.regional_alternates,
        })
    }
}

#[derive(Default)]
struct RouteCounts {
    total: u64,
    elapsed_ms: u64,
    routes: BTreeMap<String, Tallies>,
}

impl RouteCounts {
    fn record(&mut self, event: &Completion, elapsed: Duration) {
        self.total = self.total.saturating_add(1);
        self.elapsed_ms = self.elapsed_ms.saturating_add(as_u64(elapsed.as_millis()));
        if event.protocol.is_dns() && event.detail == Some(Detail::LocalizedDns) {
            return;
        }
        let label = event.route_label.as_deref().unwrap_or(UNATTRIBUTED);
        let label = if self.routes.len() >= MAX_ROUTE_LABELS - 1 && !self.routes.contains_key(label)
        {
            // Reserve a shared row for missing labels and the bounded overflow.
            UNATTRIBUTED
        } else {
            label
        };
        self.routes
            .entry(label.to_owned())
            .or_default()
            .record(event.outcome);
    }

    fn initialize(&mut self, routes: BTreeSet<String>) {
        self.total = self.total.saturating_add(routes.len() as u64);
        for route in routes {
            if self.routes.len() >= MAX_ROUTE_LABELS - 1 {
                break;
            }
            self.routes.entry(route).or_default();
        }
    }

    fn routes_json(&self) -> Value {
        Value::Object(
            self.routes
                .iter()
                .map(|(route, counts)| (route.clone(), counts.to_json()))
                .collect(),
        )
    }

    fn average_ms(&self) -> u64 {
        self.elapsed_ms.checked_div(self.total).unwrap_or(0)
    }
}

type CompletionSink = dyn Fn(&Completion) + Send + Sync;

#[derive(Default)]
struct State {
    config_generation: Option<u64>,
    tracker: BTreeMap<&'static str, u64>,
    dns: RouteCounts,
    http: RouteCounts,
    ds_misses: u64,
    completion_count: u64,
    completions: VecDeque<Completion>,
    sink: Option<Arc<CompletionSink>>,
    zones: [ZoneCounts; 2],
}

pub struct Metrics {
    start_ms: u64,
    state: Mutex<State>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            start_ms: as_u64(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis(),
            ),
            state: Mutex::new(State::default()),
        }
    }
}

impl Metrics {
    pub fn observe(&self, view: &ServingView) {
        let mut state = self.state.lock().expect("metrics lock poisoned");
        let generation = view.config_stamp().generation;
        if state
            .config_generation
            .is_none_or(|current| current < generation)
        {
            let [http, dns] = configured_routes(view);
            state.http.initialize(http);
            state.dns.initialize(dns);
            state.config_generation = Some(generation);
        }
    }

    /// Attach a log writer that receives only the redacted completion fields.
    /// Writers may run concurrently and are called outside the metrics lock.
    pub fn set_completion_sink(&self, sink: impl Fn(&Completion) + Send + Sync + 'static) {
        self.state.lock().expect("metrics lock poisoned").sink = Some(Arc::new(sink));
    }

    pub fn complete(&self, event: Completion, elapsed: Duration) {
        let notification = {
            let mut state = self.state.lock().expect("metrics lock poisoned");
            if event.outcome == Outcome::ServiceMiss {
                // StatTracker counts a DS miss separately from both route totals.
                state.ds_misses = state.ds_misses.saturating_add(1);
            } else if event.protocol.is_dns() {
                state.dns.record(&event, elapsed);
            } else {
                state.http.record(&event, elapsed);
            }
            state.completion_count = state.completion_count.saturating_add(1);
            if state.completions.len() == MAX_COMPLETIONS {
                state.completions.pop_front();
            }
            let notification = state
                .sink
                .as_ref()
                .map(|sink| (Arc::clone(sink), event.clone()));
            state.completions.push_back(event);
            notification
        };
        if let Some((sink, event)) = notification {
            sink(&event);
        }
    }

    pub fn completions(&self) -> Vec<Completion> {
        let state = self.state.lock().expect("metrics lock poisoned");
        state.completions.iter().cloned().collect()
    }

    pub fn completion_count(&self) -> u64 {
        self.state
            .lock()
            .expect("metrics lock poisoned")
            .completion_count
    }

    /// The latest attempted check can advance while a rejected feed leaves the
    /// accepted snapshot timestamps untouched.
    pub fn checked(&self, kind: UpdateKind, millis: u64) {
        self.record_update(kind.check_field(), millis);
    }

    pub fn changed(&self, kind: UpdateKind, millis: u64) {
        if let Some(field) = kind.change_field() {
            self.record_update(field, millis);
        }
    }

    fn record_update(&self, field: &'static str, millis: u64) {
        let mut state = self.state.lock().expect("metrics lock poisoned");
        let time = state.tracker.entry(field).or_default();
        *time = (*time).max(millis);
    }

    pub fn stats(&self, view: Option<&ServingView>) -> Value {
        if let Some(view) = view {
            self.observe(view);
        }
        let state = self.state.lock().expect("metrics lock poisoned");
        let mut tracker: serde_json::Map<String, Value> = state
            .tracker
            .iter()
            .map(|(&field, &time)| (field.to_owned(), json!(time)))
            .collect();
        if let Some(view) = view {
            for (kind, time) in [
                (UpdateKind::Config, view.config_stamp().accepted_ms),
                (UpdateKind::Health, view.health_stamp().accepted_ms),
            ] {
                tracker.insert(
                    kind.change_field().expect("feed change field").into(),
                    json!(time),
                );
                tracker
                    .entry(kind.check_field())
                    .or_insert_with(|| json!(time));
            }
        }
        json!({
            "app": {
                "buildTimestamp": "unknown",
                "name": "traffic_router",
                "deploy-dir": "local",
                "git-revision": "unknown",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "stats": {
                "dnsMap": state.dns.routes_json(),
                "httpMap": state.http.routes_json(),
                "totalDnsCount": state.dns.total,
                "totalHttpCount": state.http.total,
                "totalDsMissCount": state.ds_misses,
                "appStartTime": self.start_ms,
                "averageDnsTime": state.dns.average_ms(),
                "averageHttpTime": state.http.average_ms(),
                "updateTracker": tracker,
            },
        })
    }

    pub fn zone_lookup(&self, kind: ZoneKind, outcome: ZoneOutcome, elapsed: Duration) {
        self.state.lock().expect("metrics lock poisoned").zones[kind.slot()]
            .record(outcome, elapsed);
    }

    pub fn zone_evicted(&self, kind: ZoneKind) {
        let mut state = self.state.lock().expect("metrics lock poisoned");
        let count = &mut state.zones[kind.slot()].evictions;
        *count = count.saturating_add(1);
    }

    pub fn zones(&self, filter: Option<ZoneKind>) -> Value {
        let state = self.state.lock().expect("metrics lock poisoned");
        match filter {
            Some(kind) => state.zones[kind.slot()].to_json(),
            None => json!({
                "dynamicZoneCaches": state.zones[ZoneKind::Dynamic.slot()].to_json(),
                "staticZoneCaches": state.zones[ZoneKind::Static.slot()].to_json(),
            }),
        }
    }
}

fn configured_routes(view: &ServingView) -> [BTreeSet<String>; 2] {
    let config = view.config();
    let mut routes = [BTreeSet::new(), BTreeSet::new()];
    let mut seen_dns = BTreeSet::new();
    let tld = config
        .wire
        .get("config")
        .and_then(|settings| settings.get("domain_name"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    for cache in config.caches.values() {
        for (id, host) in &cache.delivery_services {
            let Some(service) = config.services.get(id) else {
                continue;
            };
            let labels = &mut routes[usize::from(service.dns)];
            if labels.len() >= MAX_ROUTE_LABELS - 1 || (service.dns && seen_dns.contains(id)) {
                continue;
            }
            // ConfigHandler strips the edge label from remaps within the CDN
            // domain before StatTracker prefixes the DS routing name.
            let domain = if !tld.is_empty() && host.ends_with(tld) {
                host.split_once('.').map_or(host.as_str(), |(_, rest)| rest)
            } else {
                host
            };
            if let Some(label) = route_label(&service.routing_name, domain) {
                if service.dns {
                    seen_dns.insert(id);
                }
                labels.insert(label);
            }
        }
    }
    routes
}
