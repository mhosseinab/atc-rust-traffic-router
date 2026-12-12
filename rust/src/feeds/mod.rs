mod health;
mod storage;
mod transport;

pub use health::{CacheHealth, ServiceHealth};
pub use storage::{SnapshotStore, StagedSnapshot};
pub use transport::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicU64, Ordering},
};

static PUBLISHER_ID: AtomicU64 = AtomicU64::new(1);

use serde_json::{Value, json};

use crate::compile::compile;
use crate::model::{CompiledConfig, WireConfig};
use health::HealthSnapshot;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedKind {
    Config,
    Health,
}

impl FeedKind {
    fn slot(self) -> usize {
        match self {
            Self::Config => 0,
            Self::Health => 1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Stamp {
    pub generation: u64,
    pub accepted_ms: u64,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct Attempt {
    pub source: String,
    pub checked_ms: u64,
    pub failure: Option<Reject>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reject {
    Invalid(String),
    TooLarge,
    Superseded,
    StaleConfig,
    Stopped,
    Persistence(String),
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid feed: {reason}"),
            Self::TooLarge => f.write_str("feed exceeds configured size limit"),
            Self::Superseded => {
                f.write_str("completion belongs to an older request or base configuration")
            }
            Self::StaleConfig => f.write_str("configuration timestamp did not increase"),
            Self::Stopped => f.write_str("feed publisher is stopped"),
            Self::Persistence(reason) => write!(f, "snapshot persistence failed: {reason}"),
        }
    }
}

impl std::error::Error for Reject {}

#[derive(Clone, Debug)]
pub struct Ticket {
    publisher: u64,
    kind: FeedKind,
    id: u64,
    base_config: Option<u64>,
}

pub struct PreparedConfig {
    ticket: Ticket,
    body: String,
    config: Arc<CompiledConfig>,
    monitors: Vec<String>,
}

impl Ticket {
    /// This can run off the publishing thread. Acceptance rechecks the base.
    pub fn prepare_config(&self, body: Vec<u8>, limit: usize) -> Result<PreparedConfig, Reject> {
        if self.kind != FeedKind::Config {
            return Err(Reject::Invalid("expected a configuration ticket".into()));
        }
        let body = feed_text(body, limit)?;
        let wire = WireConfig::from_slice(body.as_bytes())
            .map_err(|error| Reject::Invalid(error.to_string()))?;
        let config = compile(wire).map_err(|error| Reject::Invalid(error.to_string()))?;
        let monitors = online_monitors(&config)?;
        Ok(PreparedConfig {
            monitors,
            ticket: self.clone(),
            body,
            config: Arc::new(config),
        })
    }
}

/// A reader pins both inputs together by cloning this view's outer Arc.
pub struct ServingView {
    config: Arc<CompiledConfig>,
    config_stamp: Stamp,
    health_stamp: Stamp,
    caches: BTreeMap<String, CacheHealth>,
    services: BTreeMap<String, ServiceHealth>,
}

impl ServingView {
    pub fn config(&self) -> &CompiledConfig {
        &self.config
    }

    pub fn config_stamp(&self) -> &Stamp {
        &self.config_stamp
    }

    pub fn health_stamp(&self) -> &Stamp {
        &self.health_stamp
    }

    /// Missing Java cache health differs from explicit down and is also unrouteable.
    pub fn cache_health(&self, id: &str) -> Option<&CacheHealth> {
        self.caches.get(id)
    }

    /// A known Java service without a health entry defaults to available.
    pub fn service_health(&self, id: &str) -> Option<&ServiceHealth> {
        self.services.get(id)
    }

    pub fn service_available(&self, id: &str) -> Option<bool> {
        self.config.services.contains_key(id).then(|| {
            self.service_health(id)
                .is_none_or(|health| health.available)
        })
    }
}

#[derive(Default)]
struct SnapshotState {
    view: Option<Arc<ServingView>>,
    checked_ms: [Option<u64>; 2],
}

#[derive(Clone, Default)]
pub struct SnapshotReader(Arc<RwLock<SnapshotState>>);

impl SnapshotReader {
    /// Cold start has no serving view until both feeds are validated.
    pub fn load(&self) -> Option<Arc<ServingView>> {
        self.0.read().expect("snapshot lock poisoned").view.clone()
    }

    pub(crate) fn load_with_checks(&self) -> (Option<Arc<ServingView>>, [Option<u64>; 2]) {
        let state = self.0.read().expect("snapshot lock poisoned");
        (state.view.clone(), state.checked_ms)
    }

    /// The caller supplies the operator's separate freshness limits.
    pub fn load_fresh(
        &self,
        now_ms: u64,
        config_age_ms: u64,
        health_age_ms: u64,
    ) -> Option<Arc<ServingView>> {
        self.load().filter(|view| {
            within_age(now_ms, &view.config_stamp, config_age_ms)
                && within_age(now_ms, &view.health_stamp, health_age_ms)
        })
    }
}

fn within_age(now_ms: u64, stamp: &Stamp, max_age_ms: u64) -> bool {
    now_ms
        .checked_sub(stamp.accepted_ms)
        .is_some_and(|age| age <= max_age_ms)
}

struct Accepted<T> {
    body: String,
    stamp: Stamp,
    data: T,
}

#[derive(Debug)]
pub struct Published {
    pub ready: bool,
    /// The atomic rename succeeded but the filesystem did not confirm directory sync.
    pub durability_warning: Option<std::io::Error>,
}

/// The single writer decides which input versions become visible and durable.
pub struct Publisher {
    id: u64,
    config: Option<Accepted<Arc<CompiledConfig>>>,
    health: Option<Accepted<HealthSnapshot>>,
    retained_locations: BTreeMap<String, BTreeSet<String>>,
    attempts: [Option<Attempt>; 2],
    request_ids: [u64; 2],
    completed: [bool; 2],
    monitors: Vec<String>,
    view: SnapshotReader,
    store: Option<SnapshotStore>,
    max_feed_bytes: usize,
    stopped: bool,
}

impl Publisher {
    pub fn new(max_feed_bytes: usize, store: Option<SnapshotStore>) -> Self {
        Self {
            id: PUBLISHER_ID.fetch_add(1, Ordering::Relaxed),
            config: None,
            health: None,
            retained_locations: BTreeMap::new(),
            attempts: [None, None],
            request_ids: [0; 2],
            completed: [true; 2],
            monitors: Vec::new(),
            view: SnapshotReader::default(),
            store,
            max_feed_bytes,
            stopped: false,
        }
    }

    pub fn restore(max_feed_bytes: usize, store: SnapshotStore) -> Result<Self, Reject> {
        let saved = store
            .load()
            .map_err(|error| Reject::Persistence(error.to_string()))?;
        let mut writer = Self::new(max_feed_bytes, Some(store));
        if let Some(bytes) = saved {
            let state: Value = serde_json::from_slice(&bytes)
                .map_err(|error| Reject::Persistence(error.to_string()))?;
            if state.get("version").and_then(Value::as_u64) != Some(1) {
                return Err(Reject::Persistence("unsupported checkpoint version".into()));
            }
            let config = state
                .get("config")
                .ok_or_else(|| Reject::Persistence("missing config checkpoint field".into()))?;
            let health = state
                .get("health")
                .ok_or_else(|| Reject::Persistence("missing health checkpoint field".into()))?;
            if let Some((stamp, body)) = restore_entry(config, max_feed_bytes)? {
                let wire = WireConfig::from_slice(body.as_bytes())
                    .map_err(|error| Reject::Invalid(error.to_string()))?;
                let config = compile(wire).map_err(|error| Reject::Invalid(error.to_string()))?;
                if config.generation != stamp.generation {
                    return Err(Reject::Persistence(
                        "checkpoint config generation differs from its body".into(),
                    ));
                }
                writer.monitors = online_monitors(&config)?;
                writer.config = Some(Accepted {
                    body,
                    stamp,
                    data: Arc::new(config),
                });
            }
            if let Some((stamp, body)) = restore_entry(health, max_feed_bytes)? {
                let data = HealthSnapshot::parse(body.as_bytes()).map_err(Reject::Invalid)?;
                writer.request_ids[FeedKind::Health.slot()] = stamp.generation;
                writer.health = Some(Accepted { body, stamp, data });
            }
            let retained = state.get("retained_locations").ok_or_else(|| {
                Reject::Persistence("missing location masks checkpoint field".into())
            })?;
            writer.retained_locations = serde_json::from_value(retained.clone())
                .map_err(|error| Reject::Persistence(error.to_string()))?;
            for id in writer.retained_locations.keys() {
                let configured = writer
                    .config
                    .as_ref()
                    .is_some_and(|config| config.data.services.contains_key(id));
                let omitted = writer
                    .health
                    .as_ref()
                    .is_some_and(|health| !health.data.services.contains_key(id));
                if !configured || !omitted {
                    return Err(Reject::Persistence(format!(
                        "invalid retained location mask for {id}"
                    )));
                }
            }
            writer.publish(None);
        }
        Ok(writer)
    }

    pub fn reader(&self) -> SnapshotReader {
        self.view.clone()
    }

    pub fn max_feed_bytes(&self) -> usize {
        self.max_feed_bytes
    }

    pub fn begin(
        &mut self,
        kind: FeedKind,
        source: String,
        checked_ms: u64,
    ) -> Result<Ticket, Reject> {
        if self.stopped {
            return Err(Reject::Stopped);
        }
        let slot = kind.slot();
        self.request_ids[slot] = self.request_ids[slot]
            .checked_add(1)
            .ok_or_else(|| Reject::Invalid("feed request counter exhausted".into()))?;
        self.completed[slot] = false;
        self.attempts[slot] = Some(Attempt {
            source,
            checked_ms,
            failure: None,
        });
        self.view
            .0
            .write()
            .expect("snapshot lock poisoned")
            .checked_ms[slot] = Some(checked_ms);
        Ok(Ticket {
            publisher: self.id,
            kind,
            id: self.request_ids[slot],
            base_config: self.config.as_ref().map(|config| config.stamp.generation),
        })
    }

    pub fn attempt(&self, kind: FeedKind) -> Option<&Attempt> {
        self.attempts[kind.slot()].as_ref()
    }

    pub fn accepted(&self, kind: FeedKind) -> Option<&Stamp> {
        match kind {
            FeedKind::Config => self.config.as_ref().map(|config| &config.stamp),
            FeedKind::Health => self.health.as_ref().map(|health| &health.stamp),
        }
    }

    pub fn monitors(&self) -> &[String] {
        &self.monitors
    }

    pub fn unchanged(&mut self, ticket: &Ticket) -> Result<(), Reject> {
        self.check_ticket(ticket, ticket.kind)?;
        self.completed[ticket.kind.slot()] = true;
        Ok(())
    }

    pub fn stop(&mut self) {
        self.stopped = true;
    }

    pub fn reject(&mut self, ticket: &Ticket, reason: Reject) -> Reject {
        let slot = ticket.kind.slot();
        if ticket.publisher == self.id
            && self.request_ids[slot] == ticket.id
            && !self.completed[slot]
        {
            self.completed[slot] = true;
            if let Some(attempt) = self.attempts[slot].as_mut() {
                attempt.failure = Some(reason.clone());
            }
        }
        reason
    }

    pub fn commit_config(
        &mut self,
        prepared: PreparedConfig,
        accepted_ms: u64,
    ) -> Result<Published, Reject> {
        let PreparedConfig {
            ticket,
            body,
            config,
            monitors,
        } = prepared;
        self.check_ticket(&ticket, FeedKind::Config)?;
        let current = self.config.as_ref().map(|config| config.stamp.generation);
        if config.generation <= current.unwrap_or(0) {
            return Err(self.reject(&ticket, Reject::StaleConfig));
        }
        if ticket.base_config != current {
            return Err(self.reject(&ticket, Reject::Superseded));
        }
        if body.len() > self.max_feed_bytes {
            return Err(self.reject(&ticket, Reject::TooLarge));
        }
        let new = Accepted {
            body,
            stamp: self.stamp(&ticket, config.generation, accepted_ms),
            data: config,
        };
        let persisted = self.persist(Some(&new), self.health.as_ref(), &BTreeMap::new());
        let durability = persisted.map_err(|error| self.reject(&ticket, error))?;
        self.config = Some(new);
        self.retained_locations.clear();
        self.monitors = monitors;
        self.completed[FeedKind::Config.slot()] = true;
        Ok(self.publish(durability))
    }

    pub fn commit_health(
        &mut self,
        ticket: Ticket,
        body: Vec<u8>,
        accepted_ms: u64,
    ) -> Result<Published, Reject> {
        self.check_ticket(&ticket, FeedKind::Health)?;
        let body =
            feed_text(body, self.max_feed_bytes).map_err(|error| self.reject(&ticket, error))?;
        let data = HealthSnapshot::parse(body.as_bytes())
            .map_err(|error| self.reject(&ticket, Reject::Invalid(error)))?;
        let new = Accepted {
            body,
            stamp: self.stamp(&ticket, ticket.id, accepted_ms),
            data,
        };
        // Java preserves a service's disabled locations when the current snapshot
        // omits its entry, while resetting its availability to the default true.
        let retained = self
            .view
            .load()
            .map(|view| {
                view.services
                    .iter()
                    .filter(|(id, health)| {
                        !new.data.services.contains_key(*id)
                            && !health.disabled_locations.is_empty()
                    })
                    .map(|(id, health)| (id.clone(), health.disabled_locations.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let persisted = self.persist(self.config.as_ref(), Some(&new), &retained);
        let durability = persisted.map_err(|error| self.reject(&ticket, error))?;
        self.health = Some(new);
        self.retained_locations = retained;
        self.completed[FeedKind::Health.slot()] = true;
        Ok(self.publish(durability))
    }

    fn check_ticket(&self, ticket: &Ticket, kind: FeedKind) -> Result<(), Reject> {
        if self.stopped {
            return Err(Reject::Stopped);
        }
        if ticket.publisher != self.id
            || ticket.kind != kind
            || ticket.id != self.request_ids[kind.slot()]
            || self.completed[kind.slot()]
        {
            return Err(Reject::Superseded);
        }
        Ok(())
    }

    fn stamp(&self, ticket: &Ticket, generation: u64, accepted_ms: u64) -> Stamp {
        let attempt = self
            .attempt(ticket.kind)
            .expect("current ticket records an attempt");
        Stamp {
            generation,
            accepted_ms,
            source: attempt.source.clone(),
        }
    }

    fn persist(
        &self,
        config: Option<&Accepted<Arc<CompiledConfig>>>,
        health: Option<&Accepted<HealthSnapshot>>,
        retained: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<Option<std::io::Error>, Reject> {
        let Some(store) = &self.store else {
            return Ok(None);
        };
        let bytes = serde_json::to_vec(&json!({
            "version": 1,
            "config": config.map(persist_entry),
            "health": health.map(persist_entry),
            "retained_locations": retained,
        }))
        .map_err(|error| Reject::Persistence(error.to_string()))?;
        store
            .stage(&bytes)
            .and_then(StagedSnapshot::commit)
            .map(|sync| sync.err())
            .map_err(|error| Reject::Persistence(error.to_string()))
    }

    fn publish(&self, durability_warning: Option<std::io::Error>) -> Published {
        let ready = if let (Some(config), Some(health)) = (&self.config, &self.health) {
            let caches = config
                .data
                .caches
                .keys()
                .filter_map(|id| {
                    let monitor_id = id.split_once('@').map_or(id.as_str(), |(name, _)| name);
                    health
                        .data
                        .caches
                        .get(monitor_id)
                        .map(|state| (id.clone(), *state))
                })
                .collect();
            let services = config
                .data
                .services
                .keys()
                .filter_map(|id| {
                    let state = health.data.services.get(id).cloned().or_else(|| {
                        self.retained_locations
                            .get(id)
                            .map(|disabled_locations| ServiceHealth {
                                available: true,
                                disabled_locations: disabled_locations.clone(),
                            })
                    });
                    state.map(|state| (id.clone(), state))
                })
                .collect();
            let next = ServingView {
                config: Arc::clone(&config.data),
                config_stamp: config.stamp.clone(),
                health_stamp: health.stamp.clone(),
                caches,
                services,
            };
            self.view.0.write().expect("snapshot lock poisoned").view = Some(Arc::new(next));
            true
        } else {
            false
        };
        Published {
            ready,
            durability_warning,
        }
    }
}

fn online_monitors(config: &CompiledConfig) -> Result<Vec<String>, Reject> {
    let source = config
        .wire
        .get("monitors")
        .and_then(Value::as_object)
        .ok_or_else(|| Reject::Invalid("/monitors: missing monitor definitions".into()))?;
    let mut hosts = Vec::new();
    for (id, value) in source {
        if value.get("status").and_then(Value::as_str) != Some("ONLINE") {
            continue;
        }
        let host = value
            .get("fqdn")
            .and_then(Value::as_str)
            .ok_or_else(|| Reject::Invalid(format!("/monitors/{id}/fqdn: expected a hostname")))?;
        if !valid_authority(host) || host.contains(':') {
            return Err(Reject::Invalid(format!(
                "/monitors/{id}/fqdn: invalid hostname"
            )));
        }
        let port = value
            .get("port")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port > 0)
                    .ok_or_else(|| Reject::Invalid(format!("/monitors/{id}/port: invalid port")))
            })
            .transpose()?
            .unwrap_or(80);
        let authority = format!("{host}:{port}");
        if !hosts.contains(&authority) {
            hosts.push(authority);
        }
    }
    if hosts.is_empty() {
        return Err(Reject::Invalid("/monitors: no ONLINE monitors".into()));
    }
    Ok(hosts)
}

fn feed_text(body: Vec<u8>, limit: usize) -> Result<String, Reject> {
    if body.len() > limit {
        return Err(Reject::TooLarge);
    }
    String::from_utf8(body).map_err(|error| Reject::Invalid(error.to_string()))
}

fn persist_entry<T>(entry: &Accepted<T>) -> Value {
    json!({
        "generation": entry.stamp.generation,
        "accepted_ms": entry.stamp.accepted_ms,
        "source": entry.stamp.source,
        "body": entry.body,
    })
}

fn restore_entry(entry: &Value, limit: usize) -> Result<Option<(Stamp, String)>, Reject> {
    if entry.is_null() {
        return Ok(None);
    }
    let invalid = |field| Reject::Persistence(format!("invalid checkpoint field {field}"));
    let generation = entry
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("generation"))?;
    let accepted_ms = entry
        .get("accepted_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("accepted_ms"))?;
    let source = entry
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("source"))?;
    let body = entry
        .get("body")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("body"))?;
    if body.len() > limit {
        return Err(Reject::TooLarge);
    }
    Ok(Some((
        Stamp {
            generation,
            accepted_ms,
            source: source.to_owned(),
        },
        body.to_owned(),
    )))
}
