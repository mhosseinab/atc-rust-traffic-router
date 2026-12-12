//! Disposable loopback process for paired Java and Rust capacity trials.

#[path = "lab/feed_http.rs"]
mod feed_http;

use std::error::Error;
use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::UnixTime;
use serde_json::{Value, json};
use traffic_router::dns::TrafficAuthority;
use traffic_router::dns::transport::DnsServer;
use traffic_router::federation::FederationStore;
use traffic_router::feeds::{
    Cancellation, FeedKind, FetchError, Intervals, MonitorClient, OpsClient, Poll, Publisher,
    SnapshotStore,
};
use traffic_router::http::wire::WireResponse;
use traffic_router::location::{CoverageKind, CoverageTable, GeoProvider, MaxMind, NoGeo};
use traffic_router::ops::Operations;
use traffic_router::ops::metrics::UpdateKind;
use traffic_router::policy::PolicyView;
use traffic_router::steering::SteeringStore;
use traffic_router::tls::{HttpsLoopback, HttpsPublisher};

use feed_http::LoopbackHttp;

const MAX_FEED: usize = 16 * 1024 * 1024;
const MAX_CHECKPOINT: usize = 4 * MAX_FEED;
const MAX_CONTROL: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(2);

type LabResult<T> = Result<T, Box<dyn Error>>;

fn main() -> LabResult<()> {
    let filename = std::env::args_os()
        .nth(1)
        .ok_or("usage: traffic-router-lab SETTINGS.json")?;
    let settings = PathBuf::from(filename);
    let workdir = settings.parent().ok_or("settings path has no parent")?;
    let config: Value = serde_json::from_slice(&read_bounded(&settings, MAX_CONTROL)?)?;
    let mut trial = Trial::open(workdir, &config)?;
    let mut stdout = io::stdout().lock();
    let mut stdin = io::stdin().lock();
    let started = clock_ms();
    let startup = if config["start_cold"].as_bool() == Some(true) {
        json!({})
    } else {
        let mut attempts = serde_json::Map::new();
        for feed in ["config", "health", "steering", "federation", "certificates"] {
            if trial.has_feed(feed) {
                attempts.insert(feed.into(), trial.poll(feed, started));
            }
        }
        Value::Object(attempts)
    };
    write_status(
        &mut stdout,
        trial.status(started, json!({"event": "started", "polls": startup})),
    )?;
    loop {
        let mut line = Vec::new();
        let size = (&mut stdin)
            .take((MAX_CONTROL + 1) as u64)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            break;
        }
        if size > MAX_CONTROL {
            return Err("trial control line exceeds limit".into());
        }
        let Ok(input) = serde_json::from_slice::<Value>(&line) else {
            write_status(
                &mut stdout,
                json!({"event":"control-error","result":"invalid-json"}),
            )?;
            continue;
        };
        let now = input["now_ms"].as_u64().unwrap_or_else(clock_ms);
        let action = match input["command"].as_str() {
            Some("stop") => break,
            Some("status") => json!({"event": "status"}),
            Some("poll") => {
                let feed = input["feed"].as_str().unwrap_or_default();
                if trial.has_feed(feed) {
                    json!({"event": "poll", "feed": feed, "result": trial.poll(feed, now)})
                } else {
                    json!({"event": "control-error", "result": "feed-unavailable"})
                }
            }
            _ => json!({"event": "control-error", "result": "unknown-command"}),
        };
        write_status(&mut stdout, trial.status(now, action))?;
    }
    trial.shutdown()?;
    write_status(&mut stdout, json!({"event":"stopped"}))
}

struct Trial {
    publisher: Publisher,
    monitor: Option<MonitorClient>,
    ops: Option<Ops>,
    http: traffic_router::http::wire::LoopbackServer,
    dns: DnsServer,
    tls: Option<Tls>,
    operations: Arc<Operations>,
    federation: Arc<FederationStore>,
    steering: Arc<SteeringStore>,
}

struct Ops {
    client: OpsClient,
    endpoints: [String; 3],
}

struct Tls {
    server: HttpsLoopback,
    publisher: HttpsPublisher,
}

#[derive(Default)]
struct ReusePorts {
    http: Option<NonZeroU16>,
    dns: Option<NonZeroU16>,
    https: Option<NonZeroU16>,
}

impl ReusePorts {
    fn parse(config: &Value) -> LabResult<Self> {
        let mut ports = Self::default();
        let Some(value) = config.get("reuse_port") else {
            return Ok(ports);
        };
        let entries = value.as_object().ok_or("reuse_port must be an object")?;
        for (protocol, value) in entries {
            let port = value
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .and_then(NonZeroU16::new)
                .ok_or_else(|| format!("reuse_port.{protocol} must be a port from 1 to 65535"))?;
            match protocol.as_str() {
                "http" => ports.http = Some(port),
                "dns" => ports.dns = Some(port),
                "https" => ports.https = Some(port),
                _ => return Err(format!("unknown reuse_port protocol: {protocol}").into()),
            }
        }
        if ports.https.is_some() && config["tls"].is_null() {
            return Err("reuse_port.https requires TLS settings".into());
        }
        let mut assigned = [ports.http, ports.dns, ports.https];
        assigned.sort_unstable();
        if assigned
            .windows(2)
            .any(|pair| pair[0].is_some() && pair[0] == pair[1])
        {
            return Err("HTTP, DNS and HTTPS require distinct shared ports".into());
        }
        Ok(ports)
    }
}

impl Trial {
    fn open(workdir: &Path, config: &Value) -> LabResult<Self> {
        let shared_ports = ReusePorts::parse(config)?;
        let publisher = match config["checkpoint"].as_str() {
            Some(dir) => {
                let dir = workdir.join(dir);
                if !dir.is_dir() {
                    return Err("trial checkpoint must be an existing private directory".into());
                }
                Publisher::restore(MAX_FEED, SnapshotStore::new(dir, MAX_CHECKPOINT))?
            }
            None => Publisher::new(MAX_FEED, None),
        };
        let monitor = config["monitor"]
            .as_str()
            .map(|value| {
                let authority = loopback_authority(value)?;
                Ok::<_, Box<dyn Error>>(MonitorClient::new(
                    &authority,
                    true,
                    Intervals {
                        config_ms: 0,
                        health_ms: 0,
                    },
                    TIMEOUT,
                )?)
            })
            .transpose()?;
        let ops = config["ops"].as_str().map(Ops::new).transpose()?;
        let regular = Arc::new(coverage(
            workdir,
            config,
            "coverage",
            CoverageKind::Regular,
        )?);
        let deep = Arc::new(coverage(
            workdir,
            config,
            "deep_coverage",
            CoverageKind::Deep,
        )?);
        let geo: Arc<dyn GeoProvider> = match config["geo"].as_str() {
            Some(path) => Arc::new(MaxMind::open(workdir.join(path))?),
            None => Arc::new(NoGeo),
        };
        let federation = Arc::new(FederationStore::default());
        let steering = Arc::new(SteeringStore::default());
        let operations = Arc::new(Operations::new(
            publisher.reader(),
            Arc::clone(&regular),
            deep,
            Arc::clone(&geo),
            Arc::clone(&steering),
            Arc::clone(&federation),
        ));
        let tls = if config["tls"].is_null() {
            None
        } else {
            Some(Tls::open(workdir, &config["tls"], shared_ports.https)?)
        };
        let crossdomain = config["crossdomain_hex"]
            .as_str()
            .map(|path| {
                let raw = read_bounded(&workdir.join(path), MAX_FEED)?;
                let raw = std::str::from_utf8(&raw)?.trim();
                if raw.len() % 2 != 0 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err("invalid static fixture hex".into());
                }
                (0..raw.len())
                    .step_by(2)
                    .map(|start| u8::from_str_radix(&raw[start..start + 2], 16).map_err(Into::into))
                    .collect::<LabResult<Vec<u8>>>()
            })
            .transpose()?;
        let authority = TrafficAuthority::new(
            publisher.reader(),
            regular,
            geo,
            Arc::clone(&federation),
            config["local_router"]
                .as_str()
                .unwrap_or("testing-tr-01")
                .to_owned(),
        )
        .with_observer(operations.clone());
        let authority = Arc::new(authority);
        let dns = match shared_ports.dns {
            Some(port) => {
                DnsServer::start_reusing_port((Ipv4Addr::LOCALHOST, port.get()).into(), authority)?
            }
            None => DnsServer::start((Ipv4Addr::LOCALHOST, 0).into(), authority)?,
        };
        let sequence = AtomicU64::new(0);
        let rng = RandomState::new();
        let http = operations.bind_http_with_reuse_port(
            shared_ports.http,
            PolicyView::default(),
            |_| false,
            move |limit| draw(&rng, &sequence, limit),
            move |request| match (request.path.as_str(), &crossdomain) {
                ("/crossdomain.xml", Some(body)) => WireResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/xml".into())],
                    body: body.clone(),
                },
                _ => WireResponse::empty(404),
            },
        )?;
        operations.set_listener_ready(true);
        Ok(Self {
            publisher,
            monitor,
            ops,
            http,
            dns,
            tls,
            operations,
            federation,
            steering,
        })
    }

    fn has_feed(&self, feed: &str) -> bool {
        match feed {
            "config" | "health" => self.monitor.is_some(),
            "steering" | "federation" => self.ops.is_some(),
            "certificates" => self.ops.is_some() && self.tls.is_some(),
            _ => false,
        }
    }

    fn poll(&mut self, feed: &str, now: u64) -> Value {
        let cancel = Cancellation::default();
        let mut transport = LoopbackHttp;
        match feed {
            "config" | "health" => {
                let kind = if feed == "config" {
                    FeedKind::Config
                } else {
                    FeedKind::Health
                };
                let result = self.monitor.as_mut().expect("checked feed").poll(
                    kind,
                    now,
                    &mut transport,
                    &mut self.publisher,
                    &cancel,
                );
                match result {
                    Ok(Poll::NotDue) => json!({"status":"not-due"}),
                    Ok(Poll::Unchanged) => json!({"status":"unchanged"}),
                    Ok(Poll::Published(publication)) => json!({
                        "status":"accepted",
                        "durability_warning": publication.durability_warning.is_some(),
                    }),
                    Err(error) => fetch_failure(error),
                }
            }
            _ => self.poll_aux(feed, now, &mut transport, &cancel),
        }
    }

    fn poll_aux(
        &mut self,
        feed: &str,
        now: u64,
        transport: &mut LoopbackHttp,
        cancel: &Cancellation,
    ) -> Value {
        let ops = self.ops.as_mut().expect("checked feed");
        let (slot, kind) = match feed {
            "steering" => (0, UpdateKind::Steering),
            "federation" => (1, UpdateKind::Federation),
            _ => (2, UpdateKind::Certificates),
        };
        self.operations.metrics().checked(kind, now);
        let endpoint = &ops.endpoints[slot];
        let result = if slot == 2 {
            let tls = self.tls.as_mut().expect("checked TLS");
            let generation = tls.publisher.reader().load().identities.generation() + 1;
            tls.publisher
                .poll_identities(
                    generation,
                    UnixTime::now(),
                    &mut ops.client,
                    endpoint,
                    transport,
                    cancel,
                )
                .map_err(|_| "identity-poll")
        } else {
            let response = match ops.client.get(endpoint, transport, cancel) {
                Ok(response) => response,
                Err(error) => return fetch_failure(error),
            };
            if response.status == 304 {
                return json!({"status":"unchanged"});
            }
            if slot == 0 {
                let generation = self.steering.snapshot().generation() + 1;
                self.steering
                    .refresh(generation, &response.body)
                    .map(|()| true)
                    .map_err(|_| "invalid-feed")
            } else {
                let generation = self.federation.snapshot().generation() + 1;
                self.federation
                    .refresh(generation, &response.body)
                    .map_err(|_| "invalid-feed")
            }
        };
        match result {
            Ok(true) => {
                self.operations.metrics().changed(kind, now);
                json!({"status":"accepted"})
            }
            Ok(false) => json!({"status":"unchanged"}),
            Err(reason) => json!({"status":"rejected","reason":reason}),
        }
    }

    fn status(&self, now: u64, mut report: Value) -> Value {
        let view = self.publisher.reader().load();
        let port = self.dns.local_addr().port();
        report["pid"] = json!(std::process::id());
        report["ports"] = json!({
            "http": self.http.routing.port(), "management": self.http.management.port(),
            "dns_tcp": port, "dns_udp": port,
        });
        if let Some(tls) = &self.tls {
            report["ports"]["https"] = json!(tls.server.address.port());
        }
        report["ready"] = json!(view.is_some() || (self.monitor.is_none() && self.tls.is_some()));
        let config = view.as_ref().map(|view| view.config_stamp());
        let health = view.as_ref().map(|view| view.health_stamp());
        report["generations"] = json!({
            "config": config.map(|stamp| stamp.generation),
            "health": health.map(|stamp| stamp.generation),
            "federation": self.federation.snapshot().generation(),
            "steering": self.steering.snapshot().generation(),
            "identities": self.tls.as_ref().map(|tls| tls.publisher.reader().load().identities.generation()),
        });
        report["accepted_ms"] = json!({
            "config": config.map(|stamp| stamp.accepted_ms), "health": health.map(|stamp| stamp.accepted_ms),
        });
        report["age_ms"] = json!({
            "config": config.and_then(|stamp| now.checked_sub(stamp.accepted_ms)),
            "health": health.and_then(|stamp| now.checked_sub(stamp.accepted_ms)),
        });
        report
    }

    fn shutdown(mut self) -> LabResult<()> {
        self.publisher.stop();
        self.operations.set_listener_ready(false);
        self.http.begin_stop();
        self.dns.begin_stop();
        if let Some(tls) = self.tls.as_mut() {
            tls.server.begin_stop();
        }
        self.http.stop_accepting();
        self.dns.stop_accepting();
        if let Some(tls) = self.tls.as_mut() {
            tls.server.stop_accepting();
        }
        let dns = self.dns.shutdown();
        let tls = match self.tls {
            Some(tls) => tls.server.shutdown().map_err(|_| "TLS listener failed"),
            None => Ok(()),
        };
        let http = self.http.shutdown().map_err(|_| "HTTP listener failed");
        // Finish all accepted connections before returning the first error.
        dns?;
        tls?;
        http?;
        Ok(())
    }
}

impl Ops {
    fn new(address: &str) -> LabResult<Self> {
        let authority = loopback_authority(address)?;
        let url = |path| format!("http://{authority}{path}");
        let client = OpsClient::new(
            url("/api/5.0/user/login"),
            br#"{"u":"fixture","p":"fixture"}"#.to_vec(),
            TIMEOUT,
            MAX_FEED,
        );
        let endpoints = [
            url("/api/5.0/steering"),
            url("/api/5.0/federations/all"),
            url("/api/5.0/cdns/name/thecdn/sslkeys"),
        ];
        Ok(Self { client, endpoints })
    }
}

impl Tls {
    fn open(workdir: &Path, config: &Value, shared_port: Option<NonZeroU16>) -> LabResult<Self> {
        let name = config["name"].as_str().ok_or("TLS name required")?;
        let material = |key| -> LabResult<Vec<u8>> {
            let path = config[key].as_str().ok_or("TLS fixture path required")?;
            Ok(read_bounded(&workdir.join(path), MAX_FEED)?)
        };
        let mut publisher = HttpsPublisher::new(
            MAX_FEED,
            name,
            &material("chain")?,
            &material("key")?,
            UnixTime::now(),
        )?;
        if config["identities"].is_string() {
            publisher.refresh_identities(1, &material("identities")?, UnixTime::now())?;
        }
        let server = HttpsLoopback::bind_with_reuse_port(
            shared_port,
            publisher.reader(),
            |request, _, _| match request.path.as_str() {
                "/tls-probe" => WireResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "text/plain".into())],
                    body: b"probe\n".to_vec(),
                },
                _ => WireResponse::empty(404),
            },
        )?;
        Ok(Self { server, publisher })
    }
}

fn coverage(
    workdir: &Path,
    config: &Value,
    key: &str,
    kind: CoverageKind,
) -> LabResult<CoverageTable> {
    config[key].as_str().map_or_else(
        || Ok(CoverageTable::default()),
        |path| {
            Ok(CoverageTable::from_slice(
                &read_bounded(&workdir.join(path), MAX_FEED)?,
                kind,
            )?)
        },
    )
}

fn loopback_authority(input: &str) -> LabResult<String> {
    let address: SocketAddr = input.parse()?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("trial feed must point to a numeric loopback address and nonzero port".into());
    }
    Ok(address.to_string())
}

fn fetch_failure(error: FetchError) -> Value {
    let reason = match error {
        FetchError::Cancelled => "cancelled",
        FetchError::Io(_) => "transport",
        FetchError::Status(code) => {
            return json!({"status":"rejected","reason":"http-status","code":code});
        }
        FetchError::TooLarge => "too-large",
        FetchError::Authentication => "authentication",
        FetchError::State(_) => "invalid-state",
    };
    json!({"status":"rejected","reason":reason})
}

fn draw(rng: &RandomState, sequence: &AtomicU64, limit: usize) -> usize {
    let bound = limit as u64;
    let cutoff = u64::MAX - u64::MAX % bound;
    loop {
        let sample = rng.hash_one(sequence.fetch_add(1, Ordering::Relaxed));
        if sample < cutoff {
            return (sample % bound) as usize;
        }
    }
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut result)?;
    if result.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trial input exceeds limit",
        ));
    }
    Ok(result)
}

fn clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn write_status(output: &mut impl Write, value: Value) -> LabResult<()> {
    serde_json::to_writer(&mut *output, &value)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}
