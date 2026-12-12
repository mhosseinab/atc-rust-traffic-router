use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use traffic_router::feeds::{
    Cancellation, FeedKind, FetchError, FetchRequest, FetchResponse, Intervals, Method,
    MonitorClient, OpsClient, Poll, Publisher, Reject, SnapshotStore, Transport,
};

const FEED_LIMIT: usize = 2 * 1024 * 1024;
const CACHE: &str = "edge-cache-001";
const DS: &str = "http-only-test";
const ACCEPTED: u64 = 1465084800;
const TIMEOUT: Duration = Duration::from_secs(2);

fn java_feed() -> Value {
    serde_json::from_str(include_str!("../../oracle/cases/03/java-feed.json")).unwrap()
}

fn fixture(name: &str) -> Vec<u8> {
    let root = std::env::var_os("TR_REFERENCE_ROOT").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("reference")
        },
        PathBuf::from,
    );
    let path = root
        .join("traffic_router/core/src/test/resources/publish")
        .join(name);
    fs::read(&path)
        .unwrap_or_else(|error| panic!("set TR_REFERENCE_ROOT; {}: {error}", path.display()))
}

fn config() -> Value {
    serde_json::from_slice(&fixture("CrConfig.json")).unwrap()
}

fn state() -> Value {
    serde_json::from_slice(&fixture("CrStates")).unwrap()
}

fn encode(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn set_config(publisher: &mut Publisher, value: &Value, time: u64) -> Result<bool, Reject> {
    let ticket = publisher.begin(FeedKind::Config, "lab-tm".into(), time)?;
    let candidate = ticket
        .prepare_config(encode(value), publisher.max_feed_bytes())
        .map_err(|error| publisher.reject(&ticket, error))?;
    publisher
        .commit_config(candidate, time)
        .map(|result| result.ready)
}

fn set_health(publisher: &mut Publisher, value: &Value, time: u64) -> bool {
    let ticket = publisher
        .begin(FeedKind::Health, "lab-tm".into(), time)
        .unwrap();
    publisher
        .commit_health(ticket, encode(value), time)
        .unwrap()
        .ready
}

#[test]
fn case_03_1_early_state_and_mid_build_update_use_one_view() {
    let mut publisher = Publisher::new(FEED_LIMIT, None);
    let read = publisher.reader();
    let mut health = state();
    let mut config = config();
    let java = java_feed();
    assert_eq!(java["acceptedStateBeforeConfig"], true);
    assert!(!set_health(&mut publisher, &health, 100));
    assert!(read.load().is_none());
    assert!(set_config(&mut publisher, &config, 110).unwrap());
    let pinned = read.load().unwrap();
    assert_eq!(
        pinned.config_stamp().generation,
        java["timestampSeconds"].as_u64().unwrap()
    );
    assert_eq!(pinned.health_stamp().generation, 1);
    assert_eq!(
        pinned.cache_health(CACHE).unwrap().available,
        java["cache"]["healthy"].as_bool().unwrap()
    );

    let barrier = Arc::new(Barrier::new(2));
    let release = Arc::clone(&barrier);
    let check = Arc::clone(&barrier);
    let reader = read.clone();
    let readers = thread::spawn(move || {
        let old = reader.load().unwrap();
        release.wait();
        check.wait();
        assert_eq!(old.config().generation, ACCEPTED);
        assert!(old.cache_health(CACHE).unwrap().available);
        let fresh = reader.load().unwrap();
        assert_eq!(
            (
                fresh.config_stamp().generation,
                fresh.health_stamp().generation
            ),
            (ACCEPTED + 1, 2)
        );
        assert_eq!(fresh.config().generation, ACCEPTED + 1);
        assert!(!fresh.cache_health("edge-cache-001@blue").unwrap().available);
        assert!(fresh.cache_health(CACHE).is_none());
        println!(
            "03-1 pinned config={} health={}; concurrent config={} health={}",
            old.config_stamp().generation,
            old.health_stamp().generation,
            fresh.config_stamp().generation,
            fresh.health_stamp().generation
        );
    });

    barrier.wait();
    let config_ticket = publisher
        .begin(FeedKind::Config, "lab-tm".into(), 120)
        .unwrap();
    config["stats"]["date"] = json!(ACCEPTED + 1);
    let caches = config["contentServers"].as_object_mut().unwrap();
    let readded = caches.shift_remove(CACHE).unwrap();
    caches.insert("edge-cache-001@blue".into(), readded);
    let candidate = config_ticket
        .prepare_config(encode(&config), FEED_LIMIT)
        .unwrap();
    health["caches"][CACHE]["isAvailable"] = json!(false);
    health["caches"]
        .as_object_mut()
        .unwrap()
        .shift_remove("edge-cache-000");
    health["deliveryServices"][DS]["isAvailable"] = json!(false);
    health["deliveryServices"]
        .as_object_mut()
        .unwrap()
        .shift_remove("https-only-test");
    assert!(set_health(&mut publisher, &health, 124));
    let interim = read.load().unwrap();
    assert!(interim.cache_health("edge-cache-001@blue").is_none());
    assert!(!interim.cache_health(CACHE).unwrap().available);
    assert!(publisher.commit_config(candidate, 125).unwrap().ready);
    barrier.wait();
    readers.join().unwrap();

    let fresh = read.load().unwrap();
    assert_eq!(
        fresh.service_available(DS),
        java["service"]["explicitDown"].as_bool()
    );
    assert_eq!(
        fresh.service_available("https-only-test"),
        java["service"]["missing"].as_bool()
    );

    assert!(fresh.cache_health("edge-cache-000").is_none());
    assert!(read.load_fresh(130, 5, 6).is_some());
    assert!(read.load_fresh(131, 50, 6).is_none());
}

#[test]
fn case_03_2_equal_stale_invalid_and_late_completions_are_rejected() {
    let mut publisher = Publisher::new(FEED_LIMIT, None);
    let read = publisher.reader();
    let mut config = config();
    let health = state();
    set_health(&mut publisher, &health, 10);
    set_config(&mut publisher, &config, 20).unwrap();
    let old = read.load().unwrap();
    assert_eq!(java_feed()["equalAccepted"], false);
    assert_eq!(java_feed()["olderAccepted"], false);
    assert_eq!(
        set_config(&mut publisher, &config, 30),
        Err(Reject::StaleConfig)
    );
    config["stats"]["date"] = json!(ACCEPTED - 1);
    assert_eq!(
        set_config(&mut publisher, &config, 40),
        Err(Reject::StaleConfig)
    );
    let mut broken = config.clone();
    broken["contentServers"][CACHE]["locationId"] = json!("absent");
    assert!(matches!(
        set_config(&mut publisher, &broken, 50),
        Err(Reject::Invalid(_))
    ));
    assert!(Arc::ptr_eq(&old, &read.load().unwrap()));
    assert_eq!(publisher.attempt(FeedKind::Config).unwrap().checked_ms, 50);
    assert_eq!(
        publisher.accepted(FeedKind::Config).unwrap().accepted_ms,
        20
    );

    config["stats"]["date"] = json!(ACCEPTED + 2);
    let slow = publisher
        .begin(FeedKind::Config, "lab-tm".into(), 60)
        .unwrap()
        .prepare_config(encode(&config), FEED_LIMIT)
        .unwrap();
    config["stats"]["date"] = json!(ACCEPTED + 1);
    set_config(&mut publisher, &config, 70).unwrap();
    assert!(matches!(
        publisher.commit_config(slow, 75),
        Err(Reject::Superseded)
    ));
    let late = publisher
        .begin(FeedKind::Health, "lab-tm".into(), 80)
        .unwrap();
    set_health(&mut publisher, &health, 90);
    assert!(matches!(
        publisher.commit_health(late, encode(&health), 91),
        Err(Reject::Superseded)
    ));
    let current = read.load().unwrap();
    let invalid = publisher
        .begin(FeedKind::Health, "lab-tm".into(), 95)
        .unwrap();
    assert!(matches!(
        publisher.commit_health(invalid, b"{}".to_vec(), 95),
        Err(Reject::Invalid(_))
    ));
    assert!(Arc::ptr_eq(&current, &read.load().unwrap()));
    let final_ticket = publisher
        .begin(FeedKind::Health, "lab-tm".into(), 96)
        .unwrap();
    publisher.stop();
    assert!(matches!(
        publisher.commit_health(final_ticket, encode(&health), 97),
        Err(Reject::Stopped)
    ));
    assert_eq!(
        (
            current.config_stamp().generation,
            current.health_stamp().generation
        ),
        (ACCEPTED + 1, 3)
    );
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
}

impl Reply {
    fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![],
            body,
        }
    }

    fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }
}

struct Expect {
    start: &'static str,
    header: Option<&'static str>,
    reply: Reply,
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn serve(listener: TcpListener, script: Vec<Expect>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        for expectation in script {
            let deadline = std::time::Instant::now() + TIMEOUT;
            let (mut socket, _) = loop {
                match listener.accept() {
                    Ok(pair) => break pair,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("missing {}: {error}", expectation.start),
                }
            };
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut recorded = String::new();
            while !recorded.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut recorded).unwrap() > 0);
            }
            assert!(recorded.starts_with(expectation.start), "{recorded}");
            if let Some(header) = expectation.header {
                assert!(recorded.lines().any(|line| line == header), "{recorded}");
            }
            let length = recorded
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .map_or(0, |length| length.parse::<usize>().unwrap());
            let mut data = vec![0_u8; length];
            reader.read_exact(&mut data).unwrap();
            if expectation.start.starts_with("POST") {
                assert_eq!(data, br#"{"u":"fixture","p":"fixture"}"#);
            }

            let reply = expectation.reply;
            write!(
                socket,
                "HTTP/1.1 {} test\r\nConnection: close\r\nContent-Length: {}\r\n",
                reply.status,
                reply.body.len()
            )
            .unwrap();
            for (name, value) in reply.headers {
                write!(socket, "{name}: {value}\r\n").unwrap();
            }
            socket.write_all(b"\r\n").unwrap();
            socket.write_all(&reply.body).unwrap();
        }
    })
}

struct LoopbackTransport;

impl Transport for LoopbackTransport {
    fn send(&mut self, request: &FetchRequest<'_>, _: &Cancellation) -> io::Result<FetchResponse> {
        let (host, path) = request
            .url
            .strip_prefix("http://")
            .unwrap()
            .split_once('/')
            .unwrap();
        let address: SocketAddr = host.parse().unwrap();
        assert!(address.ip().is_loopback());
        let mut socket = TcpStream::connect_timeout(&address, request.timeout)?;
        socket.set_read_timeout(Some(request.timeout))?;
        socket.set_write_timeout(Some(request.timeout))?;
        let method = match request.method {
            Method::Get => "GET",
            Method::Post => "POST",
        };
        write!(
            socket,
            "{method} /{path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n",
            request.body.len()
        )?;
        for (name, value) in &request.headers {
            write!(socket, "{name}: {value}\r\n")?;
        }
        socket.write_all(b"\r\n")?;
        socket.write_all(request.body)?;
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let status = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            reader.read_line(&mut line)?;
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        let length: usize = headers["content-length"].parse().unwrap();
        if length > request.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture response exceeds limit",
            ));
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        Ok(FetchResponse {
            status,
            headers,
            body,
        })
    }
}

#[test]
fn case_03_3_loopback_failover_pinning_discovery_and_conditional_check() {
    let failing = listener();
    let primary = listener();
    let discovered = listener();
    let first = failing.local_addr().unwrap();
    let local = primary.local_addr().unwrap();
    let online = discovered.local_addr().unwrap();
    let mut config = config();
    config["monitors"] = json!({
        "online": {"fqdn": online.ip().to_string(), "port": online.port(), "status": "ONLINE"},
        "offline": {"fqdn": "offline.invalid", "status": "OFFLINE"}
    });
    let config = encode(&config);
    let health = fixture("CrStates");
    let last = "Mon, 07 Jun 2021 12:00:00 GMT";
    let failed = serve(
        failing,
        vec![
            Expect {
                start: "GET /publish/CrConfig?json ",
                header: None,
                reply: Reply::new(503, vec![]),
            },
            Expect {
                start: "GET /publish/CrStates ",
                header: None,
                reply: Reply::new(503, vec![]),
            },
        ],
    );
    let bootstrap = serve(
        primary,
        vec![
            Expect {
                start: "GET /publish/CrConfig?json ",
                header: None,
                reply: Reply::new(200, config),
            },
            Expect {
                start: "GET /publish/CrStates ",
                header: None,
                reply: Reply::new(200, health.clone()),
            },
        ],
    );
    let dynamic = serve(
        discovered,
        vec![
            Expect {
                start: "GET /publish/CrStates ",
                header: None,
                reply: Reply::new(200, health).header("Last-Modified", last),
            },
            Expect {
                start: "GET /publish/CrStates ",
                header: Some("If-Modified-Since: Mon, 07 Jun 2021 12:00:00 GMT"),
                reply: Reply::new(304, vec![]),
            },
        ],
    );
    let mut client = MonitorClient::new(
        &format!("{first};{local};"),
        true,
        Intervals {
            config_ms: 60,
            health_ms: 1,
        },
        TIMEOUT,
    )
    .unwrap();
    let mut publisher = Publisher::new(FEED_LIMIT, None);
    let mut transport = LoopbackTransport;
    let cancel = Cancellation::default();
    let first = client
        .poll(FeedKind::Config, 1, &mut transport, &mut publisher, &cancel)
        .unwrap();
    assert!(matches!(first, Poll::Published(result) if !result.ready));
    assert_eq!(
        publisher.accepted(FeedKind::Config).unwrap().source,
        local.to_string()
    );
    assert_eq!(publisher.monitors(), &[online.to_string()]);
    assert!(matches!(
        client
            .poll(FeedKind::Config, 2, &mut transport, &mut publisher, &cancel)
            .unwrap(),
        Poll::NotDue
    ));
    client
        .poll(FeedKind::Health, 2, &mut transport, &mut publisher, &cancel)
        .unwrap();
    assert_eq!(
        publisher.accepted(FeedKind::Health).unwrap().source,
        local.to_string()
    );
    client.set_pinned(false);
    client
        .poll(FeedKind::Health, 3, &mut transport, &mut publisher, &cancel)
        .unwrap();
    assert_eq!(
        publisher.accepted(FeedKind::Health).unwrap().source,
        online.to_string()
    );
    assert!(matches!(
        client
            .poll(FeedKind::Health, 4, &mut transport, &mut publisher, &cancel)
            .unwrap(),
        Poll::Unchanged
    ));
    assert_eq!(publisher.accepted(FeedKind::Health).unwrap().accepted_ms, 3);
    assert_eq!(publisher.attempt(FeedKind::Health).unwrap().checked_ms, 4);
    cancel.cancel();
    assert!(matches!(
        client.poll(FeedKind::Health, 5, &mut transport, &mut publisher, &cancel),
        Err(FetchError::Cancelled)
    ));
    failed.join().unwrap();
    bootstrap.join().unwrap();
    dynamic.join().unwrap();
}

#[test]
fn cancelled_response_cannot_publish() {
    struct StopAfterRead;

    impl Transport for StopAfterRead {
        fn send(
            &mut self,
            _: &FetchRequest<'_>,
            cancel: &Cancellation,
        ) -> io::Result<FetchResponse> {
            cancel.cancel();
            Ok(FetchResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: fixture("CrStates"),
            })
        }
    }

    let mut publisher = Publisher::new(FEED_LIMIT, None);
    let cancel = Cancellation::default();
    let mut client = MonitorClient::new(
        "127.0.0.1:8889",
        true,
        Intervals {
            config_ms: 60,
            health_ms: 1,
        },
        TIMEOUT,
    )
    .unwrap();
    assert!(matches!(
        client.poll(
            FeedKind::Health,
            1,
            &mut StopAfterRead,
            &mut publisher,
            &cancel
        ),
        Err(FetchError::Cancelled)
    ));
    assert!(publisher.accepted(FeedKind::Health).is_none());
    assert_eq!(
        publisher.attempt(FeedKind::Health).unwrap().failure,
        Some(Reject::Stopped)
    );
}

#[test]
fn fixture_traffic_ops_login_and_unauthorized_retry() {
    let listener = listener();
    let host = listener.local_addr().unwrap();
    let fake = serve(
        listener,
        vec![
            Expect {
                start: "POST /api/5.0/user/login ",
                header: Some("Content-Type: application/json"),
                reply: Reply::new(200, vec![]).header("Set-Cookie", "session=first; Path=/"),
            },
            Expect {
                start: "GET /api/5.0/steering ",
                header: Some("Cookie: session=first"),
                reply: Reply::new(200, b"first".to_vec()),
            },
            Expect {
                start: "GET /api/5.0/steering ",
                header: Some("Cookie: session=first"),
                reply: Reply::new(401, vec![]),
            },
            Expect {
                start: "POST /api/5.0/user/login ",
                header: Some("Content-Type: application/json"),
                reply: Reply::new(200, vec![]).header("Set-Cookie", "session=second; Path=/"),
            },
            Expect {
                start: "GET /api/5.0/steering ",
                header: Some("Cookie: session=second"),
                reply: Reply::new(200, b"renewed".to_vec()),
            },
        ],
    );
    let mut client = OpsClient::new(
        format!("http://{host}/api/5.0/user/login"),
        br#"{"u":"fixture","p":"fixture"}"#.to_vec(),
        TIMEOUT,
        1024,
    );
    let target = format!("http://{host}/api/5.0/steering");
    let cancel = Cancellation::default();
    let mut transport = LoopbackTransport;
    assert!(matches!(
        client.get(
            "http://127.0.0.1:1/api/5.0/steering",
            &mut transport,
            &cancel
        ),
        Err(FetchError::Authentication)
    ));
    assert_eq!(
        client.get(&target, &mut transport, &cancel).unwrap().body,
        b"first"
    );
    assert_eq!(
        client.get(&target, &mut transport, &cancel).unwrap().body,
        b"renewed"
    );
    fake.join().unwrap();
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "traffic-router-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn case_03_4_restart_ignores_staged_checkpoint_and_restores_last_complete() {
    let dir = Scratch::new();
    let store = SnapshotStore::new(&dir.0, FEED_LIMIT * 3);
    let mut publisher = Publisher::new(FEED_LIMIT, Some(store.clone()));
    let mut config = config();
    let health = state();
    set_health(&mut publisher, &health, 100);
    set_config(&mut publisher, &config, 110).unwrap();

    let mut written: Value =
        serde_json::from_slice(&fs::read(dir.0.join("snapshot.json")).unwrap()).unwrap();
    config["stats"]["date"] = json!(ACCEPTED + 99);
    written["config"]["generation"] = json!(ACCEPTED + 99);
    written["config"]["body"] = json!(String::from_utf8(encode(&config)).unwrap());
    let pending = store.stage(&encode(&written)).unwrap();
    let pending_path = pending.path().to_owned();
    drop(publisher);
    let mut restarted = Publisher::restore(FEED_LIMIT, store.clone()).unwrap();
    assert!(pending_path.exists());
    let reader = restarted.reader();
    assert_eq!(reader.load().unwrap().config_stamp().generation, ACCEPTED);
    assert_eq!(reader.load().unwrap().health_stamp().generation, 1);
    config["stats"]["date"] = json!(ACCEPTED + 1);
    set_config(&mut restarted, &config, 120).unwrap();
    set_health(&mut restarted, &health, 130);
    drop(restarted);
    let restored = Publisher::restore(FEED_LIMIT, store).unwrap();
    let restored = restored.reader().load().unwrap();
    assert_eq!(restored.config_stamp().generation, ACCEPTED + 1);
    assert_eq!(restored.health_stamp().generation, 2);
    assert_eq!(restored.health_stamp().accepted_ms, 130);
    drop(pending);
    assert!(!pending_path.exists());
}

#[test]
fn omitted_service_keeps_disabled_locations_until_replaced_or_recompiled() {
    let dir = Scratch::new();
    let store = SnapshotStore::new(&dir.0, FEED_LIMIT * 3);
    let mut publisher = Publisher::new(FEED_LIMIT, Some(store.clone()));
    let mut config = config();
    let mut health = state();
    let java = java_feed();
    set_config(&mut publisher, &config, 100).unwrap();
    health["deliveryServices"][DS] =
        json!({"isAvailable": false, "disabledLocations": ["location-0"]});
    set_health(&mut publisher, &health, 110);

    health["deliveryServices"]
        .as_object_mut()
        .unwrap()
        .shift_remove(DS);
    set_health(&mut publisher, &health, 120);
    drop(publisher);

    let mut publisher = Publisher::restore(FEED_LIMIT, store).unwrap();
    let reader = publisher.reader();
    let view = reader.load().unwrap();
    assert_eq!(
        view.service_available(DS),
        java["service"]["omittedAfterExplicit"].as_bool()
    );
    assert_eq!(
        !view
            .service_health(DS)
            .unwrap()
            .disabled_locations
            .contains("location-0"),
        java["service"]["locationAvailableAfterOmission"]
            .as_bool()
            .unwrap()
    );

    health["deliveryServices"][DS] = json!({"isAvailable": true});
    set_health(&mut publisher, &health, 130);
    assert!(
        reader
            .load()
            .unwrap()
            .service_health(DS)
            .unwrap()
            .disabled_locations
            .is_empty()
    );

    health["deliveryServices"][DS]["disabledLocations"] = json!(["location-0"]);
    set_health(&mut publisher, &health, 140);
    health["deliveryServices"]
        .as_object_mut()
        .unwrap()
        .shift_remove(DS);
    set_health(&mut publisher, &health, 150);
    config["stats"]["date"] = json!(ACCEPTED + 1);
    set_config(&mut publisher, &config, 160).unwrap();
    assert!(reader.load().unwrap().service_health(DS).is_none());
}
