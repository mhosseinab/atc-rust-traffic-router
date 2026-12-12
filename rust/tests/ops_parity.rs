use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, create_dir, read, remove_dir_all};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use serde_json::{Value, json};
use traffic_router::federation::FederationStore;
use traffic_router::feeds::{FeedKind, Publisher};
use traffic_router::http::wire::{LoopbackServer, WireResponse};
use traffic_router::location::{CoverageKind, CoverageTable, MaxMind, NoGeo};
use traffic_router::ops::Operations;
use traffic_router::ops::metrics::{Detail, Outcome, Protocol, ZoneKind};
use traffic_router::policy::{AnonymousKinds, AnonymousProvider, PolicyView};
use traffic_router::steering::SteeringStore;

const EXPECTED: &str = include_str!("../../oracle/cases/12/java-expected.json");
const CONFIG: &[u8] = include_bytes!("../../oracle/cases/08/crconfig.json");
const HEALTH: &[u8] = include_bytes!("../../oracle/cases/08/crstates.json");
const REGULAR: &[u8] = include_bytes!("../../oracle/cases/08/czf.json");
const DEEP: &[u8] = include_bytes!("../../oracle/cases/08/dczmap.json");
const STEERING: &[u8] = include_bytes!("../../oracle/cases/12/steering.json");
const FEDERATION: &[u8] = include_bytes!("../../oracle/cases/07/federation.json");
const STATIC: &str = include_str!("../../oracle/cases/08/crossdomain.hex");
const HOST: &str = "tr.http-only-test.bar";
const LIMIT: usize = 16 * 1024 * 1024;

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("traffic-router-ops-{}-{name}", std::process::id()));
        create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        remove_dir_all(&self.0).unwrap();
    }
}

fn reference() -> PathBuf {
    std::env::var_os("TR_REFERENCE_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../reference"))
}

fn geo_provider(scratch: &Temp) -> MaxMind {
    let path = scratch.0.join("GeoLite2-City.mmdb");
    let source =
        reference().join("traffic_router/core/src/test/resources/geo/GeoLite2-City.mmdb.gz");
    assert!(
        Command::new("gzip")
            .args(["-dc"])
            .arg(source)
            .stdout(File::create(&path).unwrap())
            .status()
            .unwrap()
            .success(),
        "prepare pinned S12 MaxMind fixture using TR_REFERENCE_ROOT"
    );
    MaxMind::open(path).unwrap()
}

fn operations(publisher: &Publisher, scratch: &Temp, use_loopback_coverage: bool) -> Operations {
    let mut regular: Value = serde_json::from_slice(REGULAR).unwrap();
    if use_loopback_coverage {
        regular["coverageZones"]["location-0"]["network"]
            .as_array_mut()
            .unwrap()
            .push(json!("127.0.0.0/8"));
    }
    let steering = Arc::new(SteeringStore::default());
    steering.refresh(1, STEERING).unwrap();
    let federation = Arc::new(FederationStore::default());
    federation.refresh(1, FEDERATION).unwrap();
    Operations::new(
        publisher.reader(),
        Arc::new(CoverageTable::from_value(&regular, CoverageKind::Regular).unwrap()),
        Arc::new(CoverageTable::from_slice(DEEP, CoverageKind::Deep).unwrap()),
        Arc::new(geo_provider(scratch)),
        steering,
        federation,
    )
    .with_geolocation_provider("alternative".into(), Arc::new(NoGeo))
}

fn publish(publisher: &mut Publisher) {
    let config = publisher
        .begin(FeedKind::Config, "lab".into(), 100)
        .unwrap();
    publisher
        .commit_config(config.prepare_config(CONFIG.to_vec(), LIMIT).unwrap(), 101)
        .unwrap();
    let health = publisher
        .begin(FeedKind::Health, "lab".into(), 200)
        .unwrap();
    publisher
        .commit_health(health, HEALTH.to_vec(), 201)
        .unwrap();
}

fn unhex(data: &str) -> Vec<u8> {
    let (pairs, remainder) = data.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn bind(operations: &Arc<Operations>) -> LoopbackServer {
    let resources = reference().join("traffic_router/core/src/main/webapp");
    let crossdomain =
        read(resources.join("crossdomain.xml")).expect("read the pinned Java web app");
    let clientaccess =
        read(resources.join("clientaccesspolicy.xml")).expect("read the pinned Java web app");
    assert_eq!(crossdomain, unhex(STATIC.trim()));
    operations
        .bind_http(
            PolicyView::default(),
            |_| false,
            |_| 0,
            move |request| {
                let body = match request.path.as_str() {
                    "/crossdomain.xml" => &crossdomain,
                    "/clientaccesspolicy.xml" => &clientaccess,
                    _ => return WireResponse::empty(404),
                };
                WireResponse {
                    status: 200,
                    headers: vec![("Accept-Ranges".into(), "bytes".into())],
                    body: body.clone(),
                }
            },
        )
        .unwrap()
}

struct Response {
    status: u64,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Response {
    fn read(mut socket: TcpStream) -> Self {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).unwrap();
        let end = bytes
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let headers = lines
            .map(|line| {
                let (key, value) = line.split_once(':').unwrap();
                (key.to_ascii_lowercase(), value.trim().to_owned())
            })
            .collect();
        Self {
            status,
            headers,
            body: bytes[end + 4..].to_vec(),
        }
    }

    fn header(&self, key: &str) -> Option<&str> {
        self.headers.get(key).map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

fn request(addr: SocketAddr, method: &str, host: &str, path: &str) -> Response {
    let mut socket = TcpStream::connect(addr).unwrap();
    write!(
        socket,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    Response::read(socket)
}

fn fixture_values(input: &str) -> String {
    input
        .replace("{fixtureIpv4}", "12.34.56.78")
        .replace("{fixtureDeepIpv4}", "192.168.42.10")
        .replace("{fixtureFederationIpv4}", "12.34.10.1")
}

fn compare_json(actual: &Value, expected: &Value, path: &str) {
    if let Some(marker) = expected["volatile"].as_str() {
        let valid = match marker {
            "build-date-string" => actual.is_string(),
            "elapsed-nanoseconds-number" => actual.is_number(),
            _ => actual.is_u64(),
        };
        assert!(valid, "{path}: {marker} but observed {actual}");
    } else if let Some(fixture) = expected["fixture"].as_str() {
        assert_eq!(*actual, fixture_values(&format!("{{{fixture}}}")), "{path}");
    } else if let Some(expected_hash) = expected["sha256_be_f64"].as_str() {
        let values = actual
            .as_array()
            .unwrap_or_else(|| panic!("{path}: missing hash values"));
        assert_eq!(json!(values.len()), expected["count"], "{path}");
        let mut digest = Context::new(&SHA256);
        for value in values {
            digest.update(&value.as_f64().unwrap().to_be_bytes());
        }
        let hash: String = digest
            .finish()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hash, expected_hash, "{path}: ordered binary64 points");
    } else if let Some(expected) = expected.as_object() {
        let actual = actual
            .as_object()
            .unwrap_or_else(|| panic!("{path}: expected object, got {actual}"));
        let keys =
            |map: &serde_json::Map<String, Value>| map.keys().cloned().collect::<BTreeSet<_>>();
        assert_eq!(keys(actual), keys(expected), "{path}: field names");
        for (key, value) in expected {
            compare_json(&actual[key], value, &format!("{path}.{key}"));
        }
    } else if let Some(expected) = expected.as_array() {
        let actual = actual
            .as_array()
            .unwrap_or_else(|| panic!("{path}: expected array, got {actual}"));
        assert_eq!(actual.len(), expected.len(), "{path}: array length");
        for (index, (actual, expected)) in actual.iter().zip(expected).enumerate() {
            compare_json(actual, expected, &format!("{path}[{index}]"));
        }
    } else {
        assert_eq!(actual, expected, "{path}");
    }
}

fn compare_stats(response: &Value, java: &Value) {
    let app = response["app"].as_object().unwrap();
    assert_eq!(app.len(), java["app"].as_object().unwrap().len());
    for (name, value) in java["app"].as_object().unwrap() {
        assert!(app[name].is_string(), "{name}");
        assert!(value.is_string() || value["volatile"].is_string());
    }
    assert_eq!(app["name"], java["app"]["name"]);
    let stats = response["stats"].clone();
    assert_eq!(stats["updateTracker"]["lastConfigCheck"], 100);
    assert_eq!(stats["updateTracker"]["lastConfigChange"], 101);
    assert_eq!(stats["updateTracker"]["lastCacheStateCheck"], 200);
    assert_eq!(stats["updateTracker"]["lastCacheStateChange"], 201);
    for (_, value) in stats["httpMap"].as_object().unwrap() {
        assert_eq!(value.as_object().unwrap().len(), 10);
        assert!(
            value
                .as_object()
                .unwrap()
                .values()
                .all(|count| count == &json!(0))
        );
    }
    for (key, value) in stats["updateTracker"].as_object().unwrap() {
        assert!(java["stats"]["updateTracker"].get(key).is_some());
        assert!(value.is_u64());
    }
    // Java starts auxiliary watchers in this fixture. Rust only reports an
    // auxiliary timestamp when its owner supplies an actual measurement.
    let mut expected = java["stats"].clone();
    let measured = stats["updateTracker"].as_object().unwrap();
    expected["updateTracker"]
        .as_object_mut()
        .unwrap()
        .retain(|key, _| measured.contains_key(key));
    compare_json(&stats, &expected, "stats");
}

fn compare_zone(response: &Value, java: &Value) {
    let counts = response.as_object().unwrap();
    assert_eq!(counts.len(), 12);
    for (field, value) in java.as_object().unwrap() {
        assert!(counts[field].is_number(), "{field}");
        assert!(value.is_number() || value["volatile"].is_string());
    }
    let n = |field: &str| response[field].as_u64().unwrap();
    assert_eq!(n("requestCount"), n("hitCount") + n("missCount"));
    assert_eq!(
        n("loadCount"),
        n("loadSuccessCount") + n("loadExceptionCount")
    );
    assert_eq!(n("loadCount"), n("missCount"));
}

#[test]
fn case_12_1_and_12_2_all_annotated_handlers_match_java_over_loopback() {
    let expected: Value = serde_json::from_str(EXPECTED).unwrap();
    let handlers = expected["handlers"].as_array().unwrap();
    assert_eq!(handlers.len(), 19);
    let scratch = Temp::new("matrix");
    let mut publisher = Publisher::new(LIMIT, None);
    publish(&mut publisher);
    let operations = Arc::new(operations(&publisher, &scratch, false));
    let server = bind(&operations);
    let mut covered = BTreeSet::new();
    for row in expected["cases"].as_array().unwrap() {
        let case = row["case"].as_str().unwrap();
        let method = row["method"].as_str().unwrap();
        let listener = if row["connector"] == "routing" {
            server.routing
        } else {
            server.management
        };
        let response = request(
            listener,
            method,
            row["authority"].as_str().unwrap(),
            &fixture_values(row["target"].as_str().unwrap()),
        );
        assert_eq!(json!(response.status), row["status"], "{case}: status");
        for (name, field) in [
            ("content-type", "content_type"),
            ("allow", "allow"),
            ("location", "location"),
        ] {
            assert_eq!(response.header(name), row[field].as_str(), "{case}: {name}");
        }
        match row["entity"].as_str().unwrap() {
            "empty" => assert!(response.body.is_empty(), "{case}"),
            "tomcat-error-html" => {
                let body = std::str::from_utf8(&response.body).unwrap();
                assert!(
                    body.contains(&format!("HTTP Status {}", response.status)),
                    "{case}"
                );
            }
            "json" => {
                let body = response.json();
                match case {
                    "stats" => compare_stats(&body, &row["body"]),
                    "zones-static" | "zones-dynamic" => compare_zone(&body, &row["body"]),
                    "zones-caches" => {
                        for filter in ["staticZoneCaches", "dynamicZoneCaches"] {
                            compare_zone(&body[filter], &row["body"][filter]);
                        }
                        assert_eq!(body.as_object().unwrap().len(), 2);
                    }
                    _ => compare_json(&body, &row["body"], case),
                }
                if let Some(handler) = row["handler"].as_u64()
                    && response.status == 200
                {
                    assert!(handler < handlers.len() as u64);
                    covered.insert(handler);
                }
            }
            other => panic!("unexpected case {case}: {other}"),
        }
        if let Some(length) = row["content_length"].as_u64() {
            assert_eq!(
                response
                    .header("content-length")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap(),
                length,
                "{case}"
            );
        }
    }
    assert_eq!(covered, (0..19).collect());
    let options = request(server.management, "OPTIONS", HOST, "/crs/locations");
    assert_eq!(options.status, 200);
    assert_eq!(options.header("allow"), Some("GET,HEAD,OPTIONS"));
    assert!(options.body.is_empty());
    for (provider, expected) in [
        ("alternative", json!("not found")),
        (
            "unknown",
            expected["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["case"] == "ip-stats")
                .unwrap()["body"]["locationByGeo"]
                .clone(),
        ),
    ] {
        let response = request(
            server.management,
            "GET",
            HOST,
            &format!("/crs/stats/ip/12.34.56.78?geolocationProvider={provider}"),
        );
        assert_eq!(response.json()["locationByGeo"], expected);
    }
    let malformed = request(
        server.management,
        "GET",
        HOST,
        "/crs/consistenthash/cache/geolocation?deliveryServiceId=http-only-test&ip=not-an-ip&requestPath=%2Fstuff",
    );
    assert_eq!(malformed.status, 404);
    assert_eq!(
        malformed.header("content-type"),
        Some("text/plain;charset=ISO-8859-1")
    );
    assert_eq!(malformed.body, b"{}");

    let malformed = request(server.management, "GET", HOST, "/crs/stats/ip/not-an-ip");
    assert_eq!(malformed.status, 200);
    assert_eq!(malformed.header("content-type"), Some("application/json"));
    assert_eq!(malformed.header("content-disposition"), None);
    assert_eq!(
        malformed.json(),
        json!({
            "requestIp": "not-an-ip",
            "locationByGeo": "org.apache.traffic_control.traffic_router.geolocation.GeolocationException: Caught exception while attempting to determine location: not-an-ip",
            "locationByCoverageZone": "not found",
            "locationByDeepCoverageZone": "not found",
            "locationByFederation": "not found"
        })
    );
    assert_eq!(operations.metrics().completion_count(), 1);
    for (name, length, expected_hash) in [
        (
            "crossdomain.xml",
            738,
            "5134e067085cfa83a8fea1cdf8e426438cf851d60b4ed942d28e1d93ace338c8",
        ),
        (
            "clientaccesspolicy.xml",
            919,
            "1b132865a95588b3d50462dd938d983b553f5d7593d940a8e5342c924576f288",
        ),
    ] {
        for listener in [server.management, server.routing] {
            for method in ["GET", "HEAD"] {
                let response = request(listener, method, HOST, &format!("/{name}"));
                assert_eq!(response.status, 200);
                assert_eq!(response.header("content-type"), None);
                assert_eq!(response.header("accept-ranges"), Some("bytes"));
                assert_eq!(
                    response
                        .header("content-length")
                        .unwrap()
                        .parse::<usize>()
                        .unwrap(),
                    length
                );
                if method == "HEAD" {
                    assert!(response.body.is_empty());
                } else {
                    assert_eq!(response.body.len(), length);
                    let mut hash = Context::new(&SHA256);
                    hash.update(&response.body);
                    let hash: String = hash
                        .finish()
                        .as_ref()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    assert_eq!(hash, expected_hash);
                }
            }
        }
    }
    assert_eq!(operations.metrics().completion_count(), 5);
    server.shutdown().unwrap();
}

#[test]
fn configured_anonymous_policy_survives_managed_binding() {
    #[derive(Default)]
    struct LoopbackAnonymous(AtomicUsize);
    impl AnonymousProvider for LoopbackAnonymous {
        fn lookup(&self, client: IpAddr) -> Option<AnonymousKinds> {
            self.0.fetch_add(1, Ordering::Relaxed);
            (client == IpAddr::V4(Ipv4Addr::LOCALHOST)).then_some(AnonymousKinds {
                anonymous_vpn: true,
                ..AnonymousKinds::default()
            })
        }
    }

    let scratch = Temp::new("anonymous-policy");
    let mut publisher = Publisher::new(LIMIT, None);
    publish(&mut publisher);
    let provider = Arc::new(LoopbackAnonymous::default());
    let operations =
        Arc::new(operations(&publisher, &scratch, true).with_anonymous_provider(provider.clone()));
    let mut policy = PolicyView::default();
    policy
        .refresh_anonymous(
            1,
            include_bytes!("../../oracle/cases/07/anonymous-no-redirect.json"),
        )
        .unwrap();
    policy.set_anonymous_enabled(true);
    let server = operations
        .bind_http(policy, |_| false, |_| 0, |_| WireResponse::empty(404))
        .unwrap();
    let target = "/foo?token=anonymous-policy-example-secret&fakeClientIpAddress=198.51.100.91";
    let blocked = request(
        server.routing,
        "GET",
        "cdn.policy-anonymous.thecdn.example.com",
        target,
    );
    assert_eq!(blocked.status, 403);
    assert_eq!(blocked.header("location"), None);
    assert_eq!(request(server.routing, "GET", HOST, target).status, 302);
    assert_eq!(provider.0.load(Ordering::Relaxed), 1);
    assert_eq!(operations.metrics().completion_count(), 2);
    let events = operations.metrics().completions();
    assert_eq!(events[0].outcome, Outcome::AnonymousBlocked);
    assert_eq!(events[1].outcome, Outcome::Coverage);
    assert_eq!(
        events[0].to_json()["delivery_service_chain"],
        json!(["policy-anonymous"])
    );
    for event in events {
        let json = event.to_json().to_string();
        for value in [
            "anonymous-policy-example-secret",
            "127.0.0.1",
            "198.51.100.91",
        ] {
            assert!(!json.contains(value));
        }
    }
    server.shutdown().unwrap();
}

#[test]
fn case_12_3_reload_readiness_and_redacted_completion_events() {
    let java: Value = serde_json::from_str(EXPECTED).unwrap();
    let scratch = Temp::new("reload");
    let mut publisher = Publisher::new(LIMIT, None);
    let operations = Arc::new(operations(&publisher, &scratch, true));
    let log = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&log);
    operations.metrics().set_completion_sink(move |event| {
        recorded.lock().unwrap().push(event.to_json());
    });
    let server = bind(&operations);
    let management = |path| request(server.management, "GET", HOST, path);
    let routing = |path| request(server.routing, "GET", HOST, path);
    let stats = || management("/crs/stats").json()["stats"].clone();
    assert_eq!(management("/readyz").status, 503);
    assert_eq!(routing("/s12-cold?token=cold-example-secret").status, 503);
    assert_eq!(operations.metrics().completion_count(), 1);
    publish(&mut publisher);
    assert_eq!(management("/readyz").status, 503);
    let reader = publisher.reader();
    let start_dependency = || {
        traffic_router::dns::transport::DnsServer::start(
            (Ipv4Addr::LOCALHOST, 0).into(),
            Arc::new(traffic_router::dns::TrafficAuthority::new(
                reader.clone(),
                Arc::new(CoverageTable::default()),
                Arc::new(NoGeo),
                Arc::new(FederationStore::default()),
                "testing-tr-01".into(),
            )),
        )
        .unwrap()
    };
    let dependency = start_dependency();
    assert!(TcpStream::connect(dependency.local_addr()).is_ok());
    operations.set_listener_ready(true);
    assert_eq!(management("/readyz").status, 200);
    let initial = stats();
    let before = routing("/s12-reload?fakeClientIpAddress=198.51.100.28");
    assert_eq!(before.status, 302);
    assert_eq!(before.header("location"), java["reload"]["before"].as_str());
    let last_good = stats();
    let bad_config = publisher
        .begin(FeedKind::Config, "lab".into(), 240)
        .unwrap();
    assert!(bad_config.prepare_config(b"{bad".to_vec(), LIMIT).is_err());
    let attempt = publisher
        .begin(FeedKind::Health, "lab".into(), 260)
        .unwrap();
    assert!(
        publisher
            .commit_health(attempt, b"false".to_vec(), 261)
            .is_err()
    );
    let rejected = stats();
    assert_eq!(rejected["updateTracker"]["lastConfigCheck"], 240);
    assert_eq!(rejected["updateTracker"]["lastConfigChange"], 101);
    assert_eq!(rejected["updateTracker"]["lastCacheStateCheck"], 260);
    assert_eq!(rejected["updateTracker"]["lastCacheStateChange"], 201);
    assert_eq!(last_good["totalHttpCount"], rejected["totalHttpCount"]);
    let mut replacement: Value = serde_json::from_slice(HEALTH).unwrap();
    replacement["caches"]["edge-cache-001"]["isAvailable"] = json!(false);
    let pending = publisher
        .begin(FeedKind::Health, "lab".into(), 300)
        .unwrap();
    thread::scope(|scope| {
        let read = scope.spawn(|| {
            let checking = stats();
            assert_eq!(checking["updateTracker"]["lastCacheStateCheck"], 300);
            assert_eq!(checking["updateTracker"]["lastCacheStateChange"], 201);
        });
        read.join().unwrap();
        publisher
            .commit_health(pending, serde_json::to_vec(&replacement).unwrap(), 301)
            .unwrap();
    });
    let updated = stats();
    assert_eq!(updated["updateTracker"]["lastCacheStateChange"], 301);
    let after = routing("/s12-reload?fakeClientIpAddress=198.51.100.33");
    assert_eq!(after.status, 302);
    assert_eq!(after.header("location"), java["reload"]["after"].as_str());
    assert_eq!(
        stats()["totalHttpCount"].as_u64().unwrap() - initial["totalHttpCount"].as_u64().unwrap(),
        java["reload"]["tracked_http_delta"].as_u64().unwrap()
    );
    assert_eq!(operations.metrics().completion_count(), 3);
    let events = operations.metrics().completions();
    for (event, expected) in events[1..]
        .iter()
        .zip(java["reload"]["access_events"].as_array().unwrap())
    {
        let value = event.to_json();
        assert_eq!(value["result"], expected["reason"]);
        assert_eq!(value["detail"], expected["detail"]);
        assert_eq!(value["delivery_service_chain"][0], expected["service"]);
        assert_eq!(
            value["config_generation"],
            java["reload"]["config_generation"]
        );
    }
    assert_eq!(events[0].outcome, Outcome::Unavailable);
    assert_eq!(events[1].health_generation, Some(1));
    assert_eq!(events[2].health_generation, Some(3));

    let stopped_address = dependency.local_addr();
    dependency.shutdown().unwrap();
    assert!(TcpStream::connect(stopped_address).is_err());
    operations.set_listener_ready(false);
    assert_eq!(management("/readyz").status, 503);
    let dependency = start_dependency();
    assert!(TcpStream::connect(dependency.local_addr()).is_ok());
    operations.set_listener_ready(true);
    assert_eq!(management("/readyz").status, 200);
    let static_asset = routing("/crossdomain.xml");
    assert_eq!(static_asset.status, 200);
    assert_eq!(static_asset.body, unhex(STATIC.trim()));
    assert_eq!(
        request(server.management, "GET", HOST, "/crossdomain.xml").status,
        200
    );
    let mut invalid = TcpStream::connect(server.routing).unwrap();
    invalid
        .write_all(b"GET /%00?token=invalid-example-secret HTTP/1.1\r\nHost: local\r\n\r\n")
        .unwrap();
    assert_eq!(Response::read(invalid).status, 400);
    let mut stalled = TcpStream::connect(server.routing).unwrap();
    stalled
        .write_all(b"GET /s12-timeout?token=timeout-example-secret HTTP/1.1\r\n")
        .unwrap();
    assert_eq!(Response::read(stalled).status, 408);
    let miss = request(
        server.routing,
        "GET",
        "unmatched-ops.example.test",
        "/s12-miss?token=miss-example-secret",
    );
    assert_eq!(miss.status, 503);
    assert_eq!(operations.metrics().completion_count(), 7);
    let events = operations.metrics().completions();
    assert_eq!(events[3].outcome, Outcome::Bypass);
    assert_eq!(events[4].detail, Some(Detail::InvalidRequest));
    assert_eq!(events[5].detail, Some(Detail::ReadTimeout));
    assert_eq!(events[6].outcome, Outcome::ServiceMiss);
    let cardinality = stats()["httpMap"].as_object().unwrap().len();
    for index in 0..140 {
        let unknown_host = format!("unmatched-{index}.example.test");
        let opaque = format!("/s12-miss?token=private-{index}");
        assert_eq!(
            request(server.routing, "GET", &unknown_host, &opaque).status,
            miss.status
        );
    }
    assert_eq!(stats()["httpMap"].as_object().unwrap().len(), cardinality);
    assert_eq!(operations.metrics().completion_count(), 147);
    assert_eq!(operations.metrics().completions().len(), 128);
    let recorded = log.lock().unwrap();
    assert_eq!(recorded.len(), 147);
    let serialized = serde_json::to_string(&*recorded).unwrap();
    assert!(!serialized.contains("private-"));
    for marker in [
        "198.51.100",
        "127.0.0.1",
        "fakeClientIpAddress",
        "example-secret",
        "unmatched-ops",
    ] {
        assert!(!serialized.contains(marker), "completion contains {marker}");
    }
    dependency.shutdown().unwrap();
    server.shutdown().unwrap();
}

#[test]
fn dns_transport_emits_one_completion_per_query_or_rejection() {
    use std::net::UdpSocket;
    use traffic_router::dns::TrafficAuthority;
    use traffic_router::dns::transport::DnsServer;

    let mut publisher = Publisher::new(LIMIT, None);
    let config = publisher
        .begin(FeedKind::Config, "lab".into(), 100)
        .unwrap();
    let config_bytes = include_bytes!("../../oracle/cases/09/crconfig.json");
    publisher
        .commit_config(
            config.prepare_config(config_bytes.to_vec(), LIMIT).unwrap(),
            101,
        )
        .unwrap();
    let initial_health = include_bytes!("../../oracle/cases/09/state-a.json");
    let health = publisher
        .begin(FeedKind::Health, "lab".into(), 200)
        .unwrap();
    publisher
        .commit_health(health, initial_health.to_vec(), 201)
        .unwrap();

    let coverage = include_bytes!("../../oracle/cases/09/coverage.json");
    let regular = Arc::new(CoverageTable::from_slice(coverage, CoverageKind::Regular).unwrap());
    let federation = Arc::new(FederationStore::default());
    let feed = include_bytes!("../../oracle/cases/09/federation.json");
    federation.refresh(1, feed).unwrap();
    let operations = Arc::new(Operations::new(
        publisher.reader(),
        Arc::clone(&regular),
        Arc::new(CoverageTable::default()),
        Arc::new(NoGeo),
        Arc::new(SteeringStore::default()),
        Arc::clone(&federation),
    ));
    let authority = TrafficAuthority::new(
        publisher.reader(),
        regular,
        Arc::new(NoGeo),
        federation,
        "testing-tr-01".into(),
    )
    .with_observer(operations.clone());
    let listener = DnsServer::start((Ipv4Addr::LOCALHOST, 0).into(), Arc::new(authority)).unwrap();
    let endpoint = listener.local_addr();

    let java = include_str!("../../oracle/cases/09/java-dynamic-wire.jsonl");
    let first: Value = serde_json::from_str(java.lines().next().unwrap()).unwrap();
    let query = unhex(first["request_hex"].as_str().unwrap());
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    udp.send_to(&query, endpoint).unwrap();
    let mut result = [0; 2048];
    let (length, _) = udp.recv_from(&mut result).unwrap();
    assert_eq!(result[3] & 15, 0);
    assert!(
        result[..length]
            .windows(4)
            .any(|bytes| bytes == [192, 0, 2, 21])
    );

    let next = publisher
        .begin(FeedKind::Health, "lab".into(), 300)
        .unwrap();
    publisher
        .commit_health(
            next,
            include_bytes!("../../oracle/cases/09/state-b.json").to_vec(),
            301,
        )
        .unwrap();
    let mut tcp = TcpStream::connect(endpoint).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    tcp.write_all(&u16::try_from(query.len()).unwrap().to_be_bytes())
        .unwrap();
    tcp.write_all(&query).unwrap();
    let mut frame = Vec::new();
    tcp.read_to_end(&mut frame).unwrap();
    assert_eq!(
        usize::from(u16::from_be_bytes([frame[0], frame[1]])),
        frame.len() - 2
    );
    assert_eq!(frame[5] & 15, 0);
    assert!(frame.windows(4).any(|bytes| bytes == [192, 0, 2, 22]));

    udp.send_to(&[0x01, 0x02, 0x03], endpoint).unwrap();
    let mut partial = TcpStream::connect(endpoint).unwrap();
    partial
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    partial.write_all(&[0, 10, 0xab]).unwrap();
    assert_eq!(partial.read(&mut result).unwrap(), 0);

    let events = operations.metrics().completions();
    assert_eq!(operations.metrics().completion_count(), 4);
    let observed: Vec<_> = events
        .iter()
        .map(|event| (event.protocol, event.outcome, event.health_generation))
        .collect();
    assert_eq!(
        observed,
        [
            (Protocol::DnsUdp, Outcome::Coverage, Some(1)),
            (Protocol::DnsTcp, Outcome::Coverage, Some(2)),
            (Protocol::DnsUdp, Outcome::Invalid, Some(2)),
            (Protocol::DnsTcp, Outcome::Timeout, Some(2)),
        ]
    );
    assert_eq!(
        events[0].to_json()["delivery_service_chain"],
        json!(["dns-test"])
    );
    assert_eq!(
        events[1].to_json()["delivery_service_chain"],
        json!(["dns-test"])
    );
    assert_eq!(events[2].to_json()["delivery_service_chain"], json!([]));
    let static_zones = operations.metrics().zones(Some(ZoneKind::Static));
    assert_eq!(static_zones["loadSuccessCount"], 1);
    assert_eq!(static_zones["hitCount"], 1);
    let dynamic_zones = operations.metrics().zones(Some(ZoneKind::Dynamic));
    assert_eq!(dynamic_zones["loadSuccessCount"], 2);
    assert_eq!(dynamic_zones["hitCount"], 0);
    let bytes = events
        .iter()
        .map(|event| event.to_json().to_string())
        .collect::<String>();
    for marker in [
        "192.0.2.10",
        "127.0.0.1",
        "edge.dns-test.thecdn.example.com",
    ] {
        assert!(!bytes.contains(marker), "completion contains {marker}");
    }
    listener.shutdown().unwrap();
}
