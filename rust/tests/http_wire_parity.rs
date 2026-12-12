use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use serde_json::{Value, json};
use traffic_router::feeds::{FeedKind, Publisher, ServingView};
use traffic_router::http::wire::{LoopbackServer, WireRequest, WireResponse};
use traffic_router::http::{HttpRequest, SteeringContext, decide_with_steering};
use traffic_router::location::{CoverageKind, CoverageTable, LocationResolver, NoGeo};
use traffic_router::policy::PolicyView;
use traffic_router::steering::SteeringStore;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../oracle/cases/08")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn accepted(config_bytes: Vec<u8>) -> Arc<ServingView> {
    let limit = 16 * 1024 * 1024;
    let mut publisher = Publisher::new(limit, None);
    let config = publisher
        .begin(FeedKind::Config, "s8-fixture".into(), 1000)
        .unwrap();
    publisher
        .commit_config(config.prepare_config(config_bytes, limit).unwrap(), 1000)
        .unwrap();
    let health = publisher
        .begin(FeedKind::Health, "s8-fixture".into(), 1000)
        .unwrap();
    publisher
        .commit_health(health, fixture("crstates.json"), 1000)
        .unwrap();
    publisher.reader().load().unwrap()
}

// The legacy override exists only inside this synthetic loopback test fixture.
fn fixture_request(request: &WireRequest) -> Result<HttpRequest, String> {
    let query_ip = request
        .query
        .iter()
        .flat_map(|query| query.split('&'))
        .find_map(|value| value.strip_prefix("fakeClientIpAddress="));
    let client = request
        .header("X-MM-Client-IP")
        .or(query_ip)
        .and_then(|value| value.parse::<IpAddr>().ok());
    if let Some(client) = client {
        return HttpRequest::from_json(&json!({
            "path": request.path, "raw_uri": request.raw_uri, "query": request.query,
            "host": request.host, "secure": false, "client_ip": client.to_string(),
        }));
    }
    request.route_request()
}

fn fixture_server(legacy_identity: bool) -> LoopbackServer {
    fixture_server_with_config(legacy_identity, fixture("crconfig.json"))
}

fn fixture_server_with_config(legacy_identity: bool, config: Vec<u8>) -> LoopbackServer {
    let view = accepted(config);
    let regular = CoverageTable::from_slice(&fixture("czf.json"), CoverageKind::Regular).unwrap();
    let deep = CoverageTable::from_slice(&fixture("dczmap.json"), CoverageKind::Deep).unwrap();
    let store = SteeringStore::default();
    store.refresh(1, &fixture("steering.json")).unwrap();
    let steering = store.snapshot();
    let policy = PolicyView::default();
    let static_body = decode_hex(
        std::str::from_utf8(&fixture("crossdomain.hex"))
            .unwrap()
            .trim(),
    );
    LoopbackServer::bind(
        move |wire| {
            let request = if legacy_identity {
                fixture_request(wire)
            } else {
                wire.route_request()
            };
            let Ok(request) = request else {
                return WireResponse::empty(400);
            };
            let resolver = LocationResolver::new(&regular, &deep, &NoGeo);
            let context = SteeringContext {
                steering: &steering,
                policy: &policy,
                anonymous: None,
            };
            match decide_with_steering(&view, &resolver, &request, &context, |_| false, |_| 0) {
                Ok(decision) => decision.http.response.into(),
                Err(_) => WireResponse::empty(500),
            }
        },
        move |wire| match wire.raw_uri.as_str() {
            "/crs/s8-wire-sentinel/probe" => WireResponse {
                status: 200,
                headers: vec![
                    ("X-Lab-Downstream".into(), "management-sentinel".into()),
                    ("Content-Type".into(), "text/plain".into()),
                ],
                body: b"management-sentinel".to_vec(),
            },
            "/crossdomain.xml" => WireResponse {
                status: 200,
                headers: vec![("Accept-Ranges".into(), "bytes".into())],
                body: static_body.clone(),
            },
            _ => WireResponse::empty(404),
        },
    )
    .unwrap()
}

fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
}

fn read_wire(mut stream: TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
}

fn decode_wire(response: &[u8]) -> Value {
    let separator = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap();
    let head = std::str::from_utf8(&response[..separator]).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap();
    let headers: Vec<_> = lines.map(|line| line.split_once(": ").unwrap()).collect();
    let body = &response[separator + 4..];
    json!({
        "status": status,
        "status_code": status.split_ascii_whitespace().nth(1).unwrap().parse::<u16>().unwrap(),
        "headers": headers,
        "body_hex": body.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
    })
}

fn exchange_raw(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = connect(address);
    stream.write_all(request).unwrap();
    read_wire(stream)
}

fn exchange(address: SocketAddr, request: &[u8]) -> Value {
    decode_wire(&exchange_raw(address, request))
}

fn compare(expected: &Value, actual: &Value) -> Result<(), &'static str> {
    if expected["status"] != actual["status"] || expected["status_code"] != actual["status_code"] {
        return Err("status");
    }
    if expected["body_projection"] == "tomcat-error-html" {
        // The Java-generated connector/servlet error page carries incidental
        // HTML (and for the 500, a stack trace). Rust emits an empty error.
        if actual["body_hex"] != ""
            || actual["headers"] != json!([["Content-Length", "0"], ["Connection", "close"]])
        {
            return Err("local error envelope");
        }
        return Ok(());
    }
    if expected["headers"] != actual["headers"] {
        return Err("ordered headers");
    }
    if expected["body_hex"] != actual["body_hex"] {
        return Err("body bytes");
    }
    Ok(())
}

#[test]
fn pinned_tomcat_wire_parity_and_order_mutation() {
    let server = fixture_server(true);
    let rows = fixture("java-expected.jsonl");
    let output = std::env::var_os("TR_S8_WIRE_OUT").map(PathBuf::from);
    if let Some(directory) = &output {
        std::fs::create_dir_all(directory).unwrap();
    }
    let mut count = 0;
    let mut controls = 0;
    for line in std::str::from_utf8(&rows).unwrap().lines() {
        count += 1;
        let row: Value = serde_json::from_str(line).unwrap();
        let request = decode_hex(row["input"]["request_hex"].as_str().unwrap());
        let address = match row["input"]["connector"].as_str().unwrap() {
            "routing" => server.routing,
            "management" => server.management,
            unknown => panic!("unknown fixture connector {unknown}"),
        };
        let response = exchange_raw(address, &request);
        if let Some(directory) = &output {
            let case = row["case"].as_str().unwrap();
            assert!(
                case.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            );
            std::fs::write(directory.join(format!("{case}.request.http")), &request).unwrap();
            std::fs::write(directory.join(format!("{case}.response.http")), &response).unwrap();
        }
        let actual = decode_wire(&response);
        let expected = &row["wire"];
        compare(expected, &actual).unwrap_or_else(|field| {
            panic!(
                "{}: {field}\nexpected {expected}\nactual {actual}",
                row["case"]
            )
        });
        if row["case"] == "single-ordinary-get" {
            let mut mutated = expected.clone();
            mutated["headers"].as_array_mut().unwrap().swap(0, 1);
            assert_eq!(compare(&mutated, &actual), Err("ordered headers"));
            controls += 1;
        }
        if row["case"] == "multi-ordinary-get" {
            let mut mutated = expected.clone();
            let body = decode_hex(expected["body_hex"].as_str().unwrap());
            let urls: Value = serde_json::from_slice(&body).unwrap();
            let location = mutated["headers"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|header| header[0] == "Location")
                .unwrap();
            location[1] = urls["locations"][1].clone();
            assert_eq!(compare(&mutated, &actual), Err("ordered headers"));
            controls += 1;
        }
    }
    assert_eq!(count, 32);
    assert_eq!(controls, 2);
    server.shutdown().unwrap();
}

#[test]
fn generated_location_reuses_first_configured_slot_and_spelling() {
    let mut config: Value = serde_json::from_slice(&fixture("crconfig.json")).unwrap();
    let headers = &mut config["deliveryServices"]["http-only-test"]["responseHeaders"];
    headers["location"] = json!("http://old.example.test/");
    headers["Location"] = json!("http://old2.example.test/");
    headers["X-A"] = json!("end");
    let server = fixture_server_with_config(true, serde_json::to_vec(&config).unwrap());
    let expected = json!({
        "status": "HTTP/1.1 302 ",
        "status_code": 302,
        "headers": [
            ["X-Wire-Lab", "first"],
            ["x-wire-lab", "second"],
            ["location", "http://edge-cache-001.http-only-test.thecdn.example.com:8090/stuff"],
            ["X-A", "end"],
            ["Content-Length", "0"],
            ["Connection", "close"],
        ],
        "body_hex": "",
    });
    for method in ["GET", "HEAD"] {
        let request = format!(
            "{method} /stuff?fakeClientIpAddress=12.34.56.78 HTTP/1.1\r\nHost: tr.http-only-test.bar\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            exchange(server.routing, request.as_bytes()),
            expected,
            "{method}"
        );
    }
}

#[test]
fn default_adapter_uses_only_peer_identity() {
    let server = fixture_server(false);
    let request = b"GET /stuff?fakeClientIpAddress=12.34.56.78 HTTP/1.1\r\nHost: tr.http-only-test.bar\r\nX-MM-Client-IP: 12.34.56.78\r\nConnection: close\r\n\r\n";
    let response = exchange(server.routing, request);
    assert!(
        response["headers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| { entry == &json!(["Location", "http://failure.example.test/stuff"]) })
    );
    server.shutdown().unwrap();
}

#[test]
fn stops_accepting_on_both_ports_and_drains_an_accepted_request() {
    let (arrived, arrival) = mpsc::channel();
    let (release, proceed) = mpsc::channel();
    let proceed = Mutex::new(proceed);
    let mut server = LoopbackServer::bind(
        move |_| {
            arrived.send(()).unwrap();
            proceed
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
            WireResponse {
                status: 200,
                headers: vec![],
                body: b"drained".to_vec(),
            }
        },
        |_| WireResponse::empty(404),
    )
    .unwrap();
    let mut active = connect(server.routing);
    active
        .write_all(b"GET / HTTP/1.1\r\nHost: drain.example.test\r\n\r\n")
        .unwrap();
    arrival.recv_timeout(Duration::from_secs(2)).unwrap();
    server.stop_accepting();
    assert!(TcpStream::connect_timeout(&server.routing, Duration::from_secs(1)).is_err());
    assert!(TcpStream::connect_timeout(&server.management, Duration::from_secs(1)).is_err());
    release.send(()).unwrap();
    assert_eq!(
        decode_wire(&read_wire(active))["body_hex"],
        "647261696e6564"
    );
    server.shutdown().unwrap();
}

#[test]
fn bounded_head_and_distinct_raw_and_servlet_paths() {
    let server = LoopbackServer::bind(
        |request| {
            assert_eq!(request.raw_uri, "/a%20b");
            assert_eq!(request.path, "/a b");
            assert_eq!(request.query.as_deref(), Some("x=%2f"));
            WireResponse::empty(204)
        },
        |_| WireResponse::empty(404),
    )
    .unwrap();
    let decoded = exchange(
        server.routing,
        b"GET /a%20b?x=%2f HTTP/1.1\r\nHost: adapter.example.test:8080\r\n\r\n",
    );
    assert_eq!(decoded["status_code"], 204);
    let mut oversized = b"GET / HTTP/1.1\r\nHost: adapter.example.test\r\nX-Long: ".to_vec();
    oversized.extend(vec![b'x'; 16 * 1024 - oversized.len()]);
    assert_eq!(exchange(server.routing, &oversized)["status_code"], 431);
    server.shutdown().unwrap();
}
