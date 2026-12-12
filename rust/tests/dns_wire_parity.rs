#[path = "dns_wire_parity/protocol.rs"]
mod protocol;

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use traffic_router::dns::TrafficAuthority;
use traffic_router::dns::transport::DnsServer;
use traffic_router::federation::FederationStore;
use traffic_router::feeds::{FeedKind, Publisher};
use traffic_router::location::{CoverageKind, CoverageTable, NoGeo};

const WAIT: Duration = Duration::from_secs(3);
const FEED_LIMIT: usize = 16 * 1024 * 1024;

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../oracle/cases/09")
        .join(name)
}

fn fixture(name: &str) -> Vec<u8> {
    let path = fixture_path(name);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn unhex(value: &str) -> Vec<u8> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    assert!(
        remainder.is_empty(),
        "hex fixture should contain complete bytes"
    );
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn udp_answer(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.connect(address).unwrap();
    socket.send(request).unwrap();
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let received = socket.recv(&mut buffer).unwrap();
    buffer.truncate(received);
    buffer
}

fn tcp_answer(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut socket = TcpStream::connect_timeout(&address, WAIT).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    socket
        .write_all(&u16::try_from(request.len()).unwrap().to_be_bytes())
        .unwrap();
    socket.write_all(request).unwrap();
    let mut length = [0; 2];
    socket.read_exact(&mut length).unwrap();
    let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
    socket.read_exact(&mut answer).unwrap();
    let mut extra = [0];
    assert_eq!(
        socket.read(&mut extra).unwrap(),
        0,
        "TCP sent bytes after its declared response"
    );
    answer
}

fn decode_answers(buffers: &[Vec<u8>]) -> Vec<Value> {
    let script = r#"
import json, runpy, sys
decode = runpy.run_path(sys.argv[1])['decode']
for line in sys.stdin:
    print(json.dumps(decode(bytes.fromhex(line))))
"#;
    let mut decoder = Command::new("python3")
        .args(["-c", script])
        .arg(fixture_path("probe.py"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start independent Python DNS decoder");
    let mut input = decoder.stdin.take().unwrap();
    for packet in buffers {
        let mut line = String::new();
        for byte in packet {
            write!(line, "{byte:02x}").unwrap();
        }
        writeln!(input, "{line}").unwrap();
    }
    drop(input);
    let output = decoder.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "DNS decode failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let decoded: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(decoded.len(), buffers.len());
    decoded
}

fn publish_config(publisher: &mut Publisher, filename: &str) {
    let ticket = publisher
        .begin(FeedKind::Config, "dns-wire-fixture".into(), 1000)
        .unwrap();
    let prepared = ticket
        .prepare_config(fixture(filename), FEED_LIMIT)
        .unwrap();
    publisher.commit_config(prepared, 1000).unwrap();
}

fn publish_health(publisher: &mut Publisher, state: Vec<u8>, timestamp: u64) {
    let ticket = publisher
        .begin(FeedKind::Health, "dns-wire-fixture".into(), timestamp)
        .unwrap();
    publisher.commit_health(ticket, state, timestamp).unwrap();
}

#[test]
fn case_09_2_matches_pinned_wire_across_health_publication() {
    let rows: Vec<Value> = String::from_utf8(fixture("java-dynamic-wire.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let inputs = &rows.first().expect("dynamic Java observations")["fixtures"];
    let coverage = CoverageTable::from_slice(
        &fixture(inputs["coverage"].as_str().unwrap()),
        CoverageKind::Regular,
    )
    .unwrap();
    let federation = Arc::new(FederationStore::default());
    assert!(
        federation
            .refresh(1, &fixture(inputs["federation"].as_str().unwrap()))
            .unwrap()
    );
    let mut publisher = Publisher::new(FEED_LIMIT, None);
    publish_config(&mut publisher, inputs["config"].as_str().unwrap());
    let reader = publisher.reader();
    let authority = TrafficAuthority::new(
        reader.clone(),
        Arc::new(coverage),
        Arc::new(NoGeo),
        federation,
        "testing-tr-01".into(),
    );
    let server = DnsServer::start((Ipv4Addr::LOCALHOST, 0).into(), Arc::new(authority)).unwrap();
    let address = server.local_addr();
    let mut stage = 0;
    let mut answers = Vec::new();
    for row in &rows {
        let expected_stage = row["generation"]["health_stage"].as_u64().unwrap();
        if expected_stage != stage {
            assert_eq!(
                expected_stage,
                stage + 1,
                "unexpected health stage in pinned evidence"
            );
            stage = expected_stage;
            publish_health(
                &mut publisher,
                fixture(row["fixtures"]["health"].as_str().unwrap()),
                1000 * stage,
            );
        }
        let view = reader
            .load()
            .expect("health publication must provide a serving view");
        assert_eq!(
            Some(view.config_stamp().generation),
            row["generation"]["config"].as_u64()
        );
        assert_eq!(view.health_stamp().generation, stage);
        let request = unhex(row["request_hex"].as_str().unwrap());
        answers.push(match row["transport"].as_str().unwrap() {
            "udp" => udp_answer(address, &request),
            "tcp" => tcp_answer(address, &request),
            transport => panic!("unknown fixture transport {transport}"),
        });
    }
    server.shutdown().unwrap();
    assert_eq!(stage, 2, "the pinned corpus must advance health");
    let decoded = decode_answers(&answers);
    for (row, actual) in rows.iter().zip(&decoded) {
        assert_eq!(
            &row["decoded"], actual,
            "{} {}",
            row["case"], row["transport"]
        );
    }
    assert_health_reselected(&rows, &decoded);
}

fn assert_health_reselected(rows: &[Value], decoded: &[Value]) {
    for rr in ["edge-a", "edge-aaaa"] {
        for transport in ["udp", "tcp"] {
            let index = |stage| {
                let case = format!("{rr}-state-{stage}");
                rows.iter()
                    .position(|row| row["case"] == case && row["transport"] == transport)
                    .unwrap()
            };
            let before = index(1);
            let after = index(2);
            assert_eq!(rows[before]["request_hex"], rows[after]["request_hex"]);
            assert_ne!(
                decoded[before]["answer"], rows[after]["decoded"]["answer"],
                "a stale {rr} answer must fail the post-update {transport} comparison"
            );
        }
    }
}

#[test]
fn case_09_1_mixed_case_preserves_wire_names_and_cache_affinity() {
    let mut publisher = Publisher::new(FEED_LIMIT, None);
    publish_config(&mut publisher, "crconfig.json");
    let mut state: Value = serde_json::from_slice(&fixture("state-a.json")).unwrap();
    state["caches"]["edge-cache-001"]["isAvailable"] = Value::Bool(true);
    publish_health(&mut publisher, serde_json::to_vec(&state).unwrap(), 1000);

    let coverage =
        CoverageTable::from_slice(&fixture("coverage.json"), CoverageKind::Regular).unwrap();
    let authority = TrafficAuthority::new(
        publisher.reader(),
        Arc::new(coverage),
        Arc::new(NoGeo),
        Arc::new(FederationStore::default()),
        "testing-tr-01".into(),
    );
    let server = DnsServer::start((Ipv4Addr::LOCALHOST, 0).into(), Arc::new(authority)).unwrap();
    let address = server.local_addr();

    // Pinned Java loopback responses with caches 000 and 001 both healthy.
    // Each answer selects 192.0.2.21 and points its owner to its own question.
    for (name, request, response) in [
        (
            "edge",
            concat!(
                "23f101000001000000000001046564676508646e732d746573740674686563646e",
                "076578616d706c6503636f6d000001000100002904d000000000000c0008000800012000c000020a"
            ),
            concat!(
                "23f185000001000100010001046564676508646e732d746573740674686563646e",
                "076578616d706c6503636f6d0000010001c00c000100010000001e0004c0000215",
                "c0110002000100000e1000100d74657374696e672d74722d3031c01a0000290500",
                "00000000000c0008000800012020c000020a"
            ),
        ),
        (
            "Edge",
            concat!(
                "240401000001000000000001044564676508646e732d746573740674686563646e",
                "076578616d706c6503636f6d000001000100002904d000000000000c0008000800012000c000020a"
            ),
            concat!(
                "240485000001000100010001044564676508646e732d746573740674686563646e",
                "076578616d706c6503636f6d0000010001c00c000100010000001e0004c0000215",
                "c0110002000100000e1000100d74657374696e672d74722d3031c01a0000290500",
                "00000000000c0008000800012020c000020a"
            ),
        ),
    ] {
        let request = unhex(request);
        let response = unhex(response);
        assert_eq!(udp_answer(address, &request), response, "{name} over UDP");
        assert_eq!(tcp_answer(address, &request), response, "{name} over TCP");
    }
    server.shutdown().unwrap();
}
