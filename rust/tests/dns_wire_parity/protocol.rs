use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use traffic_router::dns::transport::DnsServer;
use traffic_router::dns::wire::{Name, Query, Question, RData, Record, Reply, Resolver, Transport};

const DEADLINE: Duration = Duration::from_secs(3);

/// The Java protocol oracle uses this fixed unsigned zone to isolate the
/// NameServer and actual socket boundaries from config-derived zone selection.
struct ProtocolFixture {
    ecs: bool,
    last_query: Mutex<Option<Query>>,
}

impl ProtocolFixture {
    fn new(ecs: bool) -> Self {
        Self {
            ecs,
            last_query: Mutex::new(None),
        }
    }
}

impl Resolver for ProtocolFixture {
    fn ecs_enabled(&self, _question: &Question) -> bool {
        self.ecs
    }

    fn resolve(&self, query: &Query) -> Reply {
        *self.last_query.lock().unwrap() = Some(query.clone());
        let name = &query.question.name;
        let apex = dns_name("s9.example.test.");
        let edge = dns_name("edge.s9.example.test.");
        if !name.is_subdomain_of(&apex) {
            return Reply {
                rcode: 5,
                ..Reply::default()
            };
        }
        let ns = Record {
            owner: apex.clone(),
            ttl: 300,
            data: RData::Ns(dns_name("ns.s9.example.test.")),
        };
        let soa = |ttl| Record {
            owner: apex.clone(),
            ttl,
            data: RData::Soa {
                mname: dns_name("ns.s9.example.test."),
                rname: dns_name("hostmaster.s9.example.test."),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 3600,
                minimum: 30,
            },
        };
        let qtype = query.lookup_type();
        let answers = match (name.to_string().as_str(), qtype) {
            ("s9.example.test.", 2) => vec![ns.clone()],
            ("s9.example.test.", 6) => vec![soa(300)],
            ("s9.example.test.", 255) => vec![soa(300), ns.clone()],
            ("edge.s9.example.test.", 1) => vec![edge_a(edge)],
            ("edge.s9.example.test.", 28) => vec![Record {
                owner: edge,
                ttl: 300,
                data: RData::Aaaa("2001:db8::21".parse().unwrap()),
            }],
            ("edge.s9.example.test.", 255) => vec![
                edge_a(edge.clone()),
                Record {
                    owner: edge,
                    ttl: 300,
                    data: RData::Aaaa("2001:db8::21".parse().unwrap()),
                },
            ],
            ("text.s9.example.test.", 16) => vec![Record {
                owner: name.clone(),
                ttl: 42,
                data: RData::Txt(vec![b"s9 fixture".to_vec()]),
            }],
            ("sample.wild.s9.example.test.", 1) => vec![Record {
                owner: name.clone(),
                ttl: 65,
                data: RData::A("192.0.2.88".parse().unwrap()),
            }],
            ("alias.s9.example.test.", 1 | 5) => {
                let mut records = vec![Record {
                    owner: name.clone(),
                    ttl: 62,
                    data: RData::Cname(edge.clone()),
                }];
                if qtype == 1 {
                    records.push(edge_a(edge));
                }
                records
            }
            ("bulk.s9.example.test.", 16) => vec![Record {
                owner: name.clone(),
                ttl: 90,
                data: RData::Txt(
                    b"abcde"
                        .iter()
                        .zip([225, 225, 225, 225, 227])
                        .map(|(&byte, length)| vec![byte; length])
                        .collect(),
                ),
            }],
            _ => Vec::new(),
        };
        let (rcode, authority) = if answers.is_empty() {
            (
                if name == &dns_name("missing.s9.example.test.") {
                    3
                } else {
                    0
                },
                vec![soa(30)],
            )
        } else if answers.contains(&ns) {
            (0, Vec::new())
        } else {
            (0, vec![ns])
        };
        Reply {
            rcode,
            aa: true,
            answers,
            authority,
            additional: Vec::new(),
        }
    }
}

fn dns_name(name: &str) -> Name {
    name.parse().unwrap()
}

fn edge_a(owner: Name) -> Record {
    Record {
        owner,
        ttl: 300,
        data: RData::A("192.0.2.21".parse().unwrap()),
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn data() -> Vec<Value> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../oracle/cases/09/java-static-wire.jsonl");
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn frame(packet: &[u8]) -> Vec<u8> {
    let mut bytes = u16::try_from(packet.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend(packet);
    bytes
}

fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).unwrap();
    let mut message = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut message).unwrap();
    message
}

fn assert_closed(stream: &mut TcpStream) {
    match stream.read(&mut [0]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        result => panic!("expected no further TCP frame, got {result:?}"),
    }
}

fn on_wire(address: SocketAddr, row: &Value) -> Option<Vec<u8>> {
    let packet = bytes(row["request_hex"].as_str().unwrap());
    let case = row["case"].as_str().unwrap();
    let omitted = row["response_hex"].is_null();
    if row["transport"] == "udp" {
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(if omitted {
                Duration::from_millis(250)
            } else {
                DEADLINE
            }))
            .unwrap();
        client.connect(address).unwrap();
        client.send(&packet).unwrap();
        let mut response = vec![0; 65535];
        if omitted {
            let error = client.recv(&mut response).unwrap_err();
            assert!(matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ));
            return None;
        }
        let length = client.recv(&mut response).unwrap();
        response.truncate(length);
        return Some(response);
    }

    let mut client = TcpStream::connect_timeout(&address, DEADLINE).unwrap();
    client.set_read_timeout(Some(DEADLINE)).unwrap();
    client.set_nodelay(true).unwrap();
    match case {
        "incomplete-frame" => {
            client.write_all(&[0, 38]).unwrap();
            client.write_all(&packet).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
        }
        "pipeline" => client
            .write_all(&bytes(row["input_frames_hex"].as_str().unwrap()))
            .unwrap(),
        "a" => {
            let framed = frame(&packet);
            let ranges = [0..1, 1..2, 2..7];
            client
                .set_read_timeout(Some(Duration::from_millis(30)))
                .unwrap();
            for range in ranges {
                client.write_all(&framed[range]).unwrap();
                let error = client.read(&mut [0]).unwrap_err();
                assert!(matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ));
            }
            client.set_read_timeout(Some(DEADLINE)).unwrap();
            client.write_all(&framed[7..]).unwrap();
        }
        _ => client.write_all(&frame(&packet)).unwrap(),
    }
    if omitted {
        assert_closed(&mut client);
        return None;
    }
    let message = read_frame(&mut client);
    assert_eq!(
        message.len() as u64,
        row["declared_length"].as_u64().unwrap(),
        "{case}"
    );
    assert_closed(&mut client);
    Some(message)
}

#[test]
fn pinned_java_static_dns_matches_actual_udp_and_tcp() {
    let enabled = Arc::new(ProtocolFixture::new(true));
    let disabled = Arc::new(ProtocolFixture::new(false));
    let udp_tcp = |resolver| DnsServer::start("127.0.0.1:0".parse().unwrap(), resolver).unwrap();
    let enabled_server = udp_tcp(enabled.clone());
    let disabled_server = udp_tcp(disabled.clone());
    let rows = data();
    assert!(rows.len() >= 54);
    for row in rows {
        let case = row["case"].as_str().unwrap();
        let want = row["response_hex"].as_str().map(bytes);
        let ecs_enabled = row["ecs_enabled"].as_bool().unwrap_or(true);
        let (server, resolver) = if ecs_enabled {
            (&enabled_server, &enabled)
        } else {
            (&disabled_server, &disabled)
        };
        let got = on_wire(server.local_addr(), &row);
        match (got, want) {
            (Some(got), Some(want)) => assert!(
                got == want,
                "{case} {} Java vs Rust:\nJava: {:x?}\nRust: {:x?}",
                row["transport"],
                want,
                got
            ),
            (None, None) => {}
            _ => panic!("{case}: response presence differs"),
        }
        let observed_query = resolver.last_query.lock().unwrap().take();
        if matches!(
            case,
            "ch" | "edns-version-and-ch" | "empty-question" | "incomplete-frame"
        ) {
            assert!(
                observed_query.is_none(),
                "{case}: resolver called before the wire gates"
            );
        } else if let Some(client) = row["effective_client"].as_str() {
            let effective = observed_query.unwrap().client;
            assert_eq!(effective, client.parse::<IpAddr>().unwrap(), "{case}");
        }
    }
    enabled_server.shutdown().unwrap();
    disabled_server.shutdown().unwrap();
}

#[test]
fn exact_wire_comparison_rejects_changed_ttl() {
    let row = data()
        .into_iter()
        .find(|row| row["case"] == "a" && row["transport"] == "udp")
        .unwrap();
    let request = bytes(row["request_hex"].as_str().unwrap());
    let mut changed = bytes(row["response_hex"].as_str().unwrap());
    // The pinned first answer uses a two-byte pointer, then type and class.
    changed[request.len() + 6..request.len() + 10].copy_from_slice(&301u32.to_be_bytes());
    let resolver = ProtocolFixture::new(true);
    let actual = traffic_router::dns::wire::respond(
        &resolver,
        &request,
        "127.0.0.1".parse().unwrap(),
        Transport::Udp,
    )
    .unwrap();
    assert_ne!(actual, changed);
}
