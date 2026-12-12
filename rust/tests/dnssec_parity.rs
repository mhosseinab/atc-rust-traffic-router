use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    rsa::{KeyPair, KeySize},
};
use traffic_router::dns::{
    StaticAuthority,
    transport::DnsServer,
    wire::{Name, Query, Question, RData, Record, Resolver, Transport},
};
use traffic_router::signing::{
    KeyRole, SigningError, SigningKey, SigningStore, Validity, ZoneKeys, challenge::ChallengeStore,
};

const ORIGIN: &str = "s9.example.test.";
const INCEPTION: u32 = 1_768_435_200;
const EPOCH: u64 = 1_768_521_600;
const END: u32 = 1_768_608_000;
const WINDOW: Validity = Validity {
    inception: INCEPTION,
    expiration: END,
};
const TIMEOUT: Duration = Duration::from_secs(3);

fn generated(role: KeyRole) -> SigningKey {
    let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let der = AsDer::<Pkcs8V1Der>::as_der(&pair).unwrap();
    SigningKey::from_pkcs8(role, der.as_ref()).unwrap()
}

fn keys(tags: &mut Vec<u16>, role: KeyRole) -> SigningKey {
    loop {
        let key = generated(role);
        if !tags.contains(&key.key_tag()) {
            tags.push(key.key_tag());
            return key;
        }
    }
}

fn name(label: &str) -> Name {
    if label.is_empty() {
        ORIGIN.to_owned()
    } else {
        format!("{label}.{ORIGIN}")
    }
    .parse()
    .unwrap()
}

fn record(label: &str, data: RData) -> Record {
    Record {
        owner: name(label),
        ttl: 90,
        data,
    }
}

fn records() -> Vec<Record> {
    vec![
        record(
            "",
            RData::Soa {
                mname: name("ns"),
                rname: name("hostmaster"),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 3600,
                minimum: 30,
            },
        ),
        record("", RData::Ns(name("ns"))),
        record("ns", RData::A("192.0.2.53".parse().unwrap())),
        record("alpha", RData::A("192.0.2.1".parse().unwrap())),
        record("alias", RData::Cname(name("alpha"))),
        record("omega", RData::A("192.0.2.2".parse().unwrap())),
        record("*.wild", RData::A("192.0.2.99".parse().unwrap())),
        record("leaf.ent", RData::A("192.0.2.17".parse().unwrap())),
    ]
}

fn publish(
    store: &SigningStore,
    generation: u64,
    validity: Validity,
    key_set: Vec<SigningKey>,
    challenges: &ChallengeStore,
) -> Result<(), SigningError> {
    store.publish(
        generation,
        1,
        validity,
        vec![ZoneKeys {
            origin: name(""),
            service: Some("example".to_owned()),
            dnskey_ttl: 60,
            keys: key_set,
        }],
        challenges.snapshot(),
    )
}

fn authority(store: Arc<SigningStore>) -> Arc<StaticAuthority> {
    Arc::new(
        StaticAuthority::new(name(""), records())
            .unwrap()
            .with_signing(store, 1),
    )
}

fn request(label: &str, qtype: u16, dnssec: bool) -> Vec<u8> {
    let mut packet = vec![0x51, 0x10, 1, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(dnssec)];
    let name = name(label).to_string();
    for label in name.trim_end_matches('.').split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.bytes());
    }
    packet.push(0);
    packet.extend(qtype.to_be_bytes());
    packet.extend(1u16.to_be_bytes());
    if dnssec {
        packet.extend([0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
    }
    packet
}

fn exchange(address: SocketAddr, packet: &[u8], transport: Transport) -> Vec<u8> {
    match transport {
        Transport::Udp => {
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            client.set_read_timeout(Some(TIMEOUT)).unwrap();
            client.connect(address).unwrap();
            client.send(packet).unwrap();
            let mut answer = vec![0; 4096];
            let length = client.recv(&mut answer).unwrap();
            answer.truncate(length);
            answer
        }
        Transport::Tcp => {
            let mut stream = TcpStream::connect_timeout(&address, TIMEOUT).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            stream
                .write_all(&(packet.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(packet).unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).unwrap();
            let mut answer = vec![0; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut answer).unwrap();
            answer
        }
    }
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        result.push(ALPHABET[(a >> 2) as usize] as char);
        result.push(ALPHABET[((a & 3) << 4 | b >> 4) as usize] as char);
        result.push(if chunk.len() > 1 {
            ALPHABET[((b & 15) << 2 | c >> 6) as usize] as char
        } else {
            '='
        });
        result.push(if chunk.len() > 2 {
            ALPHABET[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    result
}

struct Capture(PathBuf);

impl Capture {
    fn new() -> Self {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "traffic-router-dnssec-{}-{time}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verify(capture: &Capture, time: u64) -> std::process::Output {
    Command::new("python3")
        .arg("-B")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oracle/cases/10/verify.py"
        ))
        .arg(&capture.0)
        .arg("--epoch")
        .arg(time.to_string())
        .arg("--require-wildcard-proof")
        .output()
        .unwrap()
}

#[test]
fn signed_loopback_answers_validate_against_the_explicit_anchor() {
    let mut tags = Vec::new();
    let ksk = keys(&mut tags, KeyRole::KeySigning);
    let anchor = base64(ksk.dnskey_rdata());
    let store = Arc::new(SigningStore::new(|| EPOCH));
    publish(
        &store,
        1,
        WINDOW,
        vec![ksk, keys(&mut tags, KeyRole::ZoneSigning)],
        &ChallengeStore::default(),
    )
    .unwrap();
    let server = DnsServer::start("127.0.0.1:0".parse().unwrap(), authority(store)).unwrap();
    let address = server.local_addr();
    let capture = Capture::new();
    fs::write(capture.0.join("trust-anchor.rdata"), anchor).unwrap();

    let cases = [
        ("key", "", 48, true),
        ("positive", "alpha", 1, true),
        ("wildcard", "expand.wild", 1, true),
        ("nodata", "alpha", 28, true),
        ("nxdomain", "between", 1, true),
        ("empty-nonterminal", "ent", 1, true),
        ("alias-nodata", "alias", 28, true),
        ("positive-no-do", "alpha", 1, false),
        ("sigonly", "alpha", 46, false),
    ];
    for (sample, label, qtype, dnssec) in cases {
        let packet = request(label, qtype, dnssec);
        let tcp = exchange(address, &packet, Transport::Tcp);
        let udp = exchange(address, &packet, Transport::Udp);
        // Signature-only requests without EDNS use a 512-byte UDP envelope.
        if sample != "sigonly" {
            assert_eq!(tcp, udp, "{sample}");
        }
        if sample == "empty-nonterminal" {
            assert_eq!(tcp[3] & 15, 0);
            assert_eq!(tcp[6..8], [0, 0]);
        } else if sample == "positive-no-do" {
            assert_eq!(tcp[6..8], [0, 1]);
        } else if sample == "sigonly" {
            assert_eq!(tcp[6..8], [0, 2]);
        }
        fs::write(capture.0.join(format!("{sample}.wire")), tcp).unwrap();
    }

    let verified = verify(&capture, EPOCH);
    assert!(
        verified.status.success(),
        "independent validation failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(!verify(&capture, u64::from(END) + 60).status.success());
    verify_terminal_negatives_and_remove_wildcard_proof(&capture);
    let absent_proof = verify(&capture, EPOCH);
    assert!(!absent_proof.status.success());
    assert!(
        String::from_utf8_lossy(&absent_proof.stderr).contains("next-closer denial proof missing")
    );
    server.shutdown().unwrap();
}

fn verify_terminal_negatives_and_remove_wildcard_proof(capture: &Capture) {
    let output = Command::new("python3")
        .arg("-B")
        .arg("-c")
        .arg(r#"
import base64, importlib.util, struct, sys
from pathlib import Path

spec = importlib.util.spec_from_file_location('verifier', sys.argv[1])
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
capture = Path(sys.argv[2])
now = int(sys.argv[3])
anchor = base64.b64decode((capture / 'trust-anchor.rdata').read_text())
origin, keys = v.trusted_keys(capture / 'key.wire', anchor, now)

rcode, target, _, sections = v.message(capture / 'empty-nonterminal.wire')
assert rcode == 0 and not sections[0]
v.validate(sections, keys, now)
intervals = [(owner, v.name(data, 0)[0]) for owner, kind, _, _, data in sections[1] if kind == v.NSEC]
assert any(v.includes_interval(owner, next_name, target)
           and len(next_name) > len(target) and next_name[-len(target):] == target
           for owner, next_name in intervals)

rcode, alias, qtype, sections = v.message(capture / 'alias-nodata.wire')
assert rcode == 0 and qtype == v.AAAA
_, records = v.validate(sections, keys, now)
target, _ = v.name(records[alias, v.CNAME, 1][0][1], 0)
assert target == (b'alpha',) + origin
_, nsec = records[target, v.NSEC, 1][0]
_, end = v.name(nsec, 0)
assert v.bitmap_has(nsec[end:], v.A) and not v.bitmap_has(nsec[end:], v.AAAA)

# Keep the signed wildcard answer bytes and remove its authority and OPT.
wire = capture / 'wildcard.wire'
data = bytearray(wire.read_bytes())
answer_count = int.from_bytes(data[6:8])
_, offset = v.name(data, 12)
offset += 4
for _ in range(answer_count):
    _, offset = v.name(data, offset)
    rdlength, = struct.unpack_from('!H', data, offset + 8)
    offset += 10 + rdlength
data[8:12] = bytes(4)
wire.write_bytes(data[:offset])
"#)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../oracle/cases/10/verify.py"))
        .arg(&capture.0)
        .arg(EPOCH.to_string())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "terminal denial validation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn held_query(typ: u16, label: &str) -> Query {
    let peer = "127.0.0.1".parse().unwrap();
    Query {
        question: Question {
            name: name(label),
            qtype: typ,
            qclass: 1,
        },
        client: peer,
        peer,
        transport: Transport::Udp,
        do_bit: true,
    }
}

#[test]
fn rollover_pins_the_older_keyset_and_validity_limits_serving() {
    let mut tags = Vec::new();
    let keys1 = [
        keys(&mut tags, KeyRole::KeySigning),
        keys(&mut tags, KeyRole::ZoneSigning),
    ];
    let keys2 = [
        keys(&mut tags, KeyRole::KeySigning),
        keys(&mut tags, KeyRole::ZoneSigning),
    ];
    let now = Arc::new(AtomicU64::new(EPOCH));
    let clock = Arc::clone(&now);
    let store = Arc::new(SigningStore::new(move || clock.load(Ordering::Relaxed)));
    let challenges = ChallengeStore::default();
    publish(&store, 1, WINDOW, keys1.clone().into(), &challenges).unwrap();
    let authority = authority(Arc::clone(&store));
    let server = DnsServer::start("127.0.0.1:0".parse().unwrap(), authority.clone()).unwrap();
    let address = server.local_addr();
    let packet = request("", 48, true);
    let capture = Capture::new();
    fs::write(
        capture.0.join("trust-anchor.rdata"),
        base64(keys1[0].dnskey_rdata()),
    )
    .unwrap();
    fs::write(
        capture.0.join("trust-anchor-rotated.rdata"),
        base64(keys2[0].dnskey_rdata()),
    )
    .unwrap();
    let lower = exchange(address, &packet, Transport::Tcp);
    fs::write(capture.0.join("key.wire"), &lower).unwrap();
    let positive = request("alpha", 1, true);
    let pinned = authority.pin().unwrap();
    let before = pinned.resolve(&held_query(48, ""));

    assert_eq!(
        publish(
            &store,
            2,
            WINDOW,
            vec![generated(KeyRole::KeySigning)],
            &challenges
        ),
        Err(SigningError::InvalidKey)
    );
    assert_eq!(store.generation(), Some(1));
    assert_eq!(lower, exchange(address, &packet, Transport::Tcp));
    let overlap = keys1.iter().chain(&keys2).cloned().collect();
    publish(&store, 2, WINDOW, overlap, &challenges).unwrap();
    let overlapping = authority.resolve(&held_query(48, ""));
    assert_eq!(
        overlapping
            .answers
            .iter()
            .filter(|record| record.data.record_type() == 48)
            .count(),
        4
    );
    assert_eq!(
        overlapping
            .answers
            .iter()
            .filter(|record| record.data.record_type() == 46)
            .count(),
        2
    );

    fs::write(
        capture.0.join("overlap-key.wire"),
        exchange(address, &packet, Transport::Tcp),
    )
    .unwrap();
    fs::write(
        capture.0.join("overlap-positive.wire"),
        exchange(address, &positive, Transport::Udp),
    )
    .unwrap();

    publish(&store, 3, WINDOW, keys2.into(), &challenges).unwrap();
    let rotated = exchange(address, &packet, Transport::Tcp);
    assert_ne!(lower, rotated);
    fs::write(capture.0.join("rotated-key.wire"), rotated).unwrap();
    fs::write(
        capture.0.join("rotated-positive.wire"),
        exchange(address, &positive, Transport::Udp),
    )
    .unwrap();
    assert_eq!(before, pinned.resolve(&held_query(48, "")));
    let held = traffic_router::dns::wire::respond(
        &*pinned,
        &positive,
        "127.0.0.1".parse().unwrap(),
        Transport::Udp,
    )
    .unwrap();
    fs::write(capture.0.join("pinned-positive-after-rotation.wire"), held).unwrap();
    let script = r#"
import base64, runpy, sys
from pathlib import Path
module = runpy.run_path(sys.argv[1])
directory, now = Path(sys.argv[2]), int(sys.argv[3])
anchor = base64.b64decode((directory / 'trust-anchor.rdata').read_text())
origin, previous = module['trusted_keys'](directory / 'key.wire', anchor, now)
module['verify_rollover'](directory, origin, anchor, previous, now)
"#;
    let verified = Command::new("python3")
        .arg("-B")
        .args([
            "-c",
            script,
            concat!(env!("CARGO_MANIFEST_DIR"), "/../oracle/cases/10/verify.py"),
        ])
        .arg(&capture.0)
        .arg(EPOCH.to_string())
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "independent rollover validation failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    now.store(u64::from(END) - 5, Ordering::Relaxed);
    assert!(
        authority
            .resolve(&held_query(1, "alpha"))
            .answers
            .iter()
            .all(|record| record.ttl == 5)
    );

    now.store(u64::from(END), Ordering::Relaxed);
    assert_eq!(
        exchange(address, &request("alpha", 1, false), Transport::Udp)[3] & 15,
        2
    );
    assert_eq!(pinned.resolve(&held_query(48, "")).rcode, 2);
    now.store(u64::from(INCEPTION) - 1, Ordering::Relaxed);
    assert_eq!(
        exchange(address, &request("alpha", 1, true), Transport::Tcp)[3] & 15,
        2
    );
    server.shutdown().unwrap();
}

#[test]
fn challenge_refresh_rebuilds_proofs_without_changing_pinned_or_base_records() {
    let mut tags = Vec::new();
    let keys = [
        keys(&mut tags, KeyRole::KeySigning),
        keys(&mut tags, KeyRole::ZoneSigning),
    ];
    let challenge = ChallengeStore::default();
    let store = Arc::new(SigningStore::new(|| EPOCH));
    publish(&store, 1, WINDOW, keys.to_vec(), &challenge).unwrap();
    let mut configured = records();
    let delegated = "_acme-challenge.alias";
    configured.push(record(delegated, RData::Cname(name("alpha"))));
    let authority = Arc::new(
        StaticAuthority::new(name(""), configured)
            .unwrap()
            .with_signing(Arc::clone(&store), 1),
    );
    let server = DnsServer::start("127.0.0.1:0".parse().unwrap(), authority.clone()).unwrap();
    let client = server.local_addr();
    let challenge_request = request("_acme-challenge", 16, true);
    let positive_request = request("alpha", 1, true);
    let unaffected = exchange(client, &positive_request, Transport::Udp);
    let absent = exchange(client, &challenge_request, Transport::Tcp);
    assert_eq!(absent[3] & 15, 3);

    let delegated_request = request(delegated, 255, true);
    let initial_delegation = exchange(client, &delegated_request, Transport::Tcp);
    assert_eq!(initial_delegation[3] & 15, 0);
    challenge
        .refresh(
            1,
            br#"{"response":[
                {"fqdn":"_acme-challenge.s9.example.test.","record":"disposable-token","xmlId":"example"},
                {"fqdn":"_acme-challenge.alias.s9.example.test.","record":"conflicting-token","xmlId":"example"}
            ]}"#,
        )
        .unwrap();
    publish(&store, 2, WINDOW, keys.to_vec(), &challenge).unwrap();
    let added = exchange(client, &challenge_request, Transport::Tcp);
    assert_eq!(added[3] & 15, 0);
    assert_eq!(added[6..8], [0, 2]);
    assert!(
        added
            .windows(b"disposable-token".len())
            .any(|window| window == b"disposable-token")
    );
    assert_eq!(
        unaffected,
        exchange(client, &positive_request, Transport::Udp)
    );
    assert_eq!(
        initial_delegation,
        exchange(client, &delegated_request, Transport::Udp)
    );
    let delegated = authority.resolve(&held_query(255, delegated));
    assert!(
        delegated
            .answers
            .iter()
            .any(|record| matches!(record.data, RData::Cname(_)))
    );
    assert!(
        !delegated
            .answers
            .iter()
            .any(|record| matches!(record.data, RData::Txt(_)))
    );
    let pinned = authority.pin().unwrap();

    assert!(
        challenge
            .refresh(2, br#"{"response":[{"fqdn":"incomplete"#)
            .is_err()
    );
    assert_eq!(added, exchange(client, &challenge_request, Transport::Tcp));
    assert_eq!(store.generation(), Some(2));

    challenge.refresh(2, br#"{"response":[{"fqdn":"_acme-challenge.s9.example.test.","record":"","xmlId":"example"}]}"#).unwrap();
    publish(&store, 3, WINDOW, keys.into(), &challenge).unwrap();
    assert_eq!(absent, exchange(client, &challenge_request, Transport::Udp));
    assert_eq!(
        unaffected,
        exchange(client, &positive_request, Transport::Udp)
    );
    let prior = pinned.resolve(&held_query(16, "_acme-challenge"));
    assert!(
        prior
            .answers
            .iter()
            .any(|record| record.data == RData::Txt(vec![b"disposable-token".to_vec()]))
    );
    server.shutdown().unwrap();
}

#[test]
fn configured_authority_signs_live_cache_answers_and_fails_closed_without_a_matching_view() {
    assert_configured_signed_routing(false);
}

#[test]
fn configured_cname_bypass_requires_both_address_families_to_be_unavailable() {
    assert_configured_signed_routing(true);
}

fn assert_configured_signed_routing(with_bypass: bool) {
    use traffic_router::{
        dns::TrafficAuthority,
        federation::FederationStore,
        feeds::{FeedKind, Publisher},
        location::{CoverageKind, CoverageTable, NoGeo},
    };
    let mut config: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../oracle/cases/09/crconfig.json")).unwrap();
    config["config"]["dnssec.enabled"] = true.into();
    if !with_bypass {
        config["deliveryServices"]["dns-test"]
            .as_object_mut()
            .unwrap()
            .remove("bypassDestination");
    }
    let generation = config["stats"]["date"].as_u64().unwrap();
    let mut publisher = Publisher::new(1024 * 1024, None);
    let config_ticket = publisher.begin(FeedKind::Config, "lab".into(), 1).unwrap();
    let prepared = config_ticket
        .prepare_config(
            serde_json::to_vec(&config).unwrap(),
            publisher.max_feed_bytes(),
        )
        .unwrap();
    publisher.commit_config(prepared, 1).unwrap();
    let health = publisher.begin(FeedKind::Health, "lab".into(), 2).unwrap();
    publisher
        .commit_health(
            health,
            include_bytes!("../../oracle/cases/09/state-a.json").to_vec(),
            2,
        )
        .unwrap();
    let coverage = CoverageTable::from_slice(
        include_bytes!("../../oracle/cases/09/coverage.json"),
        CoverageKind::Regular,
    )
    .unwrap();
    let store = Arc::new(SigningStore::new(|| EPOCH));
    let authority = Arc::new(
        TrafficAuthority::new(
            publisher.reader(),
            Arc::new(coverage),
            Arc::new(NoGeo),
            Arc::new(FederationStore::default()),
            "testing-tr-01".into(),
        )
        .with_signing(Arc::clone(&store)),
    );
    let server = DnsServer::start("127.0.0.1:0".parse().unwrap(), authority.clone()).unwrap();
    let address = server.local_addr();
    let known: serde_json::Value = serde_json::from_str(
        include_str!("../../oracle/cases/09/java-dynamic-wire.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let request: Vec<_> = known["request_hex"]
        .as_str()
        .unwrap()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| u8::from_str_radix(std::str::from_utf8(bytes).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(exchange(address, &request, Transport::Udp)[3] & 15, 2);

    let origin: Name = "dns-test.thecdn.example.com.".parse().unwrap();
    let mut tags = Vec::new();
    let material = [
        keys(&mut tags, KeyRole::KeySigning),
        keys(&mut tags, KeyRole::ZoneSigning),
    ];
    let zones = || {
        vec![ZoneKeys {
            origin: origin.clone(),
            service: Some("dns-test".into()),
            dnskey_ttl: 60,
            keys: material.to_vec(),
        }]
    };
    let challenges = ChallengeStore::default();
    store
        .publish(1, generation - 1, WINDOW, zones(), challenges.snapshot())
        .unwrap();
    assert_eq!(exchange(address, &request, Transport::Tcp)[3] & 15, 2);
    store
        .publish(2, generation, WINDOW, zones(), challenges.snapshot())
        .unwrap();
    let routed = exchange(address, &request, Transport::Tcp);
    assert_eq!(routed[3] & 15, 0);
    assert_eq!(routed[6..8], [0, 1]);

    let mut query = held_query(1, "");
    query.question.name = "edge.dns-test.thecdn.example.com.".parse().unwrap();
    query.client = "192.0.2.10".parse().unwrap();
    let signed = authority.resolve(&query);
    assert_eq!(signed.rcode, 0);
    assert!(
        signed
            .answers
            .iter()
            .any(|record| record.data.record_type() == 46)
    );
    assert!(
        signed
            .answers
            .iter()
            .any(|record| record.data == RData::A("192.0.2.21".parse().unwrap()))
    );

    let health = publisher.begin(FeedKind::Health, "lab".into(), 3).unwrap();
    publisher
        .commit_health(
            health,
            include_bytes!("../../oracle/cases/09/state-b.json").to_vec(),
            3,
        )
        .unwrap();
    let refreshed = authority.resolve(&query);
    assert!(
        refreshed
            .answers
            .iter()
            .any(|record| record.data == RData::A("192.0.2.22".parse().unwrap()))
    );
    assert_ne!(signed.answers, refreshed.answers);
    for (generation, live, absent) in [(4, 28u16, 1u16), (5, 1, 28)] {
        let mut health: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../oracle/cases/09/state-a.json")).unwrap();
        let cache = &mut health["caches"]["edge-cache-000"];
        cache["ipv4Available"] = (live == 1).into();
        cache["ipv6Available"] = (live == 28).into();
        let ticket = publisher
            .begin(FeedKind::Health, "lab".into(), generation)
            .unwrap();
        publisher
            .commit_health(ticket, serde_json::to_vec(&health).unwrap(), generation)
            .unwrap();

        let mut packet = request.clone();
        let qtype_offset = 12 + query.question.name.to_string().len() + 1;
        packet[qtype_offset + 11] |= 0x80; // EDNS DO alongside the fixture's ECS address.
        packet[qtype_offset..qtype_offset + 2].copy_from_slice(&live.to_be_bytes());
        let present = exchange(address, &packet, Transport::Tcp);
        assert_eq!(present[3] & 15, 0);
        assert_eq!(present[6..8], [0, 2]);
        assert_eq!(present, exchange(address, &packet, Transport::Udp));
        packet[qtype_offset..qtype_offset + 2].copy_from_slice(&absent.to_be_bytes());
        let negative = exchange(address, &packet, Transport::Tcp);
        assert_eq!(negative[3] & 15, 0, "live family {live}, queried {absent}");
        assert_eq!(
            negative[6..8],
            [0, 0],
            "live family {live}, queried {absent}"
        );
        assert_eq!(negative, exchange(address, &packet, Transport::Udp));

        query.question.qtype = absent;
        let denial = authority.resolve(&query);
        let exact = denial
            .authority
            .iter()
            .find(|record| record.owner == query.question.name && record.data.record_type() == 47)
            .expect("address-family NODATA requires an exact-owner NSEC");
        let RData::Opaque { data, .. } = &exact.data else {
            unreachable!();
        };
        let bitmap = data.iter().position(|byte| *byte == 0).unwrap() + 3;
        let has_type = |typ: u16| data[bitmap + usize::from(typ / 8)] & (0x80 >> (typ % 8)) != 0;
        assert!(has_type(live) && !has_type(absent));
    }
    if with_bypass {
        let mut health: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../oracle/cases/09/state-a.json")).unwrap();
        let cache = &mut health["caches"]["edge-cache-000"];
        cache["ipv4Available"] = false.into();
        cache["ipv6Available"] = false.into();
        let ticket = publisher.begin(FeedKind::Health, "lab".into(), 6).unwrap();
        publisher
            .commit_health(ticket, serde_json::to_vec(&health).unwrap(), 6)
            .unwrap();
        let mut packet = request.clone();
        let qtype_offset = 12 + query.question.name.to_string().len() + 1;
        packet[qtype_offset + 11] |= 0x80;
        let target: Name = "www.example.com.".parse().unwrap();
        let mut aliases = Vec::new();
        for kind in [1u16, 28] {
            packet[qtype_offset..qtype_offset + 2].copy_from_slice(&kind.to_be_bytes());
            let reply = exchange(address, &packet, Transport::Tcp);
            assert_eq!(reply[3] & 15, 0);
            assert_eq!(reply[6..8], [0, 2]);
            assert_eq!(reply, exchange(address, &packet, Transport::Udp));
            query.question.qtype = kind;
            let signed = authority.resolve(&query);
            assert_eq!(signed.answers.len(), 2);
            assert_eq!(signed.answers[0].data, RData::Cname(target.clone()));
            let RData::Opaque { rtype, data } = &signed.answers[1].data else {
                panic!("CNAME is missing its RRSIG");
            };
            assert_eq!((*rtype, &data[..2]), (46, &[0, 5][..]));
            aliases.push(signed.answers);
        }
        assert_eq!(aliases[0], aliases[1]);
    }
    server.shutdown().unwrap();
}
