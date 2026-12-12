use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, mpsc};
use std::thread;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use serde_json::{Value, json};
use traffic_router::feeds::{
    Cancellation, FetchRequest, FetchResponse, Method, OpsClient, Transport,
};
use traffic_router::http::decide;
use traffic_router::http::wire::WireResponse;
use traffic_router::location::{CoverageKind, CoverageTable, LocationResolver, NoGeo};
use traffic_router::tls::{HttpsLoopback, HttpsPublisher, TlsError};
use x509_parser::parse_x509_certificate;

const EXACT: &str = "secure.fixture.test";
const WILDCARD: &str = "edge.branch.fixture.test";
const DEFAULT: &str = "default.invalid";
const SERVICE: &str = "secure-service";
const BASE: u64 = 1465084800;
const LIMIT: usize = 1024 * 1024;
const CERT_URL: &str = "http://127.0.0.1/api/5.0/cdns/name/thecdn/sslkeys";
const LOGIN_URL: &str = "http://127.0.0.1/api/5.0/user/login";
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
static JAVA: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_slice(include_bytes!("../../oracle/cases/11/java-expected.json")).unwrap()
});

fn java(case: &str) -> &Value {
    JAVA["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == case)
        .unwrap_or_else(|| panic!("missing Java {case} observation"))
}

struct Lab(PathBuf);

impl Lab {
    fn generate() -> Self {
        let count = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("traffic-router-s11-{}-{count}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let lab = Self(path);
        let generator =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../oracle/cases/11/generate.sh");
        let status = Command::new("bash")
            .arg(generator)
            .arg(&lab.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "disposable certificate generator failed");
        lab
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    fn chain(&self, name: &str, reversed: bool) -> Vec<u8> {
        let (leaf, issuer) = (
            self.bytes(&format!("{name}.pem")),
            self.bytes("issuing.pem"),
        );
        if reversed {
            [issuer, leaf].concat()
        } else {
            [leaf, issuer].concat()
        }
    }

    fn feed(&self, leaf: &str, key: &str, reversed: bool) -> Vec<u8> {
        let certificate = |service: &str, host: &str, leaf: &str, key: &str, reversed| {
            json!({
                "deliveryservice": service,
                "hostname": host,
                "certificate": {
                    "crt": STANDARD.encode(self.chain(leaf, reversed)),
                    "key": STANDARD.encode(self.bytes(&format!("{key}.key"))),
                }
            })
        };
        serde_json::to_vec(&json!({"response":[
            certificate(SERVICE, EXACT, leaf, key, reversed),
            certificate("wildcard-service", "*.branch.fixture.test", "wildcard", "wildcard", false),
        ]}))
        .unwrap()
    }

    fn publisher(&self) -> HttpsPublisher {
        HttpsPublisher::new(
            LIMIT,
            DEFAULT,
            &self.chain("fallback", false),
            &self.bytes("fallback.key"),
            UnixTime::now(),
        )
        .unwrap()
    }

    fn client(&self, sni: bool, expect_default_cert: bool) -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&self.bytes("root.pem")).unwrap())
            .unwrap();
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let mut config = if expect_default_cert {
            let normal = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(ExpectDefaultName(normal)))
                .with_no_client_auth()
        } else {
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        config.enable_sni = sni;
        config.resumption = rustls::client::Resumption::disabled();
        Arc::new(config)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The Java oracle also makes a trust-only observation of the fallback chain.
/// Here the client expects the known default DNS name while emitting unknown SNI.
#[derive(Debug)]
struct ExpectDefaultName(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for ExpectDefaultName {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.0.verify_server_cert(
            end_entity,
            intermediates,
            &ServerName::try_from(DEFAULT).unwrap(),
            ocsp,
            now,
        )
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, certificate, signed)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, certificate, signed)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

fn configuration(generation: u64, accept_https: Option<Value>) -> Vec<u8> {
    let mut config: Value =
        serde_json::from_slice(include_bytes!("../../oracle/cases/08/crconfig.json")).unwrap();
    if let Some(accept_https) = accept_https {
        let mut service = config["deliveryServices"]["http-only-test"].clone();
        service["protocol"]["acceptHttps"] = accept_https;
        service["sslEnabled"] = json!(true);
        service["domains"] = json!([EXACT]);
        service["matchsets"] = json!([{"protocol":"HTTP","matchlist":[{"match-type":"HOST","regex":r"secure\.fixture\.test"}]}]);
        config["deliveryServices"][SERVICE] = service;
        let cache = &mut config["contentServers"]["edge-cache-001"]["deliveryServices"];
        cache[SERVICE] = cache["http-only-test"].clone();
    }
    config["stats"]["date"] = json!(generation);
    serde_json::to_vec(&config).unwrap()
}

fn publish(lab: &Lab) -> HttpsPublisher {
    let mut publisher = lab.publisher();
    publisher
        .accept_config(configuration(BASE, None), 1, UnixTime::now())
        .unwrap();
    publisher
        .accept_health(
            include_bytes!("../../oracle/cases/08/crstates.json").to_vec(),
            2,
        )
        .unwrap();
    publisher
}

type Connection = BufReader<StreamOwned<ClientConnection, TcpStream>>;

fn handshake(config: Arc<ClientConfig>, socket: TcpStream, sni: &str) -> io::Result<Connection> {
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    let conn =
        ClientConnection::new(config, ServerName::try_from(sni.to_owned()).unwrap()).unwrap();
    let mut stream = StreamOwned::new(conn, socket);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(BufReader::new(stream))
}

fn connect(config: Arc<ClientConfig>, address: SocketAddr, sni: &str) -> io::Result<Connection> {
    handshake(config, TcpStream::connect(address)?, sni)
}

fn public_fingerprint(certificate: &CertificateDer<'_>) -> String {
    let mut command = Command::new("openssl")
        .args(["dgst", "-sha256", "-binary"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    command
        .stdin
        .take()
        .unwrap()
        .write_all(certificate.as_ref())
        .unwrap();
    let digest = command.wait_with_output().unwrap();
    assert!(digest.status.success() && digest.stdout.len() == 32);
    digest
        .stdout
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn assert_chain(connection: &Connection, lab: &Lab, leaf: &str, case: &str) {
    let session = &connection.get_ref().conn;
    assert_eq!(
        session.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let shown = session.peer_certificates().unwrap();
    let expected = CertificateDer::pem_slice_iter(&lab.chain(leaf, false))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(shown, expected);
    let serials: Vec<_> = shown
        .iter()
        .map(|cert| {
            parse_x509_certificate(cert.as_ref())
                .unwrap()
                .1
                .raw_serial()[0]
        })
        .collect();
    let observed = java(case);
    assert_eq!(observed["handshake"], "accepted");
    assert_eq!(observed["tls"], "TLSv1.3");
    assert_eq!(json!(serials), observed["chain_serials"], "{case}");
    let fingerprints: Vec<_> = shown.iter().map(public_fingerprint).collect();
    println!("{case}: Java chain serials {serials:?}, TLSv1.3, public SHA-256 {fingerprints:?}");
}

fn response(connection: &mut Connection, host: &str, path: &str, close: bool) -> (String, Vec<u8>) {
    let connection_mode = if close { "close" } else { "keep-alive" };
    write!(
        connection.get_mut(),
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: {connection_mode}\r\n\r\n"
    )
    .unwrap();
    connection.get_mut().flush().unwrap();
    let mut header = String::new();
    loop {
        let mut line = String::new();
        assert_ne!(
            connection.read_line(&mut line).unwrap(),
            0,
            "HTTP response incomplete"
        );
        header.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let length: usize = header
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut body = vec![0; length];
    connection.read_exact(&mut body).unwrap();
    (header, body)
}

#[test]
fn case_11_1_checks_affected_config_and_routes_over_verified_sni() {
    let lab = Lab::generate();
    let mut publisher = publish(&lab);
    let reader = publisher.reader();
    let old = reader.load();
    assert_eq!(JAVA["config"]["required_service"], SERVICE);
    assert_eq!(JAVA["config"]["baseline_generation"], BASE);
    assert_eq!(JAVA["config"]["candidate_generation"], BASE + 1);
    assert_eq!(
        java("config-missing-required-certificate")["accepted"],
        false
    );
    assert_eq!(
        java("config-matched-delivery-service-certificate")["accepted"],
        true
    );
    let numeric_candidate = configuration(BASE + 1, Some(json!(1)));
    for candidate in [
        configuration(BASE + 1, Some(json!(true))),
        numeric_candidate.clone(),
    ] {
        assert!(
            matches!(publisher.accept_config(candidate, 3, UnixTime::now()),
            Err(TlsError::MissingService(name)) if name == SERVICE)
        );
        assert!(Arc::ptr_eq(&old, &reader.load()));
    }
    assert_eq!(
        old.routing.as_ref().unwrap().config_stamp().generation,
        BASE
    );

    publisher
        .refresh_identities(1, &lab.feed("exact-a", "exact-a", false), UnixTime::now())
        .unwrap();
    publisher
        .accept_config(numeric_candidate, 4, UnixTime::now())
        .unwrap();
    assert_eq!(
        reader
            .load()
            .routing
            .as_ref()
            .unwrap()
            .config_stamp()
            .generation,
        BASE + 1
    );
    let mut coverage: Value =
        serde_json::from_slice(include_bytes!("../../oracle/cases/08/czf.json")).unwrap();
    coverage["coverageZones"]["location-0"]["network"] = json!(["127.0.0.0/8"]);
    let regular = CoverageTable::from_value(&coverage, CoverageKind::Regular).unwrap();
    let deep = CoverageTable::default();
    let server = HttpsLoopback::bind(reader, move |request, identities, view| {
        if request.raw_uri == "/ready" {
            return WireResponse::empty(200);
        }
        assert_eq!(request.peer, Ipv4Addr::LOCALHOST);
        let resolver = LocationResolver::new(&regular, &deep, &NoGeo);
        let request = request.route_request().unwrap();
        let decision = decide(
            view.unwrap(),
            &resolver,
            &request,
            |service| identities.has_service(service, UnixTime::now()),
            |_| 0,
        )
        .unwrap();
        WireResponse::from(decision.response)
    })
    .unwrap();

    let mut exact = connect(lab.client(true, false), server.address, EXACT).unwrap();
    assert_chain(&exact, &lab, "exact-a", "exact-a");
    let (headers, _) = response(&mut exact, EXACT, "/stuff", true);
    assert!(headers.starts_with("HTTP/1.1 302 \r\n"));
    assert!(
        headers.contains(
            "Location: https://edge-cache-001.http-only-test.thecdn.example.com/stuff\r\n"
        ),
        "{headers}"
    );
    let mut wildcard = connect(lab.client(true, false), server.address, WILDCARD).unwrap();
    assert_chain(&wildcard, &lab, "wildcard", "wildcard");
    assert!(
        response(&mut wildcard, WILDCARD, "/ready", true)
            .0
            .starts_with("HTTP/1.1 200 \r\n")
    );
    let mut no_sni = connect(lab.client(false, false), server.address, DEFAULT).unwrap();
    assert_chain(&no_sni, &lab, "fallback", "no-sni");
    assert!(
        response(&mut no_sni, DEFAULT, "/ready", true)
            .0
            .starts_with("HTTP/1.1 200 \r\n")
    );
    let mut unknown = connect(
        lab.client(true, true),
        server.address,
        "unknown.fixture.test",
    )
    .unwrap();
    assert_chain(&unknown, &lab, "fallback", "unknown-sni");
    assert!(
        response(&mut unknown, DEFAULT, "/ready", true)
            .0
            .starts_with("HTTP/1.1 200 \r\n")
    );
    assert!(
        connect(
            lab.client(true, false),
            server.address,
            "unknown.fixture.test"
        )
        .is_err()
    );
    server.shutdown().unwrap();
}

struct ScriptedPoll(VecDeque<(Method, &'static str, FetchResponse)>);

impl Transport for ScriptedPoll {
    fn send(&mut self, request: &FetchRequest<'_>, _: &Cancellation) -> io::Result<FetchResponse> {
        let (method, endpoint, reply) = self.0.pop_front().unwrap();
        assert_eq!(request.method, method);
        assert_eq!(request.url, endpoint);
        if method == Method::Get {
            assert!(request.headers.contains_key("Cookie"));
        }
        Ok(reply)
    }
}

#[test]
fn case_11_2_rejects_bad_candidate_or_poll_without_losing_live_identity() {
    let lab = Lab::generate();
    let mut publisher = publish(&lab);
    publisher
        .refresh_identities(
            1,
            &lab.feed("exact-a", "exact-a-pkcs1", false),
            UnixTime::now(),
        )
        .unwrap();
    publisher
        .accept_config(
            configuration(BASE + 1, Some(json!(true))),
            4,
            UnixTime::now(),
        )
        .unwrap();
    let reader = publisher.reader();
    let accepted = reader.load();
    let server = HttpsLoopback::bind(reader.clone(), |_, _, _| WireResponse::empty(200)).unwrap();
    let unix = UnixTime::now();
    assert_eq!(java("import-correct")["accepted"], true);
    assert_eq!(java("import-pkcs1")["accepted"], true);
    assert_eq!(java("import-expired")["accepted"], false);
    assert_eq!(java("import-mismatched-key")["accepted"], false);
    assert_eq!(java("import-reversed-chain")["accepted"], true);
    assert_eq!(
        java("fresh-after-reversed-import-verify-name")["handshake"],
        "rejected"
    );
    assert!(matches!(
        publisher.refresh_identities(2, &lab.feed("exact-b", "fallback", false), unix),
        Err(TlsError::Identity {
            reason: "private key does not match the leaf certificate",
            ..
        })
    ));
    assert!(
        publisher
            .refresh_identities(2, &lab.feed("exact-b", "exact-b", true), unix)
            .is_err()
    );

    assert!(matches!(
        publisher.refresh_identities(2, &lab.feed("expired", "exact-a", false), unix),
        Err(TlsError::Identity {
            reason: "certificate chain is outside its validity interval",
            ..
        })
    ));
    assert!(
        matches!(publisher.refresh_identities(2, br#"{"response":[]}"#, unix), Err(TlsError::MissingService(name)) if name == SERVICE)
    );
    assert!(Arc::ptr_eq(&accepted, &reader.load()));

    let mut ops = OpsClient::new(
        LOGIN_URL.into(),
        b"{}".to_vec(),
        Duration::from_secs(2),
        LIMIT,
    );
    let mut transport = ScriptedPoll(VecDeque::from([
        (
            Method::Post,
            LOGIN_URL,
            FetchResponse {
                status: 200,
                headers: BTreeMap::from([("set-cookie".into(), "fixture=disposable".into())]),
                body: Vec::new(),
            },
        ),
        (
            Method::Get,
            CERT_URL,
            FetchResponse {
                status: 503,
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        ),
        (
            Method::Get,
            CERT_URL,
            FetchResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: b"{".to_vec(),
            },
        ),
        (
            Method::Get,
            CERT_URL,
            FetchResponse {
                status: 304,
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        ),
        (
            Method::Get,
            CERT_URL,
            FetchResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: lab.feed("exact-b", "exact-b", false),
            },
        ),
    ]));
    let cancel = Cancellation::default();
    for attempt in 0..3 {
        let actual =
            publisher.poll_identities(2, unix, &mut ops, CERT_URL, &mut transport, &cancel);
        assert!(matches!(
            (attempt, actual),
            (0, Err(TlsError::Poll)) | (1, Err(TlsError::InvalidFeed)) | (2, Ok(false))
        ));
        assert!(Arc::ptr_eq(&accepted, &reader.load()));
        let mut still_a = connect(lab.client(true, false), server.address, EXACT).unwrap();
        let comparison = if attempt == 1 {
            "fresh-after-malformed-poll"
        } else {
            "fresh-during-failed-poll"
        };
        assert_chain(&still_a, &lab, "exact-a", comparison);
        response(&mut still_a, EXACT, "/ready", true);
    }
    assert!(
        publisher
            .poll_identities(2, unix, &mut ops, CERT_URL, &mut transport, &cancel)
            .unwrap()
    );
    assert!(transport.0.is_empty());
    let mut recovered = connect(lab.client(true, false), server.address, EXACT).unwrap();
    assert_chain(&recovered, &lab, "exact-b", "fresh-after-recovery");
    response(&mut recovered, EXACT, "/ready", true);
    server.shutdown().unwrap();
}

#[test]
fn case_11_3_pins_accepted_and_reused_connections_across_rotation() {
    let lab = Lab::generate();
    let mut publisher = publish(&lab);
    publisher
        .refresh_identities(1, &lab.feed("exact-a", "exact-a", false), UnixTime::now())
        .unwrap();
    publisher
        .accept_config(
            configuration(BASE + 1, Some(json!(true))),
            4,
            UnixTime::now(),
        )
        .unwrap();
    let reader = publisher.reader();
    let server = HttpsLoopback::bind(reader.clone(), |_, identity, view| WireResponse {
        status: 200,
        headers: Vec::new(),
        body: format!(
            "{}:{}",
            identity.generation(),
            view.unwrap().config_stamp().generation
        )
        .into_bytes(),
    })
    .unwrap();
    let client = lab.client(true, false);
    let mut established = connect(client.clone(), server.address, EXACT).unwrap();
    assert_chain(&established, &lab, "exact-a", "held-before-rotation");
    assert_eq!(
        response(&mut established, EXACT, "/ready", false).1,
        b"1:1465084801"
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let accepted_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (pinned, notify_pinned) = mpsc::sync_channel(0);
    let (rotate, notify_rotated) = mpsc::sync_channel(0);
    let held = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let identity = reader.load().identities.clone();
        pinned.send(identity.generation()).unwrap();
        notify_rotated.recv_timeout(Duration::from_secs(3)).unwrap();
        reader
            .serve_connection(socket, identity, |_, _, _| WireResponse::empty(200))
            .unwrap();
    });
    assert_eq!(
        notify_pinned.recv_timeout(Duration::from_secs(3)).unwrap(),
        1
    );
    publisher
        .refresh_identities(2, &lab.feed("exact-b", "exact-b", false), UnixTime::now())
        .unwrap();
    publisher
        .accept_config(
            configuration(BASE + 2, Some(json!(true))),
            5,
            UnixTime::now(),
        )
        .unwrap();
    rotate.send(()).unwrap();

    let mut accepted = handshake(client.clone(), accepted_socket, EXACT).unwrap();
    assert_chain(
        &accepted,
        &lab,
        "exact-a",
        "paused-handshake-after-rotation",
    );
    response(&mut accepted, EXACT, "/ready", true);
    held.join().unwrap();
    assert_eq!(
        response(&mut established, EXACT, "/ready", true).1,
        b"1:1465084802"
    );
    assert_chain(&established, &lab, "exact-a", "held-after-rotation");
    let mut fresh = connect(client, server.address, EXACT).unwrap();
    assert_chain(&fresh, &lab, "exact-b", "fresh-after-rotation");
    assert_eq!(
        response(&mut fresh, EXACT, "/ready", true).1,
        b"2:1465084802"
    );
    server.shutdown().unwrap();
}
