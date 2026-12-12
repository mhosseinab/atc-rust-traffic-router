# S11 pinned Java HTTPS and identity lifecycle oracle

The adapter drives actual pinned Tomcat 9.0.91 with `LanguidNioProtocol`, `RouterSslImplementation`, `CertificateRegistry` and independent Java TLS clients that trust one disposable CA. The plain HTTP configuration probe uses the S1 Tomcat launch with scripted local Traffic Monitor and Traffic Ops. Every listener binds to loopback. The certificate generator creates its root, intermediate and test leaves in the private output directory. Certificate feed payloads exist only in the local fixture processes.

## Reproduce

Set the environment variables from the [Java reference setup](../../README.md#java-reference-setup). The first command needs the prepared Java runtime, Maven dependency directory, native Tomcat library and exploded pinned WAR. The configuration probe requires an isolated lab without installed Traffic Router HTTPS defaults.

```bash
out=$(mktemp -d)
bash oracle/cases/11/run.sh "$TR_REFERENCE_ROOT" "$out"
cd rust
cargo test --locked --test tls_parity
```

The Java run independently verifies every served or imported certificate fingerprint against certificates freshly generated in that run. It compares the stable outcomes and wire-order serial chains in `java-expected.json`. The certs are intentionally regenerated with new keys, so their runtime fingerprint values are evidence in `observations.json` rather than literal tracked goldens. The run scans the sanitized observations and logs for the fixture private key bytes and encoded equivalents. Keep the output directory outside the repository. Never stage generated keys, CA work files, raw certificate feeds or private runtime logs.

The fixture names consumed by the Rust gate are `root.pem`, `issuing.pem`, `fallback.{pem,key}`, `exact-a.{pem,key}`, `exact-b.{pem,key}`, `wildcard.{pem,key}`, `exact-a-pkcs1.key` and `expired.pem`. The three service patterns are `default.invalid`, `secure.fixture.test` and `*.branch.fixture.test`. The exact service ID is `secure-service`. Each normal chain is a leaf followed by intermediate serial 101. Serial 102 is fallback, 103 and 104 are overlapping exact generations, and 105 is wildcard. Java sends the leaf and its intermediate, with the root trusted independently by the test client. The Java certificate feed shape is `response` containing records with `deliveryservice`, `hostname` and `certificate` containing Base64-encoded concatenated PEM `crt` and Base64-encoded PEM `key`.

| Acceptance | Pinned Java observations |
| --- | --- |
| 11-1 | Exact SNI returns leaf 103. `edge.branch.fixture.test` returns wildcard leaf 105. Absent and unknown SNI use configured fallback 102. Hostname verification rejects the unknown name even though the lab authority validates the fallback chain. The Java ConfigHandler retains the existing HTTP response while the candidate requires `secure-service` and its certificate is missing. When the scripted certificate appears, the still-302 route exposes the new config's `X-Lab-Configuration: identity-ready` marker. |
| 11-2 | Java imports correct PKCS#8 and PKCS#1 keys and rejects mismatched or expired inputs. The checker verifies required-service metadata before connector decoding, so a wrong-key record can satisfy checker presence. The converter returns a reversed chain in its original order, but actual TLS rejects it. A 503 certificate poll stays in the retry loop with the old exact identity. A malformed 200 parses to an empty list that the required-service publisher rejects, retaining the old identity. A direct invalid list sent to the connector removes the exact alias and causes configured fallback. This direct connector behavior differs from upstream poll rejection and from Rust's last-good requirement. |
| 11-3 | The actual poller, authenticated fixture client, publisher and JMX listener install complete generation B. A reused keepalive request retains leaf 103. A second client starts its TLS exchange before publication. The local adapter holds its ServerHello after Tomcat selected the TLS context, then releases it after publication. That handshake also serves 103. A fresh exact SNI connection serves 104. |

`config_probe.py` records the baseline and candidate CRConfig dates and actual HTTP responses before, during and after the missing-identity condition. Tomcat transport TLS uses the separate `TlsProbe.java` listener. The oracle distinguishes an established connection from a handshake paused at a network barrier and a fresh new connection. Session resumption is outside this capture.
