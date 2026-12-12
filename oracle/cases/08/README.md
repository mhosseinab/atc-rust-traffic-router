# S8 pinned Java HTTP wire oracle

For live fixture capture, use the [Java reference setup](../../README.md#java-reference-setup).

The adapter drives pinned Tomcat 9.0.91 with the built Java WAR, JDK and disposable Traffic Monitor and Traffic Ops fixture servers from S1. It records 32 HTTP/1.1 requests across two loopback connectors. `WireProbe` installs an in-memory servlet at `/crs/s8-wire-sentinel/*` and sets Java's manager API port to the already bound management port. Readiness records both actual ports, the manager API port, Java version and accepted configuration generation. Every client sends `Connection: close` and reads the response without following redirects.

## Reproduce

From the repository root, export `TR_JDK_ROOT`, `TR_M2_ROOT`, `TR_NATIVE_ROOT` and the absolute path to the built `TR_REFERENCE_ROOT`.

```bash
out=$(mktemp -d)
bash oracle/cases/08/run.sh "$TR_REFERENCE_ROOT" "$out"
cd rust
cargo test --locked --test http_wire_parity
```

The Java runner regenerates and compares the six fixture inputs and `java-expected.jsonl` byte for byte. The Rust test exercises its actual loopback listeners against those inputs and the frozen Java observations. The Java runner preserves raw `.request.http` and `.response.http`, Tomcat logs, readiness and actual startup configuration in the output directory. Keep these private lab artifacts outside Git. The exploded WAR, Maven jars and pinned MaxMind test database belong in the Java lab setup.

## Inputs and comparison

`crconfig.json`, `crstates.json`, `czf.json`, `dczmap.json` and `steering.json` configure one fixed HTTP cache, deterministic S7 steering and the two synthetic error branches. `crossdomain.hex` preserves the exact bytes of the pinned WAR static file for the bypass case, including its original whitespace. The fixture config is independent of test port choices. The Java startup adapter adds only disposable loopback fetch endpoints to the runtime configuration. The single service retains query order and uses coverage-only routing with a distinguishable bypass, so the raw fixture can observe which of peer, fake query IP and X-MM-Client-IP Java applies. Treat those overrides as isolated fixture behavior. Public ingress trust remains operator-gated.

Each `java-expected.jsonl` row contains `case`, `input.connector`, the raw `input.request_hex` and a `wire` object. `wire.status` preserves the literal Java status line, `wire.status_code` the numeric code, and `wire.headers` the ordered header tuples including their original names. `wire.body_hex` contains exact normal and static body bytes. The Java expectation excludes transport wall-clock `Date`. The two static bypass rows also exclude artifact-derived `ETag` and `Last-Modified`. Raw observations retain those headers.

For connector HTML errors the Java record uses `body_hex: null`, `body_projection: "tomcat-error-html"`, `body_length` and `body_sha256`. The full HTML, including the malformed destination exception stack, remains in private raw output. Use the status and the filter versus connector boundary for cross-implementation error parity, and preserve the Java lengths and digests for Java recapture. Explicit policy status 520 is a router decision and retains its exact empty body expectation.

| Acceptance | Java wire behavior |
| --- | --- |
| 08-1 | Standard redirects have Content-Length 0. `format=json` produces a 95-byte object body, `trred=FaLsE` an 84-byte array body, and both a 96-byte array body. HEAD reports each paired GET length and sends no body. `format=JSON` leaves a redirect. Tomcat writes `X-Wire-Lab` then `x-wire-lab` as distinct ordered headers. Encoded path slash returns 400 at the connector. Escaped query under special stripping produces `x=%252f&x=3&b=2`. Synthetic identity vectors distinguish peer, fake query IP and X-MM-Client-IP precedence. |
| 08-2 | `/foo` produces multiroute 302 with first Location and a 350-byte array. `format=json` alone retains 302 and yields a 410-byte array with the query in each URL. `trred=FaLsE` returns 200 with the ordered array and no generated Location. Paired HEAD carries exact GET lengths. |
| 08-3 | Routing port `/crs/s8-wire-sentinel/probe` returns 302 and the full raw path in Location. The same bytes sent to management reach a downstream sentinel and return 200. Exact `/crossdomain.xml` and that URI with a query return identical static bytes, while the near miss routes. Unknown host uses a Tomcat 503 error page. RegionalGeo no-rule rejection renders 520 with an empty body. A malformed bracketed destination throws a Java routing error and reaches the connector's 500 error page. |

Pinned Tomcat emits status lines with a trailing space and no reason phrase. Preserve that as part of the Java observation. Transport-generated error HTML, reason phrases and static build metadata require an explicit Rust comparison disposition if the adapter emits different bytes. The Rust listener's drain and mutation controls are exercised separately in the Rust gate.
