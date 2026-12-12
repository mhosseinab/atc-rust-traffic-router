# Traffic Router

A Rust port of Apache Traffic Control's Traffic Router. The loopback server routes HTTP requests to eligible caches, serves authoritative DNS over UDP and TCP, and exposes readiness and routing diagnostics on a separate management port. It also includes a TLS fixture endpoint and an offline HTTP routing replay.

## Quick start

Prerequisites are Linux, Rustup, a C build toolchain, Python 3, and curl. The build uses the Rust version in [rust/rust-toolchain.toml](rust/rust-toolchain.toml).

### 1. Build and start the demo feeds

From the repository root, run these commands in Bash. Keep this terminal open to serve the fixtures on port 8081.

```bash
(
  set -e
  (cd rust && cargo build --locked --bin traffic-router-lab)

  demo=$(mktemp -d)
  mkdir -p "$demo/feeds/publish"
  cp oracle/cases/06/crconfig.json "$demo/feeds/publish/CrConfig"
  cp oracle/cases/06/crstates.json "$demo/feeds/publish/CrStates"
  printf '%s\n' '{"coverageZones":{"location-0":{"network":["127.0.0.0/8"]}}}' \
    > "$demo/coverage.json"

  cat > "$demo/settings.json" <<'JSON'
{
  "start_cold": true,
  "monitor": "127.0.0.1:8081",
  "coverage": "coverage.json"
}
JSON

  printf 'Demo directory: %s\n' "$demo"
  python3 -m http.server 8081 --bind 127.0.0.1 --directory "$demo/feeds"
)
```

### 2. Start the router

In another terminal at the repository root, use the printed demo directory.

```bash
demo=/tmp/REPLACE_WITH_DEMO_DIRECTORY
./rust/target/debug/traffic-router-lab "$demo/settings.json"
```

Enter these two lines in the router terminal. Both polls should report `accepted`.

```json
{"command":"poll","feed":"config"}
{"command":"poll","feed":"health"}
```

### 3. Check routing

In another shell, substitute the router's printed `ports.management` and `ports.http` values below. The readiness check returns HTTP 200, and the routing request returns HTTP 302 with a cache URL in the `Location` header.

```bash
curl -i http://127.0.0.1:MANAGEMENT_PORT/readyz
curl -i -H 'Host: tr.http-only-test.bar' http://127.0.0.1:HTTP_PORT/stuff
```

The startup JSON also lists `ports.dns_udp` and `ports.dns_tcp`. Enter `{"command":"status"}` for current ports and feed generations, or `{"command":"stop"}` to stop accepting new requests and drain accepted connections.

## Configuration

Run `./rust/target/debug/traffic-router-lab /path/to/settings.json`. Paths in the JSON file are relative to its directory unless they are absolute. Feed addresses use a numeric loopback address and port.

| Setting | Purpose |
| --- | --- |
| `start_cold` | Set to `true` to skip startup feed polls. Use stdin `poll` commands to load or refresh feeds. |
| `monitor` | Traffic Monitor fixture address. Provides `GET /publish/CrConfig?json` and `GET /publish/CrStates` for the `config` and `health` polls. |
| `ops` | Traffic Ops fixture address for the `steering`, `federation`, and `certificates` polls. The lab uses its built-in fixture login. |
| `coverage`, `deep_coverage` | Regular and deep coverage-zone JSON files. |
| `geo` | Optional MaxMind geolocation database file. |
| `local_router` | DNS router ID. Defaults to `testing-tr-01`. |
| `checkpoint` | Existing directory for storing and restoring the last accepted config and health snapshot. |
| `crossdomain_hex` | File containing hex-encoded content to serve at `/crossdomain.xml`. |
| `tls` | Enables the HTTPS fixture endpoint `/tls-probe`. Set `name`, `chain` (PEM), and `key` (PEM). Optional `identities` points to a certificate-feed JSON file for SNI. |
| `reuse_port` | Optional Linux object mapping `http`, `dns`, or `https` to distinct fixed ports. |

### Try HTTPS with a disposable CA

With OpenSSL installed, create the fixture and start the HTTPS endpoint.

```bash
tls_demo=$(mktemp -d)
bash oracle/cases/11/generate.sh "$tls_demo"
cat "$tls_demo/fallback.pem" "$tls_demo/issuing.pem" > "$tls_demo/chain.pem"
cat > "$tls_demo/settings.json" <<'JSON'
{"tls":{"name":"default.invalid","chain":"chain.pem","key":"fallback.key"}}
JSON
printf 'Client CA: %s/root.pem\n' "$tls_demo"
./rust/target/debug/traffic-router-lab "$tls_demo/settings.json"
```

In another terminal, use the printed CA path and `ports.https`. The client sends SNI for `default.invalid` and receives `probe`.

```bash
curl --noproxy '*' --cacert /path/to/root.pem \
  --resolve default.invalid:HTTPS_PORT:127.0.0.1 \
  https://default.invalid:HTTPS_PORT/tls-probe
```

### Share ports across instances on Linux

Keep the quick-start fixture server running. In a separate shell, create a shared-port settings file next to the original. This example uses HTTP port 9080 and DNS port 9053.

```bash
demo=/tmp/REPLACE_WITH_DEMO_DIRECTORY
cat > "$demo/shared.json" <<'JSON'
{
  "start_cold": true,
  "monitor": "127.0.0.1:8081",
  "coverage": "coverage.json",
  "reuse_port": {
    "http": 9080,
    "dns": 9053
  }
}
JSON
```

From the repository root, run this command in two terminals, using the same demo directory in each.

```bash
demo=/tmp/REPLACE_WITH_DEMO_DIRECTORY
./rust/target/debug/traffic-router-lab "$demo/shared.json"
```

Poll `config` and then `health` in both terminals using the commands from the quick start. Each instance prints a separate management port. Check each one's `/readyz` endpoint before sending requests to the shared port.

```bash
curl -i -H 'Host: tr.http-only-test.bar' http://127.0.0.1:9080/stuff
```

Enter `{"command":"stop"}` in one router terminal and repeat the curl command. The remaining instance should still return HTTP 302. Stop it the same way, then stop the fixture server with Ctrl+C.

The DNS setting shares both UDP and TCP. An `https` entry requires `tls` settings. Give each instance its own checkpoint directory if you enable checkpoints.

## Verify and benchmark

Run an offline replay against the checked-in routing and health samples:

```bash
python3 oracle/replay.py verify --suite http --out "$(mktemp -d)"
```

For the full Rust test suite, first set up the [pinned Java checkout](oracle/README.md#java-reference-setup), then run `(cd rust && cargo test --locked)`. See the [benchmark commands](oracle/trials/README.md) and [performance results](docs/performance.md) for the Java and Rust comparison.
