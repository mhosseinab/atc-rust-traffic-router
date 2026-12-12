# S12 pinned Java operations oracle

For live fixture capture, use the [Java reference setup](../../README.md#java-reference-setup).

The oracle exercises all 19 annotations from `docs/api.csv` through the real pinned S8 Tomcat management connector. The 31 wire cases include 22 successful concrete management URLs, GET/HEAD and unrestricted POST, invalid parameters, a restricted method, unknown location/filter and a routing-port control. The additional IP lookups distinguish regular coverage, deep coverage and federation. `OpsProbe` exposes a private process control barrier that compares the accepted Java manager's state with the synthetic CrStates replacement. The two routing requests on either side of that barrier have exactly two access records and increment `totalHttpCount` by two. Concurrent management stats reads do not add routing completions.

## Reproduce

Run from the repository root with the exported Java reference environment. Every listener binds to loopback.

```bash
out=$(mktemp -d)
bash oracle/cases/12/run.sh "$TR_REFERENCE_ROOT" "$out"
cd rust
cargo test --locked --test ops_parity
```

The Java run independently verifies the pinned checkout and compares `java-expected.json` and the compact steering input byte for byte. It waits for the Java geolocation and certificate fixture updates before the matrix. The bounded steering profile caps synthetic weights at 16 so the full point arrays fit the raw recorder. Caps apply only to this fixture. The original complete Java bodies, request bytes, diagnostic HTML, configs, update timeline, real per-run poll count and access log stay in the private output directory. Keep them out of Git.

## Comparison record

- `handlers` preserves the controller, mapped Java method, prefix, exact annotation and parameters for every inventory row. `cases[].handler` is its zero-based index. Positive coverage requires every handler to return JSON, with separate rows for the two concrete zone filters.
- `cases` keeps the connector, method, target, authority, numeric status, media type, entity category, optional `Allow` and `Location` headers, and HEAD Content-Length. Substitute `{fixtureIpv4}`, `{fixtureDeepIpv4}` and `{fixtureFederationIpv4}` from `case_requests.py` for local tests. Raw requests remain private. The IP response asserts Java echoes the requested fixture address and stores a fixture label. The JSON body preserves object field names, exact nullability and all array order. Each `hashValues` array records its length and SHA-256 over ordered IEEE-754 binary64 values as big-endian bytes.
- `reload` records the fixed config generation, independently confirmed state replacement, before and after Location, exact routing completion count, and whether management reads occurred during the update. Access events retain reason, detail, status, service and result Location. The raw synthetic client and query markers appear only as presence booleans. Java logs those fields in the private capture, while Rust is required to redact them.

Volatile values are projected only at named locations. Build date is a string. `appStartTime` and the named `updateTracker` values are integer epoch milliseconds. `averageDnsTime` and `averageHttpTime` are elapsed integer milliseconds. Zone `totalLoadTime` is integer nanoseconds and `averageLoadPenalty` a number in nanoseconds. The profile keeps the complete 12-field zone shape and the observed Java counts. Cross-implementation checks compare meaningful cache deltas and complete shape, with the startup counts retained as Java evidence. Rust supplies its own application version and build metadata. Tomcat-generated error bodies retain their status, type and entity category in the comparison. Their raw HTML and container stack traces stay private. Empty delivery-service error bodies remain distinguishable from those HTML errors.
