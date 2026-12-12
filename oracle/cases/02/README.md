# S2 Java model evidence

`java-model.json` contains observations from the pinned Java executable at
`8fcb7f61523653d7c7c58b39b158bbd7e631ebe4`. Its five inputs are the upstream
`publish/CrConfig*.json` files, identified by SHA-256. The JSON includes a
small synthetic configuration for 02-1 through 02-3. It records counts, the
actual Java matcher iteration order and effective regular expressions, and the
winning service, reason, and zero-based matcher index for each request.

The adapter invokes the pinned `ConfigHandler` model compilation functions
with no running servers, then calls `CacheRegister.getDeliveryService`. It
reads the matcher set because the register exposes the winner and does not
expose the global matcher index. Java evidence covers the model compilation
functions used here. S1 provides startup and socket evidence.

## Source and fixture fields

| Wire field | Pinned reader | Evidence detail |
| --- | --- | --- |
| `deliveryServices.*.domains`, `routingName` | `DeliveryService` and `ConfigHandler.parseDeliveryServiceConfig` | Java builds the routing-name and underscore FQDN aliases against the first domain. `Request.setHostname` lowercases the input. The compiler inserts the aliases in source order. |
| `matchsets[].protocol`, `matchlist[]`, `config.confighandler.regex.superhack.enabled` | `ConfigHandler.parseDeliveryServiceMatchSets` and `RequestMatcher` | The default first-clause HOST rewrite permits a bare prefix. The configured matchers enter a sorted set before their clauses are added. An already-retained empty matcher can absorb subsequent insertions. |
| `match-type`, `regex`, `target` | `RequestMatcher` and `DeliveryServiceMatcher` | HOST uses the hostname. HEADER requires a present header. PATH includes `?` when a query is present, even when it is empty. Clauses are conjunctive and use full-string matching. |
| `edgeLocations`, `contentServers`, `locationId` | `ConfigHandler.parseLocationConfig` and `parseCacheConfig` | The fixture counts are read from the Java register after resolution. |
| `contentServers.*.capabilities`, `deliveryServices.*.requiredCapabilities` | `ConfigHandler.parseCacheConfig` and `DeliveryService.hasRequiredCapabilities` | Capabilities use string identity. An unfamiliar name matches when present on both sides. |
| `topologies.*.nodes`, `deliveryServices.*.topology` | `ConfigHandler.parseTopologyConfig` | The synthetic input assigns the `required` service to the cache in the named topology through its domain remap and required capability. |
| Optional scalar fields | `JsonUtils.optInt` and `optBoolean` | The synthetic probe supplies explicit defaults to distinguish absent and null values from a numeric zero, which is consumed as zero or false. |

`pattern_probes` records Java-specific behavior beyond the fixture corpus.
The Java matcher treats ASCII case-insensitivity, Unicode line separators,
astral input, lookaround, and backreferences as shown in the observations.
Feature support in the Rust engine must be determined separately;
a dialect gap must be reported with the original expression.

## Reproduce

Set `TR_REFERENCE_ROOT` to the clean pinned Java checkout
with compiled classes and the exploded WAR. Set `TR_JDK_ROOT` to the S1 JDK 11
installation. Set `S2_EVIDENCE` to the absolute path of this directory in the
S2 worktree. Then run:

```bash
git -C "$TR_REFERENCE_ROOT" rev-parse HEAD
python3 docs/verify.py "$TR_REFERENCE_ROOT"
scratch=$(mktemp -d)
core="$TR_REFERENCE_ROOT/traffic_router/core"
classpath="$core/target/classes:$core/target/ROOT/WEB-INF/lib/*"
"$TR_JDK_ROOT/bin/javac" --release 11 -cp "$classpath" -d "$scratch" "$S2_EVIDENCE/ModelEvidence.java"
"$TR_JDK_ROOT/bin/java" -cp "$scratch:$classpath" ModelEvidence \
    "$core/src/test/resources/publish" "$scratch/java-model.json"
cmp "$S2_EVIDENCE/java-model.json" "$scratch/java-model.json"
```

## Rust model and dialect boundary

From the repository root, set `TR_REFERENCE_ROOT` to the verified Java
checkout. This can point to the checkout already used for S1.

```bash
cd rust
cargo test --locked --test model_parity
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --workspace
```

The tests check the source SHA and fixture digests, then compare the compiled
counts, full retained matcher inventory and observed decisions against the
Java captures. The compiled model retains the source wire document alongside
its validated service, cache, location and topology indices. Missing
mandatory fields and references report the config generation and source path.
Optional values remain available in the wire document before their
field-specific coercions. A cache's serving index uses its first configured
alias. The wire document keeps the complete alias list and the original
backup order. Optional backup IDs missing from a snapshot are skipped.

For an offline decision, write a request such as
`{"host":"tr.http-only-test.bar","http":{"path":"/stuff"}}` to a JSON file.
Run `cargo run --locked --bin inspect-model -- CR_CONFIG_JSON REQUEST_JSON`.
The result supplies the config generation, service, zero-based matcher index
when applicable, and match reason.

The Rust matcher uses a bounded regular-expression compiler with a Java
compatibility subset. It checks the full input, preserves ASCII case
folding, and gives dot the default Java line-terminator and Unicode
behavior. All retained matchers in the five source fixtures compile.
Lookaround, backreferences, end-of-line anchors and other unverified dialect constructs fail the
configuration with the original expression and its field path. The probe
cases make those differences explicit. A broader feed requires the same
preflight before it can serve.
