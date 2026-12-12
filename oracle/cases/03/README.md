# S3 feed and publication evidence

Local fixtures are from the S1 pinned checkout
`8fcb7f61523653d7c7c58b39b158bbd7e631ebe4`. `FeedEvidence.java` exercises the
pinned `TrafficRouterManager`, `Cache`, `DeliveryService`,
`ConfigHandler` and `TrafficMonitorResourceUrl` against those fixtures.
`java-feed.json` records early-state acceptance, missing and explicit-down
availability, equal/older rejection, and the independent round-robin URLs.

## Reproduce the Java observations

Set `TR_REFERENCE_ROOT` to the verified S1 checkout with the exploded WAR,
and `TR_JDK_ROOT` to its Java 11 installation. From the project root:

```bash
python3 docs/verify.py "$TR_REFERENCE_ROOT"
scratch=$(mktemp -d)
core="$TR_REFERENCE_ROOT/traffic_router/core"
classpath="$core/target/classes:$core/target/ROOT/WEB-INF/lib/*"
"$TR_JDK_ROOT/bin/javac" --release 11 -cp "$classpath" -d "$scratch" oracle/cases/03/FeedEvidence.java
"$TR_JDK_ROOT/bin/java" -cp "$scratch:$classpath" org.apache.traffic_control.traffic_router.core.monitor.FeedEvidence \
  "$core/src/test/resources/publish" "$scratch/java-feed.json"
python3 - "$scratch/java-feed.json" <<'PY'
import json
from pathlib import Path
import sys
actual = json.loads(Path(sys.argv[1]).read_bytes())
expected = json.loads(Path("oracle/cases/03/java-feed.json").read_bytes())
del expected["java_commit"]
assert actual == expected
PY
```

## Verify the Rust behavior

`cd rust && cargo test --locked --test feed_parity` feeds the pinned CrConfig
and CrStates into fresh publishers and drives the poller with scripted
loopback HTTP. It exercises early health and a deterministic reader barrier,
rejects older and malformed inputs, checks local pinning and discovery,
preserves check versus acceptance time on 304, renews a synthetic Traffic Ops
cookie after 401, and restores the committed checkpoint when a valid newer
one is still staged. Assertions check the actual accepted generation IDs and
a reader's pinned health decisions. The implementation uses one writer with
an immutable serving view and a single atomic checkpoint for config and
health.

The caller supplies timestamps, freshness limits, cancellation and a bounded
HTTP transport. The loopback adapter lives in the test. Production HTTP/TLS
and environment wiring remain release work. Config refresh, health refresh,
and auxiliary Traffic Ops inputs have separate lifecycles. Auxiliary payloads
stay outside this step's serving model. The adapter rejects malformed health
sections before publication. Missing cache records remain distinguishable
from explicit down. An omitted service becomes available by default and keeps
any prior disabled locations on the same configuration. The checkpoint
retains these masks. A new configuration reapplies the current raw health
feed to the new register.
