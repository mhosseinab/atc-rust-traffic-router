# Pinned Java HTTP decisions

For live fixture capture, use the [Java reference setup](../../README.md#java-reference-setup).

`HttpEvidence.java` invokes the pinned `TrafficRouter.route` through `RouterFilter.doFilterInternal`. The servlet request and response are Spring test doubles. Their inputs provide a separate servlet path and raw request URI, plus manually decoded servlet query parameters. The capture measures servlet status, headers and body, including exact Location. Connector decoding, TLS handshakes, network responses and container-generated error pages belong to later verification steps.

The router subclass records the eligible list and affinity key returned by the real methods. It derives the ranked list and raw binary64 hash bits with pinned `ConsistentHasher` and `MD5HashFunction`. Dispersion is fixed at two without shuffling. The rank's first element agrees with the exact returned Location on both routing sides of the cache update. The two requests use the same router instance and real `TrafficRouterManager.setState` calls. The increasing timestamps in `health_sequence` are fixture times for replay. Java receives the state payloads in that order. `config_generation` comes from the unchanged CRConfig stats date.

`generate.py` starts with the pinned fixture `traffic_router/core/src/test/resources/publish/CrConfig.json`. It keeps the original HTTP-only service and two existing servers, assigns distinct cache hostnames, turns on coverage-only routing, and adds a synthetic response header. The base feed has both caches healthy. The single CZF maps the test client network to their location. The bypass variant adds `origin.example.test:8181`. The strip variant enables special query stripping and selects literal query key `x` for affinity. The geo variant adds four synthetic services with external, invalid, and same-service redirects. It exercises both miss-coordinate and explicit synthetic provider paths, and removes all geographically eligible locations in a separate health case. All methods run in-process with no feed sockets.

The explicit `request.client_ip` is the input to the Rust offline interface. When Java applies its servlet query override, `request.servlet_peer` records the synthetic source of that mock servlet request. `delivery_service` records the register match, while `routed_delivery_service` records the service attached to the route result. A bypass for an unavailable service has a match but no attached service, so the servlet omits its configured response header.

The external redirect keeps the configured escaped path and port. Relative and same-service redirects retry geographic candidate selection, then use the original request URI for the cache URL. Invalid destinations and retries that exhaust eligible locations use the ordinary bypass with `GEO_NO_CACHE_FOUND`. The replay also compares redirect classification, lookup count and retry coordinates for these cases.

## Reproduce the Java corpus

Set `TR_REFERENCE_ROOT`, `TR_JDK_ROOT` and `TR_M2_ROOT` to the verified S1 checkout and tools. From the repository root, recapture in a fresh directory and check every generated file.

```bash
out=$(mktemp -d)
bash oracle/cases/06/run.sh "$out"
for fixture in crconfig.json crconfig-bypass.json crconfig-strip.json crconfig-geo.json crstates.json czf.json expected.json; do
  cmp "oracle/cases/06/$fixture" "$out/$fixture" || exit 1
done
```

## Replay Rust against the Java corpus

```bash
python3 oracle/replay.py verify --step S6 --out "$(mktemp -d)"
```

The verifier launches the offline Rust CLI with synthetic configuration, coverage and health. The cache-down case publishes both health events in the same process, then compares both decision traces and exact responses. The output directory holds the subprocess transcript, Java and Rust observations, and a comparator failure for an intentionally changed expected Location.
