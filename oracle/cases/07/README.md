# S7 pinned Java steering, policy and federation evidence

For live fixture capture, use the [Java reference setup](../../README.md#java-reference-setup).

`SteeringEvidence.java` invokes pinned `TrafficRouter.route` through the real `RouterFilter.doFilterInternal` and records 28 deterministic route cases. The Spring servlet request and response doubles provide URI, method, peer, scheme and query parameters. Java network fetch, Tomcat wire and operator data are outside this run. Config compilation reuses the established S2 adapter. The probe observes the real per-target candidate calls and uses the pinned entry path extractor and target parameter extractor to record the cache key for those calls. Exact URLs, chosen cache hostnames, delivery-service chain, route status and effective servlet status come from the executed Java route and filter.

| Acceptance | Pinned observations |
| --- | --- |
| 07-1 | The `/foo` diversity case chooses caches `edge-cache-csd-1`, `edge-cache-csd-2` and `edge-cache-csd-3` before repeating. The query fixture `/foo/watch` preserves the original response URI and extracts `/fooitemX=...` for each corresponding target. A geographic fixture uses fixed coverage coordinates `(10,55.5)`, supplying origin coordinates and explicit target order to the Java sorter. Its final target order is 3, 2, 1, 5, 4. |
| 07-2 | A compatible unavailable target drops out. A TLS-incompatible target aborts all selections even when also unavailable. All-unavailable has no route and gives servlet 503. With available targets and no eligible caches, the entry bypass returns 302 with `GEO_NO_CACHE_FOUND`. IPv4 and IPv6 whitelist inputs bypass the anonymous provider. Anonymous blocking returns internal 403 and renders 302 when an alternate URL exists, or renders 403 without one. Regional policy distinguishes postal allow/redirect, a coordinate-range hit/miss, relative and external redirects, missing rule and multi-route entry handling. The multi-route relative case records internal 520 and still renders 302 from its candidate URLs. |
| 07-3 | `/update-4` routes to `steering-target-2` before and after the truncated input, then to `steering-target-1` after the complete input. Java `verifyDatabase` rejects the truncation while `useData` returns true. The old registry weights and accepted input are retained until complete replacement. Federation matches `foo.kabletown.net.` with TTL 30 at pinned IPv4 and IPv6 hits and misses the adjacent IPs and wrong DS. A malformed federation update preserves the previous hit. |

`generate.py` derives `crconfig` variants and coverage from the pinned suite, constraining cache pools and setting deterministic dispersion. `steering.json`, `steering2.json` and `federation.json` preserve the pinned bytes. The two anonymous variants preserve the pinned JSON values with consistent formatting. The geography-specific steering input, truncated update bytes, regional variants and anonymous no-redirect input are synthetic derivations. The observation file exposes the matched `entry`, secondary `targets`, complete `delivery_service_chain`, exact wire fields and raw candidate `attempts`. The `deep` field is the Java function argument. The `candidates` field stays null when Java returns no selection. `steering_generation` counts accepted feed stages in this adapter. Registry weights and executed routes independently show what was served. `anonymous_lookups` counts calls to the in-process provider that reports an anonymous VPN, while configured readiness models an unavailable database. A deterministic `Geolocation` fixture supplies postal code and coordinates to Java enforcement. No licensed database or credentials are required.

## Reproduce

Set `TR_REFERENCE_ROOT`, `TR_JDK_ROOT` and `TR_M2_ROOT` to the verified S1 checkout and tools. From the repository root, recapture in a fresh directory.

```bash
out=$(mktemp -d)
bash oracle/cases/07/run.sh "$TR_REFERENCE_ROOT" "$out"
for fixture in oracle/cases/07/*.json; do
  cmp "$fixture" "$out/${fixture##*/}" || exit 1
done
```
