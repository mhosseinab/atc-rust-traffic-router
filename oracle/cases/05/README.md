# S5 Java location evidence

`LocationEvidence.java` runs the pinned Java router with synthetic coverage,
configuration, health and a deterministic geolocation provider. All synthetic IPs
are documentation addresses. The Java output is recorded in `java-location.json`.

| Case | Pinned Java observations |
| --- | --- |
| 05-1 | `NetworkNode.generateTree` and `getNetwork` resolve both sides of nested IPv4 and IPv6 boundaries, misses, and explicit family defaults. The selected IPv6 cache has a configured `/64` suffix, which Java strips from its endpoint address. A miss returns the anonymous root, recorded as null location and prefix. |
| 05-2 | `TrafficRouter.selectCaches` falls back to regular CZ for an empty or absent deep cache list, distinguishes a populated deep group, uses the first eligible configured backup, and suppresses the provider after exhausted backups when closest fallback is disabled. The suppression probe returns null candidates and zero provider calls. |
| 05-3 | `TrafficRouter.getSupportingCaches` excludes down, unassigned and wrong-family caches under authoritative health. `ConfigHandler.parseTopologyConfig` and `DeliveryService.hasRequiredCapabilities` exclude `cap-miss` from assignment. `LocationComparator` returns zero for the two equal distances. Java preserves the observed `CacheRegister.getCacheLocations` iteration order for that tie, so `geo-z` wins initially and `geo-a` wins with the first group's cache down. A corrupt downloaded MaxMind candidate is verified, rejected and removed while the accepted file and lookup survive. Invalid coverage replacement also preserves the active instance. |

`backupChecks` records direct supporting-cache probes for the configured
backups in their configured order. It distinguishes an unknown backup group from
a configured group with an empty eligible list. The order of IDs within a CZ's
candidate set follows Java's cache map iteration and precedes affinity ordering.
The geo tie order records this fixture and Java runtime's observed set iteration.
Java checks capabilities while assigning a topology service, while its routing
eligibility method filters assignment and authoritative health. The
`explicitCapability` probe serves `inner-no-cap` through an explicit assignment
despite the missing capability. The topology probe excludes its capability-missing
cache during assignment.

The pinned source anchors are `NetworkNodeUnitTest.itPutsNetworksIntoOrderedHierarchy`,
`itMatchesIpsInOverlappingSubnets`, `itDoesIpV6`, `itSupportsDeepCaches` and
`MaxmindGeolocationServiceTest.itReturnsALocationWhenTheDatabaseIsLoaded`.

## Reproduce

Set `TR_REFERENCE_ROOT` to the verified S1 checkout with the exploded WAR and
`TR_JDK_ROOT` to its Java 11 installation. The recorded runtime is
`11.0.33.1+1`. Run from the repository root.

```bash
python3 docs/verify.py "$TR_REFERENCE_ROOT"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
core="$TR_REFERENCE_ROOT/traffic_router/core"
cases="$PWD/oracle/cases/05"
classpath="$core/target/classes:$core/target/ROOT/WEB-INF/lib/*"
"$TR_JDK_ROOT/bin/javac" --release 11 -cp "$classpath" -d "$scratch" "$cases/LocationEvidence.java"
"$TR_JDK_ROOT/bin/java" -cp "$scratch:$classpath" org.apache.traffic_control.traffic_router.core.router.LocationEvidence \
  "$cases" "$scratch" "$scratch/java-location.json" "$core/src/test/resources/geo/GeoLite2-City.mmdb.gz"
diff -u "$cases/java-location.json" "$scratch/java-location.json"
```

The MaxMind probe uses the pinned Java test database in the external checkout.
The executable supplies a corrupt disposable candidate directly to
`AbstractServiceUpdater.updateDatabase` through its download seam, then runs the
real verification and retention path. The database, production coverage feeds
and credentials stay outside Git. Operator-specific MaxMind data, provider
selection and the optional Neustar profile remain unverified.
