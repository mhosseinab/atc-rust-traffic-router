# S9 pinned Java DNS evidence

The checked-in JSONL files contain synthetic DNS request and response bytes, their independent decoded question and record sections, and observed Java route metadata. The reference checkout is external and pinned to `8fcb7f61523653d7c7c58b39b158bbd7e631ebe4`. Captures used the S1 Java 11.0.33.1 build. The independent Python decoder uses only the standard library and does not ask Java to decode its own evidence. The test runner keeps intermediate packets, logs, native build outputs and bound ports in a disposable output directory.

## 09-1 and 09-2

`DnsServiceEvidence.java` reuses the S1 Catalina test launcher and compiled pinned service, without a router or zone stub. The Java service loads the unsigned synthetic CrConfig, CZF, CrStates and federation feeds through disposable loopback upstreams. `make_dynamic.py` derives the small checked-in JSON inputs from the pinned test CrConfig schema. It fixes the clock-derived SOA serial, authoritative router and eligible cache membership. The launch binds DNS to two ephemeral loopback ports. No network lookup for redirect targets occurs. The pinned geolocation test asset remains in the external Java checkout.

`java-dynamic-wire.jsonl` captures 42 exact UDP and TCP replies at config generation 1465084800. CrStates generations 1 and 2 are test ordinals reported only after the actual router manager accepts the corresponding fixture. The `health_sha256` pairs each observation with the exact state content. The second stage repeats the same raw A and AAAA questions. Java reports `CZ` for each, switching `192.0.2.21` and `2001:db8:abcd::21` to `192.0.2.22` and `2001:db8:abcd::22`. The companion NS and ECS metadata stay stable.

| Probe | Observed pinned behavior |
| --- | --- |
| Apex and router name | The DS apex gives NODATA for A and AAAA. The router FQDN yields `192.0.2.53` and `2001:db8:abcd::53`. The DS apex ANY section is NS, then SOA. |
| Negative and static | NODATA/NXDOMAIN have SOA TTL 900. Static TXT survives unchanged. The static alias to a dynamic edge returns the CNAME followed by NXDOMAIN authority because Java reuses the incoming static zone during recursion. An unrelated zone returns REFUSED. |
| Coverage-only and geography | An out-of-coverage query to the CZ-only service reaches bypass address `192.0.2.91`. Geography succeeds for the normal service with the same client and cache `.21`. The isolated GEO miss service reaches bypass `.90`. Both bypasses report `DS_REDIRECT` and `DS_BYPASS`. |
| Federation | Both prefix families produce `federated.example.test.` with TTL 30 and access reason `FED`. The external CNAME response has no AA flag or accompanying authority NS. |
| Accompanying records | Config-derived successful cache and bypass replies carry the relevant DS-zone authority NS pointing to `testing-tr-01.thecdn.example.com.`. Its addresses resolve separately. Captured responses do not put those addresses in ADDITIONAL. |

## 09-1, 09-3 and 09-4

`DnsLoopback.java` uses pinned `NameServer`, `AbstractProtocol`, `TCP` and `UDP` on actual loopback listeners, with only `TrafficRouter.getZone` stubbed to a deterministic unsigned DNS master file. `java-static-wire.jsonl` contains 54 records. The test zone includes wildcard owner substitution, an ordinary resolvable CNAME chain, its own apex ANY order (SOA then NS), negative answers and a large TXT RRset. The oversized fixture has one TXT RR with five strings. Java shuffled the initial eight-record fixture on fresh runs, so one RR keeps the exact byte comparator useful. Both the settings and effective client read from Java DNS access logging accompany the ECS cases.

| Probe | Observed pinned behavior |
| --- | --- |
| Version, class and DO | Version 1 with class CH returns header raw RCODE 4 and OPT raw extended RCODE 16. Class CH with version 0 returns REFUSED. DO alone returns a DO OPT. REFUSED omits OPT. Unsigned RRSIG with DO yields an empty answer and no OPT. |
| ECS | Disabled and zero prefixes use `127.0.0.1`. The /25 wins in both unequal orders. Equal prefixes keep the first. The ECS+DO response exposes one ECS OPT with flags zero even though the Java answer-building code appends a second OPT for DO. Source and scope both reflect the selected prefix. |
| UDP truncation | The 1199-byte TXT response is complete on TCP and with 1232-byte EDNS. On no-EDNS UDP it truncates the entire RRset to 38 bytes with TC. Java uses the 64-byte EDNS size in `small-edns`, replying with 54 bytes, the A answer, TC and no authority. |
| TCP framing and empty input | A split header and payload produce exactly one declared response then close. Two frames in one write deliver one response and close (reset on the observed Linux pipeline run). The second request yields no reply. A short frame closes without a response. Empty DNS question yields UDP silence and TCP closure, with pinned Java serialization errors in disposable logs. |

## Reproduce

Use the [Java reference setup](../../README.md#java-reference-setup) to set `TR_JDK_ROOT`, `TR_M2_ROOT` and `TR_NATIVE_ROOT`. Pass a fresh output directory with an existing parent. Run in an environment permitting loopback binds.

```bash
bash oracle/cases/09/run.sh "$TR_REFERENCE_ROOT" "$OUT"
```

The command verifies the pinned file manifest, regenerates and compares the deterministic fixtures, then regenerates and compares both pinned JSONL transcripts. Every response includes the original request ID, question, ordered sections, raw flags/RCODE, response bytes and TCP declared length where present. Pipeline closure normalizes EOF and reset to `closed`. The only source for Rust comparator expectations is the measured Java output. Rust semantic comparison may use different valid compression offsets while preserving header flags, every decoded field and record order. This lab leaves signing, production resolver policy and traffic unverified.
