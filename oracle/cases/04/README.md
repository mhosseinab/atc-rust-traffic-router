# S4 affinity parity

This step implements offline placement for the pinned Java router with a
UTF-8 default charset. The Rust key builder takes the raw path and query.
Prepare it from the delivery-service wire settings before serving requests.
Candidate hash points are precomputed from the stable cache hash ID and
hash count. Ranking uses the nearest point, absolute distance, Java's
synthetic collision keys and signed zero-weight ordering. Apply the limit
before using the caller's bounded random sampler.

## Evidence

`java-affinity.json` was produced with the following Java code from commit
`8fcb7f61523653d7c7c58b39b158bbd7e631ebe4`.

| Case | Pinned Java evidence |
| --- | --- |
| 04-1 | `MD5HashFunction.hash` and the JDK digest over exact UTF-8 bytes. Includes null, empty, Unicode, encoded slashes, repeated slashes and fixture keys. |
| 04-2 | `DefaultHashable.generateHashes`, `NumberSearcher.findClosest` and `ConsistentHasher.sortHashables`. Captures sorted points, nearest point, collision keys, complete order and the limited order. Includes exact, midpoint, boundary and zero-weight cases. |
| 04-3 | `TrafficRouter.buildPatternBasedHashString` and `DeliveryService.extractSignificantQueryParams`, including optional groups, regex misses, query coalescing, UTF-16 order and Java failure cases. Thirty-two Java shuffles per sampled case confirmed the limited support. Rust shuffle ordering is independent. |

Regenerate from a repository root with the pinned Java build, JDK 11, and
the lab Maven cache. Set `TR_REFERENCE_ROOT`, `TR_JDK_ROOT` and
`TR_M2_ROOT` to those locations.

```bash
scratch=$(mktemp -d)
core="$TR_REFERENCE_ROOT/traffic_router/core"
maven="$TR_M2_ROOT"
classpath="$core/target/classes:$core/target/ROOT/WEB-INF/lib/*"
classpath="$classpath:$maven/org/mockito/mockito-core/3.11.1/*"
classpath="$classpath:$maven/net/bytebuddy/byte-buddy/1.11.2/*"
classpath="$classpath:$maven/net/bytebuddy/byte-buddy-agent/1.11.2/*"
classpath="$classpath:$maven/org/objenesis/objenesis/3.2/*"
"$TR_JDK_ROOT/bin/javac" --release 11 -cp "$classpath" -d "$scratch" oracle/cases/04/AffinityEvidence.java
"$TR_JDK_ROOT/bin/java" -Dfile.encoding=UTF-8 -cp "$scratch:$classpath" AffinityEvidence docs/hash-smoke.csv "$scratch/java-affinity.json"
cmp oracle/cases/04/java-affinity.json "$scratch/java-affinity.json"
timeout 3 "$TR_JDK_ROOT/bin/java" -Dfile.encoding=UTF-8 -cp "$scratch:$classpath" AffinityEvidence --nan-timeout-probe
```

The last command is a separate negative probe and exited 124. Three
negative-order zero-point candidates reach an occupied NaN key in the
pinned Java ranking. Java steps through distinct payload bits that all
compare equal as a map key. Rust reports `RankError` when it reaches that
collision range. The capture records completing zero-distance and
zero-weight cases separately.

Java affinity regexes use a supported Rust subset checked before
evaluation. Both pinned fixture patterns and the captured optional-group
examples compile. Unsupported Java features, including lookaround,
backreferences, end-of-line anchors and repeated nested captures, return
an explicit pattern diagnostic. Percent escapes use the JDK form-decoding
behavior exercised by the fixture, including its two UTF-16-unit
width, BMP digits and signed zero. The capture records the pinned
`Character.digit(char, 10)` decimal blocks. A Rust test checks their
acceptance without expanding to supplementary-plane digits. The pinned invocation is UTF-8 and
provides no evidence for other Java default charsets.

Run `cargo test --locked --test affinity_parity` from `rust/`.
