# Paired Traffic Router trials

The benchmark launches the pinned Java router and optimized Rust actor one at a time on private loopback. A pair receives the same synthetic feeds, protocol inputs, offered sequence and load settings. Java and Rust alternate first position across repetitions. The HTTPS lane verifies the real TLS connector and fixture servlet using an isolated trust root. HTTP and DNS use their routing engines on separate pinned fixture profiles.

From the repository root after completing the [Java reference setup](../README.md#java-reference-setup), run the following.

```bash
cargo build --manifest-path rust/Cargo.toml --release --offline --locked --bin traffic-router-lab
out=$(mktemp -d)
bash oracle/trials/run.sh "$TR_REFERENCE_ROOT" "$out/trials" --profile local-synthetic --repeat 3
python3 -B oracle/trials/report.py --manifest "$out/trials/manifest.json" --out "$out/report-recomputed.json"
cmp "$out/trials/report.json" "$out/report-recomputed.json"
python3 -B oracle/trials/verify_recovery.py --reference "$TR_REFERENCE_ROOT" \
  --rust-bin "$PWD/rust/target/release/traffic-router-lab" --out "$out/recovery"
PYTHONPATH="$PWD/oracle/trials" python3 -B -m unittest discover -s oracle/trials/tests
```

Set `TR_LAB_BINARY` to an explicitly built binary if the Cargo target is outside the worktree. Smoke runs support `--profile smoke --repeat 1 --lanes http dns_udp dns_tcp https`. Use a new private output path outside both checkouts. Raw response and process samples, transient fixture payloads, and TLS private material stay there.

The runner gives both actors the same set of up to four allowed CPUs. It gives the load generator and feed stubs two separate cores when the host permits, and records the actual sets, cgroup limits and sampled actor thread counts. The pinned Java lab uses 32 threads per DNS request or cancellation pool. This explicit lab setting avoids exhausting the host thread limit when Java starts its default 1,000-thread pools. The capacity lane disables Java per-request access output to match the Rust actor's sink configuration. Rates and sample counts remain fixed, with larger in-flight limits on required non-saturation phases so client backpressure can be distinguished from actual wire failures.

DNS startup includes a real management check for the expected federation mapping and an exact federation query over the measured transport. This gate includes federation publication in start-to-ready and primes only that success case. The remainder of the measured cold DNS workload follows the first ready state. Each readiness trace includes a digest and reports failed attempts separately from measured requests.

The report checks pairs, route and wire response invariants, failure and recovery, steering support and frequency, and sample reconciliation. Synthetic saturation deliberately exercises queue limits. The performance report includes the Java repeat ranges and each Rust result. See the [performance results](../../docs/performance.md) for measured values.
