# Local rollback test

## Reproduction

Set the variables from the [Java reference setup](../../README.md#java-reference-setup), then run from the repository root with a built Rust lab executable. Keep the output in a fresh private directory outside the checkouts.

```bash
out="$(mktemp -d)"
python3 -B "$PWD/oracle/cases/14/rollback.py" \
  --repo "$PWD" --reference "$TR_REFERENCE_ROOT" \
  --rust-bin "$RUST_LAB_BINARY" --out "$out/drill"
```

For a packaged local drill, also pass `--package-receipt` and `--package`. The rehearsal checks the package artifact and selected executable digest against that synthetic receipt and checks the receipt's source commit and tree against the checkout. Without those flags the receipt identifies only the measured executable by its hash. The prior Java hash anchors the local pinned ROOT.war. The Java actor launches the pinned exploded web application.

## Observations

- **14-1.** A new Rust process rejects readiness at 503 until config and health are accepted. It uses a private checkpoint. One real DNS TCP frame and one trust-verified HTTPS request remain held before the stop command. The Linux proof checks established sockets by app-owned inode. The command succeeds only if both listeners close while both requests are still in flight, both held responses match exact expectations and process exit is 0. A separate process restores the last complete generation with TO and TM unavailable and a valid newer pending file present. This pending-file fixture models the interrupted publication window without modifying accepted checkpoint bytes.
- **14-2.** Both engines begin on the pinned `.21` S9 answer. Only Rust accepts the alternate S9 health state and emits the wire-verified `.22` reply. A typed `DNS_RRSET_MISMATCH` moves the isolated target from Rust to the still-warm prior Java. The equal-RRset negative leaves Rust selected. The switch records fresh Java UDP, TCP, trusted HTTPS and the actual Java DNS completion delta.
- **14-3.** A local one-entry client cache starts from the measured Rust authoritative TTL, samples the last old response before expiry and then fetches the exact Java answer through the switch. The receipt keeps absolute monotonic events and relative milliseconds. It treats the S9 observed 30 seconds as the fixture cache lifetime. Operator and third-party resolver policy remain separate.
