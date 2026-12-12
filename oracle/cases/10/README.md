# S10 pinned Java DNSSEC evidence

Run from the repository with the S1 pinned JDK and Maven cache available.

```bash
bash oracle/cases/10/run.sh "$TR_REFERENCE_ROOT" "$OUT"
```

The output path must be fresh. This runs pinned `ZoneSignerImpl.signZone` and `NameServer.query`. The adapter supplies a signed synthetic zone through the router lookup seam. The captured files contain actual Java DNS message bytes before socket framing. Java generates 2048-bit RSA keys in process and exports only the public DNSKEY trust anchors. The signer intervals are explicit. Verification at `1768521600` uses the independently configured KSK, a Python wire parser and the installed `cryptography` RSA verifier. The runner records the verifier version. Signature/key bytes and query IDs vary across captures. `expected.json` records stable owner, TTL, RR type, RRSIG parameters and denial geometry.

`verify.py CAPTURE --epoch 1768521600 --require-wildcard-proof` also accepts Rust responses captured over UDP or TCP after removing TCP length prefixes. Capture apex DNSKEY as `key.wire`, A for `alpha` as `positive.wire`, A for `expand.wild` as `wildcard.wire`, AAAA for `alpha` as `nodata.wire` and A for `between` as `nxdomain.wire`, all under `s9.example.test.` with DO. The separately configured KSK belongs in `trust-anchor.rdata` as base64 DNSKEY RDATA. With `--check-java-expected`, the verifier also checks the Java shape, rollover, empty nonterminal and DO-off records. Successful validation verifies RRSIG against DNSKEY, checks time and key tag, and tests exact-owner NODATA absence plus NXDOMAIN coverage of the queried name and possible wildcard. Both a changed NSEC signature and an expired validation time are rejected.

## Required compatibility decisions

- Java’s wildcard A response has a valid wildcard-expanded RRSIG and only signed NS in authority. Strict validation rejects the missing next-closer denial. Rust must include the signed covering NSEC.
- Java returns signed NXDOMAIN for `ent.s9.example.test.` even though `leaf.ent.s9.example.test.` is published and appears as an NSEC successor in that response. Rust should return signed NODATA for that empty nonterminal.
- Java signs K1, overlapping K1+K2, and K2, with timed windows. An earlier signed zone remains verifiable with its pinned keys after the new signing operation. A retired KSK ceases to validate the rotated DNSKEY set. This fixture exercises the signer cache and algorithms in isolation. It does not drive the real Traffic Ops key polling lifecycle.

## Effective Java ACME publication

With the S1 native libraries and S9 loopback fixture utilities available, the runner also calls the real Catalina challenge watcher and config handler. It observes four accepted-state barriers and sends DNS queries to Java over both UDP and TCP. `challenge-expected.json` keeps the effective RRsets, statuses and generation advance booleans. Actual wall-clock generation values and wire bytes remain in the output directory.

The initial unrelated A record survives challenge addition and invalid JSON. Addition publishes the TXT at TTL 10, and invalid JSON preserves the previous config generation and answers. Empty removal advances Java’s config generation and replaces the static entry list with `[0]`. Both the challenge TXT and unrelated A disappear from the actual zone. Rust must preserve the unrelated A while removing the targeted challenge. The live watcher lab exercises unsigned zone publication. The separate signing capture covers signed material and rollover.
