# Package the Traffic Router lab

This program packages a Linux lab executable for an isolated, unprivileged loopback rehearsal. Its outputs are a private archive and verification receipt. It accepts an existing optimized binary and labels its source association as caller-supplied. Record the build command, executable digest and toolchain alongside the archive.

The archive contains the lab executable, committed Cargo.lock, a file-integrity manifest, SPDX 2.3 JSON, a notice index, and available license and notice text from the target-resolved Cargo dependencies. The assembly uses sorted names, fixed ownership, permission and timestamp fields, and a gzip header with no filename or timestamp. The offline check requires a package digest and commit/tree from independent build evidence, checks each archive member without extracting, and reconciles the notice index with the SBOM.

## Rehearse assembly and offline verification

Use a clean checkout at the tested lab source and its already-built executable. The output path must be outside the checkout.

```bash
candidate=$(git rev-parse --show-toplevel)
binary=/path/to/release/traffic-router-lab
checker="$candidate/packaging/lab.py"
out=$(mktemp -d)
python3 -B "$checker" pack --repo "$candidate" --binary "$binary" --out "$out/a.tar.gz"
python3 -B "$checker" pack --repo "$candidate" --binary "$binary" --out "$out/b.tar.gz"
cmp "$out/a.tar.gz" "$out/b.tar.gz"
head=$(git -C "$candidate" rev-parse HEAD)
tree=$(git -C "$candidate" rev-parse 'HEAD^{tree}')
package_sha=$(sha256sum "$out/a.tar.gz" | cut -d' ' -f1)
python3 -B "$checker" verify --package "$out/a.tar.gz" \
  --sha256 "$package_sha" --commit "$head" --tree "$tree"
```

Record the package verification output and software component counts. Record the SHA-256 anchor in an independent evidence log. The example computes an anchor for local rehearsal. Production verification consumes the trusted artifact digest from the approved build or stage record.

The two repacks prove byte-for-byte assembly with the same executable. Rebuilding the executable from fresh compiler caches is a separate reproducibility check. Use independently built copies with the same locked source, target toolchain, controlled Cargo and native compiler inputs, and sealed build environment. Only claim bit-for-bit build reproducibility after comparing the executable digests.

The Cargo graph excludes dev-only edges and includes build-time dependencies. Registry digests describe the original source packages. The manifest separately records the executable’s dynamically required operating-system sonames. The approved target must bind them to its verified operating system packages. The workspace manifest declares no license, and the locked `asn1-rs-impl` crate declares MIT or Apache-2.0 without bundling its own license text. Keep both facts visible before a distribution decision.

See the [local rollback test](../oracle/cases/14/README.md) to exercise shutdown and recovery with a packaged executable.
