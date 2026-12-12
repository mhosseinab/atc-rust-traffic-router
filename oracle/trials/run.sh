#!/usr/bin/env bash
set -euo pipefail
umask 077
if (( $# < 2 )); then
    printf 'Usage: %s PINNED_REFERENCE PRIVATE_OUTPUT [--profile smoke|local-synthetic]\n' "$0" >&2
    exit 2
fi
reference=$1
output=$2
shift 2
repo="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
binary="${TR_LAB_BINARY:-$repo/rust/target/release/traffic-router-lab}"
if [[ ! -x "$binary" ]]; then
    printf 'Missing optimized lab actor at %s. Build cargo --release --locked --bin traffic-router-lab.\n' "$binary" >&2
    exit 2
fi
exec python3 -B "$repo/oracle/trials/run.py" --repo "$repo" --reference "$reference" --out "$output" --rust-bin "$binary" "$@"
