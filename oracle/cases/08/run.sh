#!/usr/bin/env bash
set -euo pipefail

source_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
repo_root="$(cd -- "$source_dir/../../.." && pwd)"
if [[ $# != 2 ]]; then
    echo "Usage: bash oracle/cases/08/run.sh PINNED_REFERENCE EMPTY_OUTPUT_DIRECTORY" >&2
    exit 2
fi
reference="$(cd -- "$1" && pwd)"
out="$2"
: "${TR_JDK_ROOT:?Set TR_JDK_ROOT to the prepared Java 11 directory}"
: "${TR_M2_ROOT:?Set TR_M2_ROOT to the prepared Maven dependency directory}"
: "${TR_NATIVE_ROOT:?Set TR_NATIVE_ROOT to the prepared Tomcat Native directory}"
expected_commit=8fcb7f61523653d7c7c58b39b158bbd7e631ebe4
if [[ "$(git -C "$reference" rev-parse HEAD)" != "$expected_commit" ]]; then
    echo "Check out pinned Java reference $expected_commit before recapturing S8." >&2
    exit 2
fi
PYTHONDONTWRITEBYTECODE=1 python3 "$source_dir/capture_wire.py" --repo "$repo_root" \
    --reference "$reference" --out "$out" --s7 "$repo_root/oracle/cases/07"
for fixture in crconfig.json crstates.json czf.json dczmap.json steering.json crossdomain.hex java-expected.jsonl; do
    cmp "$source_dir/$fixture" "$out/$fixture"
done
printf 'Matched all 32 pinned Java S8 wire observations and their inputs.\n'
