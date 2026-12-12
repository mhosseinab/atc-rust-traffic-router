#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 2 ]]; then
    echo 'Usage: bash oracle/cases/12/run.sh PINNED_REFERENCE PRIVATE_EMPTY_OUTPUT_DIRECTORY' >&2
    exit 2
fi
src="$(cd -- "$(dirname -- "$0")" && pwd)"
repo="$(cd -- "$src/../../.." && pwd)"
reference="$(cd -- "$1" && pwd)"
mkdir -p -- "$2"
out="$(cd -- "$2" && pwd)"
if [[ -n "$(find "$out" -mindepth 1 -maxdepth 1 -print -quit)" || "$out" == "$repo" || "$out" == "$repo/"* ]]; then
    echo 'Choose a private empty output directory outside the repository.' >&2
    exit 2
fi
chmod 700 "$out"
: "${TR_JDK_ROOT:?Load the prepared Java 11 environment}"
: "${TR_M2_ROOT:?Load the prepared Maven dependency directory}"
: "${TR_NATIVE_ROOT:?Load the prepared Tomcat Native directory}"
if [[ "$(git -C "$reference" rev-parse HEAD)" != 8fcb7f61523653d7c7c58b39b158bbd7e631ebe4 ]]; then
    echo 'The pinned Java reference is required.' >&2
    exit 2
fi
python3 "$repo/docs/verify.py" "$reference"
PYTHONDONTWRITEBYTECODE=1 python3 "$src/capture_ops.py" --repo "$repo" --reference "$reference" --out "$out/capture"
PYTHONDONTWRITEBYTECODE=1 python3 "$src/project_observations.py" "$repo" "$out/capture" > "$out/java-expected.json"
cmp "$src/java-expected.json" "$out/java-expected.json"
cmp "$src/steering.json" "$out/capture/steering.json"
printf 'Matched all normalized pinned Java S12 observations.\n'
