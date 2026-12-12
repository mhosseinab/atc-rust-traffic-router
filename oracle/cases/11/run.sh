#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 2 ]]; then
    echo 'Usage: bash oracle/cases/11/run.sh PINNED_REFERENCE PRIVATE_EMPTY_OUTPUT_DIRECTORY' >&2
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
bash "$src/generate.sh" "$out" > "$out/generation.log" 2>&1
core="$reference/traffic_router/core"
classpath=$(python3 - "$core" "$TR_M2_ROOT" <<'PY'
import os
import sys
from pathlib import Path

core, m2 = map(Path, sys.argv[1:])
tomcat = sorted((m2 / 'org/apache/tomcat').glob('*/9.0.91/*.jar'))
war = sorted((core / 'target/ROOT/WEB-INF/lib').glob('*.jar'))
print(os.pathsep.join(map(str, [*tomcat, *war, core / 'target/classes'])))
PY
)
"$TR_JDK_ROOT/bin/javac" -cp "$classpath" -d "$out" "$src/TlsProbe.java"
LD_LIBRARY_PATH="$TR_NATIVE_ROOT" timeout 25 "$TR_JDK_ROOT/bin/java" -Djava.net.preferIPv4Stack=true \
    -Djava.library.path="$TR_NATIVE_ROOT" -cp "$out:$classpath" TlsProbe "$out" > "$out/java.log" 2>&1
PYTHONDONTWRITEBYTECODE=1 python3 "$src/config_probe.py" --repo "$repo" --reference "$reference" --out "$out"
PYTHONDONTWRITEBYTECODE=1 python3 "$src/project_observations.py" "$out" > "$out/java-expected.json"
cmp "$src/java-expected.json" "$out/java-expected.json"
printf 'Matched all normalized pinned Java S11 observations.\n'
printf 'Captured sanitized observations in %s\n' "$out/observations.json"
