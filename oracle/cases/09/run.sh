#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo 'Usage: run.sh PINNED_REFERENCE FRESH_OUTPUT_DIRECTORY' >&2
    exit 2
}
[[ $# == 2 ]] || usage
reference=$(realpath "$1")
out=$(realpath -m "$2")
scratch=$(cd -- "$(dirname -- "$0")" && pwd)
: "${TR_JDK_ROOT:?Set TR_JDK_ROOT to the S1 pinned JDK}"
: "${TR_M2_ROOT:?Set TR_M2_ROOT to the S1 Java dependency cache}"
: "${TR_NATIVE_ROOT:?Set TR_NATIVE_ROOT to the S1 native library directory}"
expected_pin=8fcb7f61523653d7c7c58b39b158bbd7e631ebe4
test "$(git -C "$reference" rev-parse HEAD)" = "$expected_pin"
mkdir -- "$out"
mkdir -- "$out/static" "$out/static-no-ecs"
core="$reference/traffic_router/core"
root=$(cd -- "$scratch/../../.." && pwd)
python3 "$root/docs/verify.py" "$reference"
python3 "$scratch/make_dynamic.py" "$core/src/test/resources" "$out/fixtures"
for fixture in crconfig.json coverage.json federation.json state-a.json state-b.json; do
    cmp "$scratch/$fixture" "$out/fixtures/$fixture"
done
jars=(
    "$TR_M2_ROOT/org/mockito/mockito-core/3.11.1/mockito-core-3.11.1.jar"
    "$TR_M2_ROOT/net/bytebuddy/byte-buddy/1.11.2/byte-buddy-1.11.2.jar"
    "$TR_M2_ROOT/net/bytebuddy/byte-buddy-agent/1.11.2/byte-buddy-agent-1.11.2.jar"
    "$TR_M2_ROOT/org/objenesis/objenesis/3.2/objenesis-3.2.jar"
)
classpath="$core/target/classes:$core/target/ROOT/WEB-INF/lib/*"
for jar in "${jars[@]}"; do classpath+=":$jar"; done
"$TR_JDK_ROOT/bin/javac" --release 11 -cp "$classpath" -d "$out/static" "$scratch/DnsLoopback.java"
launcher=("$TR_JDK_ROOT/bin/java" "-Dlog4j.configurationFile=$scratch/access-log.xml" -cp "$out/static:$classpath" DnsLoopback "$scratch/synthetic.zone")
python3 "$scratch/probe.py" "$out/static" "${launcher[@]}"
python3 "$scratch/probe.py" "$out/static-no-ecs" "${launcher[@]}" ecs-disabled
cat "$out/static/wire.jsonl" "$out/static-no-ecs/wire.jsonl" > "$out/java-static-wire.jsonl"
python3 "$scratch/capture_dynamic.py" "$reference" "$out/dynamic" "$TR_JDK_ROOT" "$TR_M2_ROOT" "$TR_NATIVE_ROOT"
cp -- "$out/dynamic/wire.jsonl" "$out/java-dynamic-wire.jsonl"
for transcript in java-static-wire.jsonl java-dynamic-wire.jsonl; do
    cmp "$scratch/$transcript" "$out/$transcript"
done
printf 'Matched both pinned Java DNS transcripts in %s\n' "$out"
