#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo 'Usage: run.sh PINNED_REFERENCE FRESH_OUTPUT_DIRECTORY' >&2
    exit 2
}
[[ $# == 2 ]] || usage
reference=$(realpath "$1")
out=$(realpath -m "$2")
cases=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd -- "$cases/../../.." && pwd)
: "${TR_JDK_ROOT:?Set TR_JDK_ROOT to the S1 pinned JDK}"
: "${TR_M2_ROOT:?Set TR_M2_ROOT to the S1 Java dependency cache}"
: "${TR_NATIVE_ROOT:?Set TR_NATIVE_ROOT to the S1 native library directory}"
expected_pin=8fcb7f61523653d7c7c58b39b158bbd7e631ebe4
test "$(git -C "$reference" rev-parse HEAD)" = "$expected_pin"
python3 "$root/docs/verify.py" "$reference"
umask 077
mkdir -- "$out"
mkdir -- "$out/classes" "$out/capture"
core="$reference/traffic_router/core"
jars=(
    "$TR_M2_ROOT/org/mockito/mockito-core/3.11.1/mockito-core-3.11.1.jar"
    "$TR_M2_ROOT/net/bytebuddy/byte-buddy/1.11.2/byte-buddy-1.11.2.jar"
    "$TR_M2_ROOT/net/bytebuddy/byte-buddy-agent/1.11.2/byte-buddy-agent-1.11.2.jar"
    "$TR_M2_ROOT/org/objenesis/objenesis/3.2/objenesis-3.2.jar"
)
classpath="$core/target/classes:$core/target/ROOT/WEB-INF/lib/*"
for jar in "${jars[@]}"; do classpath+=":$jar"; done
"$TR_JDK_ROOT/bin/java" -version > "$out/java-version.txt" 2>&1
python3 -c 'import cryptography; print(cryptography.__version__)' > "$out/verifier-version.txt"
"$TR_JDK_ROOT/bin/javac" --release 11 -cp "$classpath" -d "$out/classes" "$cases/SigningEvidence.java"
LC_ALL=C.UTF-8 TZ=UTC "$TR_JDK_ROOT/bin/java" -cp "$out/classes:$classpath" SigningEvidence "$out/capture" > "$out/capture.log" 2>&1
python3 "$cases/verify.py" "$out/capture" --epoch 1768521600 > "$out/verified.txt"
python3 "$cases/verify.py" "$out/capture" --epoch 1768521600 --check-java-expected "$cases/expected.json" > "$out/expected-check.txt"

expect_rejection() {
    local marker=$1 log=$2
    shift 2
    if python3 "$cases/verify.py" "$out/capture" "$@" > "$out/$log" 2>&1; then
        echo "Expected verification failure in $log" >&2
        return 1
    fi
    rg -Fq "$marker" "$out/$log"
}
expect_rejection 'outside signature window' expired-rejected.txt --epoch 1768694400
expect_rejection 'next-closer denial proof missing' wildcard-rejected.txt --epoch 1768521600 --require-wildcard-proof
printf 'Matched pinned Java DNSSEC evidence and rejected expiry, corrupt denial, and missing wildcard proof in %s\n' "$out"

python3 "$cases/challenge.py" "$root" "$reference" "$out/challenge" "$TR_JDK_ROOT" "$TR_M2_ROOT" "$TR_NATIVE_ROOT"
cmp -- "$cases/challenge-expected.json" "$out/challenge/challenge-observed.json"
printf 'Matched pinned Java live challenge publication and removal in %s\n' "$out/challenge"
