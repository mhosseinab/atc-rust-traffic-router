#!/usr/bin/env bash
set -euo pipefail

source_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
repo_root="$(cd -- "$source_dir/../../.." && pwd)"
if [[ $# != 2 ]]; then
    echo "Usage: bash oracle/cases/07/run.sh PINNED_REFERENCE FRESH_OUTPUT_DIRECTORY" >&2
    exit 2
fi
reference="$(cd -- "$1" && pwd)"
mkdir -p -- "$2"
out="$(cd -- "$2" && pwd)"
if [[ "$source_dir" == "$out" ]]; then
    echo "Choose a separate output directory to preserve the checked-in evidence." >&2
    exit 2
fi

: "${TR_JDK_ROOT:?Set TR_JDK_ROOT to the prepared Java 11 directory}"
: "${TR_M2_ROOT:?Set TR_M2_ROOT to the prepared Maven dependency directory}"
expected_commit=8fcb7f61523653d7c7c58b39b158bbd7e631ebe4
if [[ "$(git -C "$reference" rev-parse HEAD)" != "$expected_commit" ]]; then
    echo "Check out pinned Java reference $expected_commit before recapturing S7." >&2
    exit 2
fi
python3 "$repo_root/docs/verify.py" "$reference"
core="$reference/traffic_router/core"
testlib="$TR_M2_ROOT/org/springframework/spring-test/5.3.20/spring-test-5.3.20.jar"
servlet="$TR_M2_ROOT/org/apache/tomcat/tomcat-servlet-api/9.0.91/tomcat-servlet-api-9.0.91.jar"
classpath="$core/target/classes:$core/target/ROOT/WEB-INF/lib/*:$testlib:$servlet:$out"
python3 "$source_dir/generate.py" "$core/src/test/resources" "$out"
"$TR_JDK_ROOT/bin/javac" -cp "$classpath" -d "$out" "$repo_root/oracle/cases/02/ModelEvidence.java" "$source_dir/SteeringEvidence.java"
cd "$out"
"$TR_JDK_ROOT/bin/java" -cp "$classpath" SteeringEvidence "$out"
printf 'Captured pinned Java S7 fixtures in %s\n' "$out"
