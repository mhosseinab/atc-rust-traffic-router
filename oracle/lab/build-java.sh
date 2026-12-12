#!/usr/bin/env bash
# Build the pinned upstream Java router and RPM without changing tracked Java inputs.
set -euo pipefail

: "${TR_REFERENCE_ROOT:?Set TR_REFERENCE_ROOT to the pinned Java checkout}"
: "${TR_JDK_ROOT:?Set TR_JDK_ROOT to Java 11}"
: "${TR_NATIVE_ROOT:?Set TR_NATIVE_ROOT to Tomcat Native and APR libraries}"
: "${TR_M2_ROOT:?Set TR_M2_ROOT to a disposable Maven dependency cache}"
: "${TR_MAVEN_ROOT:?Set TR_MAVEN_ROOT to the Maven installation}"
: "${TR_RPM_ROOT:?Set TR_RPM_ROOT to extracted RPM tools}"
: "${TR_MAVEN_SETTINGS:?Set TR_MAVEN_SETTINGS to the lab Maven settings file}"

reference=$(cd -- "$TR_REFERENCE_ROOT" && pwd)
export JAVA_HOME="$TR_JDK_ROOT"
export PATH="$TR_RPM_ROOT/usr/bin:$PATH"
export RPM_CONFIGDIR="$TR_RPM_ROOT/usr/lib/rpm"
export LD_LIBRARY_PATH="$TR_NATIVE_ROOT:$TR_RPM_ROOT/usr/lib/x86_64-linux-gnu"
mkdir -p "$TR_RPM_ROOT/db" "$TR_RPM_ROOT/tmp" "$RPM_CONFIGDIR/macros.d"
printf '%%_dbpath %s\n%%_tmppath %s\n' "$TR_RPM_ROOT/db" "$TR_RPM_ROOT/tmp" \
    > "$RPM_CONFIGDIR/macros.d/macros.s1-lab"
rpmdb --initdb
TOMCAT_VERSION=$(sed -n 's/^TOMCAT_VERSION=//p' "$reference/.env")
[[ "$TOMCAT_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
export TOMCAT_VERSION

# Paths come from traffic_router/build/build_rpm.sh at the S1 pin.
# el8 is the target of the pinned Dockerfile-traffic_router build image.
export BUILD_NUMBER=1 RHEL_VERSION=el8 RPM_TARGET_OS=linux
export STARTUP_SCRIPT_DIR=/lib/systemd/system STARTUP_SCRIPT_LOC=../core/src/main/lib/systemd/system
export LOGROTATE_SCRIPT_DIR=/etc/logrotate.d LOGROTATE_SCRIPT_LOC=../core/src/main/lib/logrotate
cd "$reference/traffic_router"
exec "$TR_MAVEN_ROOT/bin/mvn" -B -ntp -s "$TR_MAVEN_SETTINGS" \
    -Dmaven.repo.local="$TR_M2_ROOT" "-Djava.library.path=$TR_NATIVE_ROOT" "$@"
