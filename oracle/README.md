# Java reference and routing tests

The compatibility fixtures use Apache Traffic Control commit `8fcb7f61523653d7c7c58b39b158bbd7e631ebe4`. Start with the checked-in cases for offline HTTP replay, or prepare the Java checkout to recapture fixtures and run paired network trials.

## Offline HTTP replay

From the repository root:

```bash
python3 oracle/replay.py verify --suite http --out "$(mktemp -d)"
python3 -m unittest discover -s oracle/tests
```

The replay uses the checked-in [routing cases](cases/06/README.md), compares both routing decisions and HTTP responses, and checks that a changed redirect fails the comparison.

To compare two JSONL captures, run `python3 oracle/replay.py compare expected.jsonl actual.jsonl`. Each object needs a unique `case` ID and nonempty `input`, `generation`, `trace`, `wire`, and `observed` objects. These fields are compared exactly, including order in arrays. Exit 0 means the captures match, 1 means they differ, and 2 means the input is invalid.

## Java reference setup

Clone the reference separately from the Rust checkout and verify its pinned inputs.

```bash
git clone https://github.com/apache/trafficcontrol.git /path/to/trafficcontrol
git -C /path/to/trafficcontrol checkout --detach 8fcb7f61523653d7c7c58b39b158bbd7e631ebe4
export TR_REFERENCE_ROOT=/path/to/trafficcontrol
python3 docs/verify.py "$TR_REFERENCE_ROOT"
```

Set `TR_JDK_ROOT` to Java 11, `TR_M2_ROOT` to a disposable Maven dependency cache, and `TR_NATIVE_ROOT` to the Tomcat Native directory with APR on the library search path. To use the Java build helper, also set `TR_MAVEN_ROOT` to the Maven installation, `TR_MAVEN_SETTINGS` to its settings file, and `TR_RPM_ROOT` to the extracted Linux RPM tools. Use absolute paths. Tool versions are recorded in [manifest.json](manifest.json).

```bash
bash oracle/lab/build-java.sh test
bash oracle/lab/build-java.sh clean verify
python3 oracle/replay.py verify --suite java --out /path/to/unused-output-directory
```

The Java suite checks fixture integrity, exact cache affinity, and cold startup while Traffic Ops is unavailable. Use private output directories for captures, generated certificates, and logs. See the [paired trials](trials/README.md) to compare Java and Rust under load.
