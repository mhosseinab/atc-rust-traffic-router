"""Capture real pinned Java operations APIs and one health reload on loopback."""

import argparse
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import time
import xml.etree.ElementTree as ET

from case_requests import FIXTURE_IPS, routes


HOST = "tr.http-only-test.bar"
TEST_IP = FIXTURE_IPS["fixtureIpv4"]
ROUTE_PATH = "/s12-reload"
REQUIRED_STARTUP_EVENTS = {"lastGeolocationDatabaseUpdaterUpdate", "lastHttpsCertificatesFetchSuccess", "lastHttpsCertificatesUpdate"}


def load_wire(repo):
    tool = repo / "oracle/cases/08/capture_wire.py"
    spec = importlib.util.spec_from_file_location("s8_capture", tool)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def header(response, name):
    return next((value for key, value in response["headers"] if key.lower() == name), None)


def stats(row):
    response = row["wire"]
    if response["status_code"] != 200 or header(response, "content-type") != "application/json":
        raise ValueError(f"Java stats request {row['case']} did not return JSON 200")
    return json.loads(bytes.fromhex(response["body_hex"]))["stats"]


def request(wire, output, ports, case, connector="management", target="/crs/stats"):
    return wire.probe(output, ports, (case, connector, "GET", HOST, target, []))


def wait_for_warmup(wire, output, ports, child):
    deadline = time.monotonic() + 15
    while child.poll() is None and time.monotonic() < deadline:
        event_names = stats(request(wire, output, ports, "warmup-stats"))["updateTracker"].keys()
        if REQUIRED_STARTUP_EVENTS <= event_names:
            return
        time.sleep(0.1)
    raise ValueError("Pinned Java did not finish the required geo and certificate fetch warmup")


def observe_reload(wire, output, ports, tm_answers, child, state_bytes):
    rows = []

    def collect(case, connector="management", target="/crs/stats"):
        row = request(wire, output, ports, case, connector, target)
        rows.append(row)
        return row

    def location(case):
        response = collect(case, "routing", f"{ROUTE_PATH}?fakeClientIpAddress={TEST_IP}")["wire"]
        if response["status_code"] != 302:
            raise ValueError(f"Expected a redirect for {case}")
        return header(response, "location")

    initial = stats(collect("initial-stats"))
    before = location("route-before-health-change")
    if "edge-cache-001." not in before:
        raise ValueError("The initial health view did not select the fixed cache")
    replacement = json.loads(state_bytes)
    replacement["caches"]["edge-cache-001"]["isAvailable"] = False
    data = json.dumps(replacement, separators=(",", ":")).encode()
    name = "state-updated.json"
    (output / name).write_bytes(data)
    tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, data)
    child.stdin.write(name.encode() + b"\n")
    child.stdin.flush()
    deadline = time.monotonic() + 15
    reads = 0
    while not (output / (name + ".accepted")).exists():
        if child.poll() is not None or time.monotonic() >= deadline:
            raise ValueError("Pinned Java did not acknowledge the complete health replacement")
        stats(collect(f"stats-during-reload-{reads}"))
        reads += 1
        time.sleep(0.1)
    after = location("route-after-health-change")
    if "failure.example.test" not in after:
        raise ValueError("The accepted replacement did not select the configured bypass")
    final = stats(collect("final-stats"))
    delta = final["totalHttpCount"] - initial["totalHttpCount"]
    if delta != 2 or reads == 0:
        raise ValueError(f"Expected two route completions and interleaved stats reads, observed {delta} and {reads}")
    summary = {"before": before, "after": after, "interleaved_reads": reads, "route_requests": 2,
               "tracked_http_delta": delta, "update_tracker_keys": sorted(final["updateTracker"]),
               "accepted_replacement": True}
    return rows, summary


def access_events(log):
    events = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if "qtype=HTTP" not in line or f"{ROUTE_PATH}?" not in line:
            continue
        fields = dict(token.split("=", 1) for token in shlex.split(line)[1:] if "=" in token)
        events.append({"reason": fields["rtype"], "detail": None if fields["rdtl"] == "-" else fields["rdtl"],
                       "status": int(fields["pssc"]), "service": fields["svc"], "location": fields["rurl"],
                       "client_marker_present": fields.get("chi") == TEST_IP,
                       "query_marker_present": f"fakeClientIpAddress={TEST_IP}" in fields.get("url", "")})
    if len(events) != 2 or any(not row["client_marker_present"] or not row["query_marker_present"] for row in events):
        raise ValueError("Pinned Java access capture did not record exactly two fixture requests")
    return events


def prepared_inputs(wire, s1, core, repo):
    config, fixtures = wire.fixtures(s1, core, repo / "oracle/cases/07")
    steering = json.loads(fixtures["steering.json"])
    for entry in steering["response"]:
        for target in entry["targets"]:
            if "weight" in target:
                target["weight"] = min(int(target["weight"]), 16)
    fixtures["steering.json"] = s1.encode(steering)
    fixtures["federation.json"] = (repo / "oracle/cases/07/federation.json").read_bytes()
    return config, fixtures


def server_config(s1, core, output, management):
    tree = ET.parse(core / "src/main/conf/server.xml")
    tree.getroot().set("port", "-1")
    service = tree.find("Service")
    for connector in service.findall("Connector"):
        if connector.get("port") in ("80", "3333"):
            connector.set("address", s1.HOST)
            if connector.get("port") == "3333":
                connector.set("port", str(management))
        else:
            service.remove(connector)
    tree.write(output / "server.xml", encoding="utf-8")


def capture(repo, reference, output):
    wire = load_wire(repo)
    s1 = wire.load_capture(repo)
    jdk = Path(os.environ["TR_JDK_ROOT"])
    native = Path(os.environ["TR_NATIVE_ROOT"])
    m2 = Path(os.environ["TR_M2_ROOT"])
    core = reference / "traffic_router/core"
    output.mkdir()
    config, inputs = prepared_inputs(wire, s1, core, repo)
    for name, value in inputs.items():
        (output / name).write_bytes(value)
    classpath = s1.compile_probe(core, output, jdk, Path(__file__).with_name("OpsProbe.java"), m2)
    with ExitStack() as stack:
        tm, tm_answers, _ = stack.enter_context(s1.fixture_server())
        to, to_answers, _ = stack.enter_context(s1.fixture_server())
        runtime = wire.startup_config(s1, config, tm, to)
        state = inputs["crstates.json"]
        tm_answers["/publish/CrConfig?json"] = (200, {"Content-Type": "application/json"}, runtime)
        tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, state)
        tm_answers["/czf.json"] = (200, {}, inputs["czf.json"])
        tm_answers["/dczmap.json"] = (200, {}, inputs["dczmap.json"])
        geo = (core / "src/test/resources/geo/GeoLite2-City.mmdb.gz").read_bytes()
        tm_answers["/geo/GeoLite2-City.mmdb.gz"] = (200, {}, geo)
        to_answers["/api/5.0/user/login"] = (200, {"Set-Cookie": "mojolicious=oracle-fixture"}, b"")
        to_answers["/api/5.0/cdns/name/thecdn/sslkeys"] = (200, {}, b'{"response":[]}')
        to_answers["/api/5.0/steering"] = (200, {}, inputs["steering.json"])
        to_answers["/api/5.0/federations/all"] = (200, {}, inputs["federation.json"])
        (output / "runtime-crconfig.json").write_bytes(runtime)
        (output / "CrStates").write_bytes(state)
        with ExitStack() as reservations:
            routing, management, tcp, udp = [s1.reserve(reservations, kind).getsockname()[1]
                for kind in (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        server_config(s1, core, output, management)
        log = stack.enter_context((output / "java.log").open("wb"))
        env = {**os.environ, "TRAFFIC_MONITOR_BOOTSTRAP_LOCAL": "true", "TRAFFIC_MONITOR_HOSTS": f"{s1.HOST}:{tm};",
               "LC_ALL": "C.UTF-8", "TZ": "UTC", "LD_LIBRARY_PATH": str(native)}
        command = [jdk / "bin/java", f"-Dlog4j.configurationFile={repo / 'oracle/cases/09/access-log.xml'}",
                   "-Dfile.encoding=UTF-8", "-Duser.timezone=UTC", "-Duser.language=en", "-Duser.country=US",
                   f"-Duser.home={output}", f"-Djava.io.tmpdir={output}", f"-Djava.library.path={native}",
                   "-cp", classpath, "org.apache.traffic_control.traffic_router.core.OpsProbe", core, output,
                   str(routing), str(management), str(tcp), str(udp), "true"]
        child = subprocess.Popen(command, cwd=core, env=env, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
        try:
            trace = s1.wait_for_trace(child, output)
            if trace["manager_api_port"] != management:
                raise ValueError("Java routing manager did not report the bound management connector")
            ports = {"routing": routing, "management": management}
            wait_for_warmup(wire, output, ports, child)
            matrix = [wire.probe(output, ports, row) for row in routes(True)]
            reload_rows, summary = observe_reload(wire, output, ports, tm_answers, child, state)
        finally:
            child.stdin.close()
            try:
                status = child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                status = 124
            if status:
                raise OSError(f"Pinned Java exited {status}; see {output / 'java.log'}")
    summary.update(access_events=access_events(output / "java.log"), config_generation=trace["config_generation"])
    (output / "reload-summary.json").write_bytes(s1.encode(summary) + b"\n")
    for name, rows in (("matrix-wire.jsonl", matrix), ("reload-wire.jsonl", reload_rows)):
        with (output / name).open("wb") as handle:
            for row in rows:
                handle.write(s1.encode(row) + b"\n")
    print(f"Captured {len(matrix)} management/routing responses and one accepted reload to {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "reference", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    capture(args.repo.resolve(), args.reference.resolve(), args.out.resolve())


if __name__ == "__main__":
    main()
