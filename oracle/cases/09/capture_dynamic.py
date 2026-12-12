"""Capture configuration-derived wire from the pinned S1 Catalina lab."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

from probe import ecs, enrich_routes, query, round_trip, write_case

HERE = Path(__file__).resolve().parent
ORACLE = Path(os.environ.get("TR_ORACLE_ROOT", HERE.parents[1]))
sys.path.insert(0, str(ORACLE))
from lab.capture import HOST, compile_probe, fixture_server, reserve, server_config


def encode(data):
    return json.dumps(data, separators=(",", ":")).encode()


def lab_config(template, tm, to):
    config = json.loads(template.read_bytes())
    config["stats"]["to_host"] = f"{HOST}:{to}"
    properties = config["config"]
    resources = {"geolocation": "geo/GeoLite2-City.mmdb.gz", "coveragezone": "czf.json",
                 "deepcoveragezone": "dczmap.json"}
    for key, path in resources.items():
        properties[f"{key}.polling.url"] = f"http://{HOST}:{tm}/{path}"
    properties["keystore.auth.url"] = f"http://{HOST}:{to}/api/5.0/user/login"
    return encode(config)


def verify_barrier(child, output, state, generation):
    accepted = output / f"{state}.accepted"
    child.stdin.write(state.encode() + b"\n")
    child.stdin.flush()
    deadline = time.monotonic() + 40
    while True:
        if accepted.exists():
            try:
                observed = json.loads(accepted.read_bytes())
            except json.JSONDecodeError:
                continue
            if observed != {"config": generation, "state": state}:
                raise ValueError(f"wrong accepted generation or state: {observed}")
            return
        if time.monotonic() > deadline or child.poll() is not None:
            raise RuntimeError(f"Java barrier for {state} failed; see {output / 'java.log'}")
        time.sleep(0.05)


def capture(reference, output, jdk, m2, native):
    core = reference / "traffic_router/core"
    resources = core / "src/test/resources"
    output.mkdir(parents=True, exist_ok=False)
    server_config(core, output / "server.xml")
    classpath = compile_probe(core, output, jdk, HERE / "DnsServiceEvidence.java", m2)
    state_names = ("state-a.json", "state-b.json")
    for name in state_names:
        (output / name).write_bytes((HERE / name).read_bytes())
    base = "dns-test.thecdn.example.com."
    edge = "edge." + base
    covered = {"edns": 1232, "options": ecs("192.0.2.10", 32)}
    no_coverage = {"edns": 1232, "options": ecs("198.51.100.11", 32)}
    cases = [
        ("edge-a", query(9201, edge, 1, **covered)),
        ("edge-aaaa", query(9202, edge, 28, **covered)),
        ("apex-a", query(9203, base, 1, **covered)),
        ("apex-aaaa", query(9204, base, 28, **covered)),
        ("apex-ns", query(9205, base, 2, **covered)),
        ("apex-soa", query(9206, base, 6, **covered)),
        ("apex-any", query(9207, base, 255, **covered)),
        ("cz-only-miss", query(9208, "edge.dns-cz-only.thecdn.example.com.", 1, **no_coverage)),
        ("federation-a", query(9209, "edge.federation-test.thecdn.example.com.", 1, edns=1232,
                               options=ecs("198.51.100.10", 32))),
        ("federation-aaaa", query(9210, "edge.federation-test.thecdn.example.com.", 28, edns=1232,
                                  options=ecs("2001:db8:ffff::10", 128))),
        ("geo-hit", query(9211, edge, 1, **no_coverage)),
        ("geo-miss", query(9212, "edge.dns-geo-miss.thecdn.example.com.", 1, **no_coverage)),
        ("static-txt", query(9213, "text." + base, 16, **covered)),
        ("static-cname", query(9214, "alias." + base, 1, **covered)),
        ("nodata", query(9215, "text." + base, 28, **covered)),
        ("refused", query(9216, "unrelated.example.test.", 1)),
        ("router-a", query(9217, "testing-tr-01.thecdn.example.com.", 1)),
        ("router-aaaa", query(9218, "testing-tr-01.thecdn.example.com.", 28)),
        ("nxdomain", query(9219, "unlisted.invalid." + base, 1, **covered)),
    ]
    generation = json.loads((HERE / "crconfig.json").read_bytes())["stats"]["date"]
    observations = {}
    with ExitStack() as stack:
        tm, tm_answers, tm_requests = stack.enter_context(fixture_server())
        to, to_answers, to_requests = stack.enter_context(fixture_server())
        to_answers["/api/5.0/user/login"] = (200, {"Set-Cookie": "mojolicious=oracle-fixture"}, b"")
        to_answers["/api/5.0/cdns/name/thecdn/sslkeys"] = (200, {}, b'{"response":[]}')
        to_answers["/api/5.0/steering"] = (200, {}, b'{"response":[]}')
        to_answers["/api/5.0/federations/all"] = (200, {}, (HERE / "federation.json").read_bytes())
        tm_answers["/publish/CrConfig?json"] = (200, {"Content-Type": "application/json"}, lab_config(HERE / "crconfig.json", tm, to))
        tm_answers["/czf.json"] = (200, {}, (HERE / "coverage.json").read_bytes())
        tm_answers["/dczmap.json"] = (200, {}, b'{"deepCoverageZones":{}}')
        tm_answers["/geo/GeoLite2-City.mmdb.gz"] = (200, {}, (resources / "geo/GeoLite2-City.mmdb.gz").read_bytes())
        tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, (HERE / state_names[0]).read_bytes())
        with ExitStack() as reservations:
            http, tcp, udp = (reserve(reservations, kind).getsockname()[1]
                              for kind in (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM))
        env = {**os.environ, "TRAFFIC_MONITOR_BOOTSTRAP_LOCAL": "true", "TRAFFIC_MONITOR_HOSTS": f"{HOST}:{tm};",
               "LC_ALL": "C.UTF-8", "TZ": "UTC", "LD_LIBRARY_PATH": str(native)}
        command = [str(jdk / "bin/java"), "-Dfile.encoding=UTF-8", "-Duser.timezone=UTC",
                   "-Duser.language=en", "-Duser.country=US", f"-Duser.home={output}", f"-Djava.io.tmpdir={output}",
                   f"-Djava.library.path={native}", f"-Dlog4j.configurationFile={HERE / 'access-log.xml'}", "-cp", classpath,
                   "org.apache.traffic_control.traffic_router.core.DnsServiceEvidence", str(core),
                   str(output), str(http), str(tcp), str(udp)]
        java_log = stack.enter_context((output / "java.log").open("wb"))
        child = subprocess.Popen(command, cwd=core, env=env, stdin=subprocess.PIPE, stdout=java_log,
                                 stderr=subprocess.STDOUT)
        transcript = stack.enter_context((output / "wire.jsonl").open("w"))
        try:
            for index, name in enumerate(state_names, 1):
                state_bytes = (HERE / name).read_bytes()
                tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, state_bytes)
                verify_barrier(child, output, name, generation)
                for case, request in (cases if index == 1 else cases[:2]):
                    for transport, port in (("udp", udp), ("tcp", tcp)):
                        reply, metadata = round_trip(transport, port, request)
                        metadata["fixtures"] = {"config": "crconfig.json", "coverage": "coverage.json",
                                                "health": name, "federation": "federation.json"}
                        metadata["generation"] = {"config": generation, "health_stage": index,
                                                   "health_sha256": hashlib.sha256(state_bytes).hexdigest()}
                        label = f"{case}-state-{index}"
                        observations[label, transport] = write_case(output, transcript, label, request, reply,
                                                                   transport, metadata)
        finally:
            child.stdin.close()
            try:
                result = child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                result = 124
        if result:
            raise RuntimeError(f"Pinned Java service exited {result}; see {output / 'java.log'}")
        if tm_requests.count(("GET", "/publish/CrStates")) < 2 or ("GET", "/api/5.0/federations/all") not in to_requests:
            raise ValueError("Pinned service did not fetch repeated health and federation feeds")
    for transport in ("udp", "tcp"):
        for case, before, after in (("edge-a", "192.0.2.21", "192.0.2.22"),
                                    ("edge-aaaa", "2001:db8:abcd::21", "2001:db8:abcd::22")):
            assert observations[f"{case}-state-1", transport]["answer"][0]["value"] == before
            assert observations[f"{case}-state-2", transport]["answer"][0]["value"] == after
        assert observations["cz-only-miss-state-1", transport]["answer"][0]["value"] == "192.0.2.91"
        assert observations["geo-hit-state-1", transport]["answer"][0]["value"] == "192.0.2.21"
        assert observations["geo-miss-state-1", transport]["answer"][0]["value"] == "192.0.2.90"
        for case in ("federation-a", "federation-aaaa"):
            assert observations[f"{case}-state-1", transport]["answer"][0]["value"] == "federated.example.test."
    enrich_routes(output)
    print(f"Captured {len(observations)} config-derived responses in {output / 'wire.jsonl'}")


if __name__ == "__main__":
    capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
