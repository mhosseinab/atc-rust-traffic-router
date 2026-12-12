"""Capture Java's effective challenge publication and unrelated RRset on loopback."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time


def wait_for_stage(child, output, stage):
    path = output / f"{stage}.accepted"
    child.stdin.write(stage.encode() + b"\n")
    child.stdin.flush()
    deadline = time.monotonic() + 35
    while not path.exists():
        if child.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError(f"Java barrier for {stage} failed; see {output / 'java.log'}")
        time.sleep(0.025)
    return json.loads(path.read_bytes())


def main(root, reference, output, jdk, m2, native):
    oracle = root / "oracle"
    sibling = oracle / "cases/09"
    sys.path[:0] = [str(oracle), str(sibling)]
    from lab.capture import HOST, compile_probe, fixture_server, reserve, server_config
    from capture_dynamic import lab_config
    from probe import decode, query, round_trip

    source = Path(__file__).resolve().parent
    core = reference / "traffic_router/core"
    resources = core / "src/test/resources"
    output.mkdir()
    databases = output / "deploy/db"
    databases.mkdir(parents=True)
    server_config(core, output / "server.xml")
    classpath = compile_probe(core, output, jdk, source / "ChallengeEvidence.java", m2)
    domain = "dns-test.thecdn.example.com."
    probes = (("unrelated_a", "unrelated." + domain, 1), ("challenge_txt", "_acme-challenge." + domain, 16))
    observations = {}
    with ExitStack() as stack:
        tm, tm_answers, _ = stack.enter_context(fixture_server())
        to, to_answers, _ = stack.enter_context(fixture_server())
        to_answers["/api/5.0/user/login"] = (200, {"Set-Cookie": "mojolicious=oracle-fixture"}, b"")
        for path in ("cdns/name/thecdn/sslkeys", "steering", "federations/all"):
            to_answers[f"/api/5.0/{path}"] = (200, {}, b'{"response":[]}')
        config = json.loads(lab_config(sibling / "crconfig.json", tm, to))
        config["deliveryServices"]["dns-test"]["staticDnsEntries"] = [
            {"type": "A", "name": "unrelated", "value": "192.0.2.77", "ttl": 60}]
        baseline = json.dumps(config).encode()
        (databases / "s10-challenge-base.json").write_bytes(baseline)
        tm_answers["/publish/CrConfig?json"] = (200, {"Content-Type": "application/json"}, baseline)
        tm_answers["/czf.json"] = (200, {}, (sibling / "coverage.json").read_bytes())
        tm_answers["/dczmap.json"] = (200, {}, b'{"deepCoverageZones":{}}')
        tm_answers["/geo/GeoLite2-City.mmdb.gz"] = (200, {}, (resources / "geo/GeoLite2-City.mmdb.gz").read_bytes())
        tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, (sibling / "state-a.json").read_bytes())
        with ExitStack() as reservations:
            http, tcp, udp = (reserve(reservations, kind).getsockname()[1]
                              for kind in (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM))
        env = {**os.environ, "TRAFFIC_MONITOR_BOOTSTRAP_LOCAL": "true", "TRAFFIC_MONITOR_HOSTS": f"{HOST}:{tm};",
               "LC_ALL": "C.UTF-8", "TZ": "UTC", "LD_LIBRARY_PATH": str(native)}
        command = [str(jdk / "bin/java"), "-Dfile.encoding=UTF-8", "-Duser.timezone=UTC",
                   "-Duser.language=en", "-Duser.country=US", f"-Duser.home={output}", f"-Djava.io.tmpdir={output}",
                   f"-Djava.library.path={native}", f"-Dlog4j.configurationFile={sibling / 'access-log.xml'}", "-cp", classpath,
                   "org.apache.traffic_control.traffic_router.core.ChallengeEvidence", str(core),
                   str(output), str(http), str(tcp), str(udp)]
        with (output / "java.log").open("wb") as log:
            child = subprocess.Popen(command, cwd=core, env=env, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
            try:
                for stage in ("baseline", "add", "invalid", "remove"):
                    result = wait_for_stage(child, output, stage)
                    result.pop("generation")
                    for index, (case, name, kind) in enumerate(probes, 5401):
                        for transport, port in (("udp", udp), ("tcp", tcp)):
                            reply, _ = round_trip(transport, port, query(index, name, kind))
                            (output / f"{stage}-{case}.{transport}.wire").write_bytes(reply)
                            decoded = decode(reply)
                            assert decoded["id"] == index
                            result[f"{case}_{transport}"] = {
                                "rcode": decoded["header_rcode"], "answer": decoded["answer"]}
                    observations[stage] = result
            finally:
                child.stdin.close()
                try:
                    result = child.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    result = 124
            if result:
                raise RuntimeError(f"Java challenge service exited {result}; see {output / 'java.log'}")
    path = output / "challenge-observed.json"
    path.write_text(json.dumps(observations, indent=2, sort_keys=True) + "\n")
    print(f"Observed Java challenge publication on UDP and TCP in {path}")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
