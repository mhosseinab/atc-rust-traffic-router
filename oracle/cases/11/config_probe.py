"""Observe pinned Java configuration readiness during a disposable identity update."""

import argparse
import base64
import copy
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import time


def load_capture(repo):
    tool = repo / "oracle/lab/capture.py"
    spec = importlib.util.spec_from_file_location("s1_capture", tool)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def poll_until(child, deadline, observe, description):
    while time.monotonic() < deadline and child.poll() is None:
        value = observe()
        if value is not None:
            return value
        time.sleep(0.1)
    raise RuntimeError(f"Timed out observing {description} in the pinned Java process")


def configuration(s1, resources, tm, to):
    baseline, states = s1.fixture(resources, tm, to)
    baseline = json.loads(baseline)
    baseline["config"]["certificate.api.url"] = f"http://{s1.HOST}:{to}/api/5.0/cdns/name/thecdn/sslkeys"
    baseline["config"]["certificates.polling.interval"] = "200"
    incoming = copy.deepcopy(baseline)
    incoming["stats"]["date"] += 1
    service = copy.deepcopy(incoming["deliveryServices"][s1.DS])
    service.update(sslEnabled=True, domains=["secure.fixture.test"],
                   protocol={"acceptHttp": True, "acceptHttps": True, "redirectToHttps": False},
                   matchsets=[{"protocol": "HTTP", "matchlist": [{"regex": "secure\\.fixture\\.test", "match-type": "HOST"}]}])
    incoming["deliveryServices"]["secure-service"] = service
    incoming["deliveryServices"][s1.DS]["responseHeaders"] = {"X-Lab-Configuration": "identity-ready"}
    incoming["contentServers"][s1.CACHE]["deliveryServices"]["secure-service"] = ["edge-cache-001.secure.fixture.test"]
    return baseline, incoming, states


def feed_body(s1, output):
    certificate = base64.b64encode((output / "exact-a.pem").read_bytes() + (output / "issuing.pem").read_bytes())
    key = base64.b64encode((output / "exact-a.key").read_bytes())
    return s1.encode({"response": [{"deliveryservice": "secure-service", "hostname": "secure.fixture.test",
                                  "certificate": {"crt": certificate.decode(), "key": key.decode()}}]})


def route(port, request):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.sendall(request)
        with conn.makefile("rb") as stream:
            raw = stream.read(1024 * 1024)
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    return {"status": int(head[0].split(" ", 2)[1]),
            "location": next((line.split(":", 1)[1].strip() for line in head[1:]
                              if line.lower().startswith("location:")), None),
            "configuration": next((line.split(":", 1)[1].strip() for line in head[1:]
                                   if line.lower().startswith("x-lab-configuration:")), None)}


def capture(repo, reference, output):
    if Path("/opt/traffic_router/conf/https.properties").exists():
        raise ValueError("Run this fixture in an isolated lab without installed Traffic Router HTTPS defaults")
    s1 = load_capture(repo)
    jdk = Path(os.environ["TR_JDK_ROOT"])
    native = Path(os.environ["TR_NATIVE_ROOT"])
    m2 = Path(os.environ["TR_M2_ROOT"])
    run = output / "config-probe"
    run.mkdir()
    core = reference / "traffic_router/core"
    resources = core / "src/test/resources"
    s1.server_config(core, run / "server.xml")
    classpath = s1.compile_probe(core, run, jdk, repo / "oracle/lab/OracleProbe.java", m2)
    config_path = "/publish/CrConfig?json"
    keys_path = "/api/5.0/cdns/name/thecdn/sslkeys"
    old_prefix = "http://edge-cache-001."
    with ExitStack() as stack:
        tm, tm_answers, _ = stack.enter_context(s1.fixture_server())
        to, to_answers, _ = stack.enter_context(s1.fixture_server())
        before, candidate, states = configuration(s1, resources, tm, to)
        tm_answers[config_path] = (200, {"Content-Type": "application/json"}, s1.encode(before))
        tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, states)
        to_answers["/api/5.0/user/login"] = (200, {"Set-Cookie": "mojolicious=s11-loopback"}, b"")
        to_answers["/api/5.0/steering"] = (200, {}, b'{"response":[]}')
        to_answers["/api/5.0/federations/all"] = (200, {}, b'{"response":[]}')
        to_answers[keys_path] = (200, {}, b'{"response":[]}')
        for path in s1.RESOURCE_FILES:
            tm_answers[f"/{path}"] = (200, {}, (resources / path).read_bytes())
        (run / "CrStates").write_bytes(states)
        with ExitStack() as reservations:
            ports = [s1.reserve(reservations, kind).getsockname()[1]
                     for kind in (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        log = stack.enter_context((run / "java.log").open("wb"))
        env = {**os.environ, "TRAFFIC_MONITOR_BOOTSTRAP_LOCAL": "true", "TRAFFIC_MONITOR_HOSTS": f"{s1.HOST}:{tm};",
               "LC_ALL": "C.UTF-8", "TZ": "UTC", "LD_LIBRARY_PATH": str(native)}
        cmd = [jdk / "bin/java", f"-Duser.home={run}", f"-Djava.io.tmpdir={run}", f"-Djava.library.path={native}",
               "-cp", classpath, "org.apache.traffic_control.traffic_router.core.OracleProbe",
               core, run, *(str(port) for port in ports)]
        child = subprocess.Popen(cmd, cwd=core, env=env, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
        try:
            initial = s1.wait_for_trace(child, run)
            before_response = route(ports[0], s1.REQUEST)
            if before_response["status"] != 302 or not before_response["location"].startswith(old_prefix):
                raise RuntimeError("initial synthetic route did not use the baseline cache")
            tm_answers[config_path] = (200, {"Content-Type": "application/json"}, s1.encode(candidate))
            waiting_marker = "No certificate data for https secure-service domain secure.fixture.test"
            poll_until(child, time.monotonic() + 15,
                       lambda: True if waiting_marker in (run / "java.log").read_text(errors="replace") else None,
                       "required-identity configuration wait")
            while_missing = route(ports[0], s1.REQUEST)
            if while_missing != before_response:
                raise RuntimeError("baseline route changed while the HTTPS service lacked an identity")
            to_answers[keys_path] = (200, {"Content-Type": "application/json"}, feed_body(s1, output))

            def updated_route():
                response = route(ports[0], s1.REQUEST)
                (run / "last-route.json").write_bytes(s1.encode(response) + b"\n")
                return response if response["status"] == 302 and response["configuration"] == "identity-ready" else None

            after_response = poll_until(child, time.monotonic() + 15, updated_route, "updated HTTP route")
            results = {"baseline_generation": initial["config_date"], "candidate_generation": candidate["stats"]["date"],
                       "required_service": "secure-service", "observed_missing_identity": True,
                       "before": before_response, "while_identity_missing": while_missing, "after_identity": after_response}
            (output / "config-observations.json").write_bytes(s1.encode(results) + b"\n")
        finally:
            child.stdin.close()
            try:
                status = child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                status = 124
            if status:
                raise RuntimeError(f"Pinned Java exited with status {status}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "reference", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    capture(args.repo.resolve(), args.reference.resolve(), args.out.resolve())


if __name__ == "__main__":
    main()
