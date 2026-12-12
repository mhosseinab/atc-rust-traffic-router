"""Capture S8 from pinned Java over two disposable loopback HTTP connectors."""

import argparse
import copy
from contextlib import ExitStack
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import xml.etree.ElementTree as ET

SINGLE_HOST = "tr.http-only-test.bar"
MULTI_HOST = "cdn.client-steering-diversity-test.thecdn.example.com"
TOMCAT_ERROR_CASES = {"encoded-slash", "unknown-host", "malformed-destination"}
STATIC_WHITELIST_CASES = {"whitelisted", "whitelist-query"}
POLL_PATHS = {
    "geolocation.polling.url": "geo/GeoLite2-City.mmdb.gz",
    "coveragezone.polling.url": "czf.json",
    "deepcoveragezone.polling.url": "dczmap.json",
}


def load_capture(repo):
    tool = repo / "oracle/lab/capture.py"
    spec = importlib.util.spec_from_file_location("s1_capture", tool)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def routes(include_multi):
    output = []
    for variant, query in (
        ("ordinary", ""), ("object", "&format=json"), ("locations", "&trred=FaLsE"),
        ("precedence", "&format=json&trred=FaLsE"), ("uppercase-format", "&format=JSON"),
    ):
        for method in ("GET", "HEAD"):
            output.append((f"single-{variant}-{method.lower()}", "routing", method, SINGLE_HOST,
                           f"/stuff?fakeClientIpAddress=12.34.56.78{query}", []))
    output.extend([
        ("identity-peer", "routing", "GET", SINGLE_HOST, "/stuff", []),
        ("identity-query", "routing", "GET", SINGLE_HOST, "/stuff?fakeClientIpAddress=12.34.56.78", []),
        ("identity-header", "routing", "GET", SINGLE_HOST, "/stuff?fakeClientIpAddress=192.0.2.9", [("X-MM-Client-IP", "12.34.56.78")]),
        ("identity-header-over-query", "routing", "GET", SINGLE_HOST, "/stuff?fakeClientIpAddress=12.34.56.78", [("X-MM-Client-IP", "192.0.2.9")]),
        ("encoded-slash", "routing", "GET", SINGLE_HOST, "/a%2fb?x=1&fakeClientIpAddress=12.34.56.78&b=2&x=3&trred=true", []),
        ("escaped-query", "routing", "GET", SINGLE_HOST, "/a/b?x=%2f&fakeClientIpAddress=12.34.56.78&b=2&x=3&trred=true", []),
        ("unknown-host", "routing", "GET", "does-not-match.example.test", "/stuff", []),
        ("explicit-error", "routing", "GET", "tr.wire-denied.bar", "/stuff?fakeClientIpAddress=12.34.56.78", []),
        ("malformed-destination", "routing", "GET", "tr.wire-malformed.bar", "/stuff", []),
        ("routing-crs", "routing", "GET", SINGLE_HOST, "/crs/s8-wire-sentinel/probe?fakeClientIpAddress=12.34.56.78", []),
        ("management-crs", "management", "GET", SINGLE_HOST, "/crs/s8-wire-sentinel/probe?fakeClientIpAddress=12.34.56.78", []),
        ("whitelisted", "routing", "GET", SINGLE_HOST, "/crossdomain.xml", []),
        ("whitelist-query", "routing", "GET", SINGLE_HOST, "/crossdomain.xml?fakeClientIpAddress=12.34.56.78", []),
        ("whitelist-near-miss", "routing", "GET", SINGLE_HOST, "/crossdomain.xmlx?fakeClientIpAddress=12.34.56.78", []),
    ])
    if include_multi:
        for variant, query in (("ordinary", ""), ("format-only", "&format=json"),
                               ("locations", "&trred=FaLsE"), ("precedence", "&trred=FaLsE&format=json")):
            for method in ("GET", "HEAD"):
                output.append((f"multi-{variant}-{method.lower()}", "routing", method, MULTI_HOST,
                               f"/foo?fakeClientIpAddress=192.168.42.10{query}", []))
    return output


def probe(run, ports, row):
    case, connector, method, host, target, headers = row
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}", "Connection: close"]
    lines.extend(f"{name}: {value}" for name, value in headers)
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    with socket.create_connection(("127.0.0.1", ports[connector]), timeout=5) as conn:
        conn.sendall(request)
        with conn.makefile("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError(f"{case} response exceeds recording limit")
    head, body = raw.split(b"\r\n\r\n", 1)
    status, *lines = head.decode("latin-1").split("\r\n")
    fields = [line.split(":", 1) for line in lines]
    status_code = int(status.split(" ", 2)[1])
    (run / f"{case}.request.http").write_bytes(request)
    (run / f"{case}.response.http").write_bytes(raw)
    return {"case": case, "input": {"connector": connector, "request_hex": request.hex()},
            "wire": {"status": status, "status_code": status_code,
                     "headers": [[name, value.lstrip(" \t")] for name, value in fields],
                     "body_hex": body.hex()}}


def fixtures(s1, core, s7):
    resources = core / "src/test/resources"
    wire, states = s1.fixture(resources, 0, 0)
    config = json.loads(wire)
    config["stats"].pop("to_host")
    for key in (*POLL_PATHS, "keystore.auth.url"):
        config["config"].pop(key)
    health = json.loads(states)
    ds = config["deliveryServices"][s1.DS]
    ds.update(coverageZoneOnly=True, responseHeaders={"X-Wire-Lab": "first", "x-wire-lab": "second"},
              bypassDestination={"HTTP": {"fqdn": "failure.example.test", "port": 80}})
    for service in ("wire-denied", "wire-malformed"):
        settings = copy.deepcopy(ds)
        settings["domains"] = [f"{service}.thecdn.example.com"]
        settings["matchsets"] = [{"protocol": "HTTP", "matchlist": [{"regex": rf".*\.{service}\..*", "match-type": "HOST"}]}]
        if service == "wire-denied":
            settings["regionalGeoBlocking"] = True
        else:
            settings["bypassDestination"]["HTTP"]["fqdn"] = "[not-ip]"
        config["deliveryServices"][service] = settings
        config["contentServers"][s1.CACHE]["deliveryServices"][service] = [f"{s1.CACHE}.{service}.thecdn.example.com"]
        health["deliveryServices"][service] = {"isAvailable": True}
    config["config"]["strip.special.query.params"] = True
    coverage = {"coverageZones": {"location-0": {"network": ["12.34.56.0/24"]}}}
    deep = {"deepCoverageZones": {}}
    steering = (resources / "api/5.0/steering").read_bytes()
    if s7:
        source = json.loads((s7 / "crconfig.json").read_text())
        config["deliveryServices"].update(source["deliveryServices"])
        config["deliveryServices"]["client-steering-diversity-test"]["responseHeaders"] = {"X-Entry-Lab": "steering"}
        config["edgeLocations"].update(source["edgeLocations"])
        config["contentServers"].update(source["contentServers"])
        state = json.loads((s7 / "health.json").read_text())
        health["caches"].update(state["caches"])
        health["deliveryServices"].update(state["deliveryServices"])
        source_coverage = json.loads((s7 / "coverage.json").read_text())
        coverage["coverageZones"].update(source_coverage["coverageZones"])
        deep["deepCoverageZones"].update(source_coverage["deepCoverageZones"])
        steering = (s7 / "steering.json").read_bytes()
    return config, {
        "crconfig.json": s1.encode(config),
        "crstates.json": s1.encode(health),
        "czf.json": s1.encode(coverage),
        "dczmap.json": s1.encode(deep),
        "steering.json": steering,
        "crossdomain.hex": ((core / "target/ROOT/crossdomain.xml").read_bytes().hex() + "\n").encode("ascii"),
    }


def startup_config(s1, config, tm, to):
    runtime = copy.deepcopy(config)
    runtime["stats"]["to_host"] = f"{s1.HOST}:{to}"
    for key, path in POLL_PATHS.items():
        runtime["config"][key] = f"http://{s1.HOST}:{tm}/{path}"
    runtime["config"]["keystore.auth.url"] = f"http://{s1.HOST}:{to}/api/5.0/user/login"
    return s1.encode(runtime)


def canonical(row):
    sample = copy.deepcopy(row)
    wire = sample["wire"]
    ignored_headers = {"date"}
    if sample["case"] in STATIC_WHITELIST_CASES:
        ignored_headers.update({"etag", "last-modified"})
    wire["headers"] = [pair for pair in wire["headers"] if pair[0].lower() not in ignored_headers]
    if sample["case"] in TOMCAT_ERROR_CASES:
        body = bytes.fromhex(wire["body_hex"])
        wire["body_length"] = len(body)
        wire["body_sha256"] = sha256(body).hexdigest()
        wire["body_projection"] = "tomcat-error-html"
        wire["body_hex"] = None
    return sample


def run_capture(args):
    repo, reference, output = args.repo.resolve(), args.reference.resolve(), args.out.resolve()
    core = reference / "traffic_router/core"
    jdk = Path(os.environ["TR_JDK_ROOT"])
    m2 = Path(os.environ["TR_M2_ROOT"])
    native = Path(os.environ["TR_NATIVE_ROOT"])
    subprocess.run(["python3", repo / "docs/verify.py", reference], check=True)
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError(f"choose an empty capture directory: {output}")
    s1 = load_capture(repo)
    config, inputs = fixtures(s1, core, args.s7)
    for filename, contents in inputs.items():
        (output / filename).write_bytes(contents)
    classpath = s1.compile_probe(core, output, jdk, Path(__file__).with_name("WireProbe.java"), m2)
    with ExitStack() as stack:
        tm, tm_answers, _ = stack.enter_context(s1.fixture_server())
        to, to_answers, _ = stack.enter_context(s1.fixture_server())
        to_answers["/api/5.0/user/login"] = (200, {"Set-Cookie": "mojolicious=oracle-fixture"}, b"")
        to_answers["/api/5.0/cdns/name/thecdn/sslkeys"] = (200, {}, b'{"response":[]}')
        runtime_config = startup_config(s1, config, tm, to)
        state = inputs["crstates.json"]
        tm_answers["/publish/CrConfig?json"] = (200, {"Content-Type": "application/json"}, runtime_config)
        tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, state)
        tm_answers["/czf.json"] = (200, {}, inputs["czf.json"])
        tm_answers["/dczmap.json"] = (200, {}, inputs["dczmap.json"])
        tm_answers["/geo/GeoLite2-City.mmdb.gz"] = (200, {}, (core / "src/test/resources/geo/GeoLite2-City.mmdb.gz").read_bytes())
        to_answers["/api/5.0/steering"] = (200, {}, inputs["steering.json"])
        to_answers["/api/5.0/federations/all"] = (200, {}, b'{"response":[]}')
        (output / "runtime-crconfig.json").write_bytes(runtime_config)
        (output / "CrStates").write_bytes(state)
        with ExitStack() as reservations:
            ports = [s1.reserve(reservations, kind).getsockname()[1]
                     for kind in (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        routing, management, tcp, udp = ports
        config_path = output / "server.xml"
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
        tree.write(config_path, encoding="utf-8")
        log = stack.enter_context((output / "java.log").open("wb"))
        env = {**os.environ, "TRAFFIC_MONITOR_BOOTSTRAP_LOCAL": "true", "TRAFFIC_MONITOR_HOSTS": f"{s1.HOST}:{tm};",
               "LC_ALL": "C.UTF-8", "TZ": "UTC", "LD_LIBRARY_PATH": str(native)}
        command = [jdk / "bin/java", "-Dfile.encoding=UTF-8", "-Duser.timezone=UTC", "-Duser.language=en",
                   "-Duser.country=US", f"-Duser.home={output}", f"-Djava.io.tmpdir={output}", f"-Djava.library.path={native}",
                   "-cp", classpath, "org.apache.traffic_control.traffic_router.core.WireProbe", core, output,
                   str(routing), str(management), str(tcp), str(udp), str(bool(args.s7)).lower()]
        child = subprocess.Popen(command, cwd=core, env=env, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
        try:
            trace = s1.wait_for_trace(child, output)
            if trace["manager_api_port"] != management or trace["management_port"] != management or trace["http_port"] != routing:
                raise ValueError(f"Java readiness disagrees with connector selections: {trace}")
            samples = [probe(output, {"routing": routing, "management": management}, row) for row in routes(bool(args.s7))]
        finally:
            child.stdin.close()
            try:
                status = child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                status = 124
            if status:
                raise OSError(f"Java exited {status}; see {output / 'java.log'}")
    for filename, rows in (("wire.jsonl", samples), ("java-expected.jsonl", map(canonical, samples))):
        with (output / filename).open("wb") as handle:
            for row in rows:
                handle.write(s1.encode(row) + b"\n")
    print(f"Captured {len(samples)} Java responses to {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "reference", "out", "s7"):
        parser.add_argument(f"--{name}", type=Path, required=name != "s7")
    run_capture(parser.parse_args())


if __name__ == "__main__":
    main()
