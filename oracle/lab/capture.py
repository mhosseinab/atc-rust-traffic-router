"""Run the pinned Java HTTP fixture in fresh private lab directories."""

from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import errno
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET

HOST = "127.0.0.1"
REQUEST = (b"GET /stuff?fakeClientIpAddress=12.34.56.78 HTTP/1.1\r\n"
           b"Host: tr.http-only-test.bar\r\nConnection: close\r\n\r\n")
DS = "http-only-test"
CACHE = "edge-cache-001"
RESOURCE_FILES = ("czf.json", "dczmap.json", "geo/GeoLite2-City.mmdb.gz")


def digest(data):
    return sha256(data).hexdigest()


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


@contextmanager
def fixture_server():
    responses = {}
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path))
            code, headers, body = responses.get(self.path, (404, {}, b""))
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer((HOST, 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_port, responses, seen
        finally:
            server.shutdown()
            thread.join()


def fixture(resources, tm_port, to_port):
    config = json.loads((resources / "publish/CrConfig.json").read_bytes())
    original = config["deliveryServices"][DS]
    original["sslEnabled"] = False
    config["deliveryServices"] = {DS: original}
    config.pop("topologies", None)
    for cache_id, value in config["contentServers"].items():
        existing = value.get("deliveryServices", {})
        value["deliveryServices"] = {DS: existing[DS]} if cache_id == CACHE else {}
    config["stats"].pop("tm_host")
    config["stats"]["to_host"] = f"{HOST}:{to_port}"
    for name in ("geolocation.polling.url", "coveragezone.polling.url", "deepcoveragezone.polling.url"):
        config["config"][name] = config["config"][name].replace("localhost:8889", f"{HOST}:{tm_port}")
    config["config"]["keystore.auth.url"] = f"http://{HOST}:{to_port}/api/5.0/user/login"
    return encode(config), (resources / "publish/CrStates").read_bytes()


def reserve(stack, sock_type):
    sock = stack.enter_context(socket.socket(socket.AF_INET, sock_type))
    sock.bind((HOST, 0))
    return sock


def server_config(core, dest):
    tree = ET.parse(core / "src/main/conf/server.xml")
    tree.getroot().set("port", "-1")
    service = tree.find("Service")
    for connector in service.findall("Connector"):
        if connector.get("port") == "80":
            connector.set("address", HOST)
        else:
            service.remove(connector)
    tree.write(dest, encoding="utf-8")


def raw_probe(port, run, name):
    with socket.create_connection((HOST, port), timeout=5) as conn:
        conn.sendall(REQUEST)
        with conn.makefile("rb") as stream:
            raw = stream.read(1024 * 1024)
    head, body = raw.split(b"\r\n\r\n", 1)
    status, *lines = head.decode("latin-1").split("\r\n")
    headers = [line.split(": ", 1) for line in lines]
    location = [value for key, value in headers if key.lower() == "location"]
    if status.split()[1] != "302" or len(location) != 1:
        raise ValueError(f"{name} returned {status} or invalid Location")
    (run / f"{name}.request.http").write_bytes(REQUEST)
    (run / f"{name}.response.http").write_bytes(raw)
    # Date is transport wall clock; keep it in the raw bytes and exclude it from parity.
    return {"status": status, "location": location[0],
            "headers": [pair for pair in headers if pair[0].lower() != "date"],
            "body_hex": body.hex()}


def wait_for_trace(child, run):
    path = run / "trace.json"
    deadline = time.monotonic() + 65
    while not path.exists():
        if child.poll() is not None or time.monotonic() > deadline:
            raise OSError(f"Java capture failed or timed out; see {run / 'java.log'}")
        time.sleep(0.1)
    return json.loads(path.read_bytes())


def execute_capture(core, run, java, native, classpath, cold=False):
    run.mkdir()
    resources = core / "src/test/resources"
    server_config(core, run / "server.xml")
    with ExitStack() as stack:
        tm, tm_answers, tm_requests = stack.enter_context(fixture_server())
        if cold:
            # Hold the port bound but never listen: this address refuses connections.
            unavailable = reserve(stack, socket.SOCK_STREAM)
            to = unavailable.getsockname()[1]
            to_requests = []
        else:
            to, to_answers, to_requests = stack.enter_context(fixture_server())
            to_answers["/api/5.0/user/login"] = (200, {"Set-Cookie": "mojolicious=oracle-fixture"}, b"")
            to_answers["/api/5.0/cdns/name/thecdn/sslkeys"] = (200, {}, b'{"response":[]}')
            for name in ("steering", "federations/all"):
                path = f"/api/5.0/{name}"
                to_answers[path] = (200, {}, (resources / path[1:]).read_bytes())

        config, state = fixture(resources, tm, to)
        tm_answers["/publish/CrConfig?json"] = (200, {"Content-Type": "application/json"}, config)
        tm_answers["/publish/CrStates"] = (200, {"Content-Type": "application/json"}, state)
        for file in RESOURCE_FILES:
            tm_answers[f"/{file}"] = (200, {}, (resources / file).read_bytes())
        (run / "CrConfig.json").write_bytes(config)
        (run / "CrStates").write_bytes(state)

        ports = []
        with ExitStack() as reservations:
            for kind in (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM):
                ports.append(str(reserve(reservations, kind).getsockname()[1]))
        log = stack.enter_context((run / "java.log").open("wb"))
        env = {**os.environ, "TRAFFIC_MONITOR_BOOTSTRAP_LOCAL": "true",
               "TRAFFIC_MONITOR_HOSTS": f"{HOST}:{tm};", "LC_ALL": "C.UTF-8",
               "TZ": "UTC", "LD_LIBRARY_PATH": str(native)}
        args = [str(java), "-Dfile.encoding=UTF-8", "-Duser.timezone=UTC",
                "-Duser.language=en", "-Duser.country=US",
                f"-Duser.home={run}", f"-Djava.io.tmpdir={run}", f"-Djava.library.path={native}",
                "-cp", classpath, "org.apache.traffic_control.traffic_router.core.OracleProbe",
                str(core), str(run), *ports]
        child = subprocess.Popen(args, cwd=core, env=env, stdin=subprocess.PIPE, stdout=log,
                                 stderr=subprocess.STDOUT)
        try:
            trace = wait_for_trace(child, run)
            wire = raw_probe(int(ports[0]), run, "affinity")
            if trace.pop("location") != wire["location"]:
                raise ValueError("the trace adapter and Tomcat Location differ")
            if trace.pop("to_host") != f"{HOST}:{to}":
                raise ValueError("Java accepted the wrong Traffic Ops address")
            if not {("GET", "/publish/CrConfig?json"), ("GET", "/publish/CrStates")} <= set(tm_requests):
                raise ValueError("Java did not fetch both Traffic Monitor feeds")
            ops_response = trace.pop("to_probe")
            if cold:
                if ops_response != "connection refused":
                    raise ValueError(f"Java's Traffic Ops probe returned {ops_response}")
                with socket.socket() as test:
                    if test.connect_ex((HOST, to)) != errno.ECONNREFUSED:
                        raise ValueError("the cold-start Traffic Ops port did not refuse connection")
            elif ops_response != "200" or ("POST", "/api/5.0/user/login") not in to_requests:
                raise ValueError("Java did not contact the available Traffic Ops fixture")
        finally:
            child.stdin.close()
            try:
                status = child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                status = 124
        if status:
            raise OSError(f"Java exited {status}; see {run / 'java.log'}")
    if cold:
        auth_url = f"http://{HOST}:{to}/api/5.0/user/login"
        logs = (run / "java.log").read_text(errors="replace").splitlines()
        if not any(auth_url in line and "Fetcher" in line and "Connection refused" in line
                   for line in logs):
            raise ValueError(f"Java fetcher refusal is absent from {run / 'java.log'}")
    timestamp = trace.pop("config_date")
    metadata = {k: trace.pop(k) for k in ("java", "encoding", "ready_at")}
    record = {
        "case": "01-3" if cold else "01-1", "side": "java",
        "input": {"request_hex": REQUEST.hex()},
        "generation": {"config_date": timestamp, "health_sha256": digest(state)},
        "trace": trace, "wire": wire,
        "observed": {"id": trace["ranked"][0], "traffic_ops": "unavailable" if cold else "available"},
        "runtime": {**metadata, "bind": HOST, "http_port": int(ports[0]), "tm_port": tm,
                    "to_port": to, "config_sha256": digest(config), "timezone": "UTC",
                    "dns_tcp_port": int(ports[1]), "dns_udp_port": int(ports[2]),
                    "traffic_ops_requests": sorted(set(to_requests)), "traffic_ops_probe": ops_response},
    }
    (run / "observation.jsonl").write_bytes(encode(record) + b"\n")
    return record


def compile_probe(core, output, jdk, probe, m2):
    war = core / "target/ROOT/WEB-INF"
    if not (war / "classes").is_dir():
        raise FileNotFoundError("Run the pinned Java build to create the exploded WAR")
    version, = [
        line.split("=", 1)[1]
        for line in (core.parents[1] / ".env").read_text().splitlines()
        if line.startswith("TOMCAT_VERSION=")
    ]
    tomcat = sorted((m2 / "org/apache/tomcat").glob(f"*/{version}/*.jar"))
    if not tomcat:
        raise FileNotFoundError(f"Missing Tomcat {version} dependencies in {m2}")
    path = os.pathsep.join(map(str, [*tomcat, *sorted((war / "lib").glob("*.jar")),
                                    core / "target/test-classes"]))
    compiled = output / "classes"
    compiled.mkdir()
    subprocess.run([jdk / "bin/javac", "-cp", path, "-d", compiled, probe], check=True)
    return f"{compiled}{os.pathsep}{path}"
