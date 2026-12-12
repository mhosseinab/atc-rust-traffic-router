"""Private pinned Catalina trial server and shared synthetic feed controller."""

from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
import shutil
from pathlib import Path
import socket
import subprocess
import sys
from threading import Lock, Thread
import time

from affinity import actor_command

PIN = "8fcb7f61523653d7c7c58b39b158bbd7e631ebe4"
HOST = "127.0.0.1"
ROUTES = {
    "config": ("tm", "/publish/CrConfig?json"),
    "health": ("tm", "/publish/CrStates"),
    "coverage": ("tm", "/czf.json"),
    "deep": ("tm", "/dczmap.json"),
    "geo": ("tm", "/geo/GeoLite2-City.mmdb.gz"),
    "steering": ("to", "/api/5.0/steering"),
    "federation": ("to", "/api/5.0/federations/all"),
    "certificates": ("to", "/api/5.0/cdns/name/thecdn/sslkeys"),
    "login": ("to", "/api/5.0/user/login"),
}
JAVA_DNS_MAX_THREADS = 32
CAPACITY_LOG_CONFIG = Path("oracle/cases/13/capacity-log.xml")
JSON_HEADER = {"Content-Type": "application/json"}


def trial_probe(repo, output, case, name):
    """Apply the trial-only extension to a private copy of a protected probe."""
    source = output / name
    shutil.copyfile(repo / f"oracle/cases/{case}" / name, source)
    overlay = repo / "oracle/cases/13" / f"{name}.patch"
    subprocess.run(["git", "apply", "--no-index", "--whitespace=error", overlay.resolve()],
                   cwd=output, check=True)
    return source


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@lru_cache(maxsize=1)
def sources(repo, reference):
    candidate = subprocess.check_output(["git", "-C", reference, "rev-parse", "HEAD"], text=True).strip()
    if candidate != PIN:
        raise ValueError(f"S13 requires the S1 pinned Java checkout ({PIN})")
    subprocess.run([sys.executable, repo / "docs/verify.py", reference],
                   stdout=subprocess.PIPE, check=True)
    core = reference / "traffic_router/core"
    s8 = load_module("s13_s8_capture", repo / "oracle/cases/08/capture_wire.py")
    s1 = s8.load_capture(repo)
    return core, s1, s8


@dataclass
class FixtureEndpoint:
    answers: dict = field(default_factory=dict)
    requests: Counter = field(default_factory=Counter)
    online: bool = True
    lock: Lock = field(default_factory=Lock)


@contextmanager
def fixture_endpoint():
    endpoint = FixtureEndpoint()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            with endpoint.lock:
                reply = (endpoint.answers.get(self.path, (404, {}, b"")) if endpoint.online
                         else (503, {}, b""))
                code, headers, body = reply
                endpoint.requests[self.command, self.path, code] += 1
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

        do_POST = do_GET

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer((HOST, 0), Handler) as server:
        handler = Thread(target=server.serve_forever)
        handler.start()
        try:
            yield server.server_port, endpoint
        finally:
            server.shutdown()
            handler.join()


@dataclass
class FixtureFeeds:
    endpoints: dict
    servers: dict
    profile: str
    payloads: dict = field(default_factory=dict)

    def publish(self, kind, payload):
        side, path = ROUTES[kind]
        if not isinstance(payload, bytes):
            raise TypeError("Feed payload must be bytes")
        endpoint = self.servers[side]
        with endpoint.lock:
            self.payloads[kind] = payload
            endpoint.answers[path] = self._reply(kind, payload)

    @staticmethod
    def _reply(kind, payload):
        if kind == "login":
            return 200, {"Set-Cookie": "mojolicious=oracle-fixture"}, payload
        return 200, JSON_HEADER if kind != "geo" else {}, payload

    def set_online(self, side, online):
        endpoint = self.servers[side]
        with endpoint.lock:
            endpoint.online = online

    def attempts(self, kind, method="GET", status=None):
        side, path = ROUTES[kind]
        endpoint = self.servers[side]
        with endpoint.lock:
            if status is not None:
                return endpoint.requests[method, path, status]
            return sum(count for (verb, target, _), count in endpoint.requests.items()
                       if (verb, target) == (method, path))


@contextmanager
def shared_feeds(repo, reference, profile):
    """Provide one immutable starting byte set and live feed URLs to both runtimes."""
    core, s1, s8 = sources(repo, reference)
    with ExitStack() as stack:
        servers = {name: stack.enter_context(fixture_endpoint()) for name in ("tm", "to")}
        ports = {name: data[0] for name, data in servers.items()}
        feeds = FixtureFeeds(
            {name: f"{HOST}:{port}" for name, port in ports.items()},
            {name: data[1] for name, data in servers.items()},
            profile,
        )
        if profile == "http":
            config, wire = s8.fixtures(s1, core, repo / "oracle/cases/07")
            regular = json.loads(wire["czf.json"])
            regular["coverageZones"]["location-0"]["network"].append("127.0.0.1/32")
            regular["coverageZones"]["location-csd"]["network"].append("127.0.0.2/32")
            steering = json.loads(wire["steering.json"])
            for entry in steering["response"]:
                for target in entry["targets"]:
                    if "weight" in target:
                        target["weight"] = min(int(target["weight"]), 16)
            feeds.publish("health", wire["crstates.json"])
            feeds.publish("coverage", s1.encode(regular))
            feeds.publish("deep", wire["dczmap.json"])
            feeds.publish("steering", s1.encode(steering))
            feeds.publish("federation", (repo / "oracle/cases/07/federation.json").read_bytes())
        elif profile == "dns":
            dns_path = repo / "oracle/cases/09"
            config = json.loads((dns_path / "crconfig.json").read_bytes())
            feeds.publish("health", (dns_path / "state-a.json").read_bytes())
            feeds.publish("coverage", (dns_path / "coverage.json").read_bytes())
            feeds.publish("deep", b'{"deepCoverageZones":{}}')
            feeds.publish("steering", b'{"response":[]}')
            feeds.publish("federation", (dns_path / "federation.json").read_bytes())
        else:
            raise ValueError(f"Unknown feed profile {profile!r}")
        # Accelerate real watcher polling inside the private capacity fixture.
        # Both runtimes receive these same starting bytes.
        config["config"]["federationmapping.polling.interval"] = "1000"
        config["config"]["steeringmapping.polling.interval"] = "1000"
        feeds.publish("config", s8.startup_config(s1, config, ports["tm"], ports["to"]))
        feeds.publish("geo", (core / "src/test/resources/geo/GeoLite2-City.mmdb.gz").read_bytes())
        feeds.publish("certificates", b'{"response":[]}')
        feeds.publish("login", b"")
        yield feeds


@dataclass
class JavaProcess:
    child: subprocess.Popen
    output: Path
    ports: dict
    ready_elapsed_ns: int
    startup: dict
    feeds: FixtureFeeds | None = None
    stage: int = 0

    @property
    def pid(self):
        return self.child.pid

    def send(self, **args):
        self.stage += 1
        identifier = f"stage-{self.stage}"
        data = {"id": identifier, **args}
        self.child.stdin.write(json.dumps(data, separators=(",", ":")).encode() + b"\n")
        self.child.stdin.flush()
        return identifier

    def wait(self, identifier, timeout=16):
        path = self.output / f"{identifier}.accepted"
        deadline = time.monotonic() + timeout
        while not path.exists():
            if self.child.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"Java trial stage {identifier} failed; see {self.output / 'java.log'}")
            time.sleep(0.02)
        return json.loads(path.read_bytes())

    def await_accepted(self, config_generation=None, health=None):
        data = {}
        if config_generation is not None:
            data["config_generation"] = config_generation
        if health is not None:
            data["health"] = json.loads(health)
        if not data:
            raise ValueError("An acceptance barrier requires an expected config or health")
        return self.wait(self.send(**data))

    def rotate(self, identity):
        return self.wait(self.send(identity=identity))


def server_config(core, output, management):
    import xml.etree.ElementTree as ET

    tree = ET.parse(core / "src/main/conf/server.xml")
    tree.getroot().set("port", "-1")
    service = tree.find("Service")
    for connector in service.findall("Connector"):
        if connector.get("port") in ("80", "3333"):
            connector.set("address", HOST)
            if connector.get("port") == "3333":
                connector.set("port", str(management))
        else:
            service.remove(connector)
    tree.write(output / "server.xml", encoding="utf-8")


@contextmanager
def java_server(repo, reference, output, feeds, *, cpus=None):
    core, s1, _ = sources(repo, reference)
    output.mkdir(mode=0o700)
    jdk = Path(os.environ["TR_JDK_ROOT"])
    native = Path(os.environ["TR_NATIVE_ROOT"])
    m2 = Path(os.environ["TR_M2_ROOT"])
    (output / "CrStates").write_bytes(feeds.payloads["health"])
    classpath = s1.compile_probe(core, output, jdk, trial_probe(repo, output, "12", "OpsProbe.java"), m2)
    with ExitStack() as reservations:
        ports = {
            name: s1.reserve(reservations, kind).getsockname()[1]
            for name, kind in (("http", socket.SOCK_STREAM), ("management", socket.SOCK_STREAM),
                               ("dns_tcp", socket.SOCK_STREAM), ("dns_udp", socket.SOCK_DGRAM))
        }
    server_config(core, output, ports["management"])
    env = {**os.environ, "TRAFFIC_MONITOR_BOOTSTRAP_LOCAL": "true",
           "TRAFFIC_MONITOR_HOSTS": f"{feeds.endpoints['tm']};", "LC_ALL": "C.UTF-8",
           "TZ": "UTC", "LD_LIBRARY_PATH": str(native)}
    command = [jdk / "bin/java", f"-XX:ActiveProcessorCount={len(cpus if cpus is not None else os.sched_getaffinity(0))}",
               f"-Ddns.max-threads={JAVA_DNS_MAX_THREADS}",
               f"-Dlog4j.configurationFile={repo / CAPACITY_LOG_CONFIG}",
               "-Dfile.encoding=UTF-8", "-Duser.timezone=UTC", "-Duser.language=en", "-Duser.country=US",
               f"-Duser.home={output}", f"-Djava.io.tmpdir={output}", f"-Djava.library.path={native}",
               "-cp", classpath, "org.apache.traffic_control.traffic_router.core.OpsProbe", core, output,
               *(str(port) for port in ports.values()), str(feeds.profile == "http").lower()]
    with process(actor_command(command, cpus), core, env, output) as (child, start):
        trace = s1.wait_for_trace(child, output)
        if trace["http_port"] != ports["http"] or trace["manager_api_port"] != ports["management"]:
            raise ValueError("Java trial bound inconsistent HTTP connector ports")
        yield JavaProcess(child, output, ports, time.monotonic_ns() - start, trace, feeds)


@contextmanager
def java_tls_server(repo, reference, output, identities, *, cpus=None):
    core, s1, _ = sources(repo, reference)
    if output != identities:
        output.mkdir(mode=0o700)
    jdk = Path(os.environ["TR_JDK_ROOT"])
    native = Path(os.environ["TR_NATIVE_ROOT"])
    m2 = Path(os.environ["TR_M2_ROOT"])
    tomcat = sorted((m2 / "org/apache/tomcat").glob("*/9.0.91/*.jar"))
    war = sorted((core / "target/ROOT/WEB-INF/lib").glob("*.jar"))
    classpath = os.pathsep.join(map(str, [*tomcat, *war, core / "target/classes"]))
    classes = output / "classes"
    classes.mkdir()
    subprocess.run([jdk / "bin/javac", "-cp", classpath, "-d", classes, trial_probe(repo, output, "11", "TlsProbe.java")], check=True)
    env = {**os.environ, "LD_LIBRARY_PATH": str(native)}
    command = [jdk / "bin/java", f"-XX:ActiveProcessorCount={len(cpus if cpus is not None else os.sched_getaffinity(0))}",
               f"-Dlog4j.configurationFile={repo / CAPACITY_LOG_CONFIG}",
               "-Djava.net.preferIPv4Stack=true", f"-Djava.library.path={native}",
               "-cp", f"{classes}{os.pathsep}{classpath}", "TlsProbe", output, "trial", identities]
    with process(actor_command(command, cpus), output, env, output) as (child, start):
        trace = s1.wait_for_trace(child, output)
        yield JavaProcess(child, output, {"https": trace["https"]}, time.monotonic_ns() - start, trace)


@contextmanager
def process(command, cwd, env, output):
    with (output / "java.log").open("xb") as log:
        start = time.monotonic_ns()
        child = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield child, start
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
