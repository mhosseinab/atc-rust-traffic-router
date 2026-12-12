"""Private subprocess API for the Rust lab actor."""

from contextlib import contextmanager
import gzip
import json
import selectors
import subprocess
from time import monotonic_ns


from affinity import actor_command

class RustProcess:
    def __init__(self, process, start):
        self.child = process
        self.pid = process.pid
        self.started_ns = start
        self.latest = self.receive()
        self.ports = self.latest.pop("ports")
        self.ready_elapsed_ns = None

    def receive(self):
        with selectors.DefaultSelector() as selector:
            selector.register(self.child.stdout, selectors.EVENT_READ)
            if not selector.select(10):
                raise TimeoutError("Rust lab child did not acknowledge a command")
            line = self.child.stdout.readline()
        if not line:
            raise OSError("Rust lab child closed its control pipe")
        return json.loads(line)

    def send(self, **control):
        self.child.stdin.write(json.dumps(control).encode() + b"\n")
        self.child.stdin.flush()
        self.latest = self.receive()
        return self.latest

    def poll(self, kind, expected="accepted"):
        result = self.send(command="poll", feed=kind)
        if result["result"]["status"] != expected:
            raise ValueError(f"{kind} expected {expected}, got {result['result']}")
        return result

    def boot(self, feeds):
        if feeds:
            for kind in ("config", "health", "steering", "federation"):
                self.poll(kind)
        if not self.latest["ready"]:
            raise ValueError("Rust reported unavailable after required feed acceptance")
        self.ready_elapsed_ns = monotonic_ns() - self.started_ns

    def await_accepted(self, config_generation, health=None):
        self.poll("config")
        state = self.poll("health")
        if state["generations"]["config"] != config_generation:
            raise ValueError("Rust lab acknowledged a different CrConfig generation")
        return state


@contextmanager
def rust_server(binary, output, repo, feeds, tls=None, extra=None, boot=True, *, cpus=None):
    output.mkdir(mode=0o700)
    settings = {"start_cold": True}
    if feeds:
        coverage = output / "coverage.json"
        deep = output / "deep.json"
        geo = output / "geo.mmdb"
        coverage.write_bytes(feeds.payloads["coverage"])
        deep.write_bytes(feeds.payloads["deep"])
        geo.write_bytes(gzip.decompress(feeds.payloads["geo"]))
        settings.update(monitor=feeds.endpoints["tm"], ops=feeds.endpoints["to"], coverage=str(coverage),
                        deep_coverage=str(deep), geo=str(geo),
                        crossdomain_hex=str(repo / "oracle/cases/08/crossdomain.hex"))
    if tls:
        settings["tls"] = tls
    settings.update(extra or {})
    path = output / "settings.json"
    path.write_text(json.dumps(settings))
    with (output / "rust.log").open("xb") as log:
        start = monotonic_ns()
        process = subprocess.Popen(actor_command([binary, path], cpus), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=log)
        try:
            actor = RustProcess(process, start)
            if boot:
                actor.boot(feeds)
            yield actor
        finally:
            process.stdin.close()
            try:
                status = process.wait(12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                status = 124
            process.stdout.close()
            if status:
                raise OSError(f"Rust lab exited {status}; see {output / 'rust.log'}")
