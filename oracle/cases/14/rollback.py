"""Private S14 rollback drill using the paired S13 actors and pinned S9/S11 probes."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import time

NANOSECOND = 1_000_000_000
LOOPBACK = "127.0.0.1"
POLL = 0.02


class Target(str, Enum):
    RUST = "rust"
    JAVA = "java"


class RollbackReason(str, Enum):
    DNS_RRSET_MISMATCH = "DNS_RRSET_MISMATCH"


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass
class Switch:
    target: Target = Target.RUST

    def rollback_on_dns(self, expected, observed):
        require(self.target is Target.RUST, "rollback already applied")
        if expected["answer"] == observed["answer"]:
            return None
        self.target = Target.JAVA
        return RollbackReason.DNS_RRSET_MISMATCH


@dataclass(frozen=True)
class CachedAnswer:
    answer: dict
    stored_ns: int

    @property
    def expires_ns(self):
        return self.stored_ns + self.answer["ttl"] * NANOSECOND

    def read(self, now):
        if now >= self.expires_ns:
            return None
        return {**self.answer, "ttl_remaining_ns": self.expires_ns - now}


def fixture(repo, transport, state):
    path = repo / "oracle/cases/09/java-dynamic-wire.jsonl"
    with path.open() as stream:
        for line in stream:
            row = json.loads(line)
            if row["case"] == f"edge-a-state-{state}" and row["transport"] == transport:
                return bytes.fromhex(row["request_hex"]), row["decoded"]
    raise ValueError(f"missing pinned DNS observation for {transport} state {state}")


def owned_tcp(pid):
    root = Path("/proc") / str(pid)
    inodes = set()
    for fd in (root / "fd").iterdir():
        try:
            target = fd.readlink().as_posix()
        except FileNotFoundError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    owned = set()
    for table in ("tcp", "tcp6"):
        rows = (root / "net" / table).read_text().splitlines()[1:]
        for row in rows:
            fields = row.split()
            if fields[9] in inodes:
                local, peer = (int(value.rsplit(":", 1)[1], 16) for value in fields[1:3])
                owned.add((local, peer, fields[3]))
    return owned


def await_if(predicate, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(POLL)
    return False


def write_pending(checkpoint):
    prior = json.loads((checkpoint / "snapshot.json").read_bytes())
    pending = prior["config"]
    candidate = json.loads(pending["body"])
    staged_generation = candidate["stats"]["date"] + 1
    candidate["stats"]["date"] = staged_generation
    pending.update(generation=staged_generation, body=json.dumps(candidate))
    path = checkpoint / ".snapshot-0-0.pending"
    path.write_text(json.dumps(prior), encoding="utf-8")
    return path, staged_generation


def elapsed_ms(start, end):
    return (end - start) / 1_000_000


def candidate_binding(repo, binary, receipt, package):
    binary_hash = sha256(binary.read_bytes()).hexdigest()
    if receipt is None and package is None:
        return {"binary_sha256": binary_hash}
    require(receipt is not None and package is not None, "package receipt and package must be supplied together")
    manifest = json.loads(receipt.read_bytes())
    require(manifest["scope"] == "synthetic-loopback-only", "only a synthetic package may be rehearsed")
    commit, tree = subprocess.check_output(
        ["git", "-C", repo, "rev-parse", "HEAD", "HEAD^{tree}"], text=True).splitlines()
    require((manifest["source_commit"], manifest["source_tree"]) == (commit, tree),
            "package receipt names a different checkout commit or tree")
    require(manifest["binary_sha256"] == binary_hash, "rehearsed executable differs from the package receipt")
    package_hash = sha256(package.read_bytes()).hexdigest()
    require(manifest["package_sha256"] == package_hash, "package digest differs from its receipt")
    return {"artifact_sha256": package_hash, "binary_sha256": binary_hash,
            "commit": manifest["source_commit"], "tree": manifest["source_tree"]}


def run(repo, reference, binary, output, receipt, package):
    from java_server import PIN, java_server, java_tls_server, shared_feeds
    from lanes import TLS_HOST, http_request, tls_cases
    from probes import dns, dns_probe, read_http, request_http, tls_context, validate_http, HttpWire
    from run import identities
    from rust_server import rust_server

    require(not any(output.is_relative_to(path) for path in (repo, reference)),
            "use a fresh private output directory outside both checkouts")
    candidate = candidate_binding(repo, binary, receipt, package)
    prior_war = reference / "traffic_router/core/target/ROOT.war"
    prior_hash = sha256(prior_war.read_bytes()).hexdigest()
    output.mkdir(mode=0o700)
    checkpoint = output / "checkpoint"
    checkpoint.mkdir(mode=0o700)
    settings = {"checkpoint": str(checkpoint)}
    tls_dir = output / "identities"
    tls = identities(repo, tls_dir)
    trust = tls_context(tls_dir / "root.pem")
    cert = tls_dir / "exact-a.pem"
    expected_https = HttpWire(200, (("Content-Type", "text/plain"),), b"probe\n",
                              ssl.PEM_cert_to_DER_cert(cert.read_text()))
    probes = {transport: {state: fixture(repo, transport, state) for state in (1, 2)}
              for transport in ("tcp", "udp")}
    decoder = dns_probe(repo)
    decode, exact = decoder

    def query(actor, transport, state):
        packet, expected = probes[transport][state]
        return dns(decoder, actor.ports[f"dns_{transport}"], packet, expected, transport=transport)

    def ready(actor):
        return request_http(actor.ports["management"], http_request(LOOPBACK, "/readyz")).status

    def java_stats(actor):
        answer = request_http(actor.ports["management"], http_request(LOOPBACK, "/crs/stats"))
        require(answer.status == 200, "prior Java management listener is unavailable")
        return json.loads(answer.body)["stats"]["totalDnsCount"]

    switch = Switch()
    observations = {}
    with ExitStack() as stack:
        prior_feeds = stack.enter_context(shared_feeds(repo, reference, "dns"))
        candidate_feeds = stack.enter_context(shared_feeds(repo, reference, "dns"))
        java = stack.enter_context(java_server(repo, reference, output / "java", prior_feeds))
        java_tls = stack.enter_context(java_tls_server(repo, reference, output / "java-https", tls_dir))
        rust = stack.enter_context(rust_server(binary, output / "rust", repo, candidate_feeds,
                                              tls=tls, extra=settings, boot=False))
        targets = {Target.JAVA: (java, java_tls), Target.RUST: (rust, rust)}
        observations["java_readiness_ms"] = {
            "dns": java.ready_elapsed_ns / 1_000_000,
            "https": java_tls.ready_elapsed_ns / 1_000_000,
        }
        observations["candidate_cold_status"] = ready(rust)
        require(observations["candidate_cold_status"] == 503, "cold candidate accepted ingress")
        require(not rust.poll("config")["ready"], "config alone published readiness")
        accepted = rust.poll("health")
        candidate_ready = time.monotonic_ns()
        require(accepted["ready"] and ready(rust) == 200, "candidate did not become ready")
        observations["candidate_readiness_ms"] = elapsed_ms(rust.started_ns, candidate_ready)
        for transport in ("tcp", "udp"):
            query(java, transport, 1)
            query(rust, transport, 1)
        for _, https in targets.values():
            tls_cases(https.ports["https"], trust, cert)[0].run(0)

        baseline = query(java, "udp", 1)
        counter_before = java_stats(java)
        # Only the disposable candidate receives the alternate accepted health.
        candidate_feeds.publish("health", (repo / "oracle/cases/09/state-b.json").read_bytes())
        accepted = rust.poll("health")
        require(accepted["generations"]["config"] == 1465084800, "wrong candidate config generation")

        packet, expected_tcp = probes["tcp"][2]
        with socket.create_connection((LOOPBACK, rust.ports["dns_tcp"]), 2) as tcp:
            plain = socket.create_connection((LOOPBACK, rust.ports["https"]), 2)
            with trust.wrap_socket(plain, server_hostname=TLS_HOST) as https:
                tls_head = http_request(TLS_HOST, "/tls-probe")
                frame = struct.pack("!H", len(packet)) + packet
                tcp.sendall(frame[:-1])
                https.sendall(tls_head[:-1])
                held = {(rust.ports["dns_tcp"], tcp.getsockname()[1], "01"),
                        (rust.ports["https"], https.getsockname()[1], "01")}
                require(await_if(lambda: held <= owned_tcp(rust.pid), 0.5),
                        "both requests must be accepted before rollback")

                candidate_actor, _ = targets[switch.target]
                observed = query(candidate_actor, "udp", 2)
                cache = CachedAnswer(observed["answer"][0], time.monotonic_ns())
                # A changed query result must drive the switch. Equal answers must leave it alone.
                control = Switch()
                require(control.rollback_on_dns(baseline, baseline) is None
                        and control.target is Target.RUST, "equal DNS answers triggered rollback")
                triggered = time.monotonic_ns()
                reason = switch.rollback_on_dns(baseline, observed)
                switched = time.monotonic_ns()
                require(reason is RollbackReason.DNS_RRSET_MISMATCH, "different RRset did not trigger rollback")
                with ThreadPoolExecutor(max_workers=1) as pool:
                    stopping = pool.submit(rust.send, command="stop")
                    require(await_if(lambda: not any(
                        local == rust.ports["http"] and state == "0A"
                        for local, _, state in owned_tcp(rust.pid)), 0.5),
                            "candidate did not acknowledge ingress stop")
                    listeners = {rust.ports["dns_tcp"], rust.ports["https"]}
                    concurrent_drain = await_if(lambda: not any(
                        local in listeners and state == "0A" for local, _, state in owned_tcp(rust.pid)), 0.25)
                    require(not stopping.done(), "candidate exited before held sessions completed")
                    tcp.sendall(frame[-1:])
                    result = decode(exact(tcp, int.from_bytes(exact(tcp, 2), "big")))
                    require(result == expected_tcp and not tcp.recv(1), "held DNS response changed or did not close")
                    tcp_completed = time.monotonic_ns()
                    reply = read_http(https, tls_head[-1:], "GET", https.getpeercert(binary_form=True))
                    validate_http(reply, expected_https)
                    https_completed = time.monotonic_ns()
                    require(stopping.result(timeout=3)["event"] == "stopped", "candidate failed graceful stop")
                    require(rust.child.wait(timeout=2) == 0, "candidate exited nonzero after drain")
                    candidate_exited = time.monotonic_ns()

        restored, restored_tls = targets[switch.target]
        first_java = query(restored, "udp", 1)
        first_java_at = time.monotonic_ns()
        query(restored, "tcp", 1)
        tls_cases(restored_tls.ports["https"], trust, cert)[0].run(1)
        retained = cache.read(time.monotonic_ns())
        require(retained is not None, "cached query already expired immediately after rollback")

        pending, staged_generation = write_pending(checkpoint)
        for feed in ("tm", "to"):
            candidate_feeds.set_online(feed, False)
        with rust_server(binary, output / "rust-restored", repo, candidate_feeds,
                         tls=tls, extra=settings, boot=False) as restarted:
            require(restarted.latest["ready"] and ready(restarted) == 200, "candidate did not restore its last good snapshot")
            require(restarted.latest["generations"]["config"] == accepted["generations"]["config"]
                    and restarted.latest["generations"]["health"] == accepted["generations"]["health"],
                    "interrupted publication changed the restored view")
            query(restarted, "udp", 2)
            require(pending.exists(), "staged fixture disappeared during recovery")
            restarted_ready = time.monotonic_ns()

        last_at = time.monotonic_ns()
        last = cache.read(last_at)
        while True:
            now = time.monotonic_ns()
            stale = cache.read(now)
            if stale is None:
                expired_at = now
                break
            last, last_at = stale, now
            time.sleep(min(POLL, stale["ttl_remaining_ns"] / NANOSECOND))
        require(last is not None and last["value"] == observed["answer"][0]["value"], "last cached RRset was not measured")
        refreshed = query(restored, "udp", 1)
        refreshed_at = time.monotonic_ns()
        counter_after = java_stats(java)
        require(counter_after >= counter_before + 3, "prior Java DNS counter did not observe the restored queries")

    return {
        "schema": 1,
        "scope": "synthetic-loopback-only", "target_id": "pinned-java-loopback", "prior_java_pin": PIN,
        "candidate": candidate, "cache_model": "one-entry-client",
        "prior_artifact_sha256": prior_hash, "prior_artifact_type": "local-pinned-ROOT.war",
        "timing": {
            "trigger_ns": triggered, "traffic_switch_ns": switched, "first_verified_java_ns": first_java_at,
            "last_cached_candidate_ns": last_at, "recovered_ns": refreshed_at,
        },
        "decision_reason": reason.value, "prior_answer": baseline["answer"][0],
        "regressed_answer": observed["answer"][0], "restored_authoritative_answer": first_java["answer"][0],
        "prior_java_dns_counter": {"before": counter_before, "after": counter_after},
        "trusted_tls_leaf_sha256": sha256(expected_https.certificate).hexdigest(),
        "restart": {
            "last_good_generations": accepted["generations"], "discarded_pending_generation": staged_generation,
            "ready_before_ingress": True, "ready_after_candidate_exit_ms": elapsed_ms(candidate_exited, restarted_ready),
        },
        "drain": {
            "accepted_tcp": True, "accepted_https": True,
            "listeners_closed_before_either_response": concurrent_drain,
            "tcp_completed_after_switch_ms": elapsed_ms(switched, tcp_completed),
            "https_completed_after_switch_ms": elapsed_ms(switched, https_completed),
            "exit_after_switch_ms": elapsed_ms(switched, candidate_exited),
        },
        "cache": {
            "authoritative_ttl_seconds": cache.answer["ttl"],
            "last_cached_rrset": last, "refreshed_rrset": refreshed["answer"][0],
            "last_old_after_cache_store_ms": elapsed_ms(cache.stored_ns, last_at),
            "expiry_after_cache_store_ms": elapsed_ms(cache.stored_ns, expired_at),
            "first_fresh_after_switch_ms": elapsed_ms(switched, refreshed_at),
            "first_fresh_authoritative_after_switch_ms": elapsed_ms(switched, first_java_at),
        },
        **observations,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "reference", "rust-bin", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("package-receipt", "package"):
        parser.add_argument(f"--{name}", type=Path)
    args = parser.parse_args()
    args = {key: value.resolve() if value is not None else None for key, value in vars(args).items()}
    sys.path.insert(0, str(args["repo"] / "oracle/trials"))
    result = run(args["repo"], args["reference"], args["rust_bin"], args["out"],
                 args["package_receipt"], args["package"])
    evidence = args["out"] / "rollback.json"
    evidence.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(evidence)
    return 0 if result["drain"]["listeners_closed_before_either_response"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
