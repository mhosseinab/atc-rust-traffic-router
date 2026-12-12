"""Measure paired pinned Java and Rust loopback trials."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import base64
import functools
import json
import os
from pathlib import Path
import platform
import resource
import ssl
import subprocess
from threading import Event
from time import monotonic_ns, sleep, time_ns

from affinity import bind_trial_cpus
from java_server import (CAPACITY_LOG_CONFIG, JAVA_DNS_MAX_THREADS, FixtureFeeds, fixture_endpoint, java_server,
                         java_tls_server, shared_feeds)
from lanes import (FAILURE_CACHE, FAULT_HEADER, FAULT_HEADER_VALUE, SINGLE_HOST, TLS_HOST, diversity_probe,
                   dns_cases, fault_cases, federation_case, http_cases, http_fault_response, http_request,
                   shuffle_cases, tls_cases, weighted_cases)
from load_core import trial, with_proc_samples
from manifest import REQUIRED_LANES, digest, dump, samples, score
from probes import request_http, tls_context
from readiness import wait_for_dns_federation
from rust_server import rust_server


SEED_SCHEME = "fixed-case-cycle-v1"
COMPLETE_IN_FLIGHT = 256
PRESSURE_IN_FLIGHT = 64
DEFAULT_SETTINGS = {
    "http": {"cold": (25, 1, COMPLETE_IN_FLIGHT), "warmup": (50, 2, COMPLETE_IN_FLIGHT),
             "warm": (50, 8, COMPLETE_IN_FLIGHT), "saturating": (400, 4, PRESSURE_IN_FLIGHT)},
    "dns": {"cold": (40, 1, COMPLETE_IN_FLIGHT), "warmup": (100, 2, COMPLETE_IN_FLIGHT),
            "warm": (100, 8, COMPLETE_IN_FLIGHT), "saturating": (800, 4, PRESSURE_IN_FLIGHT)},
    "https": {"cold": (15, 1, COMPLETE_IN_FLIGHT), "warmup": (50, 2, COMPLETE_IN_FLIGHT),
              "warm": (50, 8, COMPLETE_IN_FLIGHT), "saturating": (400, 4, PRESSURE_IN_FLIGHT)},
}
SMOKE_SETTINGS = {
    "cold": (5, 1, COMPLETE_IN_FLIGHT), "warmup": (5, 1, COMPLETE_IN_FLIGHT),
    "warm": (5, 1, COMPLETE_IN_FLIGHT), "saturating": (20, 1, 8),
}
FAULT_WORKLOAD = (400, 15, PRESSURE_IN_FLIGHT)
STEERING_WORKLOAD = (100, 10, COMPLETE_IN_FLIGHT)


def port_profile(lane):
    return "dns" if lane.startswith("dns_") else lane


def fixture_digest(value):
    # Dynamic endpoint authorities vary by pair and are shared within the pair.
    return {key: digest(body) for key, body in sorted(value.items()) if key != "login"}


def step_workload(cases, settings):
    rate, seconds, concurrent = settings
    def probe(index):
        return cases[index % len(cases)].run(index)
    return trial(probe, rate=rate, seconds=seconds, max_in_flight=concurrent)


def max_measured(rows, label):
    values = (row[label] for row in rows if row[label] is not None)
    return max(values, default=None)


def capture_stage(root, actor, lane, name, engine, repeat, cases, settings):
    (workload, raw), resource_samples = with_proc_samples(
        actor.pid, {actor.ports[lane]}, functools.partial(step_workload, cases, settings))
    actor_sets = {tuple(sample["actor_allowed_cpus"]) for sample in resource_samples}
    driver_sets = {tuple(sample["driver_allowed_cpus"]) for sample in resource_samples}
    if len(actor_sets) != 1 or len(driver_sets) != 1:
        raise ValueError("trial CPU affinity changed during workload")
    evidence_dir = root / "observations"
    output = evidence_dir / f"{lane}-{repeat}-{engine}-{name}.jsonl"
    resources = output.with_suffix(".resources.json")
    sample_list = []
    for row in raw:
        report = asdict(row)
        report["case"] = cases[row.order % len(cases)].name
        sample_list.append(report)
    dump(resources, resource_samples)
    return {
        "lane": lane, "phase": name, "engine": engine, "repeat": repeat,
        "workload": workload, "samples": str(output.relative_to(root)),
        "sha256": samples(output, sample_list),
        "resource_samples": str(resources.relative_to(root)),
        "resource_sha256": digest(resources.read_bytes()),
        "cpu_ns_per_validated": ((resource_samples[-1]["cpu_ns"] - resource_samples[0]["cpu_ns"])
                                 / workload["validated"] if workload["validated"] else None),
        "peak_rss_bytes": max_measured(resource_samples, "peak_rss_bytes"),
        "peak_descriptors_sampled": max(row["descriptors"] for row in resource_samples),
        "actor_pid": actor.pid,
        "actor_allowed_cpus": list(next(iter(actor_sets))),
        "driver_allowed_cpus": list(next(iter(driver_sets))),
        "actor_limits": process_limits(actor.pid),
        "actor_peak_threads_sampled": max_measured(resource_samples, "threads"),
        "driver_peak_threads_sampled": max_measured(resource_samples, "driver_threads"),
        "startup_to_ready_ns": actor.ready_elapsed_ns if name == "cold" else None,
        "first_request_ns": raw[0].ended_ns - raw[0].started_ns if name == "cold" else None,
    }


def objective(repo, lane, actor, identity=None):
    if lane == "http":
        return http_cases(repo, actor.ports[lane])
    if lane.startswith("dns_"):
        return dns_cases(repo, actor.ports[lane], lane.removeprefix("dns_"))
    return tls_cases(actor.ports["https"], tls_context(identity / "root.pem"), identity / "exact-a.pem")


def identities(repo, root):
    root.mkdir(mode=0o700)
    log = root / "setup.log"
    with log.open("wb") as stream:
        subprocess.run(["bash", repo / "oracle/cases/11/generate.sh", root], check=True,
                       stdout=stream, stderr=subprocess.STDOUT)
    (root / "fallback-chain.pem").write_bytes((root / "fallback.pem").read_bytes() + (root / "issuing.pem").read_bytes())
    for tag in "ab":
        chain = (root / f"exact-{tag}.pem").read_bytes() + (root / "issuing.pem").read_bytes()
        encoded = lambda value: base64.b64encode(value).decode("ascii")
        dump(root / f"identity-{tag}.json", {"response": [{
            "deliveryservice": "secure-service", "hostname": "secure.fixture.test",
            "certificate": {"crt": encoded(chain), "key": encoded((root / f"exact-{tag}.key").read_bytes())},
        }]})
    return {"name": "default.invalid", "chain": str(root / "fallback-chain.pem"), "key": str(root / "fallback.key"),
            "identities": str(root / "identity-a.json")}


def polling_observed(feeds, baseline, status, count=1, timeout=5):
    deadline = monotonic_ns() + timeout * 1_000_000_000
    while monotonic_ns() < deadline:
        if all(feeds.attempts(kind, status=status) >= old + count for kind, old in baseline.items()):
            return
        sleep(0.025)
    raise ValueError(f"unobserved feed requests: {sorted(baseline)}")


def require_fault_view(actor, expected):
    view = http_fault_response(actor.ports["http"])
    if view != expected:
        raise ValueError(f"expected {expected} wire view, observed {view}")
    return view


def snapshot_age(actor, backend):
    if backend == "rust":
        status = actor.send(command="status")
        stamps, ages = status["accepted_ms"], status["age_ms"]
        observed_ms = stamps["config"] + ages["config"]
    else:
        response = request_http(actor.ports["management"], http_request(SINGLE_HOST, "/crs/stats"))
        if response.status != 200:
            raise ValueError("Java stats unavailable during snapshot age sampling")
        tracker = json.loads(response.body)["stats"]["updateTracker"]
        stamps = {"config": tracker["lastConfigChange"], "health": tracker["lastCacheStateChange"]}
        observed_ms = time_ns() // 1_000_000
        ages = {kind: observed_ms - stamp for kind, stamp in stamps.items()}
    if any(type(age) is not int or age < 0 or observed_ms != stamps[kind] + age for kind, age in ages.items()):
        raise ValueError(f"{backend} did not expose consistent accepted feed ages")
    return {"observed_ms": observed_ms, "accepted_ms": stamps, "age_ms": ages}


def fault_check(actor, feeds, root, engine, repeat):
    current = json.loads(feeds.payloads["config"])
    old_health = feeds.payloads["health"]
    state = json.loads(old_health)
    initial_generation = current["stats"]["date"]
    expected_generation = initial_generation + 1
    current["stats"]["date"] = expected_generation
    current["deliveryServices"]["http-only-test"]["responseHeaders"][FAULT_HEADER] = FAULT_HEADER_VALUE
    state["caches"]["edge-cache-001"]["isAvailable"] = False
    next_state = json.dumps(state).encode()
    next_config = json.dumps(current).encode()
    rounds = ("health", "steering")
    faults = {}
    seen = {view: Event() for view in ("a-old", "b-old", "b-new")}
    barriers = {"a-old": 0}

    def observe(view, started_ns):
        earliest = barriers.get(view)
        if earliest is not None and started_ns >= earliest:
            seen[view].set()

    def require_seen(view):
        if not seen[view].wait(timeout=3):
            raise ValueError(f"{engine} fixed-rate load did not observe {view}")

    cases = fault_cases(actor.ports["http"], observe)
    require_fault_view(actor, "a-old")
    ages = {"before_outage": snapshot_age(actor, engine)}
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(capture_stage, root, actor, "http", "feed-fault", engine,
                             repeat, cases, FAULT_WORKLOAD)
        require_seen("a-old")
        fault_start = monotonic_ns()
        baseline = {kind: feeds.attempts(kind, status=503) for kind in rounds}
        for source in ("tm", "to"):
            feeds.set_online(source, False)
        if engine == "rust":
            for kind in ("config", *rounds):
                faults[kind] = actor.poll(kind, "rejected")["result"]
        polling_observed(feeds, baseline, 503)
        old_route = require_fault_view(actor, "a-old")
        ages["during_outage"] = snapshot_age(actor, engine)
        for kind in rounds:
            feeds.publish(kind, b"{")
        recovered_sources = {kind: feeds.attempts(kind, status=200) for kind in rounds}
        outage_end = monotonic_ns()
        for source in ("tm", "to"):
            feeds.set_online(source, True)
        if engine == "rust":
            for kind in rounds:
                actor.poll(kind, "rejected")
        polling_observed(feeds, recovered_sources, 200)
        malformed_route = require_fault_view(actor, "a-old")

        config_requested = monotonic_ns()
        feeds.publish("config", next_config)
        if engine == "rust":
            config_barrier = actor.poll("config")
            if config_barrier["generations"]["config"] != expected_generation:
                raise ValueError("Rust lab acknowledged a different CrConfig generation")
        else:
            config_barrier = actor.await_accepted(config_generation=expected_generation, health=old_health)
        config_accepted = monotonic_ns()
        barriers["b-old"] = config_accepted
        require_fault_view(actor, "b-old")
        ages["after_config"] = snapshot_age(actor, engine)
        require_seen("b-old")
        # Give the scheduler time to record a complete B/old-health transaction.
        sleep(0.1)

        health_requested = monotonic_ns()
        feeds.publish("health", next_state)
        if engine == "rust":
            health_barrier = actor.poll("health")
            if health_barrier["generations"]["config"] != expected_generation:
                raise ValueError("health publication lost the committed CrConfig generation")
        else:
            health_barrier = actor.await_accepted(config_generation=expected_generation, health=next_state)
        health_accepted = monotonic_ns()
        barriers["b-new"] = health_accepted
        require_fault_view(actor, "b-new")
        final_seen = monotonic_ns()
        ages["after_recovery"] = snapshot_age(actor, engine)
        require_seen("b-new")
        workload = future.result()
    return {
        "monotonic_fault_start_ns": fault_start, "old_view_after_outage": old_route,
        "old_view_after_malformed": malformed_route, "outage_duration_ns": outage_end - fault_start,
        "served_snapshot_ages": ages,
        "config_requested_ns": config_requested, "config_accepted_ns": config_accepted,
        "health_requested_ns": health_requested, "health_accepted_ns": health_accepted,
        "accepted_to_first_correct_response_ns": final_seen - health_accepted,
        "reload_accept_ns": health_accepted - config_requested, "accepted_config_generation": expected_generation,
        "accepted_health_sha256": digest(next_state), "final_route": FAILURE_CACHE, "feed_errors": faults,
        "actor_barriers": {"config": config_barrier, "health": health_barrier}, "traffic": workload,
        "failure_attempts": {kind: feeds.attempts(kind, status=503) - baseline[kind] for kind in rounds},
    }


def dns_publication_check(repo, actor, feeds, lane, backend):
    transport = lane.removeprefix("dns_")
    port = actor.ports[lane]
    healthy = dns_cases(repo, port, transport, phases=(1,))[0]
    healthy.run(0)
    original_federation = federation_case(repo, port, transport, "federated.example.test.")
    original_federation.run(1)
    unsuccessful = feeds.attempts("federation", status=503)
    outage = monotonic_ns()
    feeds.set_online("to", False)
    if backend == "rust":
        actor.poll("federation", "rejected")
    polling_observed(feeds, {"federation": unsuccessful}, 503)
    original_federation.run(2)
    retained = monotonic_ns()
    replacement = json.loads(feeds.payloads["federation"])
    replacement["response"][0]["mappings"][0]["cname"] = "recovered.example.test."
    feeds.publish("federation", json.dumps(replacement).encode())
    before = feeds.attempts("federation", status=200)
    restore_start = monotonic_ns()
    feeds.set_online("to", True)
    if backend == "rust":
        actor.poll("federation")
    polling_observed(feeds, {"federation": before}, 200)
    recovered = federation_case(repo, port, transport, "recovered.example.test.")
    deadline = monotonic_ns() + 6_000_000_000
    while True:
        try:
            recovered.run(3)
            break
        except ValueError:
            if monotonic_ns() >= deadline:
                raise
            sleep(0.05)
    return {
        "backend": backend, "lane": lane,
        "failure_attempts": feeds.attempts("federation", status=503) - unsuccessful,
        "retained_old_after_ns": retained - outage,
        "recovery_ns": monotonic_ns() - restore_start,
        "old_target": "federated.example.test.", "new_target": "recovered.example.test.",
    }


def tls_requires_trust(actor):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        request_http(actor.ports["https"], http_request(TLS_HOST, "/tls-probe"),
                     tls=context, server_name=TLS_HOST)
    except ssl.SSLCertVerificationError:
        return
    raise ValueError("untrusted caller accepted a disposable TLS identity")


def tls_rotation_check(actor, backend, identity, port, endpoint):
    trust = tls_context(identity / "root.pem")
    https = actor.ports["https"]
    tls_cases(https, trust, identity / "exact-a.pem")[0].run(0)
    started = monotonic_ns()
    if backend == "java":
        actor.rotate("b")
    else:
        fixtures = FixtureFeeds({"to": f"127.0.0.1:{port}"}, {"to": endpoint}, "https")
        fixtures.publish("login", b"")
        fixtures.publish("certificates", (identity / "identity-b.json").read_bytes())
        actor.poll("certificates")
    tls_cases(https, trust, identity / "exact-b.pem")[0].run(1)
    return {
        "backend": backend, "rotation_to_verified_handshake_ns": monotonic_ns() - started,
        "leaf_a_sha256": digest(ssl.PEM_cert_to_DER_cert((identity / "exact-a.pem").read_text())),
        "leaf_b_sha256": digest(ssl.PEM_cert_to_DER_cert((identity / "exact-b.pem").read_text())),
    }


def add_shuffle_delivery_service(feeds):
    config = json.loads(feeds.payloads["config"])
    health = json.loads(feeds.payloads["health"])
    service = json.loads(json.dumps(config["deliveryServices"]["http-only-test"]))
    service["domains"] = ["s13-shuffle-test.thecdn.example.com"]
    service["dispersion"] = {"limit": 2, "shuffled": True}
    for matchset in service["matchsets"]:
        for item in matchset["matchlist"]:
            item["regex"] = item["regex"].replace("http-only-test", "s13-shuffle-test")
    config["deliveryServices"]["s13-shuffle-test"] = service
    for cache in ("edge-cache-001", "edge-cache-002"):
        config["contentServers"][cache]["deliveryServices"]["s13-shuffle-test"] = [
            f"{cache}.s13-shuffle-test.thecdn.example.com"]
        health["caches"][cache]["isAvailable"] = True
    health["deliveryServices"]["s13-shuffle-test"] = {"isAvailable": True}
    feeds.publish("config", json.dumps(config).encode())
    feeds.publish("health", json.dumps(health).encode())
    steering = json.loads(feeds.payloads["steering"])
    entry = next(item for item in steering["response"] if item["deliveryService"] == "steering-test-1")
    # Keep the pinned 1:9 weight ratio on a small synthetic hash ring.
    for target, weight in zip(entry["targets"], (2, 18), strict=True):
        target["weight"] = weight
    feeds.publish("steering", json.dumps(steering).encode())


def restore(feeds, initial):
    for source in ("tm", "to"):
        feeds.set_online(source, True)
    for kind, body in initial.items():
        feeds.publish(kind, body)


def capture_pair(args, lane, index, result):
    pair = args.out / f"{lane}-{index}"
    pair.mkdir(mode=0o700)
    profile = port_profile(lane)
    identity = pair / "identities" if lane == "https" else None
    tls = identities(args.repo, identity) if identity else None
    context = fixture_endpoint() if identity else shared_feeds(args.repo, args.reference, profile)
    with context as fixture:
        feeds = None if identity else fixture
        extra = {"ops": f"127.0.0.1:{fixture[0]}"} if identity else None
        if lane == "http" and args.profile == "local-synthetic":
            add_shuffle_delivery_service(feeds)
        initial = dict(feeds.payloads) if feeds else {}
        provenance = fixture_digest(initial)
        if identity:
            provenance = {name: digest((identity / name).read_bytes()) for name in ("root.pem", "issuing.pem", "exact-a.pem", "exact-b.pem")}
        settings = DEFAULT_SETTINGS[profile] if args.profile == "local-synthetic" else SMOKE_SETTINGS
        backend_order = ("java", "rust") if index % 2 == 0 else ("rust", "java")
        for backend in backend_order:
            if backend == "rust":
                actor_context = rust_server(args.rust_bin, pair / backend, args.repo, feeds, tls=tls, extra=extra,
                                            cpus=args.actor_cpus)
            elif identity:
                actor_context = java_tls_server(args.repo, args.reference, pair / backend, identity, cpus=args.actor_cpus)
            else:
                actor_context = java_server(args.repo, args.reference, pair / backend, feeds, cpus=args.actor_cpus)
            with actor_context as actor:
                actual = tuple(sorted(os.sched_getaffinity(actor.pid)))
                if actual != args.actor_cpus:
                    raise ValueError(f"{backend} actor CPU affinity differs from the trial plan: {actual}")
                dns_readiness = None
                if lane.startswith("dns_"):
                    readiness_path = pair / backend / "federation-readiness.json"
                    observation = wait_for_dns_federation(args.repo, actor.ports, lane, readiness_path)
                    actor.ready_elapsed_ns += observation["elapsed_ns"]
                    dns_readiness = {
                        "elapsed_ns": observation["elapsed_ns"],
                        "attempts": len(observation["attempts"]),
                        "artifact": str(readiness_path.relative_to(args.out)),
                        "sha256": digest(readiness_path.read_bytes()),
                    }
                cases = objective(args.repo, lane, actor, identity)
                for phase in ("cold", "warmup", "warm", "saturating"):
                    record = capture_stage(args.out, actor, lane, phase, backend, index, cases, settings[phase])
                    record["fixture_sha256"] = provenance
                    if phase == "cold" and dns_readiness:
                        record["dns_startup_barrier"] = dns_readiness
                    result["runs"].append(record)
                if lane == "http":
                    seen = diversity_probe(actor.ports[lane])(index)
                    result["diversity"].append({"engine": backend, "repeat": index, "ordered_urls": seen})
                    if args.profile == "local-synthetic":
                        for phase, selection in (("stochastic", shuffle_cases), ("weighted", weighted_cases)):
                            record = capture_stage(args.out, actor, lane, phase, backend, index,
                                                   selection(actor.ports[lane]), STEERING_WORKLOAD)
                            record["fixture_sha256"] = provenance
                            result["runs"].append(record)
                if index == 0 and not args.skip_fault:
                    if lane == "http":
                        result["faults"][backend] = fault_check(actor, feeds, args.out, backend, index)
                    elif lane.startswith("dns_"):
                        result["federation_recovery"].append(dns_publication_check(args.repo, actor, feeds, lane, backend))
                if lane == "https":
                    tls_requires_trust(actor)
                    if index == 0:
                        result["tls_rotation"].append(tls_rotation_check(actor, backend, identity, *fixture))
            if feeds:
                restore(feeds, initial)
        dump(args.out / "manifest.json", result)


def process_limits(pid):
    fields = ("pids.max", "memory.max", "cpu.max", "cpuset.cpus.effective")
    values = {field: [] for field in fields}
    mount = Path("/sys/fs/cgroup")
    cgroup = (Path("/proc") / str(pid) / "cgroup").read_text().splitlines()
    relative = next((row.removeprefix("0::/") for row in cgroup if row.startswith("0::/")), None)
    if relative is not None:
        path = mount / relative
        for group in (path, *path.parents):
            if not group.is_relative_to(mount):
                break
            for field in fields:
                try:
                    values[field].append((group / field).read_text().strip())
                except FileNotFoundError:
                    pass
    return {"rlimit_nproc": resource.prlimit(pid, resource.RLIMIT_NPROC),
            "cgroup": {field: ceilings or None for field, ceilings in values.items()}}


def command_version(command):
    return subprocess.check_output(command, stderr=subprocess.STDOUT, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--rust-bin", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--profile", choices=["smoke", "local-synthetic"], default="local-synthetic")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--lanes", nargs="+", choices=REQUIRED_LANES, default=REQUIRED_LANES)
    parser.add_argument("--skip-fault", action="store_true")
    args = parser.parse_args()
    if len(set(args.lanes)) != len(args.lanes):
        parser.error("lanes cannot repeat")
    if args.repeat < (3 if args.profile == "local-synthetic" else 1):
        parser.error("this profile requires additional independent repeats")
    if args.profile == "local-synthetic" and (set(args.lanes) != set(REQUIRED_LANES) or args.skip_fault):
        parser.error("local-synthetic requires all transports and the live fixture fault stage")
    for field in ("repo", "reference", "rust_bin", "out"):
        setattr(args, field, getattr(args, field).resolve())
    if args.out.is_relative_to(args.repo) or args.out.is_relative_to(args.reference):
        parser.error("private trial output must be outside both checkouts")
    args.out.mkdir(mode=0o700)
    allowed_cpus, args.actor_cpus, driver_cpus = bind_trial_cpus()
    subprocess.run(["python3", args.repo / "docs/verify.py", args.reference], check=True)
    (args.out / "observations").mkdir(mode=0o700)
    manifest = {
        "schema": 2, "profile": args.profile, "repeat": args.repeat, "lanes": args.lanes,
        "generator": SEED_SCHEME, "runs": [], "faults": {}, "federation_recovery": [], "tls_rotation": [], "diversity": [],
        "provenance": {
            "java_pin": command_version(["git", "-C", args.reference, "rev-parse", "HEAD"]),
            "rust_source": command_version(["git", "-C", args.repo, "rev-parse", "HEAD"]),
            "rust_binary_sha256": digest(args.rust_bin.read_bytes()),
            "host": platform.machine(), "kernel": platform.release(),
            "host_allowed_cpus": allowed_cpus,
            "planned_actor_cpus": args.actor_cpus,
            "driver_allowed_cpus": driver_cpus,
            "driver_pid": os.getpid(),
            "driver_limits": process_limits(os.getpid()),
            "java_effective_processors": len(args.actor_cpus),
            "java_dns_threads_per_pool": JAVA_DNS_MAX_THREADS,
            "descriptor_limit": resource.getrlimit(resource.RLIMIT_NOFILE),
            "version_python": platform.python_version(),
            "version_rustc": command_version(["rustc", "-Vv"]),
            "access_logging": {
                "java": "access off, lifecycle WARN console",
                "java_config_sha256": digest((args.repo / CAPACITY_LOG_CONFIG).read_bytes()),
                "rust": "bounded in-memory counters, no synchronous sink",
            },
            "version_java": command_version([Path(os.environ["TR_JDK_ROOT"]) / "bin/java", "-version"]),
        },
    }
    try:
        for lane in args.lanes:
            for index in range(args.repeat):
                capture_pair(args, lane, index, manifest)
    finally:
        dump(args.out / "manifest.json", manifest)
    report = score(args.out, manifest)
    dump(args.out / "report.json", report)
    print(f"{report['status']}: {args.out}")
    return int(report["status"] == "failed")


if __name__ == "__main__":
    raise SystemExit(main())
