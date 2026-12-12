"""Raw artifact provenance and offline Java-repeat calibration."""

from collections import Counter
import hashlib
import json

from distributions import frequencies
from lanes import validate_diversity_urls
from load_core import Sample, workload_statistics
from readiness import EXPECTED_FEDERATION, MANAGEMENT_PATH, TARGET, WIRE_CASE


REQUIRED_LANES = ("http", "dns_udp", "dns_tcp", "https")


def dump(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def samples(path, rows):
    with path.open("w") as stream:
        for row in rows:
            stream.write(json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n")
    return digest(path.read_bytes())


def read_samples(root, evidence):
    path = (root / evidence["samples"]).resolve()
    if not path.is_relative_to(root.resolve()) or path.suffix != ".jsonl":
        raise ValueError("sample path escaped evidence root")
    raw = path.read_bytes()
    if digest(raw) != evidence["sha256"]:
        raise ValueError("sample digest mismatch")
    rows = [json.loads(line) for line in raw.splitlines()]
    stats = evidence["workload"]
    try:
        workload = workload_statistics([Sample(**{key: value for key, value in row.items() if key != "case"})
                                        for row in rows], **stats["config"])
    except (KeyError, TypeError) as error:
        raise ValueError("invalid raw workload sample or configuration") from error
    if workload != stats:
        raise ValueError("manifest workload metrics do not reconcile with raw samples")

    return rows


def performance(rows):
    grouped = {}
    for row in rows:
        key = (row["lane"], row["phase"])
        sides = grouped.setdefault(key, {"java": [], "rust": []})
        sides[row["engine"]].append(row)
    report = {}
    for (lane, phase), backends in grouped.items():
        java, rust = backends["java"], backends["rust"]
        if len(java) != len(rust) or not java:
            raise ValueError(f"unpaired workload {lane}/{phase}")
        settings = {json.dumps(row["workload"]["config"], sort_keys=True) for row in [*java, *rust]}
        if len(settings) != 1:
            raise ValueError(f"workload envelope drifted for {lane}/{phase}")
        scores = {}
        for key, project in {
            "throughput_completed_per_s": lambda work: work["validated_per_second_including_drain"],
            "unvalidated_fraction": lambda work: work["unvalidated_fraction"],
            "p99_ns": lambda work: work["latency_ns"]["99"],
        }.items():
            reference = [project(row["workload"]) for row in java]
            candidate = [project(row["workload"]) for row in rust]
            if None in reference or None in candidate:
                scores[key] = {"java": reference, "rust": candidate, "status": "inconclusive"}
                continue
            drift = max(reference) - min(reference)
            lower, upper = max(min(reference) - drift, 0), max(reference) + drift
            scores[key] = {"java": reference, "rust": candidate, "java_repeat_drift": drift,
                           "java_observed_band": [lower, upper],
                           "rust_outside_band": sum(not lower <= value <= upper for value in candidate),
                           "status": "characterized"}
        report[f"{lane}/{phase}"] = scores
    return report


def review_resources(root, evidence):
    path = (root / evidence["resource_samples"]).resolve()
    if not path.is_relative_to(root.resolve()) or path.suffix != ".json":
        raise ValueError("resource path escaped evidence root")
    raw = path.read_bytes()
    if digest(raw) != evidence["resource_sha256"]:
        raise ValueError("resource digest mismatch")
    rows = json.loads(raw)
    if len(rows) < 2:
        raise ValueError("missing before and after resource snapshots")
    last = -1
    for row in rows:
        if row["monotonic_ns"] <= last:
            raise ValueError("resource timeline reversed")
        last = row["monotonic_ns"]


def review_dns_readiness(root, row):
    summary = row.get("dns_startup_barrier")
    if summary is None:
        raise ValueError("missing DNS startup readiness evidence")
    path = (root / summary["artifact"]).resolve()
    expected = root.resolve() / f"{row['lane']}-{row['repeat']}" / row["engine"] / "federation-readiness.json"
    if path != expected:
        raise ValueError("DNS readiness artifact is outside the expected actor output")
    raw = path.read_bytes()
    if digest(raw) != summary["sha256"]:
        raise ValueError("DNS readiness artifact digest mismatch")
    evidence = json.loads(raw)
    elapsed = evidence["elapsed_ns"]
    startup = row["startup_to_ready_ns"]
    if (type(elapsed) is not int or type(startup) is not int
            or not 0 < elapsed <= startup or elapsed != summary["elapsed_ns"]):
        raise ValueError("DNS readiness duration is missing from startup latency")
    if (evidence["management_path"], evidence["wire_case"], evidence["transport"], evidence["accepted_target"]) != (
        MANAGEMENT_PATH, WIRE_CASE, row["lane"].removeprefix("dns_"), TARGET
    ) or json.dumps(evidence["accepted_management"], sort_keys=True) != json.dumps(EXPECTED_FEDERATION, sort_keys=True):
        raise ValueError("DNS readiness evidence contains a different endpoint, mapping, or wire result")
    attempts = evidence["attempts"]
    if len(attempts) != summary["attempts"] or len(attempts) < 2:
        raise ValueError("DNS readiness attempt count mismatch")
    timestamps = [attempt["elapsed_ns"] for attempt in attempts]
    if (any(type(stamp) is not int or not 0 <= stamp <= elapsed for stamp in timestamps)
            or timestamps != sorted(timestamps)):
        raise ValueError("DNS readiness attempt timeline is invalid")
    accepted = [index for index, attempt in enumerate(attempts) if attempt["result"] == "accepted"]
    if len(accepted) != 2 or accepted[-1] != len(attempts) - 1:
        raise ValueError("DNS readiness must record exact management and wire acceptance")
    management = accepted[0]
    if (attempts[management].get("http_status") != 200
            or any(item["stage"] != "management" for item in attempts[:management + 1])
            or any(item["stage"] != "wire" for item in attempts[management + 1:])):
        raise ValueError("DNS readiness wire acceptance precedes accepted management")


def observed(raw):
    return [sample["observed"] for sample in raw if sample["result"] == "validated"]


def exact_weighted(java, rust):
    if len(java) != 1000 or len(rust) != 1000:
        raise ValueError("weighted steering requires 1,000 validated paths per side")
    if len({item["key"] for item in java}) != 1000:
        raise ValueError("weighted steering contains duplicate source keys")
    mismatch = sum(a != b for a, b in zip(java, rust, strict=True))
    java_frequency = dict(Counter(item["target"] for item in java))
    rust_frequency = dict(Counter(item["target"] for item in rust))
    expected = {"steering-target-1", "steering-target-2"}
    support_ok = set(java_frequency) == set(rust_frequency) == expected
    return {"paths": len(java), "mismatch": mismatch, "support_ok": support_ok,
            "java": java_frequency, "rust": rust_frequency}


def verify_snapshot_ages(ages):
    try:
        steps = [ages[key] for key in ("before_outage", "during_outage", "after_config", "after_recovery")]
        observed = [step["observed_ms"] for step in steps]
        if observed != sorted(observed):
            return False
        for step in steps:
            for feed in ("config", "health"):
                accepted = step["accepted_ms"][feed]
                age = step["age_ms"][feed]
                if (type(accepted) is not int or accepted < 1 or type(age) is not int or age < 0
                        or step["observed_ms"] != accepted + age):
                    return False
        before, during, config, recovered = (step["accepted_ms"] for step in steps)
        return (before == during and during["config"] < config["config"] == recovered["config"]
                and during["health"] == config["health"] < recovered["health"]
                and steps[-1]["age_ms"]["health"] < steps[1]["age_ms"]["health"])
    except (KeyError, TypeError):
        return False


def verify_fault(fault, raw):
    validated = [row for row in raw if row["result"] == "validated"]
    if not all(row["observed"] in {"a-old", "b-old", "b-new"} for row in validated):
        return False
    markers = tuple(fault[field] for field in ("config_requested_ns", "config_accepted_ns",
                                               "health_requested_ns", "health_accepted_ns"))
    config_requested, config_accepted, health_requested, health_accepted = markers
    if not config_requested < config_accepted < health_requested < health_accepted:
        return False
    old = {row["observed"] for row in validated if row["ended_ns"] < config_requested}
    config_only = {row["observed"] for row in validated
                   if row["started_ns"] >= config_accepted and row["ended_ns"] < health_requested}
    new = {row["observed"] for row in validated if row["started_ns"] >= health_accepted}
    return (old == {"a-old"} and config_only == {"b-old"} and new == {"b-new"}
            and fault["old_view_after_outage"] == fault["old_view_after_malformed"] == "a-old"
            and fault["outage_duration_ns"] > 0 and all(fault["failure_attempts"].values())
            and verify_snapshot_ages(fault["served_snapshot_ages"]))


def score(root, manifest):
    if manifest["schema"] != 2 or manifest["profile"] not in {"smoke", "local-synthetic"}:
        raise ValueError("unrecognized S13 manifest schema or profile")
    failures = []
    runs = manifest["runs"]
    stochastic = {"java": [], "rust": []}
    weighted = {}
    seen = set()
    provenance = {}
    for row in runs:
        identity = (row["lane"], row["phase"], row["repeat"], row["engine"])
        if identity in seen:
            raise ValueError(f"duplicate trial identity {identity}")
        seen.add(identity)
        pair = identity[:3]
        if provenance.setdefault(pair, row["fixture_sha256"]) != row["fixture_sha256"]:
            raise ValueError(f"paired fixture bytes differ for {pair}")
        raw = read_samples(root, row)
        review_resources(root, row)
        if row["phase"] == "cold" and row["lane"] in ("dns_udp", "dns_tcp"):
            review_dns_readiness(root, row)
        if row["phase"] == "stochastic":
            stochastic[row["engine"]].append(observed(raw))
        elif row["phase"] == "weighted":
            weighted.setdefault(row["repeat"], {})[row["engine"]] = observed(raw)
        work = row["workload"]
        if work["results"].get("wire_mismatch"):
            failures.append(f"{row['lane']}/{row['phase']}/{row['engine']}/{row['repeat']}: semantic mismatch")
        if row["phase"] != "saturating" and work["validated"] != work["offered"]:
            failures.append(f"{row['lane']}/{row['phase']}/{row['engine']}/{row['repeat']}: incomplete workload")
    frequency = None
    weighted_counts = {}
    diversity = {}
    for item in manifest["diversity"]:
        by_side = diversity.setdefault(item["repeat"], {})
        if item["engine"] in by_side:
            raise ValueError("duplicate client-steering diversity run")
        try:
            validate_diversity_urls(item["ordered_urls"])
        except (ValueError, KeyError) as error:
            failures.append(f"invalid client-steering diversity run: {error}")
        by_side[item["engine"]] = item["ordered_urls"]
    if any(entry.keys() != {"java", "rust"} or entry["java"] != entry["rust"] for entry in diversity.values()):
        failures.append("ordered client-steering diversity differs")
    if manifest["profile"] == "local-synthetic":
        if set(manifest["lanes"]) != set(REQUIRED_LANES) or len(manifest["lanes"]) != len(REQUIRED_LANES):
            failures.append("local-synthetic requires HTTP, HTTPS, UDP DNS, and TCP DNS lanes")
        for lane in REQUIRED_LANES:
            for phase in ("cold", "warmup", "warm", "saturating"):
                for side in ("java", "rust"):
                    repeats = {r["repeat"] for r in runs if (r["lane"], r["phase"], r["engine"]) == (lane, phase, side)}
                    if repeats != set(range(manifest["repeat"])) or len(repeats) < 3:
                        failures.append(f"missing repeats for {lane}/{phase}/{side}")
        if len(stochastic["java"]) < 3 or len(stochastic["rust"]) < 3 or not all(stochastic["java"] + stochastic["rust"]):
            failures.append("missing independently repeated stochastic trials")
        else:
            frequency = frequencies(stochastic["java"], stochastic["rust"], {"edge-cache-001", "edge-cache-002"})
            if frequency["verdict"] != "PASS":
                failures.append("configured shuffle support/frequency gate did not pass")
        expected_repeats = set(range(manifest["repeat"]))
        if set(weighted) != expected_repeats or set(diversity) != expected_repeats:
            failures.append("missing paired weighted or multi-target steering runs")
        for repeat, lanes in weighted.items():
            try:
                trial = exact_weighted(lanes.get("java", []), lanes.get("rust", []))
                weighted_counts[repeat] = trial
                if trial["mismatch"] or not trial["support_ok"]:
                    failures.append(f"weighted steering target or support mismatch on repeat {repeat}")
            except ValueError as error:
                failures.append(f"weighted steering repeat {repeat}: {error}")
        if set(manifest["faults"]) != {"java", "rust"}:
            failures.append("missing paired fault stages")
        identities = manifest["tls_rotation"]
        if (len(identities) != 2 or {row["backend"] for row in identities} != {"java", "rust"}
                or any(row["leaf_a_sha256"] == row["leaf_b_sha256"] for row in identities)
                or len({(row["leaf_a_sha256"], row["leaf_b_sha256"]) for row in identities}) != 1):
            failures.append("missing paired verified certificate rotation")
        federation = manifest["federation_recovery"]
        expected = {(backend, lane) for backend in ("java", "rust") for lane in ("dns_udp", "dns_tcp")}
        seen_federation = {(row["backend"], row["lane"]) for row in federation}
        if (len(federation) != len(expected) or seen_federation != expected
                or any(row["failure_attempts"] < 1 or row["old_target"] == row["new_target"] for row in federation)):
            failures.append("missing paired live federation outage and recovery evidence")
    for backend, fault in manifest["faults"].items():
        traffic = fault["traffic"]
        raw = read_samples(root, traffic)
        review_resources(root, traffic)
        if traffic["workload"]["results"].get("wire_mismatch") or not verify_fault(fault, raw):
            failures.append(f"{backend} did not prove the outage and complete old/new serving views")
    return {"profile": manifest["profile"], "status": "failed" if failures else "characterized",
            "checks_failed": failures, "performance": performance(runs), "stochastic": frequency,
            "weighted_steering": weighted_counts, "promotion_thresholds": "operator-required"}
