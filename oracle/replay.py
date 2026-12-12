"""Compare recorded deterministic Traffic Router observations."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

FIELDS = ("input", "generation", "trace", "wire", "observed")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"non-JSON constant {value}")


def read_observations(path):
    observations = {}
    with path.open(encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            try:
                record = json.loads(
                    line, object_pairs_hook=unique_object, parse_constant=invalid_constant
                )
                if not isinstance(record, dict):
                    raise ValueError("expected an observation object")
                case = record.get("case")
                if not isinstance(case, str) or not case.strip():
                    raise ValueError("expected a nonempty case ID")
                if case in observations:
                    raise ValueError(f"duplicate case ID {case!r}")
                for field in FIELDS:
                    if not isinstance(record.get(field), dict) or not record[field]:
                        raise ValueError(f"expected a nonempty object for {field}")
                observations[case] = record
            except ValueError as error:
                raise ValueError(f"{path}:{number}: {error}") from error
    if not observations:
        raise ValueError(f"{path}: no observations")
    return observations


def first_difference(expected, actual, path):
    if type(expected) is not type(actual):
        return path
    if isinstance(expected, dict):
        for key in sorted(expected.keys() | actual.keys()):
            field = f"{path}[{json.dumps(key)}]"
            if key not in expected or key not in actual:
                return field
            difference = first_difference(expected[key], actual[key], field)
            if difference:
                return difference
        return None
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return f"{path}.length"
        for index, (left, right) in enumerate(zip(expected, actual)):
            difference = first_difference(left, right, f"{path}[{index}]")
            if difference:
                return difference
        return None
    return path if expected != actual else None


def compare(expected_path, actual_path):
    expected = read_observations(expected_path)
    actual = read_observations(actual_path)
    if expected.keys() != actual.keys():
        raise ValueError("the two inputs must contain the same case IDs")
    for case in sorted(expected):
        for field in FIELDS:
            difference = first_difference(expected[case][field], actual[case][field], field)
            if difference:
                print(f"Mismatch in case {case!r} at {difference}.", file=sys.stderr)
                return 1
    print(f"Matched {len(expected)} recorded case(s).")
    return 0


def verify_s1(args):
    from lab.capture import compile_probe, execute_capture

    oracle = Path(__file__).resolve().parent
    verify = oracle.parent / "docs/verify.py"
    manifest = json.loads((oracle / "manifest.json").read_text())
    reference = args.reference.resolve()
    git = ["git", "-C", str(reference)]
    pin = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    if pin != manifest["java_commit"]:
        raise ValueError(f"Java checkout does not match the evidence pin ({pin})")
    if subprocess.check_output(
        [*git, "status", "--porcelain", "--untracked-files=no"], text=True
    ).strip():
        raise ValueError("the tracked Java checkout must be clean")
    subprocess.run([sys.executable, verify, reference], check=True)

    out = args.out.resolve()
    out.mkdir(parents=True)
    # Export from Git so a disposable corruption control cannot touch the reference.
    control = out / "fixture-control"
    control.mkdir()
    archive = out / "reference.tar"
    with archive.open("wb") as file:
        subprocess.run([*git, "archive", "HEAD", ".env", "traffic_router"], stdout=file, check=True)
    subprocess.run(["tar", "-xf", archive, "-C", control], check=True)
    archive.unlink()
    subprocess.run([sys.executable, verify, control], check=True)
    fixture = "core/src/test/resources/publish/CrConfig.json"
    with (control / "traffic_router" / fixture).open("ab") as file:
        file.write(b"\n")
    corruption = subprocess.run([sys.executable, verify, control], text=True, capture_output=True)
    (out / "fixture-corruption.log").write_text(corruption.stdout + corruption.stderr)
    if corruption.returncode != 1 or corruption.stderr.strip() != f"Missing or different: {fixture}":
        raise ValueError("fixture corruption did not produce the expected checksum error")
    print("Fixture corruption rejected before replay.")

    core = reference / "traffic_router/core"
    jdk = args.jdk.resolve()
    native = args.native.resolve()
    cp = compile_probe(core, out, jdk, oracle / "lab/OracleProbe.java", args.m2.resolve())
    observations = []
    for name in ("first", "second", "cold"):
        run = out / name
        execute_capture(core, run, jdk / "bin/java", native, cp, cold=name == "cold")
        observations.append(run / "observation.jsonl")
    first, second, cold = observations
    for expected, actual in (
        (oracle / "cases/S1/affinity.jsonl", first),
        (first, second),
        (oracle / "cases/S1/cold.jsonl", cold),
    ):
        verdict = compare(expected, actual)
        if verdict:
            return verdict

    mutation = json.loads(first.read_text())
    mutation["observed"]["id"] = "edge-cache-002"
    wrong = out / "mutated-expected.jsonl"
    wrong.write_text(json.dumps(mutation) + "\n")
    control_run = subprocess.run(
        [sys.executable, __file__, "compare", wrong, first], text=True, capture_output=True
    )
    (out / "comparator-negative.log").write_text(control_run.stdout + control_run.stderr)
    if control_run.returncode != 1 or 'observed["id"]' not in control_run.stderr:
        raise ValueError("the comparator did not reject a changed expected cache ID")
    print("S1 replay verified: repeated affinity, cold start, and two negative controls.")
    return 0


S6_TRACE = (
    "delivery_service", "routed_delivery_service", "reason", "detail", "key",
    "hash_bits", "eligible", "ranked", "effective_client_ip",
)
S6_GEO_TRACE = ("geo_redirect_url_type", "geo_retry_location", "geo_provider_lookups")
S6_WIRE = ("status", "location", "content_type", "headers", "body")
S6_OBSERVED = ("winner", "result_url")


def s6_observation(case, request, response, health_generation, case_id=None):
    trace = S6_TRACE + tuple(key for key in S6_GEO_TRACE if key in case["expected"])
    fields = (*trace, *S6_WIRE, *S6_OBSERVED, "config_generation")
    if not isinstance(response, dict) or set(fields) - response.keys():
        raise ValueError(f"{case_id or case['id']}: incomplete S6 observation")
    return {
        "case": case_id or case["id"],
        "input": {"config": case["config"], "request": request},
        "generation": {"config": response["config_generation"], "health": health_generation},
        "trace": {key: response[key] for key in trace},
        "wire": {key: response[key] for key in S6_WIRE},
        "observed": {key: response[key] for key in S6_OBSERVED},
    }


def write_jsonl(path, records):
    with path.open("w", encoding="utf-8") as file:
        for record in records:
            file.write(json.dumps(record) + "\n")


def verify_s6(args):
    oracle = Path(__file__).resolve().parent
    repo = oracle.parent
    corpus = oracle / "cases/06"
    out = args.out.resolve() if args.out else Path(tempfile.mkdtemp(prefix="traffic-router-s6-"))
    out.mkdir(parents=True, exist_ok=True)
    source = corpus / "expected.json"
    java = json.loads(
        source.read_text(encoding="utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant
    )
    manifest = json.loads((repo / "oracle/manifest.json").read_text(encoding="utf-8"))
    if java["java_commit"] != manifest["java_commit"]:
        raise ValueError("S6 evidence does not match the pinned Java commit")
    cases = {case["id"]: case for case in java["cases"]}
    if len(cases) != len(java["cases"]) or not {"06-1-normal", "06-1-cache-down"} <= cases.keys():
        raise ValueError("S6 evidence requires distinct cases and both cache-down observations")
    normal = cases["06-1-normal"]
    actual, expected = [], []
    transcript = out / "cli-transcript.jsonl"
    transcript.write_text("", encoding="utf-8")
    for case in cases.values():
        request = dict(case["request"])
        request.pop("servlet_peer", None)
        events = case.get("health_sequence", [{"timestamp_ms": 1000, "state": case["state"]}])
        if case["id"] == "06-1-cache-down" and len(events) != 2:
            raise ValueError("cache-down replay requires exactly two health events")
        command = [
            "cargo", "run", "--quiet", "--locked", "--bin", "traffic-router-offline", "--",
            str(corpus / case["config"]), str(corpus / "czf.json"),
        ]
        payload = {"request": request, "health_sequence": events}
        run = subprocess.run(
            command, cwd=repo / "rust", text=True, capture_output=True, input=json.dumps(payload)
        )
        run_record = {
            "case": case["id"], "command": command, "exit": run.returncode,
            "stdin": payload, "stdout": run.stdout, "stderr": run.stderr,
        }
        with transcript.open("a", encoding="utf-8") as file:
            file.write(json.dumps(run_record) + "\n")
        if run.returncode:
            raise ValueError(f"{case['id']}: CLI exited {run.returncode}. See {transcript}")
        responses = [
            json.loads(line, object_pairs_hook=unique_object, parse_constant=invalid_constant)
            for line in run.stdout.splitlines()
        ]
        if len(responses) != len(events) or any(not isinstance(response, dict) for response in responses):
            raise ValueError(f"{case['id']}: expected {len(events)} observation objects from one CLI process")
        response = responses[-1]
        expected.append(s6_observation(case, request, case["expected"], len(events)))
        actual.append(s6_observation(case, request, response, response.get("health_generation")))
        if case["id"] == "06-1-cache-down":
            first = responses[0]
            transition_id = "06-1-cache-down-before-event"
            expected.append(s6_observation(case, request, normal["expected"], 1, transition_id))
            actual.append(s6_observation(case, request, first, first.get("health_generation"), transition_id))
            if first["winner"] is None or first["winner"] == response["winner"]:
                raise ValueError("cache-down event did not change the winner")

    expected_path, actual_path = out / "java-expected.jsonl", out / "rust-actual.jsonl"
    write_jsonl(expected_path, expected)
    write_jsonl(actual_path, actual)
    verdict = compare(expected_path, actual_path)
    if verdict:
        return verdict
    wrong = out / "mutated-expected.jsonl"
    next(row for row in expected if row["case"] == "06-1-normal")["wire"]["location"] += "/mutated"
    write_jsonl(wrong, expected)
    control = subprocess.run(
        [sys.executable, __file__, "compare", wrong, actual_path], text=True, capture_output=True
    )
    (out / "comparator-negative.log").write_text(control.stdout + control.stderr, encoding="utf-8")
    if control.returncode != 1 or 'wire["location"]' not in control.stderr:
        raise ValueError("the comparator did not reject a changed expected Location")
    print(f"HTTP replay matched the pinned Java responses and rejected a changed Location. Evidence in {out}.")
    return 0


def os_path(option):
    value = os.environ.get(f"TR_{option.upper()}_ROOT")
    return Path(value) if value else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    comparison = commands.add_parser("compare", help="compare two JSONL files")
    comparison.add_argument("expected", type=Path)
    comparison.add_argument("actual", type=Path)
    verify = commands.add_parser("verify", help="run a verification suite and its negative controls")
    suite = verify.add_mutually_exclusive_group(required=True)
    suite.add_argument("--suite", choices=("http", "java"), help="verification suite")
    suite.add_argument("--step", choices=("S1", "S6"), help=argparse.SUPPRESS)
    for option in ("reference", "out", "jdk", "native", "m2"):
        verify.add_argument("--" + option, type=Path, default=os_path(option))
    args = parser.parse_args()
    try:
        if args.command == "verify":
            if args.suite == "http" or args.step == "S6":
                return verify_s6(args)
            for option in ("reference", "out", "jdk", "native", "m2"):
                if getattr(args, option) is None:
                    raise ValueError(f"provide --{option} or TR_{option.upper()}_ROOT")
            return verify_s1(args)
        return compare(args.expected, args.actual)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        label = "comparison" if args.command == "compare" else "verification"
        print(f"Invalid {label} input. {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
