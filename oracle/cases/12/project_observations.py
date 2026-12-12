"""Project pinned Java management captures to exact stable API observations."""

import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
from urllib.parse import parse_qsl, urlsplit

from case_requests import FIXTURE_IPS


# docs/api.csv order is pinned. One annotated zone handler has two concrete URLs.
POSITIVE_CASES = (
    ("hash-coverage",), ("hash-deep",), ("hash-geography",), ("hash-delivery-service",),
    ("hash-regex",), ("hash-service-regex",), ("hash-steering",), ("coverage-location",),
    ("coverage-caches",), ("deep-location",), ("delivery-matched",), ("location-caches",),
    ("locations",), ("all-location-caches",), ("stats",), ("ip-stats", "ip-stats-deep", "ip-stats-federation"), ("steering",),
    ("zones-caches",), ("zones-static", "zones-dynamic"),
)
RELATED_CASES = {
    "locations-head": "locations", "locations-post": "locations", "unknown-location": "location-caches",
    "coverage-location-post": "coverage-location", "coverage-missing-ip": "coverage-location",
    "invalid-url": "delivery-matched", "delivery-unmatched": "delivery-matched",
}
TRACKER_EVENTS = {
    "lastCacheStateChange", "lastCacheStateCheck", "lastConfigChange", "lastConfigCheck",
    "lastDeepNetworkUpdaterCheck", "lastDeepNetworkUpdaterUpdate", "lastFederationsWatcherCheck",
    "lastFederationsWatcherUpdate", "lastGeolocationDatabaseUpdaterCheck", "lastGeolocationDatabaseUpdaterUpdate",
    "lastHttpsCertificatesCheck", "lastHttpsCertificatesFetchAttempt", "lastHttpsCertificatesFetchSuccess", "lastHttpsCertificatesUpdate",
    "lastLetsEncryptDnsChallengeWatcherCheck", "lastNetworkUpdaterCheck", "lastNetworkUpdaterUpdate",
    "lastSteeringWatcherCheck", "lastSteeringWatcherUpdate",
}
STAT_TIMINGS = {
    ("app", "buildTimestamp"): "build-date-string",
    ("stats", "appStartTime"): "epoch-milliseconds-integer",
    ("stats", "averageDnsTime"): "elapsed-milliseconds-integer",
    ("stats", "averageHttpTime"): "elapsed-milliseconds-integer",
}
ZONE_TIMINGS = {
    "totalLoadTime": "elapsed-nanoseconds-integer",
    "averageLoadPenalty": "elapsed-nanoseconds-number",
}


def timing_type(case, path):
    if case == "stats":
        if path in STAT_TIMINGS:
            return STAT_TIMINGS[path]
        if len(path) == 3 and path[:2] == ("stats", "updateTracker") and path[2] in TRACKER_EVENTS:
            return "epoch-milliseconds-integer"
    if case in {"zones-static", "zones-dynamic"} and len(path) == 1:
        return ZONE_TIMINGS.get(path[0])
    if case == "zones-caches" and len(path) == 2 and path[0] in {"dynamicZoneCaches", "staticZoneCaches"}:
        return ZONE_TIMINGS.get(path[1])
    return None


def timing_marker(value, category):
    if category.endswith("-string"):
        valid = type(value) is str
    elif category.endswith("-integer"):
        valid = type(value) is int
    else:
        valid = type(value) in (int, float)
    if not valid:
        raise ValueError(f"Pinned timing value has wrong type for {category}")
    return {"volatile": category}


def project_body(case, data, path=()):
    category = timing_type(case, path)
    if category:
        return timing_marker(data, category)
    if case in {"ip-stats", "ip-stats-deep", "ip-stats-federation"} and path == ("requestIp",):
        expected = {"ip-stats": "fixtureIpv4", "ip-stats-deep": "fixtureDeepIpv4", "ip-stats-federation": "fixtureFederationIpv4"}[case]
        if data != FIXTURE_IPS[expected]:
            raise ValueError("Pinned Java did not reflect the fixture IP lookup")
        return {"fixture": expected}
    if isinstance(data, dict):
        return {key: project_body(case, value, (*path, key)) for key, value in data.items()}
    if isinstance(data, list):
        if path and path[-1] == "hashValues":
            if any(type(value) not in (int, float) for value in data):
                raise ValueError(f"Non-numeric pinned hash vector in {case}")
            digest = sha256(b"".join(struct.pack(">d", value) for value in data)).hexdigest()
            return {"count": len(data), "sha256_be_f64": digest}
        return [project_body(case, entry, (*path, index)) for index, entry in enumerate(data)]
    return data


def handler_inventory(repo):
    with (repo / "docs/api.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    handlers = []
    index = {}
    for row, cases in zip(rows, POSITIVE_CASES, strict=True):
        entry = {key: row[key] for key in ("controller", "method", "prefix", "mapping", "parameters")}
        handlers.append({**entry, "cases": list(cases)})
        for case in cases:
            index[case] = len(handlers) - 1
    for case, canonical in RELATED_CASES.items():
        index[case] = index[canonical]
    return handlers, index


def project_case(row, indices):
    case = row["case"]
    wire = row["wire"]
    headers = {key.lower(): value for key, value in wire["headers"]}
    media_type = headers.get("content-type")
    entity = bytes.fromhex(wire["body_hex"])
    request = bytes.fromhex(row["input"]["request_hex"]).decode("ascii").split("\r\n")
    method, raw_target, _ = request[0].split(" ")
    authority = next(header.split(":", 1)[1].strip() for header in request[1:] if header.lower().startswith("host:"))
    for fixture, address in FIXTURE_IPS.items():
        raw_target = raw_target.replace(address, "{" + fixture + "}")
    target = urlsplit(raw_target)
    if not entity:
        kind, body = "empty", None
    elif media_type == "application/json":
        kind, body = "json", project_body(case, json.loads(entity))
    elif media_type == "text/html;charset=utf-8" and wire["status_code"] >= 400:
        kind, body = "tomcat-error-html", None
    else:
        raise ValueError(f"Unexpected wire entity for {case}")
    result = {"case": case, "handler": indices.get(case), "method": method, "path": target.path, "target": raw_target,
              "authority": authority, "request_query_keys": [key for key, _ in parse_qsl(target.query)],
              "connector": row["input"]["connector"], "status": wire["status_code"], "content_type": media_type,
              "entity": kind, "body": body}
    for name in ("allow", "location"):
        if name in headers:
            result[name] = headers[name]
    if method == "HEAD" and "content-length" in headers:
        result["content_length"] = int(headers["content-length"])
    return result


def project(repo, capture):
    handlers, indices = handler_inventory(repo)
    with (capture / "matrix-wire.jsonl").open(encoding="utf-8") as handle:
        rows = [project_case(json.loads(line), indices) for line in handle]
    ids = {row["case"] for row in rows if row["status"] == 200 and row["entity"] == "json"}
    if len({row["case"] for row in rows}) != 31 or any(not cases <= ids for cases in map(set, POSITIVE_CASES)):
        raise ValueError("Pinned capture does not exercise every positive API annotation")
    by_case = {row["case"]: row for row in rows}
    if not isinstance(by_case["ip-stats-deep"]["body"]["locationByDeepCoverageZone"], dict):
        raise ValueError("Pinned Java did not emit the expected DCZ location object")
    if not isinstance(by_case["ip-stats-federation"]["body"]["locationByFederation"], list):
        raise ValueError("Pinned Java did not emit the expected federation list")
    reload = json.loads((capture / "reload-summary.json").read_bytes())
    reload["interleaved_stats_reads"] = reload.pop("interleaved_reads") > 0
    return {"handlers": handlers, "cases": rows, "reload": reload}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    print(json.dumps(project(args.repo, args.capture), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
