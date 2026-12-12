"""Validate the federation input and routed answer before measuring cold DNS."""

import json
from time import monotonic_ns, sleep

from lanes import SINGLE_HOST, federation_case, http_request
from probes import DnsWireMismatch, request_http


CLIENT = "198.51.100.10"
MANAGEMENT_PATH = f"/crs/stats/ip/{CLIENT}"
TARGET = "federated.example.test."
WIRE_CASE = "federation-cname"
EXPECTED_FEDERATION = [{
    "deliveryService": "federation-test",
    "federationMappings": [{"cname": TARGET, "ttl": 30}],
}]


def management_federation(response):
    """Return the exact accepted federation mapping, or None while it is absent."""
    if response.status == 503:
        return None
    content_types = [value for name, value in response.headers if name.lower() == "content-type"]
    if response.status != 200 or content_types != ["application/json"]:
        raise ValueError(f"Unexpected federation diagnostic HTTP response ({response.status})")
    document = json.loads(response.body)
    if not isinstance(document, dict) or document.get("requestIp") != CLIENT:
        raise ValueError("Federation diagnostic did not reflect the synthetic client")
    mappings = document.get("locationByFederation")
    if mappings == "not found":
        return None
    if json.dumps(mappings, sort_keys=True) != json.dumps(EXPECTED_FEDERATION, sort_keys=True):
        raise ValueError("Federation diagnostic returned a different service or mapping")
    return mappings


def wait_for_dns_federation(repo, ports, lane, artifact, *, timeout=15):
    """Observe both surfaces without touching unrelated cases in the cold workload."""
    started = monotonic_ns()
    deadline = started + int(timeout * 1_000_000_000)
    transport = lane.removeprefix("dns_")
    dns = federation_case(repo, ports[lane], transport, TARGET)
    request = http_request(SINGLE_HOST, MANAGEMENT_PATH)
    evidence = {
        "management_path": MANAGEMENT_PATH,
        "wire_case": dns.name,
        "transport": transport,
        "attempts": [],
        "accepted_management": None,
        "accepted_target": None,
    }

    def remaining():
        return (deadline - monotonic_ns()) / 1_000_000_000

    try:
        while remaining() > 0:
            attempts = evidence["attempts"]
            entry = {"stage": "wire" if evidence["accepted_management"] else "management",
                     "elapsed_ns": monotonic_ns() - started}
            attempts.append(entry)
            try:
                request_timeout = max(0.001, min(0.5, remaining()))
                if entry["stage"] == "management":
                    response = request_http(ports["management"], request, timeout=request_timeout)
                    entry["http_status"] = response.status
                    evidence["accepted_management"] = management_federation(response)
                    entry["result"] = "accepted" if evidence["accepted_management"] else "pending"
                else:
                    evidence["accepted_target"] = dns.run(len(attempts), timeout=request_timeout)
                    entry["result"] = "accepted"
                    return evidence
            except DnsWireMismatch as error:
                entry.update(result="wire_mismatch", decoded=error.decoded, expected=error.expected)
            except OSError as error:
                entry.update(result="transport_error", error_type=type(error).__name__)
            except ValueError as error:
                entry.update(result="invalid_response", error=str(error))
                raise
            if evidence["accepted_management"] is None or entry["stage"] == "wire":
                sleep(max(0, min(0.05, remaining())))
        raise ValueError(f"{lane} federation did not become ready within {timeout}s. See {artifact}")
    finally:
        evidence["elapsed_ns"] = monotonic_ns() - started
        artifact.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
