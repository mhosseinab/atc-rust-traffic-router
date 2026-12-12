"""Per-transport workloads tied to existing pinned observations."""

from copy import deepcopy
from dataclasses import dataclass
import json
from hashlib import sha256
from urllib.parse import urlsplit
from time import monotonic_ns

from distributions import diversity
from probes import HttpWire, dns, dns_probe, request_http, validate_http


@dataclass(frozen=True)
class Case:
    name: str
    run: object


SINGLE_HOST = "tr.http-only-test.bar"
DIVERSITY_HOST = "cdn.client-steering-diversity-test.thecdn.example.com"
TLS_HOST = "secure.fixture.test"
SINGLE_CACHE = "http://edge-cache-001.http-only-test.thecdn.example.com:8090/stuff"
FAILURE_CACHE = "http://failure.example.test/stuff"
FAULT_HEADER = "X-Trial-Config"
FAULT_HEADER_VALUE = "B"


def http_request(host, target):
    return f"GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")


def jsonl(path):
    with path.open() as handle:
        return [json.loads(line) for line in handle]


def http_cases(repo, port):
    captured = {row["case"]: row["wire"] for row in jsonl(repo / "oracle/cases/08/java-expected.jsonl")}

    def from_s8(name, target):
        wire = captured[name]
        expected = HttpWire(wire["status_code"], tuple(map(tuple, wire["headers"])),
                            bytes.fromhex(wire["body_hex"]), None)
        req = http_request(SINGLE_HOST, target)

        def probe(_index):
            reply = request_http(port, req)
            validate_http(reply, expected)
            return name
        return Case(name, probe)

    return [
        from_s8("single-ordinary-get", "/stuff"),
        from_s8("single-object-get", "/stuff?format=json"),
        from_s8("single-locations-get", "/stuff?trred=FaLsE"),
    ]


def http_route(reply, permitted):
    headers = [value for name, value in reply.headers if name.lower() == "location"]
    if reply.status != 302 or len(headers) != 1 or headers[0] not in permitted or reply.body:
        raise ValueError("unexpected routed HTTP response")
    return headers[0]


def http_fault_response(port):
    reply = request_http(port, http_request(SINGLE_HOST, "/stuff"))
    location = http_route(reply, {SINGLE_CACHE, FAILURE_CACHE})
    markers = [value for name, value in reply.headers if name.lower() == FAULT_HEADER.lower()]
    view = {((), SINGLE_CACHE): "a-old", ((FAULT_HEADER_VALUE,), SINGLE_CACHE): "b-old",
             ((FAULT_HEADER_VALUE,), FAILURE_CACHE): "b-new"}.get((tuple(markers), location))
    if view is None:
        raise ValueError("HTTP response combined incompatible configuration and health markers")
    return view


def fault_cases(port, observe):
    def probe(_index):
        started = monotonic_ns()
        view = http_fault_response(port)
        observe(view, started)
        return view
    return [Case("transition", probe)]


def validate_diversity_urls(urls):
    if not isinstance(urls, list) or len(urls) != 5 or any(not isinstance(url, str) for url in urls):
        raise ValueError("client-steering response must contain the five ordered URLs")
    caches = []
    targets = set()
    for url in urls:
        target = urlsplit(url)
        labels = (target.hostname or "").split(".", 2)
        if (len(labels) != 3 or labels[2] != "thecdn.example.com" or target.path != "/foo"
                or target.port != 8090 or target.scheme != "http" or target.query or target.fragment):
            raise ValueError("client-steering emitted an unsupported route")
        caches.append(labels[0])
        targets.add(labels[1])
    if targets != {f"csd-target-{i}" for i in range(1, 6)}:
        raise ValueError("client-steering lost configured targets")
    diversity(caches, {"edge-cache-csd-1", "edge-cache-csd-2", "edge-cache-csd-3"}, 3)


def dns_cases(repo, port, transport, *, phases=(1,)):
    wire = jsonl(repo / "oracle/cases/09/java-dynamic-wire.jsonl")
    decoder = dns_probe(repo)
    selected = ["edge-a", "edge-aaaa", "apex-soa", "static-txt", "refused", "federation-a"]
    if phases != (1,):
        selected = selected[:2]

    def case(name):
        envelopes = [next(row for row in wire if row["case"] == f"{name}-state-{phase}" and row["transport"] == transport)
                     for phase in phases]
        request = bytes.fromhex(envelopes[0]["request_hex"])
        accepted = [item["decoded"] for item in envelopes]

        def probe(index):
            identifier = index & 0xFFFF
            query = identifier.to_bytes(2, "big") + request[2:]
            try:
                reply = dns(decoder, port, query, accepted[0], transport=transport,
                            additional_expected=accepted[1:])
            except ValueError as error:
                raise ValueError(f"{name} wire mismatch") from error
            return str(reply["answer"][:1]) if phases != (1,) else name
        return Case(name, probe)

    return [case(name) for name in selected]


def tls_cases(port, trust, cert):
    certificate = cert.read_text(encoding="ascii")
    import ssl
    expected = HttpWire(200, (("Content-Type", "text/plain"),), b"probe\n",
                        ssl.PEM_cert_to_DER_cert(certificate))
    req = http_request(TLS_HOST, "/tls-probe")

    def probe(_index):
        reply = request_http(port, req, tls=trust, server_name=TLS_HOST)
        validate_http(reply, expected)
        return "trusted-exact-sni"
    return [Case("trusted-exact-sni", probe)]


def diversity_probe(port):
    req = http_request(DIVERSITY_HOST, "/foo")

    def probe(_index):
        reply = request_http(port, req, address="127.0.0.2")
        if reply.status != 302 or not reply.body:
            raise ValueError("client-steering response missing redirect/list")
        urls = json.loads(reply.body)["locations"]
        validate_diversity_urls(urls)
        return urls
    return probe


def shuffle_cases(port):
    req = http_request("tr.s13-shuffle-test.bar", "/stuff")
    support = {f"http://{cache}.s13-shuffle-test.thecdn.example.com:8090/stuff"
               for cache in ("edge-cache-001", "edge-cache-002")}

    def probe(_index):
        location = http_route(request_http(port, req), support)
        return urlsplit(location).hostname.split(".")[0]
    return [Case("s13-shuffle-test", probe)]

def weighted_cases(port):
    permitted = {"steering-target-1", "steering-target-2"}

    def probe(index):
        key = sha256(f"paired-steering-v1:{index}".encode()).hexdigest()[:20]
        path = f"/trial-{key}"
        request = http_request("tr.steering-test-1.bar", path)
        reply = request_http(port, request, address="127.0.0.2")
        urls = [value for name, value in reply.headers if name.lower() == "location"]
        if reply.status != 302 or len(urls) != 1 or reply.body:
            raise ValueError("weighted steering did not return one redirect target")
        destination = urlsplit(urls[0])
        cache, target, suffix = (destination.hostname or "").split(".", 2)
        if (cache != "edge-cache-csd-1" or target not in permitted or suffix != "thecdn.example.com"
                or destination.path != path or destination.scheme != "http" or destination.port != 8090
                or destination.fragment or destination.query):
            raise ValueError("weighted steering returned an unsupported target or changed path")
        return {"key": key, "target": target, "urls": urls}

    return [Case("steering-test-1", probe)]


def federation_case(repo, port, transport, target):
    rows = jsonl(repo / "oracle/cases/09/java-dynamic-wire.jsonl")
    row = next(item for item in rows if item["case"] == "federation-a-state-1" and item["transport"] == transport)
    expected = deepcopy(row["decoded"])
    expected["answer"][0]["value"] = target
    request = bytes.fromhex(row["request_hex"])
    decoder = dns_probe(repo)

    def probe(index, *, timeout=4):
        query = (index & 0xFFFF).to_bytes(2, "big") + request[2:]
        return dns(decoder, port, query, expected, transport=transport, timeout=timeout)["answer"][0]["value"]
    return Case("federation-cname", probe)
