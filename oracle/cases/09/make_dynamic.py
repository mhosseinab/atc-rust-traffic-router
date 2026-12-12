"""Derive small unsigned S9 feeds from the pinned test CrConfig schema."""

from copy import deepcopy
import json
from pathlib import Path
import sys

DOMAIN = "thecdn.example.com"
CACHE_A = "edge-cache-000"
CACHE_B = "edge-cache-001"
ROUTER = "testing-tr-01"


def make(resources):
    template = json.loads((resources / "publish/CrConfig.json").read_bytes())
    base = template["deliveryServices"]["dns-test"]
    names = ("dns-test", "dns-cz-only", "federation-test", "dns-geo-miss")
    config = template["config"]
    config.update({"dnssec.enabled": False, "consistent.dns.routing": True, "ecsEnable": True,
                   "edge.dns.routing": False, "edge.http.routing": False,
                   "federationmapping.polling.interval": "1000", "soa": {**config["soa"], "serial": 2016060501}})
    config.pop("regional_geoblock.polling.url.renamed", None)
    services = {}
    for name in names:
        service = deepcopy(base)
        service.update({"routingName": "edge", "domains": [f"{name}.{DOMAIN}"], "sslEnabled": False,
                        "coverageZoneOnly": name == "dns-cz-only", "ip6RoutingEnabled": True,
                        "dispersion": {"limit": 1, "shuffled": False}, "maxDnsIpsForLocation": 1,
                        "matchsets": [{"protocol": "DNS", "matchlist": [
                            {"regex": rf".*\.{name}\..*", "match-type": "HOST"}]}]})
        service["soa"]["serial"] = 2016060501
        services[name] = service
    services["dns-test"]["staticDnsEntries"] = [
        {"name": "text", "value": "s9 fixture", "type": "TXT", "ttl": "42"},
        {"name": "alias", "value": f"edge.dns-test.{DOMAIN}.", "type": "CNAME", "ttl": "62"},
    ]
    services["dns-cz-only"]["bypassDestination"]["DNS"] = {
        "ttl": 39, "ip": "192.0.2.91", "ip6": "2001:db8:abcd::91"}
    services["dns-geo-miss"]["bypassDestination"]["DNS"] = {
        "ttl": 41, "ip": "192.0.2.90", "ip6": "2001:db8:abcd::90"}
    services["dns-geo-miss"].pop("missLocation")
    services["dns-geo-miss"]["geoEnabled"] = [{"countryCode": "ZZ"}]
    template["deliveryServices"] = services
    template["contentServers"] = {key: template["contentServers"][key] for key in (CACHE_A, CACHE_B)}
    for index, (key, cache) in enumerate(template["contentServers"].items(), 21):
        cache.update({"fqdn": f"{key}.{DOMAIN}", "hashId": key, "hashCount": 3,
                      "ip": f"192.0.2.{index}", "ip6": f"2001:db8:abcd::{index}/64",
                      "deliveryServices": {name: [f"{key}.{name}.{DOMAIN}"] for name in names}})
    template["contentRouters"] = {
        ROUTER: {**template["contentRouters"][ROUTER], "fqdn": f"ns.{DOMAIN}",
                 "ip": "192.0.2.53", "ip6": "2001:db8:abcd::53"}}
    template["edgeLocations"] = {"location-0": template["edgeLocations"]["location-0"]}
    template["trafficRouterLocations"] = {}
    template["stats"].pop("tm_host", None)
    template["stats"].pop("tm_user", None)
    state_a = {"caches": {CACHE_A: {"isAvailable": True}, CACHE_B: {"isAvailable": False}},
               "deliveryServices": {name: {"isAvailable": True} for name in names}}
    state_b = deepcopy(state_a)
    state_b["caches"] = {CACHE_A: {"isAvailable": False}, CACHE_B: {"isAvailable": True}}
    coverage = {"coverageZones": {"location-0": {"network": ["192.0.2.0/25"],
                                                 "network6": ["2001:db8:abcd::/64"],
                                                 "coordinates": {"latitude": 40, "longitude": -107}}}}
    federation = {"response": [{"deliveryService": "federation-test", "mappings": [
        {"resolve4": ["198.51.100.10/32"], "resolve6": ["2001:db8:ffff::10/128"],
         "ttl": "30", "cname": "federated.example.test."}]}]}
    return {"crconfig.json": template, "state-a.json": state_a, "state-b.json": state_b,
            "coverage.json": coverage, "federation.json": federation}


def write(resources, output):
    output.mkdir(parents=True, exist_ok=True)
    for name, value in make(resources).items():
        (output / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write(Path(sys.argv[1]), Path(sys.argv[2]))
