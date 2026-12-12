"""Derive small, synthetic S7 inputs from the pinned test suite."""
import copy
import json
from pathlib import Path
import shutil
import sys

resources, out = map(Path, sys.argv[1:])

def read(name):
    return json.loads((resources / name).read_text(encoding="utf-8"))

def write(name, data):
    (out / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

entry = "client-steering-diversity-test"
targets = [f"csd-target-{i}" for i in range(1, 6)]
steering_services = ["steering-test-1", "steering-target-1", "steering-target-2"]
config = read("publish/CrConfig.json")
config.pop("topologies", None)
config["stats"] = {"date": config["stats"]["date"]}
config["config"] = {"domain_name": "thecdn.example.com"}
config["deliveryServices"] = {k: v for k, v in config["deliveryServices"].items()
                              if k in [entry, *targets, *steering_services]}
for service in config["deliveryServices"].values():
    service["dispersion"] = {"limit": 1, "shuffled": False}
config["deliveryServices"][entry]["consistentHashRegex"] = r"(/foo)"
config["deliveryServices"][entry]["consistentHashQueryParams"] = ["entry"]
for i, target in enumerate(targets, start=1):
    config["deliveryServices"][target]["consistentHashQueryParams"] = [f"item{i}"]
    if i == 1:
        config["deliveryServices"][target]["anonymousBlockingEnabled"] = True
        config["deliveryServices"][target]["regionalGeoBlocking"] = True
# Reuse one existing cache for non-client update routing and policy cases so
# that steering variation does not depend on global geography.
config["contentServers"] = {k: v for k, v in config["contentServers"].items() if k.startswith("edge-cache-csd-")}
cache = config["contentServers"]["edge-cache-csd-1"]
regional = read("regional_geoblock.json")
for service in ["policy-anonymous", "ds-geoblock-exclude", "ds-geoblock-include", "ds-geoblock-redirect-https"]:
    props = copy.deepcopy(config["deliveryServices"][targets[0]])
    props.pop("deepCachingType", None)
    props.pop("consistentHashQueryParams", None)
    props["domains"] = [f"{service}.thecdn.example.com"]
    props["matchsets"] = [{"protocol": "HTTP", "matchlist": [{"regex": rf".*\.{service}\..*", "match-type": "HOST"}]}]
    props["anonymousBlockingEnabled"] = service == "policy-anonymous"
    props["regionalGeoBlocking"] = service != "policy-anonymous"
    config["deliveryServices"][service] = props
    cache["deliveryServices"][service] = [f"edge-cache-csd-1.{service}.thecdn.example.com"]
for service in steering_services[1:]:
    cache["deliveryServices"][service] = [f"edge-cache-csd-1.{service}.thecdn.example.com"]
for suffix, redirect in [("relative", "/blocked"), ("external", "https://restriction.example.test/blocked")]:
    rule = copy.deepcopy(regional["deliveryServices"][1])
    rule.update(deliveryServiceId=entry, redirectUrl=redirect, urlRegex=rf".*/{suffix}")
    regional["deliveryServices"].append(rule)
write("regional.json", regional)
write("crconfig.json", config)
for name, service_changes in {
    "crconfig-tls.json": {targets[0]: {"protocol": {"acceptHttp": False, "acceptHttps": True}}},
    "crconfig-regional.json": {entry: {"regionalGeoBlocking": True}},
}.items():
    variant = copy.deepcopy(config)
    for service, changes in service_changes.items():
        variant["deliveryServices"][service].update(changes)
    write(name, variant)
coverage = {
    "coverageZones": {"location-csd": {"coordinates": {"latitude": 10.0, "longitude": 55.5}, "network": ["192.168.42.0/24", "192.168.30.0/24", "192.0.2.0/24"],
                                      "network6": ["2001:550:90a::/48", "fd12:3456::/64"]}},
    "deepCoverageZones": {"csd-group": read("dczmap.json")["deepCoverageZones"]["csd-group"]},
}
write("coverage.json", coverage)
health = {"caches": {k: {"isAvailable": True} for k in config["contentServers"]},
          "deliveryServices": {k: {"isAvailable": True} for k in config["deliveryServices"]}}
write("health.json", health)
for source, dest in [("api/5.0/steering", "steering.json"), ("api/5.0/steering2", "steering2.json"),
                     ("api/5.0/federations/all", "federation.json")]:
    shutil.copyfile(resources / source, out / dest)
for filename in ("anonymous_ip.json", "anonymous_ip_no_whitelist.json"):
    write(filename, read(filename))
broken = (out / "steering2.json").read_text(encoding="utf-8")
(out / "steering-interrupted.json").write_text(broken[:broken.index("8000") + 2], encoding="utf-8")

geo_steering = read("api/5.0/steering")
for service in geo_steering["response"]:
    if service["deliveryService"] != entry:
        continue
    for target in service["targets"]:
        suffix = int(target["deliveryService"].rsplit("-", 1)[1])
        if suffix <= 4:
            target.update(latitude=10.0, longitude=55.5, geoOrder=5 - suffix)
        if suffix == 4:
            target["order"] = 1
write("steering-geo.json", geo_steering)
anonymous = read("anonymous_ip_no_whitelist.json")
anonymous.pop("redirectUrl", None)
write("anonymous-no-redirect.json", anonymous)
