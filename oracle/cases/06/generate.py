import copy
import json
from pathlib import Path
import sys

resources, output = map(Path, sys.argv[1:])

def write(name, value):
    (output / name).write_text(json.dumps(value, indent=2) + "\n")

service = "http-only-test"
caches = ["edge-cache-001", "edge-cache-002"]
config = json.loads((resources / "publish/CrConfig.json").read_text())
ds = config["deliveryServices"][service]
ds.update(
    sslEnabled=False,
    coverageZoneOnly=True,
    dispersion={"limit": 2, "shuffled": False},
    responseHeaders={"X-Oracle-Lab": "http-only-test"},
)
config["deliveryServices"] = {service: ds}
config.pop("topologies", None)
config["stats"].pop("tm_host", None)
config["contentServers"] = {key: config["contentServers"][key] for key in caches}
for key, cache in config["contentServers"].items():
    cache["deliveryServices"] = {service: [f"{key}.{service}.thecdn.example.com"]}
write("crconfig.json", config)
bypass = copy.deepcopy(config)
bypass["deliveryServices"][service]["bypassDestination"] = {
    "HTTP": {"fqdn": "origin.example.test", "port": 8181}
}
write("crconfig-bypass.json", bypass)
strip = copy.deepcopy(config)
strip["config"]["strip.special.query.params"] = True
strip["deliveryServices"][service]["consistentHashQueryParams"] = ["x"]
write("crconfig-strip.json", strip)
write("czf.json", {"coverageZones": {"location-0": {"network": ["12.34.56.0/24"]}}})
write("crstates.json", {
    "caches": {key: {"isAvailable": True} for key in caches},
    "deliveryServices": {service: {"isAvailable": True}}
})

geo = copy.deepcopy(bypass)
geo["deliveryServices"] = {}
redirects = {
    "geo-external": "https://restriction.example.test:8443/denied%2fregion?reason=limited",
    "geo-invalid": "invalid-protocol://restriction.example.test/blocked",
    "geo-relative": "/denied/relative?ignored=1",
    "geo-same": "http://tr.geo-same.bar/denied/absolute?ignored=2",
}
for id, redirect in redirects.items():
    service_config = copy.deepcopy(bypass["deliveryServices"][service])
    service_config["domains"] = [f"{id}.thecdn.example.com"]
    service_config["matchsets"][0]["matchlist"][0]["regex"] = rf".*\.{id}\..*"
    service_config["geoLimitRedirectURL"] = redirect
    service_config["responseHeaders"]["X-Oracle-Lab"] = id
    geo["deliveryServices"][id] = service_config
    for cache_id, cache in geo["contentServers"].items():
        cache["deliveryServices"].pop(service, None)
        cache["deliveryServices"][id] = [f"{cache_id}.{id}.thecdn.example.com"]
write("crconfig-geo.json", geo)
