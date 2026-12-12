"""Synthetic S12 management and routing requests."""

from urllib.parse import urlencode


FIXTURE_IPS = {"fixtureIpv4": "12.34.56.78", "fixtureDeepIpv4": "192.168.42.10", "fixtureFederationIpv4": "12.34.10.1"}


def routes(_include_multi):
    ds = "http-only-test"
    ip = FIXTURE_IPS["fixtureIpv4"]
    host = "tr.http-only-test.bar"
    deep_ds = "csd-target-1"
    deep_ip = FIXTURE_IPS["fixtureDeepIpv4"]
    items = []

    def add(case, suffix, params=None, *, method="GET", connector="management"):
        target = f"/crs/{suffix}"
        if params:
            target += "?" + urlencode(params)
        items.append((case, connector, method, host, target, []))

    cache = {"deliveryServiceId": ds, "ip": ip, "requestPath": "/stuff"}
    target = {"deliveryServiceId": ds, "requestPath": "/stuff"}
    add("hash-coverage", "consistenthash/cache/coveragezone", cache)
    add("hash-deep", "consistenthash/cache/deep/coveragezone", {**cache, "deliveryServiceId": deep_ds, "ip": deep_ip})
    add("hash-geography", "consistenthash/cache/geolocation", cache)
    add("hash-delivery-service", "consistenthash/deliveryservice", target)
    add("hash-regex", "consistenthash/patternbased/regex", {"regex": "(/a)/(.*)", "requestPath": "/a/foo"})
    add("hash-service-regex", "consistenthash/patternbased/deliveryservice", target)
    add("hash-steering", "consistenthash/cache/coveragezone/steering", {**cache, "deliveryServiceId": "steering-test-1", "ip": deep_ip})
    add("coverage-location", "coveragezone/cachelocation", {"deliveryServiceId": ds, "ip": ip})
    add("coverage-caches", "coveragezone/caches", {"deliveryServiceId": ds, "cacheLocationId": "location-0"})
    add("deep-location", "deepcoveragezone/cachelocation", {"deliveryServiceId": deep_ds, "ip": deep_ip})
    add("delivery-matched", "deliveryservices", {"url": f"http://{host}/stuff"})
    add("location-caches", "locations/location-0/caches")
    add("locations", "locations")
    add("all-location-caches", "locations/caches")
    add("stats", "stats")
    add("ip-stats", f"stats/ip/{ip}")
    add("ip-stats-deep", f"stats/ip/{deep_ip}")
    add("ip-stats-federation", f"stats/ip/{FIXTURE_IPS['fixtureFederationIpv4']}")
    add("steering", "steering")
    add("zones-caches", "stats/zones/caches")
    add("zones-static", "stats/zones/caches/static")
    add("zones-dynamic", "stats/zones/caches/dynamic")
    add("locations-head", "locations", method="HEAD")
    add("locations-post", "locations", method="POST")
    add("unknown-location", "locations/unknown-location/caches")
    add("coverage-location-post", "coveragezone/cachelocation", {"deliveryServiceId": ds, "ip": ip}, method="POST")
    add("coverage-missing-ip", "coveragezone/cachelocation", {"deliveryServiceId": ds})
    add("invalid-url", "deliveryservices", {"url": "malformed"})
    add("delivery-unmatched", "deliveryservices", {"url": "http://unmatched.example.test/"})
    add("zones-unknown-filter", "stats/zones/caches/unrecognized")
    add("stats-in-routing", "stats", connector="routing")
    return items
