use std::net::IpAddr;

use serde_json::{Value, json};

use crate::feeds::ServingView;
use crate::hash::{Candidate, Dispersion};
use crate::location::{Coordinates, java_map_order};
use crate::steering::SteeringSnapshot;

pub(super) fn cache(view: &ServingView, id: &str) -> Value {
    let config = view.config();
    let cache = &config.caches[id];
    let row = &config.wire.get("contentServers").expect("compiled servers")[id];
    let mut services: Vec<_> = row["deliveryServices"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(id, _)| id.as_str())
        .filter(|id| cache.delivery_services.contains_key(*id))
        .collect();
    services.extend(
        cache
            .delivery_services
            .keys()
            .map(String::as_str)
            .filter(|id| row["deliveryServices"].get(id).is_none()),
    );
    java_map_order(&mut services);
    let services: Vec<_> = services
        .into_iter()
        .map(|id| json!({"deliveryServiceId": id, "fqdn": cache.delivery_services[id]}))
        .collect();
    let mut capabilities: Vec<_> = cache.capabilities.iter().map(String::as_str).collect();
    java_map_order(&mut capabilities);
    let candidate = Candidate::from_hash_id(id, &cache.hash_id, cache.hash_count, 0);
    json!({
        "order": 0, "id": id, "fqdn": cache.fqdn,
        "ip4": address(&cache.ipv4), "ip6": cache.ipv6.as_deref().and_then(address),
        "port": cache.port, "deliveryServices": services, "capabilities": capabilities,
        "httpsPort": 443,
        "geolocation": location_geography(view, &cache.location),
        "available": online(view, id), "hashValues": candidate.points()
    })
}

pub(super) fn group(
    view: &ServingView,
    id: &str,
    members: &[&str],
    coordinates: Coordinates,
) -> Value {
    let location = view.config().locations.get(id);
    let geo = match location {
        Some(_) => location_geography(view, id),
        None => geolocation(coordinates.latitude, coordinates.longitude),
    };
    let mut properties = geo["properties"].clone();
    properties["id"] = json!(id);
    let row = view
        .config()
        .wire
        .get("edgeLocations")
        .and_then(|wire| wire.get(id));
    let backup_groups = row
        .and_then(|row| row.get("backupLocations"))
        .map(|backup| backup["list"].as_array().cloned().unwrap_or_default());
    json!({
        "id": id, "geolocation": geo,
        "caches": members.iter().map(|id| cache(view, id)).collect::<Vec<_>>(),
        "backupCacheGroups": backup_groups,
        "useClosestGeoLoc": location.is_none_or(|location| location.fallback_to_closest),
        "properties": properties
    })
}

pub(super) fn location_members<'a>(view: &'a ServingView, id: &str) -> Vec<&'a str> {
    let mut members: Vec<_> = view.config().locations[id]
        .caches
        .iter()
        .map(String::as_str)
        .collect();
    java_map_order(&mut members);
    members
}

pub(super) fn location_cache_models(view: &ServingView, id: &str) -> Vec<Value> {
    location_members(view, id)
        .into_iter()
        .map(|id| {
            let cache = &view.config().caches[id];
            let addresses: Vec<_> = address(&cache.ipv4)
                .into_iter()
                .chain(cache.ipv6.as_deref().and_then(address))
                .collect();
            json!({
                "cacheId": id, "fqdn": cache.fqdn, "ipAddresses": addresses, "port": 0,
                "adminStatus": null, "lastUpdateHealthy": false, "lastUpdateTime": 0,
                "connections": 0, "currentBW": 0, "availBW": 0, "cacheOnline": online(view, id)
            })
        })
        .collect()
}

fn online(view: &ServingView, id: &str) -> bool {
    view.cache_health(id).is_some_and(|health| health.available)
}

fn address(raw: &str) -> Option<String> {
    let raw = raw.split_once('/').map_or(raw, |(ip, _)| ip);
    match raw.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => Some(ip.to_string()),
        IpAddr::V6(ip) => Some(ip.segments().map(|part| format!("{part:x}")).join(":")),
    }
}

fn location_geography(view: &ServingView, id: &str) -> Value {
    let config = view.config();
    let location = &config.locations[id];
    geolocation(location.latitude, location.longitude)
}

pub(super) fn geolocation(latitude: f64, longitude: f64) -> Value {
    json!({
        "latitude": latitude, "longitude": longitude, "postalCode": null, "city": null,
        "countryCode": null, "countryName": null, "defaultLocation": false,
        "properties": {
            "city": null, "countryCode": null, "latitude": format!("{latitude:?}"),
            "postalCode": null, "countryName": null, "longitude": format!("{longitude:?}")
        }
    })
}

pub(super) fn service(
    view: &ServingView,
    id: &str,
    inherited_regex: Option<&str>,
    ssl_ready: bool,
) -> Value {
    let config = view.config();
    let service = &config.services[id];
    let row = &config
        .wire
        .get("deliveryServices")
        .expect("compiled services")[id];
    let miss = &row["missLocation"];
    let miss = match (number(&miss["lat"]), number(&miss["long"])) {
        (Some(lat), Some(long)) => geolocation(lat, long),
        _ => Value::Null,
    };
    let dispersion = Dispersion::from_service(row);
    let mut request_headers = strings(&row["requestHeaders"]);
    java_map_order(&mut request_headers);
    let mut query_params = strings(&row["consistentHashQueryParams"]);
    java_map_order(&mut query_params);
    let geo_redirect = row["geoLimitRedirectURL"]
        .as_str()
        .filter(|url| !url.is_empty());
    let (geo_file, geo_type) = crate::http::ops_geo_redirect(view, id);
    let provider = row["geolocationProvider"].as_str().unwrap_or("");
    let deep = row["deepCachingType"]
        .as_str()
        .unwrap_or("")
        .to_ascii_uppercase();
    json!({
        "id": id, "coverageZoneOnly": service.coverage_zone_only, "geoRedirectUrl": geo_redirect,
        "geoRedirectFile": geo_file, "geoRedirectUrlType": geo_type, "routingName": service.routing_name,
        "topology": service.topology, "missLocation": miss,
        "dispersion": {"limit": dispersion.limit, "shuffled": dispersion.shuffled},
        "ip6RoutingEnabled": service.ipv6_routing,
        "responseHeaders": row["responseHeaders"].as_object().cloned().unwrap_or_default(),
        "requestHeaders": request_headers, "regionalGeoEnabled": boolean(&row["regionalGeoBlocking"]),
        "geolocationProvider": provider, "anonymousIpEnabled": boolean(&row["anonymousBlockingEnabled"]),
        "sslEnabled": boolean(&row["sslEnabled"]), "acceptHttp": service.accept_http,
        "deepCache": if deep == "ALWAYS" { "ALWAYS" } else { "NEVER" },
        "consistentHashRegex": inherited_regex.unwrap_or(row["consistentHashRegex"].as_str().unwrap_or("")),
        "consistentHashQueryParams": query_params, "ecsEnabled": boolean(&row["ecsEnabled"]),
        "available": view.service_available(id).unwrap_or(true), "dns": service.dns,
        "locationLimit": integer(&row["locationFailoverLimit"]).unwrap_or_default(),
        "maxDnsIps": integer(&row["maxDnsIpsForLocation"]).unwrap_or_default(),
        "sslReady": boolean(&row["sslEnabled"]) && ssl_ready
    })
}

pub(super) fn steering(snapshot: &SteeringSnapshot) -> Value {
    let mut ids: Vec<_> = snapshot.ids().collect();
    java_map_order(&mut ids);
    Value::Array(ids.into_iter().map(|id| {
        let entry = snapshot.get(id).expect("accepted steering ID");
        let targets: Vec<_> = entry.targets().iter().map(|target| {
            let (latitude, longitude) = target.raw_coordinates();
            let geo = target.coordinates.map(|coords| geolocation(coords.latitude, coords.longitude));
            json!({
                "order": target.order(), "deliveryService": target.id(), "weight": target.weight(),
                "geoOrder": target.geo_order, "latitude": latitude, "longitude": longitude,
                "geolocation": geo, "hashValues": target.placement.points()
            })
        }).collect();
        let filters: Vec<_> = entry.filters().map(|(delivery_service, pattern)| {
            json!({"pattern": pattern, "deliveryService": delivery_service})
        }).collect();
        json!({"deliveryService": id, "clientSteering": entry.client_steering(), "targets": targets, "filters": filters})
    }).collect())
}

fn boolean(value: &Value) -> bool {
    value
        .as_bool()
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
        .unwrap_or(false)
}

fn integer(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}

fn number(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_str()?.parse().ok())
}

fn strings(value: &Value) -> Vec<&str> {
    let mut strings = Vec::new();
    for entry in value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !entry.is_empty() && !strings.contains(&entry) {
            strings.push(entry);
        }
    }
    strings
}
