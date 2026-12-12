use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use serde_json::{Value, json};
use traffic_router::feeds::{FeedKind, Publisher, ServingView};
use traffic_router::location::{
    CacheExclusion, CoordinateSource, Coordinates, CoverageKind, CoverageTable, GeoError,
    GeoProvider, GeoProviders, GeoRecord, GeoStore, LocationDecision, LocationMiss,
    LocationResolver, LocationSource, MaxMind, NoGeo,
};

fn oracle() -> Value {
    serde_json::from_str(include_str!("../../oracle/cases/05/java-location.json")).unwrap()
}

fn config() -> Value {
    serde_json::from_str(include_str!("../../oracle/cases/05/config.json")).unwrap()
}

fn health() -> Value {
    serde_json::from_str(include_str!("../../oracle/cases/05/health.json")).unwrap()
}

fn accepted(config: &Value, health: &Value) -> Arc<ServingView> {
    let mut publisher = Publisher::new(1_048_576, None);
    let config_ticket = publisher
        .begin(FeedKind::Config, "s5-lab".into(), 1)
        .unwrap();
    let candidate = config_ticket
        .prepare_config(
            serde_json::to_vec(config).unwrap(),
            publisher.max_feed_bytes(),
        )
        .unwrap();
    publisher.commit_config(candidate, 1).unwrap();
    let health_ticket = publisher
        .begin(FeedKind::Health, "s5-lab".into(), 2)
        .unwrap();
    publisher
        .commit_health(health_ticket, serde_json::to_vec(health).unwrap(), 2)
        .unwrap();
    publisher.reader().load().unwrap()
}

fn coordinates(value: &Value) -> Option<Coordinates> {
    Coordinates::new(value["latitude"].as_f64()?, value["longitude"].as_f64()?)
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|value| value.as_str().unwrap())
        .collect()
}

fn candidate_ids(decision: &LocationDecision) -> Vec<&str> {
    decision.candidates.iter().map(String::as_str).collect()
}

fn client(value: &Value) -> IpAddr {
    value.as_str().unwrap().parse().unwrap()
}

struct FixtureGeo(IpAddr, Coordinates, AtomicU64);

impl FixtureGeo {
    fn new(ip: IpAddr, coordinates: Coordinates) -> Self {
        Self(ip, coordinates, AtomicU64::default())
    }

    fn take_calls(&self) -> u64 {
        self.2.swap(0, Ordering::Relaxed)
    }
}

impl GeoProvider for FixtureGeo {
    fn lookup(&self, ip: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        self.2.fetch_add(1, Ordering::Relaxed);
        Ok((ip == self.0).then(|| GeoRecord::at(self.1)))
    }
}

fn provider(oracle: &Value) -> FixtureGeo {
    let geo = &oracle["geoOrder"];
    FixtureGeo::new(
        client(&geo["providerInput"]),
        coordinates(&geo["providerCoordinates"]).unwrap(),
    )
}

fn tables(oracle: &Value) -> (CoverageTable, CoverageTable) {
    (
        CoverageTable::from_value(&oracle["inputs"]["regular"], CoverageKind::Regular).unwrap(),
        CoverageTable::from_value(&oracle["inputs"]["deep"], CoverageKind::Deep).unwrap(),
    )
}

#[test]
fn case_05_1_longest_prefix_defaults_boundaries_and_misses() {
    let java = oracle();
    let (regular, deep) = tables(&java);
    let defaults = CoverageTable::from_value(&java["defaultInput"], CoverageKind::Regular).unwrap();
    for row in java["prefixes"].as_array().unwrap() {
        let table = match row["table"].as_str().unwrap() {
            "regular" => &regular,
            "deep" => &deep,
            "defaultInput" => &defaults,
            other => panic!("unexpected coverage table {other}"),
        };
        let observed = table.lookup(client(&row["input"]));
        assert_eq!(
            observed.map(|entry| entry.location.as_str()),
            row["location"].as_str(),
            "{}",
            row["case"]
        );
        let canonical_prefix = |text: &str| {
            let (ip, length) = text.split_once('/').unwrap();
            (ip.parse::<IpAddr>().unwrap(), length.parse::<u8>().unwrap())
        };
        assert_eq!(
            observed.map(|entry| canonical_prefix(&entry.prefix.to_string())),
            row["prefix"].as_str().map(canonical_prefix),
            "{}",
            row["case"],
        );
        assert_eq!(
            observed.and_then(|entry| entry.coordinates),
            coordinates(&row["coordinates"]),
            "{}",
            row["case"]
        );
    }
    assert!(
        CoverageTable::from_value(&java["refresh"]["invalidCoverage"], CoverageKind::Regular)
            .is_err()
    );
    let wrong_family = br#"{"coverageZones":{"invalid":{"network6":["192.0.2.0/24"]}}}"#;
    assert!(CoverageTable::from_slice(wrong_family, CoverageKind::Regular).is_err());
}

fn assert_java_selection(java: &Value, decision: &LocationDecision) {
    let label = &java["case"];
    assert_eq!(
        candidate_ids(decision),
        strings(&java["candidates"]),
        "{label}"
    );
    assert_eq!(
        decision.location.as_deref(),
        java["location"].as_str(),
        "{label}"
    );
    assert_eq!(
        decision.result_coordinates,
        coordinates(&java["coordinates"]),
        "{label}"
    );
    assert_eq!(
        decision.continue_geo,
        java["continueGeo"].as_bool().unwrap(),
        "{label}"
    );
    let java_source = match (java["source"].as_str(), java["backup"].as_bool()) {
        (Some("CZ"), Some(true)) => Some(LocationSource::Backup),
        (Some("CZ"), _) => Some(LocationSource::Coverage),
        (Some("DEEP_CZ"), _) => Some(LocationSource::DeepCoverage),
        (Some("GEO"), _) => Some(LocationSource::Geography),
        (None, _) => None,
        (source, _) => panic!("unexpected oracle selection source {source:?}"),
    };
    assert_eq!(decision.source, java_source, "{label}");
}

#[test]
fn case_05_2_deep_regular_backup_and_suppressed_geography() {
    let java = oracle();
    let view = accepted(&config(), &health());
    let (regular, deep) = tables(&java);
    let provider = provider(&java);
    let resolver = LocationResolver::new(&regular, &deep, &provider);
    for row in java["selections"].as_array().unwrap() {
        let case = row["case"].as_str().unwrap();
        if case.starts_with("geo-tie") {
            continue;
        }
        let decision = resolver
            .resolve_http(
                &view,
                row["service"].as_str().unwrap(),
                client(&row["client"]),
                row["deep"].as_bool().unwrap(),
            )
            .unwrap();
        assert_java_selection(row, &decision);
        assert_eq!(Some(provider.take_calls()), row["providerCalls"].as_u64());
        if case == "regular-v6" {
            let cache = view
                .config()
                .caches
                .get(decision.candidates[0].as_str())
                .unwrap();
            let config_address = cache.ipv6.as_deref().unwrap().strip_suffix("/64").unwrap();
            assert_eq!(
                config_address.parse::<IpAddr>().unwrap(),
                client(&row["candidateAddresses"]["v6-inner-cache"])
            );
        }
        if case == "topology-capability" {
            assert_eq!(
                decision.attempts[0].exclusions,
                [("cap-miss".to_owned(), CacheExclusion::RequiredCapability)]
            );
        }

        if case == "deep-empty-regular" || case == "deep-absent-list-regular" {
            let deep_match = decision.deep_match.as_ref().unwrap();
            assert!(decision.regular_match.is_some());
            assert!(decision.attempts[0].candidates.is_empty());
            assert_eq!(decision.attempts[0].source, LocationSource::DeepCoverage);
            assert_eq!(
                deep_match.deep_caches.as_deref(),
                (case == "deep-empty-regular").then_some(&[][..])
            );
            assert_eq!(decision.attempts[1].source, LocationSource::Coverage);
        }
        if case == "geo-suppressed" {
            assert_eq!(decision.miss, Some(LocationMiss::GeographySuppressed));
            assert_eq!(decision.client_coordinates, None);
        }
        if let Some(backups) = row["backupChecks"].as_array() {
            let mut observed = decision
                .attempts
                .iter()
                .filter(|attempt| attempt.source == LocationSource::Backup);
            for expected in backups {
                let attempt = observed.next().unwrap();
                assert_eq!(attempt.location, expected["location"].as_str().unwrap());
                assert_eq!(attempt.candidates, strings(&expected["supporting"]));
            }
            assert!(observed.next().is_none());
        }
    }
}

#[test]
fn case_05_3_family_capability_tied_geography_and_provider_failure() {
    let java = oracle();
    let view = accepted(&config(), &health());
    let (regular, deep) = tables(&java);
    let provider = provider(&java);
    let resolver = LocationResolver::new(&regular, &deep, &provider);
    // Put both families in the same Java-shaped test group so both eligibility
    // observations are compared against the same accepted assignments and health.
    let both = CoverageTable::from_value(
        &json!({"coverageZones": {"inner": {
            "network":["192.0.2.64/26"],"network6":["2001:db8:1:abcd::/64"]
        }}}),
        CoverageKind::Regular,
    )
    .unwrap();
    let eligible = LocationResolver::new(&both, &deep, &NoGeo);
    for row in java["eligibility"].as_array().unwrap() {
        let ipv4 = row["family"] == "IPV4ONLY";
        let ip = if ipv4 {
            "192.0.2.64"
        } else {
            "2001:db8:1:abcd::1"
        }
        .parse()
        .unwrap();
        let decision = eligible
            .resolve_http(&view, row["service"].as_str().unwrap(), ip, false)
            .unwrap();
        assert_eq!(candidate_ids(&decision), strings(&row["supporting"]));
        let exclusions = &decision.attempts[0].exclusions;
        let mut excluded: Vec<_> = exclusions.iter().map(|(id, _)| id.as_str()).collect();
        excluded.sort_unstable();
        let mut java_excluded = strings(&row["considered"]);
        java_excluded.retain(|id| !strings(&row["supporting"]).contains(id));
        java_excluded.sort_unstable();
        assert_eq!(excluded, java_excluded);
        assert!(exclusions.contains(&("inner-down".to_owned(), CacheExclusion::Down)));
        assert!(exclusions.contains(&("inner-no-cap".to_owned(), CacheExclusion::Unassigned)));
        assert!(exclusions.contains(&("inner-unassigned".to_owned(), CacheExclusion::Unassigned)));
        let wrong_family_cache = if ipv4 { "inner-v6" } else { "inner-v4" };
        assert!(exclusions.contains(&(wrong_family_cache.to_owned(), CacheExclusion::FamilyDown)));
    }

    let explicit = &java["explicitCapability"];
    let row = &explicit["selection"];
    let service = row["service"].as_str().unwrap();
    let cache_id = explicit["cache"].as_str().unwrap();
    let cache = &view.config().caches[cache_id];
    assert_eq!(
        view.config().services[service].supports(cache),
        explicit["hasRequiredCapabilities"].as_bool().unwrap()
    );
    assert_eq!(
        cache.delivery_services.contains_key(service),
        explicit["assigned"].as_bool().unwrap()
    );
    assert_java_selection(
        row,
        &resolver
            .resolve_http(&view, service, client(&row["client"]), false)
            .unwrap(),
    );
    assert_eq!(Some(provider.take_calls()), row["providerCalls"].as_u64());

    let ip = client(&java["geoOrder"]["providerInput"]);
    let tie = java["selections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == "geo-tie")
        .unwrap();
    let decision = resolver.resolve_http(&view, "general", ip, false).unwrap();
    assert_java_selection(tie, &decision);
    assert_eq!(Some(provider.take_calls()), tie["providerCalls"].as_u64());
    assert_eq!(decision.client_coordinates, Some(provider.1));
    assert_eq!(decision.coordinate_source, Some(CoordinateSource::Provider));
    assert_eq!(java["geoOrder"]["tieComparison"], 0);
    let mut tied_down = health();
    let override_health = &java["geoOrder"]["fallbackHealthOverride"];
    let cache = override_health["cache"].as_str().unwrap();
    tied_down["caches"][cache]["isAvailable"] = override_health["isAvailable"].clone();
    let decision = resolver
        .resolve_http(&accepted(&config(), &tied_down), "general", ip, false)
        .unwrap();
    let order = strings(&java["geoOrder"]["orderedLocations"]);
    assert_eq!(
        decision
            .attempts
            .iter()
            .map(|attempt| attempt.location.as_str())
            .collect::<Vec<_>>(),
        order[..2]
    );
    assert_eq!(decision.location.as_deref(), Some(order[1]));
    let fallback = java["selections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == "geo-tie-first-cache-down")
        .unwrap();
    assert_java_selection(fallback, &decision);
    assert_eq!(
        Some(provider.take_calls()),
        fallback["providerCalls"].as_u64()
    );
    assert_eq!(
        decision.attempts[0].exclusions,
        [("geo-z-cache".to_owned(), CacheExclusion::Down)]
    );
}

#[test]
fn wrong_family_negative_control_does_not_match_java_candidates() {
    let java = oracle();
    let (regular, deep) = tables(&java);
    let resolver = LocationResolver::new(&regular, &deep, &NoGeo);
    let case = java["selections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == "regular-v6")
        .unwrap();
    let mut config = config();
    // Insert another assigned cache whose state reports IPv6 availability,
    // but whose config actually supplies an IPv4 address in the IPv6 slot.
    let mut wrong = config["contentServers"]["v6-inner-cache"].clone();
    wrong["ip6"] = "192.0.2.200".into();
    config["contentServers"]["wrong-family-injected"] = wrong;
    let mut health = health();
    health["caches"]["wrong-family-injected"] = health["caches"]["v6-inner-cache"].clone();
    let observed = resolver
        .resolve_http(
            &accepted(&config, &health),
            "general",
            client(&case["client"]),
            false,
        )
        .unwrap();
    assert_java_selection(case, &observed);
    assert!(observed.attempts[0].exclusions.contains(&(
        "wrong-family-injected".to_owned(),
        CacheExclusion::WrongFamily
    )));
}

#[test]
fn case_05_3_failed_and_stale_refreshes_keep_in_flight_database_views() {
    let client = "192.0.2.1".parse().unwrap();
    let old = Coordinates::new(12.0, 13.0).unwrap();
    let new = Coordinates::new(23.0, 24.0).unwrap();
    let store = GeoStore::new(1, FixtureGeo::new(client, old));
    let pinned = store.snapshot();
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let stale = scope.spawn(|| {
            store.refresh(2, || {
                barrier.wait();
                barrier.wait();
                Ok(FixtureGeo::new(client, old))
            })
        });
        barrier.wait();
        assert_eq!(
            store
                .snapshot()
                .lookup(client)
                .unwrap()
                .unwrap()
                .coordinates,
            old
        );
        assert!(
            store
                .refresh::<NoGeo>(3, || Err(GeoError("invalid candidate".into())))
                .is_err()
        );
        assert_eq!(store.snapshot().generation(), 1);
        assert!(
            store
                .refresh(4, || Ok(FixtureGeo::new(client, new)))
                .unwrap()
        );
        barrier.wait();
        assert!(!stale.join().unwrap().unwrap());
    });
    let current = store.snapshot();
    assert_eq!(current.generation(), 4);
    assert_eq!(current.lookup(client).unwrap().unwrap().coordinates, new);
    assert_eq!(pinned.generation(), 1);
    assert_eq!(pinned.lookup(client).unwrap().unwrap().coordinates, old);
}

fn reference_root() -> PathBuf {
    std::env::var_os("TR_REFERENCE_ROOT").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("reference")
        },
        PathBuf::from,
    )
}

struct TempDatabase(PathBuf);

impl Drop for TempDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn case_05_3_maxmind_uses_pinned_external_database_and_rejects_bad_file() {
    let java = oracle();
    let probe = &java["refresh"];
    assert_eq!(probe["maxmindInitialized"], true);
    assert_eq!(probe["maxmindProbeRetained"], true);
    let database =
        reference_root().join("traffic_router/core/src/test/resources/geo/GeoLite2-City.mmdb.gz");
    let scratch = TempDatabase(
        std::env::temp_dir().join(format!("traffic-router-location-{}", std::process::id())),
    );
    fs::create_dir(&scratch.0).unwrap();
    let unpacked = scratch.0.join("city.mmdb");
    let out = fs::File::create(&unpacked).unwrap();
    assert!(
        Command::new("gzip")
            .arg("-dc")
            .arg(database)
            .stdout(Stdio::from(out))
            .status()
            .unwrap()
            .success()
    );
    let client = client(&probe["maxmindProbeAddress"]);
    assert!(MaxMind::open_bounded(&unpacked, 1_024).is_err());
    let store = GeoStore::new(1, MaxMind::open(&unpacked).unwrap());
    let before = store.snapshot().lookup(client).unwrap().unwrap();
    assert_eq!(
        Some(before.coordinates),
        coordinates(&probe["maxmindProbeCoordinates"])
    );
    let invalid = scratch.0.join("invalid.mmdb");
    fs::write(&invalid, b"invalid MaxMind database").unwrap();
    assert!(store.refresh(2, || MaxMind::open(&invalid)).is_err());
    assert_eq!(store.snapshot().generation(), 1);
    assert_eq!(store.snapshot().lookup(client).unwrap(), Some(before));
}

#[test]
fn case_05_3_geographic_limits_overrides_and_named_failures() {
    struct DefaultGeo(bool);

    impl GeoProvider for DefaultGeo {
        fn lookup(&self, _: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
            if self.0 {
                return Err(GeoError("provider unavailable".into()));
            }
            let mut record = GeoRecord::at(Coordinates::new(11.0, 12.0).unwrap());
            record.country_code = Some("US".into());
            record.default_location = true;
            Ok(Some(record))
        }
    }

    let table = CoverageTable::default();
    let resolver = LocationResolver::with_providers(
        &table,
        &table,
        GeoProviders {
            ipv4: &DefaultGeo(false),
            ipv6: &NoGeo,
            named: [("local".to_owned(), &DefaultGeo(true) as &dyn GeoProvider)].into(),
        },
    );
    let mut config = config();
    config["config"]["maxmindDefaultOverride"] =
        json!([{"countryCode":"US","lat":11.0,"long":13.0}]);
    config["deliveryServices"]["general"]["geoEnabled"] = json!([{"countryCode":"us"}]);
    let health = health();
    let resolve = |config: &Value, ip: &str| {
        resolver
            .resolve_http(
                &accepted(config, &health),
                "general",
                ip.parse().unwrap(),
                false,
            )
            .unwrap()
    };
    let decision = resolve(&config, "203.0.113.1");
    assert_eq!(decision.client_coordinates, Coordinates::new(11.0, 13.0));
    assert_eq!(
        decision.coordinate_source,
        Some(CoordinateSource::DefaultOverride)
    );

    config["deliveryServices"]["general"]["missLocation"] = json!({"lat":10.0,"long":10.0});
    for ip in ["203.0.113.1", "2001:db8::1"] {
        let decision = resolve(&config, ip);
        assert_eq!(decision.client_coordinates, Coordinates::new(10.0, 10.0));
        assert_eq!(
            decision.coordinate_source,
            Some(CoordinateSource::MissLocation)
        );
    }

    config["deliveryServices"]["general"]["geoEnabled"] = json!([{"countryCode":"GB"}]);
    let blocked = resolve(&config, "203.0.113.1");
    assert_eq!(blocked.miss, Some(LocationMiss::GeographicLimit));
    assert_eq!(blocked.client_coordinates, None);

    let service = &mut config["deliveryServices"]["general"];
    service["geolocationProvider"] = "local".into();
    service["geoLimitRedirectURL"] = "https://geo.example.invalid/".into();
    let failed = resolve(&config, "203.0.113.1");
    assert_eq!(failed.miss, Some(LocationMiss::GeographicRedirect));
    assert_eq!(
        failed.provider_error,
        Some(GeoError("provider unavailable".into()))
    );
    assert_eq!(failed.client_coordinates, None);
}
