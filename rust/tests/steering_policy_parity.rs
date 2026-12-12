use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use traffic_router::federation::{FederationSnapshot, FederationStore};
use traffic_router::feeds::{FeedKind, Publisher, ServingView};
use traffic_router::http::{HttpRequest, SteeringContext, decide_with_steering};
use traffic_router::location::{
    Coordinates, CoverageKind, CoverageTable, GeoError, GeoProvider, GeoRecord, LocationResolver,
};
use traffic_router::policy::{AnonymousKinds, AnonymousProvider, PolicyView};
use traffic_router::steering::{SteeringSnapshot, SteeringStore};

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../oracle/cases/07")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn fixture_input(value: &Value, default: &str) -> Vec<u8> {
    match value {
        Value::String(name) => fixture(name),
        Value::Null => fixture(default),
        value => serde_json::to_vec(value).unwrap(),
    }
}

fn accepted(config: Vec<u8>, health: Vec<u8>) -> Arc<ServingView> {
    let limit = 16 * 1024 * 1024;
    let mut publisher = Publisher::new(limit, None);
    let config_ticket = publisher
        .begin(FeedKind::Config, "s7-fixture".into(), 1000)
        .unwrap();
    let candidate = config_ticket.prepare_config(config, limit).unwrap();
    publisher.commit_config(candidate, 1000).unwrap();
    let health_ticket = publisher
        .begin(FeedKind::Health, "s7-fixture".into(), 1000)
        .unwrap();
    publisher
        .commit_health(health_ticket, health, 1000)
        .unwrap();
    publisher.reader().load().unwrap()
}

fn coverage() -> (CoverageTable, CoverageTable) {
    let bytes = fixture("coverage.json");
    (
        CoverageTable::from_slice(&bytes, CoverageKind::Regular).unwrap(),
        CoverageTable::from_slice(&bytes, CoverageKind::Deep).unwrap(),
    )
}

struct FixtureGeo(Option<GeoRecord>);

impl GeoProvider for FixtureGeo {
    fn lookup(&self, _address: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        Ok(self.0.clone())
    }
}

impl FixtureGeo {
    fn from_request(request: &Value) -> Self {
        let location = &request["geolocation"];
        let coordinates = location["latitude"]
            .as_f64()
            .zip(location["longitude"].as_f64())
            .and_then(|(latitude, longitude)| Coordinates::new(latitude, longitude));
        Self(coordinates.map(|coordinates| GeoRecord {
            postal_code: location["postal_code"].as_str().map(str::to_owned),
            country_code: location["country_code"].as_str().map(str::to_owned),
            ..GeoRecord::at(coordinates)
        }))
    }
}

fn federation_answer<'a>(
    snapshot: &'a FederationSnapshot,
    service: &str,
    client: &str,
) -> Option<(&'a str, u32)> {
    snapshot
        .find(service, client.parse().unwrap())
        .map(|record| (record.cname.as_str(), record.ttl))
}

#[test]
fn case_07_3_federation_matches_java_and_keeps_last_good_generation() {
    let feed = fixture("federation.json");
    let accepted = FederationStore::default();
    assert!(accepted.refresh(1, &feed).unwrap());
    let original = accepted.snapshot();

    let evidence: Value = serde_json::from_slice(&fixture("expected.json")).unwrap();
    let rows = evidence["federation"].as_array().unwrap();
    assert!(
        rows.len() >= 5,
        "federation evidence omitted expected observations"
    );
    assert!(accepted.refresh(2, br#"{"response": ["#).is_err());
    let after_rejection = accepted.snapshot();
    assert_eq!(after_rejection.generation(), original.generation());
    for row in rows {
        let service = row["service"].as_str().unwrap();
        let client = row["client"].as_str().unwrap();
        let java = row["alias"]
            .as_str()
            .map(|alias| (alias, u32::try_from(row["ttl"].as_u64().unwrap()).unwrap()));
        assert_eq!(federation_answer(&original, service, client), java, "{row}");
        assert_eq!(
            federation_answer(&after_rejection, service, client),
            java,
            "{row}"
        );
    }

    let mut replacement: Value = serde_json::from_slice(&feed).unwrap();
    let mappings = replacement["response"][0]["mappings"]
        .as_array_mut()
        .unwrap();
    mappings.insert(
        0,
        json!({"resolve4":["12.34.10.0/24"],"ttl":"31","cname":"new.example.test."}),
    );
    assert!(
        accepted
            .refresh(3, &serde_json::to_vec(&replacement).unwrap())
            .unwrap()
    );
    assert_eq!(
        federation_answer(&accepted.snapshot(), "federation-test", "12.34.10.1"),
        Some(("new.example.test.", 31))
    );
    assert_eq!(
        federation_answer(&original, "federation-test", "12.34.10.1"),
        Some(("foo.kabletown.net.", 30))
    );
}

struct FixtureAnonymous {
    classification: Option<AnonymousKinds>,
    lookups: AtomicUsize,
}

impl AnonymousProvider for FixtureAnonymous {
    fn lookup(&self, _address: IpAddr) -> Option<AnonymousKinds> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.classification
    }
}

fn fixture_policy(row: &Value) -> (PolicyView, Option<FixtureAnonymous>) {
    let input = &row["policy"];
    let mut policy = PolicyView::default();
    policy.set_anonymous_enabled(input["anonymous_enabled"].as_bool().unwrap_or(false));
    if !input["anonymous_rules"].is_null() {
        policy
            .refresh_anonymous(
                1,
                &fixture_input(&input["anonymous_rules"], "anonymous_ip.json"),
            )
            .unwrap();
    }
    if !input["regional_rules"].is_null() {
        policy
            .refresh_regional(
                1,
                &fixture_input(&input["regional_rules"], "regional_geoblock.json"),
            )
            .unwrap();
    }
    let classification = &input["anonymous_classification"];
    let classification = classification.is_object().then(|| AnonymousKinds {
        anonymous_vpn: classification["anonymous_vpn"].as_bool().unwrap_or(false),
        hosting_provider: classification["hosting_provider"]
            .as_bool()
            .unwrap_or(false),
        public_proxy: classification["public_proxy"].as_bool().unwrap_or(false),
        tor_exit_node: classification["tor_exit_node"].as_bool().unwrap_or(false),
    });
    let anonymous = input["anonymous_provider_ready"]
        .as_bool()
        .unwrap_or(false)
        .then(|| FixtureAnonymous {
            classification,
            lookups: AtomicUsize::new(0),
        });
    (policy, anonymous)
}

fn compare_fields(expected: &Value, actual: &Value) -> Result<(), String> {
    for (field, expected) in expected.as_object().expect("oracle observation object") {
        if actual.get(field) != Some(expected) {
            return Err(format!(
                "{field}: expected {expected}, observed {}",
                actual[field]
            ));
        }
    }
    Ok(())
}

fn assert_route(row: &Value, actual: &Value) {
    let id = row["id"].as_str().unwrap();
    compare_fields(&row["expected"], actual).unwrap_or_else(|error| panic!("{id}: {error}"));
    assert_eq!(
        actual["steering_generation"], row["steering_generation"],
        "{id}"
    );
}

fn decision(
    row: &Value,
    regular: &CoverageTable,
    deep: &CoverageTable,
    steering: &SteeringSnapshot,
) -> Value {
    let request = HttpRequest::from_json(&row["request"]).unwrap();
    let view = accepted(
        fixture_input(&row["config"], "crconfig.json"),
        fixture_input(&row["health"], "health.json"),
    );
    let geo = FixtureGeo::from_request(&row["request"]);
    let resolver = LocationResolver::new(regular, deep, &geo);
    let (policy, anonymous) = fixture_policy(row);
    let context = SteeringContext {
        steering,
        policy: &policy,
        anonymous: anonymous
            .as_ref()
            .map(|provider| provider as &dyn AnonymousProvider),
    };
    let mut result = decide_with_steering(
        &view,
        &resolver,
        &request,
        &context,
        |_| false,
        |upper| upper - 1,
    )
    .unwrap()
    .to_json();
    result["anonymous_lookups"] = anonymous
        .as_ref()
        .map_or(0, |provider| provider.lookups.load(Ordering::Relaxed))
        .into();
    result
}

#[test]
fn case_07_1_and_07_2_match_pinned_steering_and_policy_routes() {
    let evidence: Value = serde_json::from_slice(&fixture("expected.json")).unwrap();
    let (regular, deep) = coverage();
    let cases = evidence["cases"].as_array().unwrap();
    let mut diverse_case = None;
    let mut matched_policy = false;
    let mut snapshots = BTreeMap::new();
    for row in cases {
        let id = row["id"].as_str().unwrap();
        let input = row["steering"].as_str().unwrap();
        let generation = row["steering_generation"].as_u64().unwrap();
        let steering = snapshots.entry((input, generation)).or_insert_with(|| {
            let store = SteeringStore::default();
            store.refresh(generation, &fixture(input)).unwrap();
            store.snapshot()
        });
        let actual = decision(row, &regular, &deep, steering);
        assert_route(row, &actual);
        if id.starts_with("07-1")
            && actual["urls"]
                .as_array()
                .is_some_and(|urls| urls.len() >= 3)
        {
            diverse_case = Some((row, actual));
        }
        matched_policy |= id.starts_with("07-2");
    }
    assert!(matched_policy, "missing 07-2 route evidence");
    let (row, actual) = diverse_case.expect("missing 07-1 diversity route evidence");
    let mut wrong = row["expected"].clone();
    wrong["urls"].as_array_mut().unwrap().swap(0, 1);
    assert!(
        compare_fields(&wrong, &actual)
            .unwrap_err()
            .starts_with("urls:")
    );
}

fn target_weights(steering: &SteeringSnapshot) -> Vec<i32> {
    steering
        .get("steering-test-1")
        .expect("pinned feed contains steering-test-1")
        .targets()
        .iter()
        .map(|target| target.weight())
        .collect()
}

fn assert_update(evidence: &Value, stage: &str, steering: &SteeringSnapshot) {
    let expected = evidence["updates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|update| update["stage"] == stage)
        .unwrap();
    let actual = json!({
        "accepted_generation": steering.generation(),
        "weights": target_weights(steering),
        "has_diversity_entry": steering.get("client-steering-diversity-test").is_some(),
    });
    for field in ["accepted_generation", "weights", "has_diversity_entry"] {
        assert_eq!(expected[field], actual[field], "{stage}: {field}");
    }
}

#[test]
fn case_07_3_failed_steering_update_keeps_actual_route_and_accepted_view() {
    let evidence: Value = serde_json::from_slice(&fixture("expected.json")).unwrap();
    let rows = evidence["cases"].as_array().unwrap();
    let find_case = |id| {
        rows.iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("missing {id} evidence"))
    };
    let before_case = find_case("07-3-steering-before");
    let interrupted_case = find_case("07-3-steering-after-interruption");
    let replacement_case = find_case("07-3-steering-after-replacement");
    let (regular, deep) = coverage();
    let store = SteeringStore::default();
    store.refresh(1, &fixture("steering.json")).unwrap();
    let first = store.snapshot();
    let before = decision(before_case, &regular, &deep, &first);
    assert_route(before_case, &before);
    assert_update(&evidence, "accepted", &first);
    let replacement = fixture("steering2.json");
    assert!(
        store
            .refresh(2, &fixture("steering-interrupted.json"))
            .is_err()
    );
    let after_rejection = store.snapshot();
    assert_eq!(first.generation(), after_rejection.generation());
    let interrupted = decision(interrupted_case, &regular, &deep, &after_rejection);
    assert_route(interrupted_case, &interrupted);
    assert_eq!(before, interrupted);
    assert_update(&evidence, "interrupted", &after_rejection);

    store.refresh(2, &replacement).unwrap();
    let current = store.snapshot();
    assert_update(&evidence, "complete", &current);
    let after = decision(replacement_case, &regular, &deep, &current);
    assert_route(replacement_case, &after);
    assert_eq!(before, decision(before_case, &regular, &deep, &first));
    assert_ne!(before["urls"], after["urls"]);
}
