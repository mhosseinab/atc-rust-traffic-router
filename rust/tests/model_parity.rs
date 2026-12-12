use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use traffic_router::compile::compile;
use traffic_router::model::{CompiledConfig, WireConfig};
use traffic_router::request_match::{MatchReason, Request};

const JAVA_CAPTURE: &str = include_str!("../../oracle/cases/02/java-model.json");

fn evidence() -> Value {
    serde_json::from_str(JAVA_CAPTURE).expect("valid Java evidence JSON")
}

fn load_model(bytes: &[u8]) -> CompiledConfig {
    compile(WireConfig::from_slice(bytes).unwrap()).unwrap()
}

fn synthetic_model(config: &Value) -> CompiledConfig {
    load_model(&serde_json::to_vec(config).unwrap())
}

fn check_inventory(model: &CompiledConfig, record: &Value, label: &str) {
    let counts = json!({
        "caches": model.caches.len(),
        "locations": model.locations.len(),
        "delivery_services": model.services.len(),
        "fqdns": model.matches.fqdn_count(),
        "matchers": model.matches.matcher_count(),
    });
    assert_eq!(counts, record["counts"], "{label} Java model counts");
    assert_eq!(
        model.matches.matcher_inventory(),
        record["matchers"],
        "{label} Java matcher order"
    );
}

fn check_decision(model: &CompiledConfig, case: &Value) {
    let request = Request::from_json(&case["request"]).unwrap();
    let result = model.matches.decide(&request);
    assert_eq!(
        json!({"service": result.service, "matcher_index": result.matcher_index, "reason": result.reason.as_str()}),
        json!({"service": case["service"], "matcher_index": case["matcher_index"], "reason": case["reason"]}),
        "Java decision for {}",
        case["request"]
    );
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

#[test]
fn all_five_pinned_fixtures_match_java() {
    let reference = reference_root();
    let evidence = evidence();
    let pin = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&reference)
        .output()
        .expect("set TR_REFERENCE_ROOT to the built pinned Java checkout");
    assert!(
        pin.status.success(),
        "not a Git reference checkout: {}",
        reference.display()
    );
    assert_eq!(
        String::from_utf8_lossy(&pin.stdout).trim(),
        evidence["java_commit"].as_str().unwrap()
    );

    let fixtures = evidence["fixtures"].as_array().unwrap();
    assert_eq!(fixtures.len(), 5);
    for fixture in fixtures {
        let name = fixture["fixture"].as_str().unwrap();
        let path = reference
            .join("traffic_router/core/src/test/resources/publish")
            .join(name);
        let fingerprint = Command::new("sha256sum").arg(&path).output().unwrap();
        assert!(
            fingerprint.status.success(),
            "missing fixture {}",
            path.display()
        );
        let hash_line = String::from_utf8_lossy(&fingerprint.stdout);
        assert_eq!(
            hash_line.split_whitespace().next(),
            fixture["sha256"].as_str(),
            "{name} provenance"
        );
        let model = load_model(&fs::read(path).unwrap());
        check_inventory(&model, fixture, name);
        for case in fixture["decisions"].as_array().unwrap() {
            check_decision(&model, case);
        }
    }
}

#[test]
fn case_02_1_exact_fqdn_precedes_matching_regex() {
    let evidence = evidence();
    let synthetic = &evidence["synthetic"];
    let model = synthetic_model(&synthetic["config"]);
    check_inventory(&model, synthetic, "synthetic");
    for case in &synthetic["decisions"].as_array().unwrap()[..2] {
        check_decision(&model, case);
    }
}

#[test]
fn case_02_2_first_match_nonempty_group_and_full_path() {
    let evidence = evidence();
    let synthetic = &evidence["synthetic"];
    let model = synthetic_model(&synthetic["config"]);
    for case in &synthetic["decisions"].as_array().unwrap()[2..] {
        check_decision(&model, case);
    }
}

#[test]
fn case_02_3_wire_presence_and_unknown_capability() {
    let evidence = evidence();
    let expected = &evidence["synthetic"]["coercion"];
    let mut config = evidence["synthetic"]["config"].clone();
    let initial = synthetic_model(&config);
    let id = "required";
    let cache_id = "cache";
    assert_eq!(
        initial.services[id].accept_http,
        expected["missing_opt_boolean"].as_bool().unwrap()
    );
    assert_eq!(
        initial.services[id].supports(&initial.caches[cache_id]),
        expected["unknown_capability_matches"].as_bool().unwrap()
    );
    assert_eq!(
        initial.caches[cache_id]
            .capabilities
            .iter()
            .collect::<Vec<_>>(),
        vec!["unknown-feature"]
    );
    let expected_wire = initial.wire.get("contentServers").unwrap();
    assert!(expected_wire[cache_id].get("hashCount").is_none());

    config["contentServers"][cache_id]["hashCount"] = Value::Null;
    config["deliveryServices"][id]["protocol"] = json!({"acceptHttp": null});
    let null = synthetic_model(&config);
    assert_eq!(
        null.services[id].accept_http,
        expected["null_opt_boolean"].as_bool().unwrap()
    );
    assert_eq!(
        null.wire.get("contentServers").unwrap()[cache_id].get("hashCount"),
        Some(&Value::Null)
    );

    config["deliveryServices"][id]["protocol"] = json!({"acceptHttp": 0});
    config["contentServers"][cache_id]["hashCount"] = json!(0);
    config["contentServers"][cache_id]["capabilities"] = json!([]);
    let zero = synthetic_model(&config);
    assert_eq!(
        zero.caches[cache_id].hash_count,
        expected["zero_opt_int"].as_i64().unwrap() as i32
    );
    assert_eq!(
        zero.wire.get("contentServers").unwrap()[cache_id]["hashCount"],
        0
    );
    assert_eq!(
        zero.services[id].accept_http,
        expected["zero_opt_boolean"].as_bool().unwrap()
    );
    assert_eq!(
        zero.services[id].supports(&zero.caches[cache_id]),
        expected["missing_capability_matches"].as_bool().unwrap()
    );
}

#[test]
fn unsupported_java_regex_reports_the_field_and_generation() {
    let evidence = evidence();
    let mut config = evidence["synthetic"]["config"].clone();
    let value = &mut config["deliveryServices"]["broad"]["matchsets"][0]["matchlist"][0]["regex"];
    *value = json!(r"(?=video)video");
    let issue = compile(WireConfig::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap())
        .unwrap_err();
    assert_eq!(issue.generation, Some(1));
    assert_eq!(
        issue.path,
        "/deliveryServices/broad/matchsets/0/matchlist/0/regex"
    );
    assert!(issue.message.contains("lookaround"), "{issue}");
}

#[test]
fn unknown_location_reports_the_reference() {
    let evidence = evidence();
    let mut config = evidence["synthetic"]["config"].clone();
    config["contentServers"]["cache"]["locationId"] = json!("absent");
    let issue = compile(WireConfig::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap())
        .unwrap_err();
    assert_eq!(issue.path, "/contentServers/cache/locationId");
    assert!(issue.message.contains("absent"), "{issue}");
}

#[test]
fn topology_assignment_matches_java_and_filters_missing_capability() {
    let source = evidence();
    let synthetic = &source["synthetic"];
    let topology = &synthetic["topology_assignment"];
    let mut config = synthetic["config"].clone();
    let model = synthetic_model(&config);
    let cache_id = topology["cache"].as_str().unwrap();
    let service_id = topology["service"].as_str().unwrap();
    let topology_id = topology["topology"].as_str().unwrap();
    assert_eq!(model.topologies[topology_id].locations, vec!["edge"]);
    assert_eq!(
        model.caches[cache_id]
            .delivery_services
            .contains_key(service_id),
        topology["assigned"].as_bool().unwrap(),
    );
    config["contentServers"][cache_id]["capabilities"] = json!([]);
    let no_capability = synthetic_model(&config);
    assert!(
        !no_capability.caches[cache_id]
            .delivery_services
            .contains_key(service_id)
    );
}

#[test]
fn java_pattern_probes_are_matched_or_diagnosed() {
    let source = evidence();
    let synthetic = &source["synthetic"]["config"];
    for sample in source["pattern_probes"].as_array().unwrap() {
        let mut config = synthetic.clone();
        let expression = sample["expression"].as_str().unwrap();
        config["deliveryServices"]["header-and-path"]["matchsets"][0]["matchlist"][1]["regex"] =
            json!(expression);
        let wire = WireConfig::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
        let model = compile(wire);
        if matches!(expression, r"movie(?=x)x" | r"(ab)\1") {
            assert_eq!(sample["accepted"], true);
            let error = model.unwrap_err();
            assert!(
                error.message.contains("unsupported") && error.path.ends_with("/matchlist/1/regex")
            );
        } else if sample["accepted"] == false {
            assert!(
                model
                    .unwrap_err()
                    .message
                    .contains("no Java match priority segment")
            );
        } else {
            let request = Request::from_json(&json!({
                "host": "header.invalid", "http": {"path": "/movie", "headers": {"x-test": sample["input"]}}
            })).unwrap();
            assert_eq!(
                model.unwrap().matches.decide(&request).reason == MatchReason::Matcher,
                sample["matches"].as_bool().unwrap(),
                "pattern probe {sample}"
            );
        }
    }
}

#[test]
fn cache_assignment_uses_only_the_primary_alias() {
    let source = evidence();
    let mut config = source["synthetic"]["config"].clone();
    let aliases = json!(["primary.video.invalid", "alternate.video.invalid"]);
    config["contentServers"]["cache"]["deliveryServices"] = json!({
        "exact": aliases,
        "broad": [],
    });
    let model = synthetic_model(&config);
    let cache = &model.caches["cache"];
    assert_eq!(cache.delivery_services["exact"], "primary.video.invalid");
    assert!(!cache.delivery_services.contains_key("broad"));
    assert_eq!(
        model.wire.get("contentServers").unwrap()["cache"]["deliveryServices"]["exact"],
        aliases
    );

    config["contentServers"]["cache"]["deliveryServices"]["exact"][0] = json!("invalid");
    let issue = compile(WireConfig::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap())
        .unwrap_err();
    assert_eq!(issue.generation, Some(1));
    assert_eq!(issue.path, "/contentServers/cache/deliveryServices/exact/0");
    assert!(issue.message.contains("invalid cache FQDN"), "{issue}");
}

#[test]
fn java_end_of_line_anchor_is_diagnosed_and_escaped_dollar_matches() {
    let source = evidence();
    let mut config = source["synthetic"]["config"].clone();
    let regex = "/deliveryServices/header-and-path/matchsets/0/matchlist/1/regex";
    *config.pointer_mut(regex).unwrap() = json!(r"a$\n");
    let issue = compile(WireConfig::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap())
        .unwrap_err();
    assert_eq!(issue.path, regex);
    assert!(issue.message.contains("end-of-line anchor"), "{issue}");

    *config.pointer_mut(regex).unwrap() = json!(r"a\$");
    let model = synthetic_model(&config);
    let request = Request::from_json(&json!({
        "host": "header.invalid", "http": {"path": "/movie", "headers": {"x-test": "a$"}}
    }))
    .unwrap();
    assert_eq!(model.matches.decide(&request).reason, MatchReason::Matcher);
}

#[test]
fn unknown_optional_backup_is_skipped_without_losing_wire_order() {
    let source = evidence();
    let mut config = source["synthetic"]["config"].clone();
    config["edgeLocations"]["second"] = json!({"latitude": 1, "longitude": 2});
    config["edgeLocations"]["edge"]["backupLocations"] = json!({
        "list": ["missing", "second"],
        "fallbackToClosest": false,
    });
    let model = synthetic_model(&config);
    assert_eq!(model.locations["edge"].backups, vec!["second"]);
    assert!(!model.locations["edge"].fallback_to_closest);
    assert_eq!(
        model.wire.get("edgeLocations").unwrap()["edge"]["backupLocations"]["list"],
        json!(["missing", "second"])
    );
}
