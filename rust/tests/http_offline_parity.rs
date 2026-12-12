use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

fn cases() -> Value {
    serde_json::from_str(include_str!("../../oracle/cases/06/expected.json")).unwrap()
}

fn replay(config: &str, request: &Value, health_sequence: &Value) -> Output {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../oracle/cases/06");
    let mut child = Command::new(env!("CARGO_BIN_EXE_traffic-router-offline"))
        .arg(fixtures.join(config))
        .arg(fixtures.join("czf.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the actual offline router binary");
    let mut stdin = child.stdin.take().unwrap();
    write!(
        stdin,
        "{}",
        json!({"request": request, "health_sequence": health_sequence})
    )
    .unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn observations(output: Output) -> Vec<Value> {
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("CLI emitted a JSON observation"))
        .collect()
}

fn compare(expected: &Value, health_generation: u64, actual: &Value) -> Result<(), String> {
    let mut expected = expected.clone();
    expected["health_generation"] = json!(health_generation);
    if let Some((field, value)) = expected
        .as_object()
        .unwrap()
        .iter()
        .find(|(field, value)| actual.get(field.as_str()) != Some(*value))
    {
        return Err(format!(
            "{field}: expected {value}, observed {}",
            actual[field]
        ));
    }
    if actual.as_object().map(|value| value.len()) != expected.as_object().map(|value| value.len())
    {
        return Err("observation has unexpected fields".into());
    }
    Ok(())
}

#[test]
fn actual_cli_matches_pinned_java_route_trace_and_response() {
    let corpus = cases();
    let fixture_cases = corpus["cases"].as_array().unwrap();
    let normal = fixture_cases
        .iter()
        .find(|case| case["id"] == "06-1-normal")
        .unwrap();
    let mut saw_reselection = false;
    for case in fixture_cases {
        let id = case["id"].as_str().unwrap();
        let fresh = json!([{"timestamp_ms": 1000, "state": case["state"]}]);
        let sequence = case.get("health_sequence").unwrap_or(&fresh);
        let actual = observations(replay(
            case["config"].as_str().unwrap(),
            &case["request"],
            sequence,
        ));
        if id == "06-1-cache-down" {
            assert_eq!(
                actual.len(),
                2,
                "one CLI process must route before and after the cache-down event"
            );
            compare(&normal["expected"], 1, &actual[0])
                .expect("healthy observation in cache-down replay");
            compare(&case["expected"], 2, &actual[1])
                .expect("degraded observation in cache-down replay");
            assert_ne!(actual[0]["winner"], actual[1]["winner"]);
            assert_ne!(actual[0]["location"], actual[1]["location"]);
            assert_eq!(
                actual[0]["config_generation"],
                actual[1]["config_generation"]
            );
            saw_reselection = true;
        } else {
            assert_eq!(actual.len(), 1, "{id}");
            compare(&case["expected"], 1, &actual[0])
                .unwrap_or_else(|error| panic!("{id}: {error}"));
        }
    }
    assert!(saw_reselection, "cache-down case missing from the corpus");
}

#[test]
fn location_mutation_fails_the_same_cli_comparison() {
    let corpus = cases();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "06-1-normal")
        .unwrap();
    let actual = observations(replay(
        case["config"].as_str().unwrap(),
        &case["request"],
        &json!([
            {"timestamp_ms": 1000, "state": case["state"]}
        ]),
    ));
    let mut mutated = case["expected"].clone();
    mutated["location"] = json!("http://mutated.example.test/rejected");
    assert!(
        compare(&mutated, 1, &actual[0])
            .unwrap_err()
            .starts_with("location:")
    );
}

#[test]
fn cli_uses_explicit_client_address_and_rejects_raw_target_controls() {
    let corpus = cases();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "06-3-strip-special")
        .unwrap();
    let config = case["config"].as_str().unwrap();
    let sequence = json!([{ "timestamp_ms": 1000, "state": case["state"] }]);
    let mut request = case["request"].clone();
    request["client_ip"] = json!("192.0.2.9");
    request["headers"] = json!({"X-MM-Client-IP": "12.34.56.78"});
    let actual = observations(replay(config, &request, &sequence));
    assert_eq!(actual[0]["effective_client_ip"], "192.0.2.9");
    assert_eq!(actual[0]["status"], 503);

    request["raw_uri"] = json!("/bad\r\nX-Unsafe: injected");
    let rejected = replay(config, &request, &sequence);
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("request.raw_uri"));
}
