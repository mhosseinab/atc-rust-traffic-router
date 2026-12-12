use serde_json::{Value, json};
use traffic_router::hash::{
    self, AffinityKey, Candidate, Dispersion, KeyError, ShuffleError, closest_point, digest,
    placement_hash, rank, select,
};

const JAVA: &str = include_str!("../../oracle/cases/04/java-affinity.json");
const PIN: &str = "8fcb7f61523653d7c7c58b39b158bbd7e631ebe4";

fn evidence() -> Value {
    let source: Value = serde_json::from_str(JAVA).expect("pinned Java evidence JSON");
    assert_eq!(source["java_commit"], PIN);
    assert_eq!(source["charset"], "UTF-8");
    source
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn bits(value: f64) -> String {
    format!("{:016x}", value.to_bits())
}

fn expected_bits(value: &Value) -> f64 {
    f64::from_bits(u64::from_str_radix(value.as_str().unwrap(), 16).unwrap())
}

fn candidate(row: &Value) -> Candidate {
    let id = row["id"].as_str().unwrap();
    let order = row["order"].as_i64().unwrap() as i32;
    let points: Vec<_> = row["point_bits"]
        .as_array()
        .unwrap()
        .iter()
        .map(expected_bits)
        .collect();
    let candidate = if row["generated"] == true {
        let hash_id = row["hash_id"].as_str().unwrap_or("null");
        Candidate::from_hash_id(id, hash_id, row["count"].as_i64().unwrap() as i32, order)
    } else {
        Candidate::from_points(id, order, points.clone())
    };
    assert_eq!(
        candidate
            .points()
            .iter()
            .map(|value| bits(*value))
            .collect::<Vec<_>>(),
        points.iter().map(|value| bits(*value)).collect::<Vec<_>>(),
        "{id} Java sorted hash points"
    );
    candidate
}

fn significant() -> Vec<String> {
    ["a", "b", "𐀀", "\u{E000}"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn case_04_1_utf8_digest_and_binary64_match_pinned_java() {
    for case in evidence()["hashes"].as_array().unwrap() {
        let input = case["input"].as_str();
        let label = &case["label"];
        assert_eq!(
            hex(input.unwrap_or_default().as_bytes()),
            case["utf8_hex"],
            "{label}"
        );
        assert_eq!(hex(&digest(input)), case["md5_hex"], "{label}");
        assert_eq!(bits(placement_hash(input)), case["hash_bits"], "{label}");
    }
}

#[test]
fn case_04_2_full_rank_and_nearest_points_match_pinned_java() {
    let source = evidence();
    for case in source["ranks"].as_array().unwrap() {
        let key = case["key"].as_str();
        let label = &case["label"];
        let candidates: Vec<_> = case["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(candidate)
            .collect();
        let ranked: Vec<hash::Ranked<'_>> = rank(&candidates, key).unwrap();
        let trace: Vec<_> = ranked
            .iter()
            .map(|item| {
                json!({
                    "id": item.candidate.id,
                    "distance_key_bits": bits(item.distance_key),
                    "nearest_bits": item.nearest.map(bits),
                })
            })
            .collect();
        let expected: Vec<_> = case["rank"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                json!({
                    "id": row["id"],
                    "distance_key_bits": row["delta_bits"],
                    "nearest_bits": row["nearest_bits"],
                })
            })
            .collect();
        assert_eq!(trace, expected, "{label} ordered Java placement trace");

        let full = select(&ranked, None, |_| panic!("unlimited never shuffles")).unwrap();
        let full: Vec<_> = full.iter().map(|item| &item.candidate.id).collect();
        assert_eq!(json!(full), case["unlimited"], "{label}");
        let limit = case["limit"].as_i64().unwrap() as i32;
        let limited = select(
            &ranked,
            Some(Dispersion {
                limit,
                shuffled: false,
            }),
            |_| panic!("disabled shuffle never samples"),
        )
        .unwrap();
        let limited: Vec<_> = limited.iter().map(|item| &item.candidate.id).collect();
        assert_eq!(json!(limited), case["limited"], "{label}");
    }
    assert_eq!(closest_point(&[10.0, 20.0], 15.0), Some(10.0));
    assert_eq!(closest_point(&[], 15.0), None);
}

#[test]
fn case_04_3_key_fragments_and_malformed_queries_match_pinned_java() {
    for case in evidence()["keys"].as_array().unwrap() {
        let label = &case["label"];
        let effective = case["regex"].as_str();
        let path = case["path"].as_str().unwrap();
        let query = case["query"].as_str();
        let key = if case["explicit_null_regex"] == true {
            AffinityKey::new(effective, significant()).unwrap()
        } else {
            let mut config = json!({"consistentHashQueryParams": significant()});
            if !case["configured_regex"].is_null() {
                config["consistentHashRegex"] = case["configured_regex"].clone();
            }
            AffinityKey::from_service(&config).unwrap()
        };
        let actual = key.extract(path, query);
        match case["error"].as_str() {
            Some("IllegalArgumentException") => {
                assert_eq!(actual, Err(KeyError::InvalidEscape), "{label}")
            }
            Some("ArrayIndexOutOfBoundsException") => {
                assert_eq!(actual, Err(KeyError::MissingQueryName), "{label}")
            }
            Some(other) => panic!("unexpected Java error {other} in {label}"),
            None => {
                let key = actual.unwrap_or_else(|error| panic!("{label}: {error}"));
                assert_eq!(key, case["key"], "{label} key");
                assert_eq!(hex(key.as_bytes()), case["key_hex"], "{label} key bytes");
                assert_eq!(
                    bits(placement_hash(Some(&key))),
                    case["hash_bits"],
                    "{label} hash"
                );
            }
        }
    }
}

#[test]
fn case_04_3_independent_shuffle_uses_the_java_limited_support() {
    for case in evidence()["ranks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["shuffle"] == true)
    {
        let key = case["key"].as_str();
        let candidates: Vec<_> = case["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(candidate)
            .collect();
        let ranked: Vec<hash::Ranked<'_>> = rank(&candidates, key).unwrap();
        let limit = case["limit"].as_i64().unwrap() as i32;
        let mut observed = std::collections::BTreeSet::new();
        for seed in 1..=case["sample_count"].as_u64().unwrap() {
            let mut state = seed;
            let picked = select(
                &ranked,
                Some(Dispersion {
                    limit,
                    shuffled: true,
                }),
                |end| {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    ((state >> 32) % end as u64) as usize
                },
            )
            .unwrap();
            let ordered: Vec<_> = picked.iter().map(|row| row.candidate.id.clone()).collect();
            let mut support = ordered.clone();
            support.sort();
            assert_eq!(json!(support), case["shuffle_support"]);
            observed.insert(ordered);
        }
        assert!(observed.len() > 1, "limited support never shuffled");
        assert_eq!(
            select(
                &ranked,
                Some(Dispersion {
                    limit,
                    shuffled: true
                }),
                |end| end
            )
            .unwrap_err(),
            ShuffleError {
                index: limit as usize,
                upper_exclusive: limit as usize
            }
        );
    }
}

#[test]
fn unsupported_capture_extensions_have_an_explicit_diagnostic() {
    for expression in [
        r"(a)\1",
        "(?=video)(video)",
        "(a(b)?)+",
        "a[ab&&cd]",
        "(a)$",
    ] {
        let error: hash::PatternError =
            AffinityKey::new(Some(expression), significant()).unwrap_err();
        assert_eq!(error.expression, expression);
        assert!(error.to_string().contains("consistentHashRegex"));
    }
}

#[test]
fn dispersion_uses_the_java_zero_limit_default_and_dns_fallback() {
    assert_eq!(
        Dispersion::from_service(&json!({"dispersion":{"limit":0,"shuffled":false}})),
        Dispersion {
            limit: 1,
            shuffled: false
        }
    );
    assert_eq!(
        Dispersion::from_service(&json!({"maxDnsIpsForLocation":0})),
        Dispersion {
            limit: 0,
            shuffled: true
        }
    );
    assert_eq!(
        Dispersion::from_service(&json!({"dispersion":null,"maxDnsIpsForLocation":4})),
        Dispersion {
            limit: 1,
            shuffled: true
        }
    );
}

#[test]
fn java_nan_collision_timeout_is_reported_without_searching_payloads() {
    let candidates: Vec<_> = [-1, -2, -3]
        .into_iter()
        .map(|order| Candidate::from_hash_id(order.to_string(), "unused", 0, order))
        .collect();
    assert_eq!(
        rank(&candidates, Some("/stuff")).unwrap_err(),
        hash::RankError
    );
}

#[test]
fn java_percent_escapes_use_bmp_digits_and_two_utf16_units() {
    let source = evidence();
    let mut java_digits = std::collections::BTreeMap::new();
    for start in source["decimal_digit_starts"].as_array().unwrap() {
        let start = start.as_u64().unwrap() as u32;
        for offset in 0..10 {
            java_digits.insert(char::from_u32(start + offset).unwrap(), offset as u8);
        }
    }
    for (offset, value) in ('a'..='f').zip(10..16) {
        java_digits.insert(offset, value);
        java_digits.insert(offset.to_ascii_uppercase(), value);
    }
    for (offset, value) in ('ａ'..='ｆ').zip(10..16) {
        let uppercase = char::from_u32(u32::from('Ａ') + u32::from(value - 10)).unwrap();
        java_digits.insert(offset, value);
        java_digits.insert(uppercase, value);
    }
    let builder = AffinityKey::new(None, ["a".to_owned()]).unwrap();
    for unit in 0..=u32::from(u16::MAX) {
        let Some(ch) = char::from_u32(unit) else {
            continue;
        };
        let observed = builder.extract("", Some(&format!("a=%0{ch}")));
        let expected = java_digits
            .get(&ch)
            .map(|value| format!("a={}", char::from(*value)))
            .ok_or(KeyError::InvalidEscape);
        assert_eq!(observed, expected, "Java Character.digit at U+{unit:04X}");
    }
}
