use super::*;

const BASELINE: &[u8] = br#"{
    "response": [{
        "deliveryService": "federation-test",
        "mappings": [
            {
                "cname": "foo.kabletown.net.", "ttl": "30",
                "resolve4": ["12.34.10.1/32"],
                "resolve6": ["2001:dead:beef:164::2/128"]
            },
            {"cname": "example.com.", "ttl": "30"}
        ]
    }]
}"#;

#[test]
fn paired_family_hits_match_the_pinned_java_records() {
    let store = FederationStore::default();
    assert!(store.refresh(1, BASELINE).unwrap());
    let snapshot = store.snapshot();
    let record = FederationRecord {
        cname: "foo.kabletown.net.".into(),
        ttl: 30,
    };
    for address in ["12.34.10.1", "2001:dead:beef:164::2"] {
        let address = address.parse().unwrap();
        assert_eq!(snapshot.find("federation-test", address), Some(&record));
        assert!(snapshot.find("other-ds", address).is_none());
    }
    for address in ["12.34.10.2", "2001:dead:beef:164::3"] {
        assert!(
            snapshot
                .find("federation-test", address.parse().unwrap())
                .is_none()
        );
    }
}

#[test]
fn matching_preserves_feed_order_and_skips_overlapping_later_ranges() {
    let feed = br#"{
        "response": [
            {
                "deliveryService": "federation-test",
                "mappings": [
                    {
                        "cname": "first.example.", "ttl": 10,
                        "resolve4": ["192.0.2.1/32", "192.0.2.0/24", "192.0.2.3/33"],
                        "resolve6": ["::/0"]
                    },
                    {
                        "cname": "second.example.", "ttl": 20,
                        "resolve4": ["192.0.2.0/24"],
                        "resolve6": ["2001:db8::1/128"]
                    }
                ]
            },
            {
                "deliveryService": "federation-test",
                "mappings": [{"cname": "later-service.example.", "ttl": 40, "resolve4": ["0.0.0.0/0"]}]
            }
        ]
    }"#;
    let store = FederationStore::default();
    assert!(store.refresh(1, feed).unwrap());
    let snapshot = store.snapshot();
    let find = |ip: &str| snapshot.find("federation-test", ip.parse().unwrap());
    assert_eq!(find("192.0.2.1").unwrap().cname, "first.example.");
    assert_eq!(find("192.0.2.2").unwrap().cname, "second.example.");
    assert_eq!(find("2001:db8::1").unwrap().cname, "first.example.");
    assert_eq!(
        find("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap().ttl,
        10
    );
    assert!(find("192.0.3.1").is_none());
}

#[test]
fn interrupted_and_stale_updates_keep_last_good_then_allow_recovery() {
    let store = FederationStore::default();
    let address = "12.34.10.1".parse().unwrap();
    assert!(store.refresh(1, BASELINE).unwrap());
    let before = store.snapshot();
    let rejected = store.refresh(2, br#"{"response": ["#).unwrap_err();
    assert!(rejected.to_string().contains("invalid federation JSON"));
    let after_rejection = store.snapshot();
    assert_eq!(after_rejection.generation(), before.generation());
    assert_eq!(
        after_rejection.find("federation-test", address),
        before.find("federation-test", address)
    );

    let malformed = br#"{"response":[{"deliveryService":"federation-test","mappings":[{"cname":"missing-ttl.example."}]}]}"#;
    let rejected = store.refresh(3, malformed).unwrap_err();
    assert!(rejected.to_string().contains("/response/0/mappings/0/ttl"));
    assert_eq!(store.snapshot().generation(), 1);

    let updated = br#"{"response":[]}"#;
    assert!(store.refresh(4, updated).unwrap());
    assert!(!store.refresh(3, BASELINE).unwrap());
    assert_eq!(store.snapshot().generation(), 4);
    assert!(store.snapshot().find("federation-test", address).is_none());
    assert!(before.find("federation-test", address).is_some());
}
