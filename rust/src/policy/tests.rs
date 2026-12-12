use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use crate::location::{Coordinates, GeoRecord};

use super::{AnonymousDecision, AnonymousKinds, AnonymousProvider, PolicyView, RegionalOutcome};

#[test]
fn anonymous_gate_whitelist_and_last_good_policy() {
    struct Provider(AtomicUsize);
    impl AnonymousProvider for Provider {
        fn lookup(&self, _: IpAddr) -> Option<AnonymousKinds> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Some(AnonymousKinds {
                anonymous_vpn: true,
                ..AnonymousKinds::default()
            })
        }
    }

    let provider = Provider(AtomicUsize::new(0));
    let blocked = "192.0.2.0".parse().unwrap();
    let mut policy = PolicyView::default();
    let config = br#"{
        "anonymousIp":{
            "blockAnonymousVPN":true,
            "blockHostingProvider":false,
            "blockPublicProxy":false,
            "blockTorExitNode":false
        },
        "ip4Whitelist":["192.0.2.3/31"],
        "ip6Whitelist":["2001:db8:1::/48"],
        "redirectUrl":"https://blocked.example.test/"
    }"#;
    policy.refresh_anonymous(1, config).unwrap();
    assert_eq!(
        policy.anonymous(true, blocked, Some(&provider)),
        AnonymousDecision::Allowed
    );
    policy.set_anonymous_enabled(true);
    assert_eq!(
        policy.anonymous(false, blocked, Some(&provider)),
        AnonymousDecision::Allowed
    );
    assert_eq!(
        policy.anonymous(true, blocked, None),
        AnonymousDecision::Allowed
    );
    for address in ["192.0.2.2", "192.0.2.3", "2001:db8:1::8"] {
        assert_eq!(
            policy.anonymous(true, address.parse().unwrap(), Some(&provider)),
            AnonymousDecision::Allowed
        );
    }
    assert_eq!(provider.0.load(Ordering::Relaxed), 0);
    for address in ["192.0.2.0", "192.0.2.4", "2001:db8:2::8"] {
        assert_eq!(
            policy.anonymous(true, address.parse().unwrap(), Some(&provider)),
            AnonymousDecision::Blocked {
                redirect: Some("https://blocked.example.test/")
            }
        );
    }

    let original = policy.clone();
    assert!(policy.refresh_anonymous(2, br#"{"anonymousIp": "#).is_err());
    assert_eq!(policy.anonymous_generation(), Some(1));
    let mut disabled: serde_json::Value = serde_json::from_slice(config).unwrap();
    disabled["anonymousIp"]["blockAnonymousVPN"] = false.into();
    policy
        .refresh_anonymous(3, &serde_json::to_vec(&disabled).unwrap())
        .unwrap();
    assert!(policy.refresh_anonymous(2, config).is_err());
    assert_eq!(
        policy.anonymous(true, blocked, Some(&provider)),
        AnonymousDecision::Allowed
    );
    assert_eq!(
        original.anonymous(true, blocked, Some(&provider)),
        AnonymousDecision::Blocked {
            redirect: Some("https://blocked.example.test/")
        }
    );
}

#[test]
fn regional_policy_preserves_rule_order_coordinates_and_routing_branch() {
    let rules = json!({"deliveryServices":[
        {
            "deliveryServiceId":"entry",
            "urlRegex":"https://media[.]example[.]test/.*",
            "redirectUrl":"denied",
            "geoLocation":{
                "includePostalCode":["V5G"],
                "coordinateRange":[{"minLat":-12,"maxLat":13,"minLon":55,"maxLon":56}]
            },
            "ipWhiteList":["198.51.100.192/26","2001:db8:4::/48"]
        },
        {
            "deliveryServiceId":"entry",
            "urlRegex":"https://media[.]example[.]test/.*",
            "redirectUrl":"https://alternate.example.test/",
            "geoLocation":{"excludePostalCode":[]}
        },
        {
            "deliveryServiceId":"external",
            "urlRegex":"https://media[.]example[.]test/video",
            "redirectUrl":"https://alternate.example.test/",
            "isSteeringDS":"true",
            "geoLocation":{"excludePostalCode":["V5G"]}
        }
    ]});
    let encoded = serde_json::to_vec(&rules).unwrap();
    let client = "192.0.2.1".parse().unwrap();
    let url = "https://MEDIA.example.test/video";
    let mut policy = PolicyView::default();
    assert_eq!(
        policy.regional("entry", url, client, None, true).track(),
        "-:0:-:0:0"
    );
    policy.refresh_regional(4, &encoded).unwrap();
    let mut location = GeoRecord::at(Coordinates::new(13.0, 55.0).unwrap());
    assert_eq!(
        policy
            .regional("entry", url, client, Some(&location), true)
            .outcome,
        RegionalOutcome::Allowed
    );
    location.postal_code = Some("V5G 3F3".into());
    let by_postal = policy.regional("entry", url, client, Some(&location), true);
    assert_eq!(by_postal.outcome, RegionalOutcome::Allowed);
    assert_eq!(by_postal.track(), "V5G:1:I:0:0");
    let external = policy.regional("external", url, client, Some(&location), false);
    assert_eq!(
        external.outcome,
        RegionalOutcome::AlternateExternal("https://alternate.example.test/")
    );
    assert_eq!(external.track(), "V5G:0:X:0:0");
    for address in ["198.51.100.255", "2001:db8:4::1"] {
        let allowed = policy.regional("entry", url, address.parse().unwrap(), None, false);
        assert_eq!(allowed.outcome, RegionalOutcome::Allowed);
        assert_eq!(allowed.track(), "-:1:I:0:1");
    }

    location.postal_code = Some("M7A".into());
    let relative = policy.regional("entry", url, client, Some(&location), true);
    assert_eq!(
        relative.outcome,
        RegionalOutcome::AlternateCache("/denied".into())
    );
    assert_eq!(relative.track(), "M7A:0:I:0:0");
    let no_cache = policy.regional("entry", url, client, Some(&location), false);
    assert_eq!(no_cache.outcome, RegionalOutcome::Denied);
    assert_eq!(no_cache.track(), "M7A:0:-:0:0");

    let original = policy.clone();
    let mut inadmissible = rules;
    inadmissible["deliveryServices"][0]["isSteeringDS"] = true.into();
    assert!(
        policy
            .refresh_regional(5, &serde_json::to_vec(&inadmissible).unwrap())
            .is_err()
    );
    assert_eq!(policy.regional_generation(), Some(4));
    assert_eq!(
        policy
            .regional("entry", url, client, Some(&location), true)
            .track(),
        "M7A:0:I:1:0"
    );
    assert_eq!(
        original
            .regional("entry", url, client, Some(&location), true)
            .track(),
        "M7A:0:I:0:0"
    );
    policy.refresh_regional(6, &encoded).unwrap();
    assert!(policy.refresh_regional(5, b"").is_err());
    assert_eq!(
        policy
            .regional("entry", url, client, Some(&location), true)
            .track(),
        "M7A:0:I:0:0"
    );
}
