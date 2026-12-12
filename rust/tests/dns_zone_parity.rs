use std::sync::Arc;

use serde_json::Value;
use traffic_router::dns::wire::{Name, Query, Question, RData, Record, Resolver, Transport};
use traffic_router::dns::{DnsRoute, StaticAuthority, TrafficAuthority};
use traffic_router::federation::FederationStore;
use traffic_router::feeds::{FeedKind, Publisher};
use traffic_router::location::{CoverageTable, NoGeo};

fn name(value: &str) -> Name {
    value.parse().unwrap()
}

fn query(owner: &str, qtype: u16) -> Query {
    let client = "192.0.2.10".parse().unwrap();
    Query {
        question: Question {
            name: name(owner),
            qtype,
            qclass: 1,
        },
        client,
        peer: client,
        transport: Transport::Udp,
        do_bit: false,
    }
}

fn record(owner: &str, data: RData) -> Record {
    Record {
        owner: name(owner),
        ttl: 300,
        data,
    }
}

#[test]
fn static_authority_distinguishes_wildcard_alias_nodata_and_nxdomain() {
    let origin = "fixture.example.";
    let address = RData::A("192.0.2.20".parse().unwrap());
    let authority = StaticAuthority::new(
        name(origin),
        vec![
            record(
                origin,
                RData::Soa {
                    mname: name("ns.fixture.example."),
                    rname: name("admin.fixture.example."),
                    serial: 1,
                    refresh: 2,
                    retry: 3,
                    expire: 4,
                    minimum: 30,
                },
            ),
            record(origin, RData::Ns(name("ns.fixture.example."))),
            record("*.fixture.example.", address.clone()),
            record("edge.fixture.example.", address.clone()),
            record(
                "alias.fixture.example.",
                RData::Cname(name("edge.fixture.example.")),
            ),
            record(
                "leaf.branch.fixture.example.",
                RData::Txt(vec![b"leaf".to_vec()]),
            ),
        ],
    )
    .unwrap();

    let wildcard = authority.resolve(&query("example.fixture.example.", 1));
    assert!(wildcard.aa);
    assert_eq!(
        wildcard.answers,
        [record("example.fixture.example.", address.clone())]
    );
    assert_eq!(wildcard.authority[0].owner, name(origin));

    let alias = authority.resolve(&query("alias.fixture.example.", 1));
    assert_eq!(
        alias.answers,
        [
            record(
                "alias.fixture.example.",
                RData::Cname(name("edge.fixture.example."))
            ),
            record("edge.fixture.example.", address)
        ]
    );

    let nodata = authority.resolve(&query("branch.fixture.example.", 1));
    let missing = authority.resolve(&query("missing.branch.fixture.example.", 1));
    assert_eq!(nodata.rcode, 0);
    assert_eq!(missing.rcode, 3);
    for reply in [nodata, missing] {
        assert!(reply.aa);
        assert!(reply.answers.is_empty());
        assert_eq!(reply.authority[0].ttl, 30);
    }
    let refused = authority.resolve(&query("elsewhere.example.", 1));
    assert_eq!(refused.rcode, 5);
    assert!(!refused.aa);
    assert!(refused.authority.is_empty());
}

fn publish_config(publisher: &mut Publisher, config: &Value, timestamp: u64) {
    let ticket = publisher
        .begin(FeedKind::Config, "s9-lab".into(), timestamp)
        .unwrap();
    let prepared = ticket
        .prepare_config(
            serde_json::to_vec(config).unwrap(),
            publisher.max_feed_bytes(),
        )
        .unwrap();
    publisher.commit_config(prepared, timestamp).unwrap();
}

#[test]
fn signed_required_update_fails_closed_and_does_not_change_pinned_request() {
    let mut config: Value =
        serde_json::from_str(include_str!("../../oracle/cases/06/crconfig.json")).unwrap();
    config["config"]["domain_name"] = "fixture.example".into();
    config["config"]["dnssec.enabled"] = false.into();
    config["config"]["ecsEnable"] = false.into();
    config["stats"]["date"] = 1u64.into();
    let mut publisher = Publisher::new(1_048_576, None);
    publish_config(&mut publisher, &config, 1);
    let health = publisher
        .begin(FeedKind::Health, "s9-lab".into(), 2)
        .unwrap();
    publisher
        .commit_health(
            health,
            include_bytes!("../../oracle/cases/06/crstates.json").to_vec(),
            2,
        )
        .unwrap();
    let authority = TrafficAuthority::new(
        publisher.reader(),
        Arc::new(CoverageTable::default()),
        Arc::new(NoGeo),
        Arc::new(FederationStore::default()),
        "testing-tr-01".into(),
    );
    let query = query("fixture.example.", 6);
    let pinned = authority.pin().unwrap();
    assert_eq!(pinned.resolve(&query).rcode, 0);
    assert!(!pinned.ecs_enabled(&query.question));

    config["config"]["dnssec.enabled"] = true.into();
    config["config"]["ecsEnable"] = true.into();
    config["stats"]["date"] = 2u64.into();
    publish_config(&mut publisher, &config, 3);
    let result = authority.resolve_query(&query);
    assert_eq!(result.route, DnsRoute::Unavailable);
    assert_eq!(result.config_generation, Some(2));
    assert_eq!(result.reply.rcode, 2);
    assert!(!result.reply.aa);
    assert!(result.reply.answers.is_empty());
    assert!(result.reply.authority.is_empty());
    assert!(authority.ecs_enabled(&query.question));
    assert!(!pinned.ecs_enabled(&query.question));
    assert_eq!(pinned.resolve(&query).rcode, 0);
}
