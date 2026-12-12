use std::collections::hash_map::RandomState;
use std::error::Error;
use std::fs;
use std::hash::BuildHasher;
use std::io::{self, Write};
use std::net::IpAddr;
use std::process::ExitCode;

use serde_json::Value;
use traffic_router::feeds::{FeedKind, Publisher};
use traffic_router::http::{HttpRequest, decide};
use traffic_router::location::{
    Coordinates, CoverageKind, CoverageTable, GeoError, GeoProvider, GeoRecord, LocationResolver,
    NoGeo,
};

const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;

struct ReplayGeo(Coordinates);

impl GeoProvider for ReplayGeo {
    fn lookup(&self, _: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        Ok(Some(GeoRecord::at(self.0)))
    }
}

fn fixture_geo(input: &Value) -> Result<Option<ReplayGeo>, &'static str> {
    let Some(value) = input.get("geolocation").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let coordinates = value["latitude"]
        .as_f64()
        .zip(value["longitude"].as_f64())
        .and_then(|(latitude, longitude)| Coordinates::new(latitude, longitude))
        .ok_or("request.geolocation must contain valid latitude and longitude")?;
    Ok(Some(ReplayGeo(coordinates)))
}

fn replay() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [config, coverage] = args.as_slice() else {
        return Err("usage: traffic-router-offline CR_CONFIG_JSON CZF_JSON < REPLAY_JSON".into());
    };
    let input: Value = serde_json::from_reader(io::stdin().lock())?;
    let request = HttpRequest::from_json(&input["request"])?;
    let sequence = input["health_sequence"]
        .as_array()
        .filter(|events| !events.is_empty())
        .ok_or("health_sequence must be a nonempty array")?;

    let coverage = fs::read(coverage)?;
    let wire_coverage: Value = serde_json::from_slice(&coverage)?;
    let regular = CoverageTable::from_value(&wire_coverage, CoverageKind::Regular)?;
    let deep = if wire_coverage.get("deepCoverageZones").is_some() {
        CoverageTable::from_value(&wire_coverage, CoverageKind::Deep)?
    } else {
        CoverageTable::default()
    };
    let fixture_geo = fixture_geo(&input["request"])?;
    let provider = fixture_geo
        .as_ref()
        .map_or(&NoGeo as &dyn GeoProvider, |geo| geo);
    let resolver = LocationResolver::new(&regular, &deep, provider);
    let mut feeds = Publisher::new(MAX_FEED_BYTES, None);
    let config_ticket = feeds.begin(FeedKind::Config, "offline".into(), 0)?;
    let config = config_ticket.prepare_config(fs::read(config)?, MAX_FEED_BYTES)?;
    feeds.commit_config(config, 0)?;

    let mut previous = None;
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let random = RandomState::new();
    let mut sample_index = 0u64;
    for event in sequence {
        let timestamp = event["timestamp_ms"]
            .as_u64()
            .ok_or("health_sequence[].timestamp_ms must be an unsigned integer")?;
        if previous.is_some_and(|previous| timestamp < previous) {
            return Err("health_sequence timestamps must be nondecreasing".into());
        }
        previous = Some(timestamp);
        let state = event["state"]
            .as_object()
            .ok_or("health_sequence[].state must be an object")?;
        let health_ticket = feeds.begin(FeedKind::Health, "offline".into(), timestamp)?;
        feeds.commit_health(health_ticket, serde_json::to_vec(state)?, timestamp)?;
        let view = feeds
            .reader()
            .load()
            .ok_or("no accepted serving view after health publication")?;
        let decision = decide(
            &view,
            &resolver,
            &request,
            |_| false,
            |upper| {
                sample_index = sample_index.wrapping_add(1);
                (random.hash_one(sample_index) % upper as u64) as usize
            },
        )?;
        serde_json::to_writer(&mut stdout, &decision.to_json())?;
        writeln!(stdout)?;
    }
    stdout.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    if let Err(error) = replay() {
        eprintln!("{error}");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
