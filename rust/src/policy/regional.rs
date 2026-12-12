use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use regex::bytes::Regex;
use serde_json::Value;

use crate::location::GeoRecord;
use crate::request_match::compile_pattern;

use super::{Network, PolicyError, absolute_http, parse_networks, read_json};

#[derive(Debug, PartialEq, Eq)]
pub enum RegionalOutcome<'a> {
    Allowed,
    Denied,
    AlternateExternal(&'a str),
    AlternateCache(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct RegionalDecision<'a> {
    pub outcome: RegionalOutcome<'a>,
    postal: Option<String>,
    mode: Option<PostalMode>,
    fallback: bool,
    whitelisted: bool,
}

impl RegionalDecision<'_> {
    pub fn track(&self) -> String {
        let allowed = u8::from(self.outcome == RegionalOutcome::Allowed);
        let mode = match (self.mode, &self.outcome) {
            (_, RegionalOutcome::Denied) | (None, _) => "-",
            (Some(PostalMode::Include), _) => "I",
            (Some(PostalMode::Exclude), _) => "X",
        };
        format!(
            "{}:{allowed}:{mode}:{}:{}",
            self.postal.as_deref().unwrap_or("-"),
            u8::from(self.fallback),
            u8::from(self.whitelisted),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PostalMode {
    Include,
    Exclude,
}

#[derive(Debug)]
struct CoordinateRange {
    south: f64,
    north: f64,
    west: f64,
    east: f64,
}

impl CoordinateRange {
    fn parse(input: &Value) -> Result<Option<Self>, PolicyError> {
        let coordinates = input
            .as_object()
            .ok_or_else(|| PolicyError("coordinateRange entry must be an object".into()))?;
        let number = |name| match coordinates.get(name) {
            None | Some(Value::Null) => Ok(0.0),
            Some(value) => value
                .as_f64()
                .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
                .ok_or_else(|| PolicyError(format!("coordinateRange.{name} must be numeric"))),
        };
        let south = number("minLat")?;
        let north = number("maxLat")?;
        let west = number("minLon")?;
        let east = number("maxLon")?;
        let range = Self {
            south,
            north,
            west,
            east,
        };
        // Java logs out-of-range coordinates and excludes that rectangle.
        let valid = [south, north]
            .into_iter()
            .all(|lat| (-90.0..=90.0).contains(&lat))
            && [west, east]
                .into_iter()
                .all(|lon| (-180.0..=180.0).contains(&lon));
        Ok(valid.then_some(range))
    }

    fn contains(&self, latitude: f64, longitude: f64) -> bool {
        (self.south..=self.north).contains(&latitude)
            && (self.west..=self.east).contains(&longitude)
    }
}

#[derive(Debug)]
struct RegionalRule {
    pattern: Regex,
    redirect: String,
    mode: PostalMode,
    postals: BTreeSet<String>,
    whitelist: Vec<Network>,
    ranges: Vec<CoordinateRange>,
}

impl RegionalRule {
    fn parse(input: &Value) -> Result<(&str, Self), PolicyError> {
        let text = |name| {
            input[name]
                .as_str()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| PolicyError(format!("regional {name} must be a nonempty string")))
        };
        let service = text("deliveryServiceId")?;
        let expression = text("urlRegex")?;
        let redirect = text("redirectUrl")?;
        if redirect.chars().any(char::is_control) {
            return Err(PolicyError(format!(
                "regional redirectUrl for {service} contains a control character"
            )));
        }
        let pattern = compile_pattern(expression)
            .map_err(|cause| PolicyError(format!("regional urlRegex for {service}: {cause}")))?;
        let absolute = absolute_http(redirect);
        if absolute && pattern.is_match(redirect.as_bytes()) {
            return Err(PolicyError(format!(
                "regional redirectUrl for {service} matches its own rule"
            )));
        }
        let steering = &input["isSteeringDS"];
        if !absolute
            && (steering.as_bool() == Some(true)
                || steering
                    .as_str()
                    .is_some_and(|value| value.trim() == "true")
                || steering.as_i64().is_some_and(|value| value != 0))
        {
            return Err(PolicyError(format!(
                "regional redirectUrl for steering service {service} must be absolute HTTP(S)"
            )));
        }

        let geography = &input["geoLocation"];
        let (mode, postals) = if let Some(postals) = geography.get("includePostalCode") {
            (PostalMode::Include, postals)
        } else {
            (PostalMode::Exclude, &geography["excludePostalCode"])
        };
        let postals = postals
            .as_array()
            .ok_or_else(|| {
                PolicyError(format!(
                    "regional geoLocation for {service} must contain a postal array"
                ))
            })?
            .iter()
            .map(|value| {
                value.as_str().map(str::to_owned).ok_or_else(|| {
                    PolicyError(format!(
                        "regional postal code for {service} must be a string"
                    ))
                })
            })
            .collect::<Result<_, _>>()?;
        let mut ranges = Vec::new();
        if let Some(value) = geography.get("coordinateRange") {
            for entry in value
                .as_array()
                .ok_or_else(|| PolicyError("coordinateRange must be an array".into()))?
            {
                ranges.extend(CoordinateRange::parse(entry)?);
            }
        }
        let whitelist = parse_networks(input.get("ipWhiteList"), "ipWhiteList")?;
        Ok((
            service,
            Self {
                pattern,
                redirect: redirect.to_owned(),
                mode,
                postals,
                whitelist,
                ranges,
            },
        ))
    }
}

#[derive(Debug, Default)]
pub(super) struct RegionalRules(BTreeMap<String, Vec<RegionalRule>>);

impl RegionalRules {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, PolicyError> {
        let input = read_json(bytes, "regional")?;
        let entries = input["deliveryServices"]
            .as_array()
            .ok_or_else(|| PolicyError("regional deliveryServices must be an array".into()))?;
        let mut rules = BTreeMap::<String, Vec<RegionalRule>>::new();
        for entry in entries {
            let (service, rule) = RegionalRule::parse(entry)?;
            rules.entry(service.to_owned()).or_default().push(rule);
        }
        Ok(Self(rules))
    }

    pub(super) fn evaluate(
        &self,
        service: &str,
        requested_url: &str,
        client: IpAddr,
        location: Option<&GeoRecord>,
        has_cache: bool,
        fallback: bool,
    ) -> RegionalDecision<'_> {
        let postal = location
            .and_then(|location| location.postal_code.as_ref())
            .map(|postal| postal.chars().take(3).collect::<String>());
        let rule = self
            .0
            .get(service)
            .into_iter()
            .flatten()
            .find(|rule| rule.pattern.is_match(requested_url.as_bytes()));
        let mut decision = RegionalDecision {
            outcome: RegionalOutcome::Denied,
            postal,
            mode: None,
            fallback,
            whitelisted: false,
        };
        let Some(rule) = rule else {
            return decision;
        };

        decision.mode = Some(rule.mode);
        decision.whitelisted = rule
            .whitelist
            .iter()
            .any(|network| network.contains(client));
        let allow = decision.whitelisted
            || match decision.postal.as_deref().filter(|value| !value.is_empty()) {
                Some(postal) => rule.postals.contains(postal) == (rule.mode == PostalMode::Include),
                None => {
                    let (latitude, longitude) = location.map_or((0.0, 0.0), |location| {
                        (
                            location.coordinates.latitude,
                            location.coordinates.longitude,
                        )
                    });
                    rule.ranges
                        .iter()
                        .any(|range| range.contains(latitude, longitude))
                }
            };
        decision.outcome = if allow {
            RegionalOutcome::Allowed
        } else if absolute_http(&rule.redirect) {
            RegionalOutcome::AlternateExternal(&rule.redirect)
        } else if has_cache {
            let path = if rule.redirect.starts_with('/') {
                rule.redirect.clone()
            } else {
                format!("/{}", rule.redirect)
            };
            RegionalOutcome::AlternateCache(path)
        } else {
            RegionalOutcome::Denied
        };
        decision
    }
}
