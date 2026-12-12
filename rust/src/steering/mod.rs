//! Accepted Traffic Ops steering data and its precomputed target placements.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use regex::bytes::Regex;
use serde_json::Value;

use crate::hash::Candidate;
use crate::location::Coordinates;
use crate::request_match::compile_pattern_with_case;

const DEFAULT_MAX_PLACEMENT_POINTS: usize = 1_000_000;

pub struct SteeringStore {
    current: RwLock<Arc<SteeringSnapshot>>,
    max_placement_points: usize,
}

impl Default for SteeringStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PLACEMENT_POINTS)
    }
}

impl SteeringStore {
    /// Limit the number of hash points generated across all targets in one feed.
    pub fn new(max_placement_points: usize) -> Self {
        Self {
            current: RwLock::default(),
            max_placement_points,
        }
    }

    pub fn snapshot(&self) -> Arc<SteeringSnapshot> {
        Arc::clone(
            &self
                .current
                .read()
                .expect("steering snapshot lock poisoned"),
        )
    }

    /// The caller assigns monotonically increasing generations to feed attempts.
    /// Parse and prepare the entire replacement before acquiring the writer lock.
    pub fn refresh(&self, generation: u64, bytes: &[u8]) -> Result<(), String> {
        let snapshot = SteeringSnapshot::parse(generation, bytes, self.max_placement_points)?;
        let mut current = self
            .current
            .write()
            .expect("steering snapshot lock poisoned");
        if generation <= current.generation {
            return Err("steering generation is not newer than the accepted generation".into());
        }
        *current = Arc::new(snapshot);
        Ok(())
    }
}

#[derive(Default)]
pub struct SteeringSnapshot {
    generation: u64,
    entries: BTreeMap<String, SteeringEntry>,
    insertion_order: Vec<String>,
}

impl SteeringSnapshot {
    fn parse(
        generation: u64,
        bytes: &[u8],
        mut remaining_placement_points: usize,
    ) -> Result<Self, String> {
        let feed: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        let rows = feed["response"]
            .as_array()
            .ok_or("steering response must be an array")?;
        let mut entries = BTreeMap::new();
        let mut insertion_order = Vec::new();
        for row in rows {
            let id = id(row)?;
            let entry = SteeringEntry::parse(row, &mut remaining_placement_points)
                .map_err(|error| format!("steering service {id}: {error}"))?;
            if entries.insert(id.to_owned(), entry).is_none() {
                insertion_order.push(id.to_owned());
            }
        }
        Ok(Self {
            generation,
            entries,
            insertion_order,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = &str> {
        self.insertion_order.iter().map(String::as_str)
    }

    pub fn get(&self, id: &str) -> Option<&SteeringEntry> {
        self.entries.get(id)
    }
}

pub struct SteeringEntry {
    client_steering: bool,
    targets: Vec<SteeringTarget>,
    filters: Vec<SteeringFilter>,
}

impl SteeringEntry {
    fn parse(row: &Value, remaining_placement_points: &mut usize) -> Result<Self, String> {
        let client_steering = match &row["clientSteering"] {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::String(value) if value == "true" || value == "false" => value == "true",
            _ => return Err("clientSteering must be a boolean".into()),
        };
        let targets = optional_array(row, "targets")?
            .iter()
            .map(|target| SteeringTarget::parse(target, remaining_placement_points))
            .collect::<Result<_, _>>()?;
        let filters = optional_array(row, "filters")?
            .iter()
            .map(SteeringFilter::parse)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            client_steering,
            targets,
            filters,
        })
    }

    pub(crate) fn filters(&self) -> impl Iterator<Item = (&str, &str)> {
        self.filters
            .iter()
            .map(|filter| (filter.id.as_str(), filter.source.as_str()))
    }

    pub fn client_steering(&self) -> bool {
        self.client_steering
    }

    pub fn targets(&self) -> &[SteeringTarget] {
        &self.targets
    }

    pub(crate) fn path_bypass(&self, path: &str) -> Option<&str> {
        self.filters
            .iter()
            .find(|filter| {
                filter.pattern.is_match(path.as_bytes())
                    && self.targets.iter().any(|target| target.id() == filter.id)
            })
            .map(|filter| filter.id.as_str())
    }
}

pub struct SteeringTarget {
    pub(crate) placement: Candidate,
    pub(crate) coordinates: Option<Coordinates>,
    pub(crate) geo_order: i32,
    weight: i32,
    latitude: f64,
    longitude: f64,
}

impl SteeringTarget {
    fn parse(row: &Value, remaining_placement_points: &mut usize) -> Result<Self, String> {
        let id = id(row)?;
        let weight = integer(&row["weight"], "weight")?;
        let order = integer(&row["order"], "order")?;
        let geo_order = integer(&row["geoOrder"], "geoOrder")?;
        let latitude = coordinate(&row["latitude"], "latitude")?;
        let longitude = coordinate(&row["longitude"], "longitude")?;
        let coordinates = if latitude == 0.0 || longitude == 0.0 {
            None
        } else {
            Some(Coordinates::new(latitude, longitude).ok_or("invalid target coordinates")?)
        };
        let points = usize::try_from(weight.max(0))
            .map_err(|_| format!("target {id} weight exceeds platform capacity"))?;
        *remaining_placement_points = remaining_placement_points.checked_sub(points).ok_or_else(|| {
            format!("target {id} needs {points} steering placement points with only {remaining_placement_points} remaining in the candidate budget")
        })?;
        Ok(Self {
            placement: Candidate::from_hash_id(id, id, weight, order),
            coordinates,
            geo_order,
            weight,
            latitude,
            longitude,
        })
    }

    pub(crate) fn raw_coordinates(&self) -> (f64, f64) {
        (self.latitude, self.longitude)
    }

    pub fn id(&self) -> &str {
        &self.placement.id
    }

    pub fn weight(&self) -> i32 {
        self.weight
    }

    pub fn order(&self) -> i32 {
        self.placement.order
    }
}

struct SteeringFilter {
    id: String,
    pattern: Regex,
    source: String,
}

impl SteeringFilter {
    fn parse(row: &Value) -> Result<Self, String> {
        let id = id(row)?.to_owned();
        let pattern = row["pattern"]
            .as_str()
            .ok_or("steering filter pattern must be a string")?;
        Ok(Self {
            id,
            pattern: compile_pattern_with_case(pattern, false)?,
            source: pattern.to_owned(),
        })
    }
}

fn id(value: &Value) -> Result<&str, String> {
    value["deliveryService"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "deliveryService must be a nonempty string".into())
}

fn optional_array<'a>(row: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match row.get(key) {
        None => Ok(&[]),
        Some(value) => value
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| format!("{key} must be an array")),
    }
}

fn integer(value: &Value, key: &str) -> Result<i32, String> {
    match value {
        Value::Null => Some(0),
        Value::Number(value) => value.as_i64().and_then(|value| value.try_into().ok()),
        Value::String(value) => value.trim().parse().ok(),
        _ => None,
    }
    .ok_or_else(|| format!("{key} must be a signed 32-bit integer"))
}

fn coordinate(value: &Value, key: &str) -> Result<f64, String> {
    match value {
        Value::Null => Some(0.0),
        Value::Number(value) => value.as_f64(),
        Value::String(value) => value.trim().parse().ok(),
        _ => None,
    }
    .filter(|value| value.is_finite())
    .ok_or_else(|| format!("{key} must be a finite number"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_java_weight_boundary() {
        let store = SteeringStore::default();
        let feed = br#"{"response":[{"deliveryService":"synthetic-entry","targets":[
            {"deliveryService":"synthetic-target","weight":100001}
        ]}]}"#;
        store.refresh(1, feed).unwrap();
        let snapshot = store.snapshot();
        let target = &snapshot.get("synthetic-entry").unwrap().targets()[0];
        assert_eq!(target.weight(), 100_001);
        assert_eq!(target.placement.points().len(), 100_001);
    }

    #[test]
    fn rejects_over_budget_feed_and_keeps_the_accepted_snapshot() {
        let store = SteeringStore::new(4);
        let initial = br#"{"response":[{"deliveryService":"entry","targets":[
            {"deliveryService":"first","weight":4},
            {"deliveryService":"zero","weight":0},
            {"deliveryService":"negative","weight":-2}
        ]}]}"#;
        store.refresh(1, initial).unwrap();
        let accepted = store.snapshot();
        let targets = accepted.get("entry").unwrap().targets();
        assert_eq!(targets[0].placement.points().len(), 4);
        assert!(targets[1].placement.points().is_empty());
        assert!(targets[2].placement.points().is_empty());

        let overflow = br#"{"response":[
            {"deliveryService":"entry","targets":[{"deliveryService":"first","weight":3}]},
            {"deliveryService":"other","targets":[{"deliveryService":"second","weight":2}]}
        ]}"#;
        let error = store.refresh(2, overflow).unwrap_err();
        assert!(
            error.contains("target second needs 2 steering placement points with only 1 remaining")
        );
        assert!(Arc::ptr_eq(&accepted, &store.snapshot()));
    }
}
