use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value;

use super::placement_hash;

/// An eligible candidate with its precomputed Java hash points.
#[derive(Debug)]
pub struct Candidate {
    pub id: String,
    pub order: i32,
    points: Vec<f64>,
}

impl Candidate {
    pub fn from_hash_id(id: impl Into<String>, hash_id: &str, count: i32, order: i32) -> Self {
        let points = (0..count)
            .map(|index| placement_hash(Some(&format!("{hash_id}--{index}"))))
            .collect();
        Self::from_points(id, order, points)
    }

    /// Build a candidate from precomputed placement points.
    pub fn from_points(id: impl Into<String>, order: i32, mut points: Vec<f64>) -> Self {
        points.sort_by(java_cmp);
        points.dedup_by(|left, right| java_cmp(left, right).is_eq());
        Self {
            id: id.into(),
            order,
            points,
        }
    }

    pub fn points(&self) -> &[f64] {
        &self.points
    }
}

/// Java's requested limit after configuration defaults have been applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dispersion {
    pub limit: i32,
    pub shuffled: bool,
}

impl Dispersion {
    pub fn from_service(service: &Value) -> Self {
        if let Some(value) = service.get("dispersion") {
            let configured = java_int(&value["limit"]).unwrap_or(1);
            let limit = if configured == 0 { 1 } else { configured };
            let shuffled = java_bool(&value["shuffled"]).unwrap_or(true);
            Self { limit, shuffled }
        } else {
            Self {
                limit: java_int(&service["maxDnsIpsForLocation"]).unwrap_or(1),
                shuffled: true,
            }
        }
    }
}

fn java_int(value: &Value) -> Option<i32> {
    match value {
        Value::Bool(value) => Some(i32::from(*value)),
        Value::Number(value) => value
            .as_i64()
            .map(|value| value as i32)
            .or_else(|| value.as_u64().map(|value| value as i32))
            .or_else(|| value.as_f64().map(|value| value as i32)),
        Value::String(value) => {
            let value = value.trim();
            let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
            if digits.bytes().all(|byte| byte.is_ascii_digit()) {
                value.parse().ok()
            } else {
                value.parse::<f64>().ok().map(|value| value as i32)
            }
        }
        _ => None,
    }
}

fn java_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(value) if value.trim() == "true" => Some(true),
        Value::String(value) if value.trim() == "false" => Some(false),
        Value::Number(number) if number.is_i64() || number.is_u64() => {
            Some(number.as_i64().map_or_else(
                || number.as_u64().is_some_and(|number| number != 0),
                |number| number != 0,
            ))
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Ranked<'a> {
    pub candidate: &'a Candidate,
    pub nearest: Option<f64>,
    pub distance_key: f64,
}

/// Java may scan quadrillions of distinct NaN bit patterns that compare
/// equal when a zero-distance prepend encounters an occupied NaN key.
#[derive(Debug, Eq, PartialEq)]
pub struct RankError;

impl fmt::Display for RankError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "Java affinity ranking entered an occupied NaN collision range"
        )
    }
}

impl std::error::Error for RankError {}

#[derive(Debug, Eq, PartialEq)]
pub struct ShuffleError {
    pub index: usize,
    pub upper_exclusive: usize,
}

impl fmt::Display for ShuffleError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "shuffle drew {} outside 0..{}",
            self.index, self.upper_exclusive
        )
    }
}

impl std::error::Error for ShuffleError {}

/// Return the closest point in the sorted list, preferring the lower neighbour
/// on an exact tie.
pub fn closest_point(points: &[f64], target: f64) -> Option<f64> {
    match points.binary_search_by(|point| java_cmp(point, &target)) {
        Ok(index) => Some(points[index]),
        Err(0) => points.first().copied(),
        Err(index) if index == points.len() => points.last().copied(),
        Err(index) => {
            let lower = points[index - 1];
            let upper = points[index];
            Some(if (upper - target).abs() < (lower - target).abs() {
                upper
            } else {
                lower
            })
        }
    }
}

/// Return all eligible candidates in Java placement order, with no limit or shuffle.
pub fn rank<'a>(
    candidates: &'a [Candidate],
    key: Option<&str>,
) -> Result<Vec<Ranked<'a>>, RankError> {
    rank_candidates(candidates, key)
}

pub(crate) fn rank_candidates<'a>(
    candidates: impl IntoIterator<Item = &'a Candidate>,
    key: Option<&str>,
) -> Result<Vec<Ranked<'a>>, RankError> {
    let target = placement_hash(key);
    let mut ranked = BTreeMap::new();
    let mut without_points = Vec::new();
    for candidate in candidates {
        if let Some(nearest) = closest_point(candidate.points(), target) {
            let distance = safe_key(&ranked, (target - nearest).abs(), Direction::Append)?;
            ranked.insert(distance, (candidate, Some(nearest)));
        } else {
            without_points.push(candidate);
        }
    }

    without_points.sort_by(|left, right| {
        if left.order < 0 && right.order < 0 {
            right.order.cmp(&left.order)
        } else {
            left.order.cmp(&right.order)
        }
    });
    let mut min = ranked.first_key_value().map_or(0.0, |(key, _)| key.0);
    let mut max = ranked.last_key_value().map_or(0.0, |(key, _)| key.0);
    for candidate in without_points {
        let (bound, direction) = if candidate.order < 0 {
            (&mut min, Direction::Prepend)
        } else {
            (&mut max, Direction::Append)
        };
        let key = safe_key(&ranked, *bound, direction)?;
        ranked.insert(key, (candidate, None));
        *bound = key.0;
    }

    Ok(ranked
        .into_iter()
        .map(|(key, (candidate, nearest))| Ranked {
            candidate,
            nearest,
            distance_key: key.0,
        })
        .collect())
}

/// Apply the placement limit before calling the injected bounded random sampler.
pub fn select<'a>(
    ranked: &[Ranked<'a>],
    dispersion: Option<Dispersion>,
    mut draw: impl FnMut(usize) -> usize,
) -> Result<Vec<Ranked<'a>>, ShuffleError> {
    let Some(dispersion) = dispersion else {
        return Ok(ranked.to_vec());
    };
    let limit = ranked.len().min(dispersion.limit.max(0) as usize);
    let mut selected = ranked[..limit].to_vec();
    if dispersion.shuffled {
        for end in (2..=selected.len()).rev() {
            let index = draw(end);
            if index >= end {
                return Err(ShuffleError {
                    index,
                    upper_exclusive: end,
                });
            }
            selected.swap(end - 1, index);
        }
    }
    Ok(selected)
}

#[derive(Clone, Copy)]
enum Direction {
    Prepend,
    Append,
}

fn safe_key<T>(
    existing: &BTreeMap<JavaDouble, T>,
    initial: f64,
    direction: Direction,
) -> Result<JavaDouble, RankError> {
    let initial_key = JavaDouble(initial);
    if !existing.contains_key(&initial_key) {
        return Ok(initial_key);
    }
    let mut bits = canonical(initial).to_bits();
    loop {
        // Java probes the adjacent raw bit patterns, including the +0 predecessor.
        bits = match direction {
            Direction::Prepend => bits.wrapping_sub(1),
            Direction::Append => bits.wrapping_add(1),
        };
        let value = f64::from_bits(bits);
        if !existing.contains_key(&JavaDouble(value)) {
            return Ok(match direction {
                Direction::Prepend if value > initial => initial_key,
                Direction::Append if value < initial => initial_key,
                _ => JavaDouble(value),
            });
        }
        if value.is_nan() {
            return Err(RankError);
        }
    }
}

fn java_cmp(left: &f64, right: &f64) -> Ordering {
    canonical(*left).total_cmp(&canonical(*right))
}

fn canonical(value: f64) -> f64 {
    if value.is_nan() {
        f64::from_bits(0x7ff8_0000_0000_0000)
    } else {
        value
    }
}

#[derive(Clone, Copy)]
struct JavaDouble(f64);

impl PartialEq for JavaDouble {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for JavaDouble {}

impl PartialOrd for JavaDouble {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for JavaDouble {
    fn cmp(&self, other: &Self) -> Ordering {
        java_cmp(&self.0, &other.0)
    }
}
