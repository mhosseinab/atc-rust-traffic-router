use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::request_match::MatchIndex;

pub type Object = Map<String, Value>;

/// Keep the complete wire document and its field order, including JSON nulls.
#[derive(Debug)]
pub struct WireConfig(pub(crate) Object);

impl WireConfig {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes).map(Self)
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }
}

#[derive(Debug)]
pub struct DeliveryService {
    pub routing_name: String,
    pub domain: Option<String>,
    pub dns: bool,
    pub topology: Option<String>,
    pub required_capabilities: BTreeSet<String>,
    pub accept_http: bool,
    pub accept_https: bool,
    pub redirect_to_https: bool,
    pub append_query_string: bool,
    pub coverage_zone_only: bool,
    pub ipv6_routing: bool,
}

impl DeliveryService {
    pub fn supports(&self, cache: &Cache) -> bool {
        self.required_capabilities.is_subset(&cache.capabilities)
    }
}

#[derive(Debug)]
pub struct Cache {
    pub location: String,
    pub fqdn: String,
    pub status: Option<String>,
    pub hash_id: String,
    pub hash_count: i32,
    pub port: u16,
    pub ipv4: String,
    pub ipv6: Option<String>,
    pub capabilities: BTreeSet<String>,
    pub delivery_services: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Localization {
    CoverageZone,
    DeepCoverageZone,
    Geography,
}

#[derive(Debug)]
pub struct Location {
    pub latitude: f64,
    pub longitude: f64,
    pub localization: BTreeSet<Localization>,
    pub caches: Vec<String>,
    pub backups: Vec<String>,
    pub fallback_to_closest: bool,
}

#[derive(Debug)]
pub struct Topology {
    pub locations: Vec<String>,
}

#[derive(Debug)]
pub struct CompiledConfig {
    pub generation: u64,
    pub wire: WireConfig,
    pub services: BTreeMap<String, DeliveryService>,
    pub caches: BTreeMap<String, Cache>,
    pub locations: BTreeMap<String, Location>,
    pub topologies: BTreeMap<String, Topology>,
    pub matches: MatchIndex,
}
