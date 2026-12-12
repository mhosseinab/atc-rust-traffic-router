//! Policy rules used by the single-route and entry steering branches.

mod anonymous;
mod regional;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::Value;

use crate::location::GeoRecord;

pub use anonymous::{AnonymousDecision, AnonymousKinds, AnonymousProvider};
pub use regional::{RegionalDecision, RegionalOutcome};

use anonymous::AnonymousRules;
use regional::RegionalRules;

#[derive(Debug)]
pub struct PolicyError(String);

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for PolicyError {}

/// One writer refreshes the policy inputs. A clone pins both accepted rule sets for a request.
#[derive(Clone, Debug, Default)]
pub struct PolicyView {
    anonymous: Arc<AnonymousRules>,
    regional: Arc<RegionalRules>,
    anonymous_enabled: bool,
    anonymous_generation: Option<u64>,
    regional_generation: Option<u64>,
    regional_fallback: bool,
}

impl PolicyView {
    /// Set from the configured anonymous-IP feature gate, independent of rule loading.
    pub fn set_anonymous_enabled(&mut self, enabled: bool) {
        self.anonymous_enabled = enabled;
    }

    pub fn anonymous_generation(&self) -> Option<u64> {
        self.anonymous_generation
    }

    pub fn regional_generation(&self) -> Option<u64> {
        self.regional_generation
    }

    pub fn refresh_anonymous(&mut self, generation: u64, bytes: &[u8]) -> Result<(), PolicyError> {
        validate_generation(self.anonymous_generation, generation, "anonymous")?;
        self.anonymous = Arc::new(AnonymousRules::parse(bytes)?);
        self.anonymous_generation = Some(generation);
        Ok(())
    }

    pub fn refresh_regional(&mut self, generation: u64, bytes: &[u8]) -> Result<(), PolicyError> {
        validate_generation(self.regional_generation, generation, "regional")?;
        match RegionalRules::parse(bytes) {
            Ok(rules) => {
                self.regional = Arc::new(rules);
                self.regional_generation = Some(generation);
                self.regional_fallback = false;
                Ok(())
            }
            Err(error) => {
                self.regional_fallback = true;
                Err(error)
            }
        }
    }

    pub fn anonymous(
        &self,
        service_enabled: bool,
        client: IpAddr,
        provider: Option<&dyn AnonymousProvider>,
    ) -> AnonymousDecision<'_> {
        if self.anonymous_enabled && service_enabled {
            return self.anonymous.evaluate(client, provider);
        }
        AnonymousDecision::Allowed
    }

    /// The caller applies this only to a service with regional policy enabled.
    pub fn regional(
        &self,
        service_id: &str,
        requested_url: &str,
        client: IpAddr,
        location: Option<&GeoRecord>,
        has_cache: bool,
    ) -> RegionalDecision<'_> {
        self.regional.evaluate(
            service_id,
            requested_url,
            client,
            location,
            has_cache,
            self.regional_fallback,
        )
    }
}

fn validate_generation(accepted: Option<u64>, next: u64, feed: &str) -> Result<(), PolicyError> {
    if accepted.is_some_and(|generation| next <= generation) {
        return Err(PolicyError(format!(
            "stale {feed} policy generation {next}"
        )));
    }
    Ok(())
}

fn read_json(bytes: &[u8], feed: &str) -> Result<Value, PolicyError> {
    serde_json::from_slice(bytes).map_err(|error| PolicyError(format!("{feed} policy: {error}")))
}

#[derive(Debug)]
struct Network {
    address: IpAddr,
    host_bits: u32,
}

impl Network {
    fn parse(value: &str) -> Option<Self> {
        let (address, prefix) = value
            .split_once('/')
            .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
        let address: IpAddr = address.trim().parse().ok()?;
        let bits: u32 = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.trim().parse().ok()?,
            None => bits,
        };
        Some(Self {
            address,
            host_bits: bits.checked_sub(prefix)?,
        })
    }

    fn contains(&self, candidate: IpAddr) -> bool {
        let (network, candidate) = match (self.address, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => (
                u128::from(u32::from(network)),
                u128::from(u32::from(candidate)),
            ),
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                (u128::from(network), u128::from(candidate))
            }
            _ => return false,
        };
        (network ^ candidate)
            .checked_shr(self.host_bits)
            .unwrap_or_default()
            == 0
    }
}

fn parse_networks(input: Option<&Value>, field: &str) -> Result<Vec<Network>, PolicyError> {
    let Some(input) = input else {
        return Ok(Vec::new());
    };
    let entries = input
        .as_array()
        .ok_or_else(|| PolicyError(format!("{field} must be an array")))?;
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            entry
                .as_str()
                .and_then(Network::parse)
                .ok_or_else(|| PolicyError(format!("{field}[{index}] must be an IP network")))
        })
        .collect()
}

fn absolute_http(url: &str) -> bool {
    url.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    })
}

#[cfg(test)]
mod tests;
