use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, RwLock};

use maxminddb::{Reader, geoip2};

use super::Coordinates;

#[derive(Clone, Debug, PartialEq)]
pub struct GeoRecord {
    pub coordinates: Coordinates,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub postal_code: Option<String>,
    pub default_location: bool,
}

impl GeoRecord {
    pub fn at(coordinates: Coordinates) -> Self {
        Self {
            coordinates,
            country_code: None,
            country_name: None,
            city: None,
            postal_code: None,
            default_location: false,
        }
    }

    pub(super) fn property(&self, key: &str) -> Option<String> {
        let coordinate = |value: f64| {
            if value.fract() == 0.0 {
                format!("{value:.1}")
            } else {
                value.to_string()
            }
        };
        match key {
            "latitude" => Some(coordinate(self.coordinates.latitude)),
            "longitude" => Some(coordinate(self.coordinates.longitude)),
            "countryCode" => self.country_code.clone(),
            "countryName" => self.country_name.clone(),
            "city" => self.city.clone(),
            "postalCode" => self.postal_code.clone(),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeoError(pub String);

impl fmt::Display for GeoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for GeoError {}

pub trait GeoProvider: Send + Sync {
    fn lookup(&self, address: IpAddr) -> Result<Option<GeoRecord>, GeoError>;
}

pub struct NoGeo;

impl GeoProvider for NoGeo {
    fn lookup(&self, _: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        Ok(None)
    }
}

/// Mirrors the pinned router's separate IPv4/IPv6 defaults and named providers.
pub struct GeoProviders<'a> {
    pub ipv4: &'a dyn GeoProvider,
    pub ipv6: &'a dyn GeoProvider,
    pub named: BTreeMap<String, &'a dyn GeoProvider>,
}

impl GeoProviders<'_> {
    pub(super) fn provider(&self, name: Option<&str>, address: IpAddr) -> &dyn GeoProvider {
        name.and_then(|name| self.named.get(name))
            .copied()
            .unwrap_or(if address.is_ipv4() {
                self.ipv4
            } else {
                self.ipv6
            })
    }
}

pub struct MaxMind(Reader<Vec<u8>>);

impl MaxMind {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GeoError> {
        Self::open_bounded(path, 256 * 1024 * 1024)
    }

    pub fn open_bounded(path: impl AsRef<Path>, max_bytes: u64) -> Result<Self, GeoError> {
        let input = File::open(path).map_err(|error| GeoError(error.to_string()))?;
        let metadata = input
            .metadata()
            .map_err(|error| GeoError(error.to_string()))?;
        let too_large = || GeoError(format!("MaxMind database exceeds {max_bytes} bytes"));
        if !metadata.is_file() {
            return Err(GeoError("MaxMind database must be a regular file".into()));
        }
        if metadata.len() > max_bytes {
            return Err(too_large());
        }
        let mut buffer = Vec::new();
        input
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buffer)
            .map_err(|error| GeoError(error.to_string()))?;
        if buffer.len() as u64 > max_bytes {
            return Err(too_large());
        }
        let reader = Reader::from_source(buffer).map_err(|error| GeoError(error.to_string()))?;
        if !matches!(
            reader.metadata().database_type.as_str(),
            "GeoIP2-City" | "GeoLite2-City"
        ) {
            return Err(GeoError(
                "MaxMind database must contain City records".into(),
            ));
        }
        reader
            .verify()
            .map_err(|error| GeoError(error.to_string()))?;
        let provider = Self(reader);
        provider.lookup(Ipv4Addr::LOCALHOST.into())?;
        Ok(provider)
    }
}

impl GeoProvider for MaxMind {
    fn lookup(&self, address: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        let record = self
            .0
            .lookup(address)
            .and_then(|result| result.decode::<geoip2::City>())
            .map_err(|error| GeoError(error.to_string()))?;
        let Some(record) = record else {
            return Ok(None);
        };
        let Some((latitude, longitude)) = record.location.latitude.zip(record.location.longitude)
        else {
            return Ok(None);
        };
        let coordinates = Coordinates::new(latitude, longitude)
            .ok_or_else(|| GeoError("MaxMind returned invalid coordinates".into()))?;
        Ok(Some(GeoRecord {
            coordinates,
            country_code: record.country.iso_code.map(str::to_owned),
            country_name: record.country.names.english.map(str::to_owned),
            city: record.city.names.english.map(str::to_owned),
            postal_code: record.postal.code.map(str::to_owned),
            default_location: record.city.names.english.is_none()
                && record.postal.code.is_none()
                && record.subdivisions.is_empty(),
        }))
    }
}

#[derive(Clone)]
pub struct GeoSnapshot {
    generation: u64,
    provider: Arc<dyn GeoProvider>,
}

impl GeoSnapshot {
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl GeoProvider for GeoSnapshot {
    fn lookup(&self, address: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        self.provider.lookup(address)
    }
}

pub struct GeoStore {
    current: RwLock<GeoSnapshot>,
}

impl GeoStore {
    pub fn new(generation: u64, provider: impl GeoProvider + 'static) -> Self {
        Self {
            current: RwLock::new(GeoSnapshot {
                generation,
                provider: Arc::new(provider),
            }),
        }
    }

    pub fn snapshot(&self) -> GeoSnapshot {
        self.current
            .read()
            .expect("geolocation lock poisoned")
            .clone()
    }

    /// Build and validate outside the serving lock. An older refresh cannot
    /// overwrite a newer completed refresh, and in-flight readers retain their view.
    pub fn refresh<P: GeoProvider + 'static>(
        &self,
        generation: u64,
        build: impl FnOnce() -> Result<P, GeoError>,
    ) -> Result<bool, GeoError> {
        if generation <= self.snapshot().generation {
            return Ok(false);
        }
        let replacement = GeoSnapshot {
            generation,
            provider: Arc::new(build()?),
        };
        let mut current = self.current.write().expect("geolocation lock poisoned");
        if generation <= current.generation {
            return Ok(false);
        }
        let previous = std::mem::replace(&mut *current, replacement);
        drop(current);
        drop(previous);
        Ok(true)
    }
}
