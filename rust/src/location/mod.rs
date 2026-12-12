//! Coverage and geographic candidate selection against one accepted serving view.

mod coverage;
mod geo;
mod order;

pub(crate) use order::hash_map as java_map_order;

use std::net::IpAddr;

use serde_json::Value;

use crate::feeds::ServingView;
use crate::model::{DeliveryService, Localization, Location};

pub use coverage::{CoverageError, CoverageKind, CoverageMatch, CoverageTable, Prefix};
pub use geo::{
    GeoError, GeoProvider, GeoProviders, GeoRecord, GeoSnapshot, GeoStore, MaxMind, NoGeo,
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Coordinates {
    pub latitude: f64,
    pub longitude: f64,
}

impl Coordinates {
    pub fn new(latitude: f64, longitude: f64) -> Option<Self> {
        ((-90.0..=90.0).contains(&latitude) && (-180.0..=180.0).contains(&longitude)).then_some(
            Self {
                latitude,
                longitude,
            },
        )
    }

    fn from_location(location: &Location) -> Self {
        Self {
            latitude: location.latitude,
            longitude: location.longitude,
        }
    }

    pub(crate) fn distance_from(self, other: Self) -> f64 {
        let dlat = (self.latitude - other.latitude).to_radians();
        let dlon = (self.longitude - other.longitude).to_radians();
        let sin_lat = (dlat / 2.0).sin();
        let sin_lon = (dlon / 2.0).sin();
        let a = sin_lat * sin_lat
            + self.latitude.to_radians().cos()
                * other.latitude.to_radians().cos()
                * sin_lon
                * sin_lon;
        6371.0 * (2.0 * a.sqrt().atan2((1.0 - a).sqrt()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocationSource {
    DeepCoverage,
    Coverage,
    Backup,
    ClosestCoverage,
    Geography,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinateSource {
    SelectedCoverage,
    Provider,
    MissLocation,
    DefaultOverride,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheExclusion {
    UnknownCache,
    RequiredCapability,
    Unassigned,
    WrongFamily,
    MissingHealth,
    Down,
    FamilyDown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocationExclusion {
    UnknownLocation,
    LocalizationDisabled,
    ServiceLocationDisabled,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LocationAttempt {
    pub source: LocationSource,
    pub location: String,
    pub coordinates: Option<Coordinates>,
    pub excluded_location: Option<LocationExclusion>,
    pub candidates: Vec<String>,
    pub exclusions: Vec<(String, CacheExclusion)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocationMiss {
    ServiceUnavailable,
    GeographySuppressed,
    CoverageOnly,
    GeographicRedirect,
    NoClientCoordinates,
    GeographicLimit,
    NoGeographicCache,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LocationDecision {
    pub candidates: Vec<String>,
    pub location: Option<String>,
    pub source: Option<LocationSource>,
    pub continue_geo: bool,
    pub regular_match: Option<CoverageMatch>,
    pub deep_match: Option<CoverageMatch>,
    pub client_coordinates: Option<Coordinates>,
    pub coordinate_source: Option<CoordinateSource>,
    pub result_coordinates: Option<Coordinates>,
    pub attempts: Vec<LocationAttempt>,
    pub miss: Option<LocationMiss>,
    pub provider_error: Option<GeoError>,
    queried_geo_coordinates: Option<Coordinates>,
    pub(crate) geography_uses_service_override: bool,
    pub(crate) geo_provider_lookups: u32,
}

impl Default for LocationDecision {
    fn default() -> Self {
        Self {
            candidates: Vec::new(),
            location: None,
            source: None,
            continue_geo: true,
            regular_match: None,
            deep_match: None,
            client_coordinates: None,
            coordinate_source: None,
            result_coordinates: None,
            attempts: Vec::new(),
            miss: None,
            provider_error: None,
            queried_geo_coordinates: None,
            geography_uses_service_override: false,
            geo_provider_lookups: 0,
        }
    }
}

/// Java Track memoizes the first successful result, including a provider miss,
/// and carries the continue-geography flag through the target loop.
pub(crate) struct RequestGeography {
    pub(crate) continue_geo: bool,
    record: Option<Option<GeoRecord>>,
}

impl Default for RequestGeography {
    fn default() -> Self {
        Self {
            continue_geo: true,
            record: None,
        }
    }
}

pub struct LocationResolver<'a> {
    regular: &'a CoverageTable,
    deep: &'a CoverageTable,
    providers: GeoProviders<'a>,
}

impl<'a> LocationResolver<'a> {
    pub(crate) fn ops_has_prefix(&self, client: IpAddr, deep: bool) -> bool {
        let table = if deep { self.deep } else { self.regular };
        table.lookup(client).is_some()
    }

    pub(crate) fn ops_coverage(
        &self,
        view: &ServingView,
        service: &str,
        client: IpAddr,
        deep: bool,
    ) -> Option<LocationDecision> {
        let query = Query::new(view, service, client)?;
        let mut decision = LocationDecision::default();
        let selected = if deep {
            let entry = self.deep.lookup(client)?;
            decision.deep_match = Some(entry.clone());
            query.deep(entry, &mut decision)
        } else {
            let entry = self.regular.lookup(client)?;
            decision.regular_match = Some(entry.clone());
            query.regular(entry, &mut decision)
        }?;
        decision.use_attempt(selected);
        Some(decision)
    }

    pub(crate) fn ops_geography(
        &self,
        view: &ServingView,
        service: &str,
        client: IpAddr,
    ) -> Option<LocationDecision> {
        let query = Query::new(view, service, client)?;
        let mut decision = LocationDecision::default();
        let redirect = crate::http::ops_geo_redirect(view, service);
        if query.service.coverage_zone_only && redirect.0.is_some() && redirect.1 != "DS_URL" {
            return Some(decision);
        }
        if query.service.coverage_zone_only && redirect.0.is_some() {
            self.retry_http_geo_redirect(view, service, client, &mut decision);
            return Some(decision);
        }
        decision.client_coordinates = self
            .ops_coverage(view, service, client, false)
            .and_then(|coverage| coverage.result_coordinates);
        self.geography(
            &query,
            client,
            &mut decision,
            &mut RequestGeography::default(),
        );
        if decision.client_coordinates.is_none() && redirect.1 == "DS_URL" {
            self.retry_http_geo_redirect(view, service, client, &mut decision);
        }
        Some(decision)
    }

    pub(crate) fn ops_caches(
        &self,
        view: &ServingView,
        service: &str,
        location: &str,
    ) -> Vec<String> {
        let Some(location_info) = view.config().locations.get(location) else {
            return Vec::new();
        };
        let Some(query) = Query::new(view, service, std::net::Ipv4Addr::LOCALHOST.into()) else {
            return Vec::new();
        };
        if query.disabled(location) {
            return Vec::new();
        }
        let mut ids: Vec<_> = location_info.caches.iter().map(String::as_str).collect();
        order::hash_map(&mut ids);
        ids.into_iter()
            .filter(|id| {
                view.config().caches[*id]
                    .delivery_services
                    .contains_key(service)
                    && view.cache_health(id).is_some_and(|health| health.available)
            })
            .map(str::to_owned)
            .collect()
    }

    pub fn new(
        regular: &'a CoverageTable,
        deep: &'a CoverageTable,
        geo: &'a dyn GeoProvider,
    ) -> Self {
        Self::with_providers(
            regular,
            deep,
            GeoProviders {
                ipv4: geo,
                ipv6: geo,
                named: Default::default(),
            },
        )
    }

    pub fn with_providers(
        regular: &'a CoverageTable,
        deep: &'a CoverageTable,
        providers: GeoProviders<'a>,
    ) -> Self {
        Self {
            regular,
            deep,
            providers,
        }
    }

    pub(crate) fn policy_geo_record(
        &self,
        view: &ServingView,
        service: &str,
        client: IpAddr,
        geography: &mut RequestGeography,
    ) -> Option<GeoRecord> {
        if let Some(record) = &geography.record {
            return record.clone();
        }
        let query = Query::new(view, service, client)?;
        let record = self
            .providers
            .provider(query.props["geolocationProvider"].as_str(), client)
            .lookup(client)
            .ok()?;
        geography.record = Some(record.clone());
        record
    }

    pub(crate) fn steering_coordinates(
        &self,
        view: &ServingView,
        service: &str,
        client: IpAddr,
    ) -> Option<Coordinates> {
        let query = Query::new(view, service, client)?;
        let record = self
            .regular
            .lookup(client)
            .and_then(|matched| matched.coordinates)
            .map(GeoRecord::at)
            .or_else(|| {
                self.policy_geo_record(view, service, client, &mut RequestGeography::default())
            });
        match record {
            Some(record) if query.geo_allowed(&record) => Some(record.coordinates),
            Some(_) => None,
            None => query.miss_coordinates(),
        }
    }

    /// DNS uses the question's address family while looking up coverage by client IP.
    /// Leave geographic selection for after the federation check.
    pub(crate) fn dns_coverage(
        &self,
        view: &ServingView,
        service: &str,
        client: IpAddr,
        ipv4: bool,
    ) -> Option<LocationDecision> {
        let mut query = Query::new(view, service, client)?;
        query.ipv4 = ipv4;
        let mut decision = LocationDecision::default();
        let matched = self.regular.lookup(client);
        decision.regular_match = matched.cloned();
        if let Some(selected) = matched.and_then(|entry| query.regular(entry, &mut decision)) {
            if query.disabled(&selected.location) {
                decision.client_coordinates = selected.coordinates;
                decision.coordinate_source = Some(CoordinateSource::SelectedCoverage);
                if let Some(attempt) = decision.attempts.last_mut() {
                    attempt.excluded_location = Some(LocationExclusion::ServiceLocationDisabled);
                }
            } else {
                decision.use_attempt(selected);
            }
        }
        Some(decision)
    }

    pub(crate) fn dns_geography(
        &self,
        view: &ServingView,
        service: &str,
        client: IpAddr,
        ipv4: bool,
        decision: &mut LocationDecision,
    ) {
        if !decision.continue_geo {
            return;
        }
        if let Some(mut query) = Query::new(view, service, client) {
            query.ipv4 = ipv4;
            self.geography(&query, client, decision, &mut RequestGeography::default());
        }
    }

    pub(crate) fn dns_router_coordinates(
        &self,
        view: &ServingView,
        service: Option<&str>,
        client: IpAddr,
    ) -> Option<Coordinates> {
        self.regular
            .lookup(client)
            .and_then(|entry| entry.coordinates)
            .or_else(|| {
                let provider = service
                    .and_then(|id| Query::new(view, id, client))
                    .and_then(|query| query.props["geolocationProvider"].as_str());
                self.providers
                    .provider(provider, client)
                    .lookup(client)
                    .ok()
                    .flatten()
                    .map(|record| record.coordinates)
            })
    }

    /// An unknown service returns None. A known service can return an empty
    /// decision whose attempts distinguish a matched prefix from a coverage miss.
    pub fn resolve_http(
        &self,
        view: &ServingView,
        service_id: &str,
        client: IpAddr,
        enable_deep: bool,
    ) -> Option<LocationDecision> {
        self.resolve_http_in_request(
            view,
            service_id,
            client,
            enable_deep,
            &mut RequestGeography::default(),
        )
    }

    pub(crate) fn resolve_http_in_request(
        &self,
        view: &ServingView,
        service_id: &str,
        client: IpAddr,
        enable_deep: bool,
        geography: &mut RequestGeography,
    ) -> Option<LocationDecision> {
        let query = Query::new(view, service_id, client)?;
        let service = query.service;
        let props = query.props;
        let mut decision = LocationDecision {
            continue_geo: geography.continue_geo,
            ..LocationDecision::default()
        };
        if view.service_available(service_id) == Some(false) {
            decision.miss = Some(LocationMiss::ServiceUnavailable);
            return Some(decision);
        }

        let deep = enable_deep
            && props["deepCachingType"]
                .as_str()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("ALWAYS"));
        let deep_match = deep.then(|| self.deep.lookup(client)).flatten();
        decision.deep_match = deep_match.cloned();
        let mut matched = deep_match.and_then(|entry| query.deep(entry, &mut decision));
        if matched.is_none() {
            let regular_match = self.regular.lookup(client);
            decision.regular_match = regular_match.cloned();
            matched = regular_match.and_then(|entry| query.regular(entry, &mut decision));
        }

        geography.continue_geo = decision.continue_geo;
        if let Some(selected) = matched {
            if !query.disabled(&selected.location) {
                decision.use_attempt(selected);
                return Some(decision);
            }
            decision
                .attempts
                .last_mut()
                .expect("selected location was tried")
                .excluded_location = Some(LocationExclusion::ServiceLocationDisabled);
            decision.client_coordinates = selected.coordinates;
            decision.coordinate_source = Some(CoordinateSource::SelectedCoverage);
        }

        if service.coverage_zone_only {
            decision.miss = Some(if query.has_geo_redirect() {
                LocationMiss::GeographicRedirect
            } else {
                LocationMiss::CoverageOnly
            });
        } else if !decision.continue_geo {
            decision.miss = Some(LocationMiss::GeographySuppressed);
        } else {
            self.geography(&query, client, &mut decision, geography);
        }
        Some(decision)
    }

    /// Re-run geographic cache selection for a same-service geographic redirect.
    /// Java uses the already queried coordinates (including policy-blocked ones),
    /// a fresh provider lookup if absent, or the service's configured miss location.
    pub(crate) fn retry_http_geo_redirect(
        &self,
        view: &ServingView,
        service_id: &str,
        client: IpAddr,
        decision: &mut LocationDecision,
    ) {
        let query = Query::new(view, service_id, client).expect("matched an available service");
        let coordinates = decision
            .queried_geo_coordinates
            .or_else(|| match self.lookup_geo(&query, client, decision) {
                Ok(record) => record.map(|record| record.coordinates),
                Err(error) => {
                    decision.provider_error = Some(error);
                    None
                }
            })
            .or_else(|| query.miss_coordinates());
        let Some(coordinates) = coordinates else {
            decision.miss = Some(LocationMiss::NoClientCoordinates);
            return;
        };
        decision.client_coordinates = Some(coordinates);
        if let Some(selected) = query.closest(coordinates, LocationSource::Geography, decision) {
            decision.miss = None;
            decision.use_attempt(selected);
        } else {
            decision.miss = Some(LocationMiss::NoGeographicCache);
        }
    }

    fn lookup_geo(
        &self,
        query: &Query<'_>,
        client: IpAddr,
        decision: &mut LocationDecision,
    ) -> Result<Option<GeoRecord>, GeoError> {
        decision.geo_provider_lookups += 1;
        self.providers
            .provider(query.props["geolocationProvider"].as_str(), client)
            .lookup(client)
    }

    fn geography(
        &self,
        query: &Query<'_>,
        client: IpAddr,
        decision: &mut LocationDecision,
        geography: &mut RequestGeography,
    ) {
        let mut blocked = false;
        if decision.client_coordinates.is_none() {
            let lookup = match &geography.record {
                Some(record) => Ok(record.clone()),
                None => self.lookup_geo(query, client, decision).inspect(|record| {
                    geography.record = Some(record.clone());
                }),
            };
            match lookup {
                Ok(Some(record)) if query.geo_allowed(&record) => {
                    decision.queried_geo_coordinates = Some(record.coordinates);
                    let (coordinates, source) = query.geo_coordinates(&record);
                    decision.geography_uses_service_override =
                        source == CoordinateSource::MissLocation;
                    decision.client_coordinates = Some(coordinates);
                    decision.coordinate_source = Some(source);
                }
                Ok(None) => {
                    decision.client_coordinates = query.miss_coordinates();
                    decision.coordinate_source = decision
                        .client_coordinates
                        .map(|_| CoordinateSource::MissLocation);
                }
                Ok(Some(record)) => {
                    decision.queried_geo_coordinates = Some(record.coordinates);
                    blocked = true;
                }
                Err(error) => decision.provider_error = Some(error),
            }
        }

        let Some(coordinates) = decision.client_coordinates else {
            decision.miss = Some(if query.has_geo_redirect() {
                LocationMiss::GeographicRedirect
            } else if blocked {
                LocationMiss::GeographicLimit
            } else {
                LocationMiss::NoClientCoordinates
            });
            return;
        };

        if let Some(selected) = query.closest(coordinates, LocationSource::Geography, decision) {
            decision.use_attempt(selected);
        } else {
            decision.miss = Some(LocationMiss::NoGeographicCache);
        }
    }
}

impl LocationDecision {
    fn use_attempt(&mut self, selected: LocationAttempt) {
        self.location = Some(selected.location);
        self.source = Some(selected.source);
        self.result_coordinates = selected.coordinates;
        self.candidates = selected.candidates;
    }
}

struct Query<'a> {
    view: &'a ServingView,
    service: &'a DeliveryService,
    service_id: &'a str,
    ipv4: bool,
    props: &'a Value,
}

impl<'a> Query<'a> {
    fn new(view: &'a ServingView, service_id: &'a str, client: IpAddr) -> Option<Self> {
        let config = view.config();
        Some(Self {
            view,
            service: config.services.get(service_id)?,
            service_id,
            ipv4: client.is_ipv4(),
            props: &config.wire.get("deliveryServices")?[service_id],
        })
    }

    fn disabled(&self, id: &str) -> bool {
        self.view
            .service_health(self.service_id)
            .is_some_and(|health| health.disabled_locations.contains(id))
    }

    fn deep(
        &self,
        entry: &CoverageMatch,
        decision: &mut LocationDecision,
    ) -> Option<LocationAttempt> {
        let mut attempt = LocationAttempt {
            location: format!("deep.{}", entry.location),
            source: LocationSource::DeepCoverage,
            coordinates: entry.coordinates.or(Coordinates::new(0.0, 0.0)),
            excluded_location: None,
            candidates: Vec::new(),
            exclusions: Vec::new(),
        };
        let mut ids: Vec<_> = entry
            .deep_caches
            .as_deref()
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        order::hash_map(&mut ids);
        let (mut known, unknown): (Vec<_>, Vec<_>) = ids
            .into_iter()
            .partition(|id| self.view.config().caches.contains_key(*id));
        // NetworkNode first puts names in a HashSet. CacheLocation then inserts
        // just resolved names into its HashMap of caches.
        order::hash_map(&mut known);
        known.extend(unknown);
        self.check_caches(&mut attempt, known);
        record_attempt(decision, attempt)
    }

    fn regular(
        &self,
        entry: &CoverageMatch,
        decision: &mut LocationDecision,
    ) -> Option<LocationAttempt> {
        let location = self.view.config().locations.get(&entry.location);
        let primary = self.group(&entry.location, location, LocationSource::Coverage);
        let suppress = primary.excluded_location == Some(LocationExclusion::LocalizationDisabled);
        if let Some(primary) = record_attempt(decision, primary) {
            return Some(primary);
        }
        if suppress {
            // The pinned Java HTTP deep fallback passes a null Track. If its
            // regular group disables CZ, retain the suppression without a panic.
            decision.continue_geo = false;
            return None;
        }
        if let Some(location) = location {
            // S2 resolves existing backup IDs. The accepted wire retains missing
            // IDs so a failed backup is still visible in the selection trace.
            let wire = self.view.config().wire.get("edgeLocations");
            let backups = wire
                .and_then(|wire| wire.get(&entry.location))
                .and_then(|wire| wire["backupLocations"]["list"].as_array());
            for backup in backups.into_iter().flatten().filter_map(Value::as_str) {
                let attempt = self.group(
                    backup,
                    self.view.config().locations.get(backup),
                    LocationSource::Backup,
                );
                if let Some(selected) = record_attempt(decision, attempt) {
                    return Some(selected);
                }
            }
            if !location.fallback_to_closest {
                // The same deep-fallback null Track also occurs after exhausted backups.
                decision.continue_geo = false;
                return None;
            }
        }
        entry.coordinates.and_then(|coordinates| {
            self.closest(coordinates, LocationSource::ClosestCoverage, decision)
        })
    }

    fn closest(
        &self,
        coordinates: Coordinates,
        source: LocationSource,
        decision: &mut LocationDecision,
    ) -> Option<LocationAttempt> {
        let config = self.view.config();
        let mut groups = order::location_ids(config);
        groups.sort_by(|a, b| {
            let distance = |id: &str| {
                coordinates.distance_from(Coordinates::from_location(&config.locations[id]))
            };
            distance(a).total_cmp(&distance(b))
        });
        let limit = self.props["locationFailoverLimit"]
            .as_i64()
            .or_else(|| self.props["locationFailoverLimit"].as_str()?.parse().ok())
            .unwrap_or_default();
        let mut tested = 0;
        for id in groups {
            let attempt = if self.disabled(id) {
                LocationAttempt {
                    source,
                    location: id.to_owned(),
                    coordinates: Some(Coordinates::from_location(&config.locations[id])),
                    excluded_location: Some(LocationExclusion::ServiceLocationDisabled),
                    candidates: Vec::new(),
                    exclusions: Vec::new(),
                }
            } else {
                self.group(id, config.locations.get(id), source)
            };
            let counted = attempt.excluded_location.is_none();
            if let Some(selected) = record_attempt(decision, attempt) {
                return Some(selected);
            }
            if source == LocationSource::Geography && counted {
                tested += 1;
                if limit != 0 && tested >= limit {
                    break;
                }
            }
        }
        None
    }

    fn group(
        &self,
        id: &str,
        location: Option<&Location>,
        source: LocationSource,
    ) -> LocationAttempt {
        let mut attempt = LocationAttempt {
            source,
            location: id.to_owned(),
            coordinates: location.map(Coordinates::from_location),
            excluded_location: None,
            candidates: Vec::new(),
            exclusions: Vec::new(),
        };
        let Some(location) = location else {
            attempt.excluded_location = Some(LocationExclusion::UnknownLocation);
            return attempt;
        };
        let method = if source == LocationSource::Geography {
            Localization::Geography
        } else {
            Localization::CoverageZone
        };
        if !location.localization.contains(&method) {
            attempt.excluded_location = Some(LocationExclusion::LocalizationDisabled);
            return attempt;
        }
        let mut ids: Vec<_> = location.caches.iter().map(String::as_str).collect();
        order::hash_map(&mut ids);
        self.check_caches(&mut attempt, ids);
        attempt
    }

    fn check_caches(&self, attempt: &mut LocationAttempt, ids: Vec<&str>) {
        for id in ids {
            match self.cache_exclusion(id) {
                Some(exclusion) => attempt.exclusions.push((id.to_owned(), exclusion)),
                None => attempt.candidates.push(id.to_owned()),
            }
        }
    }

    fn cache_exclusion(&self, id: &str) -> Option<CacheExclusion> {
        let Some(cache) = self.view.config().caches.get(id) else {
            return Some(CacheExclusion::UnknownCache);
        };
        if !cache.delivery_services.contains_key(self.service_id) {
            // Explicit assignments remain authoritative. ConfigHandler adds a
            // topology assignment only when the cache has all required capabilities.
            let in_topology = self
                .service
                .topology
                .as_ref()
                .and_then(|id| self.view.config().topologies.get(id))
                .is_some_and(|topology| topology.locations.contains(&cache.location));
            return Some(if in_topology && !self.service.supports(cache) {
                CacheExclusion::RequiredCapability
            } else {
                CacheExclusion::Unassigned
            });
        }
        let address = if self.ipv4 {
            Some(cache.ipv4.as_str())
        } else {
            cache
                .ipv6
                .as_deref()
                .map(|ip| ip.split_once('/').map_or(ip, |(ip, _)| ip))
        };
        if !address
            .and_then(|address| address.parse::<IpAddr>().ok())
            .is_some_and(|address| address.is_ipv4() == self.ipv4)
        {
            return Some(CacheExclusion::WrongFamily);
        }
        let Some(health) = self.view.cache_health(id) else {
            return Some(CacheExclusion::MissingHealth);
        };
        if !health.available {
            return Some(CacheExclusion::Down);
        }
        let available = if self.ipv4 { health.ipv4 } else { health.ipv6 };
        (!available).then_some(CacheExclusion::FamilyDown)
    }

    fn has_geo_redirect(&self) -> bool {
        self.props["geoLimitRedirectURL"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    }

    fn has_geo_limits(&self) -> bool {
        self.props["geoEnabled"]
            .as_array()
            .is_some_and(|values| !values.is_empty())
    }

    fn geo_allowed(&self, record: &GeoRecord) -> bool {
        !self.has_geo_limits()
            || self.props["geoEnabled"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|constraint| {
                    constraint.as_object().is_some_and(|properties| {
                        properties.iter().all(|(key, value)| {
                            value.as_str().zip(record.property(key)).is_some_and(
                                |(expected, actual)| expected.eq_ignore_ascii_case(&actual),
                            )
                        })
                    })
                })
    }

    fn miss_coordinates(&self) -> Option<Coordinates> {
        self.props.get("missLocation").map(coordinates_from_props)
    }

    fn geo_coordinates(&self, record: &GeoRecord) -> (Coordinates, CoordinateSource) {
        let override_coords = record
            .default_location
            .then(|| {
                let country = record.country_code.as_deref()?;
                self.view.config().wire.get("config")?["maxmindDefaultOverride"]
                    .as_array()?
                    .iter()
                    .rev()
                    .find(|value| value["countryCode"].as_str() == Some(country))
                    .map(coordinates_from_props)
            })
            .flatten();
        if let Some(coordinates) = override_coords {
            if let Some(miss) = self
                .miss_coordinates()
                .filter(|c| c.latitude != 0.0 && c.longitude != 0.0)
            {
                return (miss, CoordinateSource::MissLocation);
            }
            return (coordinates, CoordinateSource::DefaultOverride);
        }
        (record.coordinates, CoordinateSource::Provider)
    }
}

fn record_attempt(
    decision: &mut LocationDecision,
    attempt: LocationAttempt,
) -> Option<LocationAttempt> {
    let selected = (!attempt.candidates.is_empty()).then(|| attempt.clone());
    decision.attempts.push(attempt);
    selected
}

fn coordinates_from_props(value: &Value) -> Coordinates {
    Coordinates {
        latitude: number(&value["lat"]).unwrap_or(0.0),
        longitude: number(&value["long"]).unwrap_or(0.0),
    }
}

fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse().ok())
}
