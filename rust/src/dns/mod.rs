//! Authoritative DNS resolution over accepted routing and federation views.

mod routing;
pub mod transport;
pub mod wire;
pub(crate) mod zone;

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::federation::{FederationSnapshot, FederationStore};
use crate::feeds::{ServingView, SnapshotReader};
use crate::location::{CoverageTable, GeoProvider, LocationResolver};
use crate::signing::{SigningStore, SigningView, servfail};

use routing::RoutedZone;
use wire::{DnsRejection, Name, Query, Question, RData, Reply, Resolver, Transport};
use zone::{A, AAAA, CNAME, Catalog, Lookup, NS};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsRoute {
    Static,
    Routers,
    Coverage,
    Geography,
    Federation,
    Failure,
    Refused,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsOutcome {
    Resolved(DnsRoute),
    Rejected(DnsRejection),
}

/// One logical wire request, with labels drawn from the accepted configuration.
pub struct DnsObservation<'a> {
    pub transport: Transport,
    pub outcome: DnsOutcome,
    pub view: Option<&'a ServingView>,
    pub service: Option<&'a str>,
    pub location: Option<&'a str>,
    pub elapsed: Duration,
    /// Hit or miss in the static zone catalog, when a lookup was attempted.
    pub catalog_hit: Option<bool>,
    /// Dynamic routing assembled records for this request.
    pub assembled: bool,
}

pub trait DnsObserver: Send + Sync {
    fn completed(&self, observation: DnsObservation<'_>);
}

#[derive(Debug)]
pub struct DnsResolution {
    pub reply: Reply,
    pub config_generation: Option<u64>,
    pub health_generation: Option<u64>,
    pub federation_generation: u64,
    pub route: DnsRoute,
    pub candidates: Vec<String>,
}

pub struct TrafficAuthority {
    reader: SnapshotReader,
    regular: Arc<CoverageTable>,
    deep: CoverageTable,
    geo: Arc<dyn GeoProvider>,
    federation: Arc<FederationStore>,
    local_router: String,
    catalog: RwLock<Option<(u64, Arc<Catalog>)>>,
    signing: Option<Arc<SigningStore>>,
    observer: Option<Arc<dyn DnsObserver>>,
}

impl TrafficAuthority {
    pub fn new(
        reader: SnapshotReader,
        regular: Arc<CoverageTable>,
        geo: Arc<dyn GeoProvider>,
        federation: Arc<FederationStore>,
        local_router: String,
    ) -> Self {
        Self {
            reader,
            regular,
            deep: CoverageTable::default(),
            geo,
            federation,
            local_router,
            catalog: RwLock::new(None),
            signing: None,
            observer: None,
        }
    }

    pub fn with_signing(mut self, signing: Arc<SigningStore>) -> Self {
        self.signing = Some(signing);
        self
    }

    pub fn with_observer(mut self, observer: Arc<dyn DnsObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    pub fn resolve_query(&self, query: &Query) -> DnsResolution {
        self.pinned().resolve_query(query, None)
    }

    fn cached_catalog(&self, view: &ServingView) -> (Arc<Catalog>, bool) {
        let generation = view.config_stamp().generation;
        if let Some((accepted, catalog)) = &*self.catalog.read().expect("DNS catalog lock poisoned")
            && *accepted == generation
        {
            return (Arc::clone(catalog), true);
        }
        let catalog = Arc::new(Catalog::compile(view.config(), &self.local_router));
        let mut current = self.catalog.write().expect("DNS catalog lock poisoned");
        if current
            .as_ref()
            .is_none_or(|(accepted, _)| *accepted < generation)
        {
            *current = Some((generation, Arc::clone(&catalog)));
        }
        (catalog, false)
    }

    fn pinned(&self) -> Pinned<'_> {
        let view = self.reader.load();
        let (catalog, catalog_hit) = view
            .as_deref()
            .map(|view| self.cached_catalog(view))
            .unzip();
        let signing = view
            .as_ref()
            .and_then(|view| self.signing.as_ref()?.pin(view.config_stamp().generation));
        Pinned {
            signing,
            view,
            catalog,
            catalog_hit,
            resolver: LocationResolver::new(&self.regular, &self.deep, self.geo.as_ref()),
            federation: self.federation.snapshot(),
            observer: self.observer.as_deref(),
        }
    }
}

impl Resolver for TrafficAuthority {
    fn pin(&self) -> Option<Box<dyn Resolver + '_>> {
        Some(Box::new(self.pinned()))
    }

    fn ecs_enabled(&self, question: &Question) -> bool {
        self.pinned().ecs_enabled(question)
    }

    fn resolve(&self, query: &Query) -> Reply {
        self.resolve_query(query).reply
    }

    fn observes_wire(&self) -> bool {
        self.observer.is_some()
    }

    fn rejected(&self, transport: Transport, reason: DnsRejection, elapsed: Duration) {
        if let Some(observer) = &self.observer {
            let view = self.reader.load();
            observer.completed(DnsObservation {
                transport,
                outcome: DnsOutcome::Rejected(reason),
                view: view.as_deref(),
                service: None,
                location: None,
                elapsed,
                catalog_hit: None,
                assembled: false,
            });
        }
    }
}

struct Pinned<'a> {
    signing: Option<SigningView>,
    view: Option<Arc<ServingView>>,
    catalog: Option<Arc<Catalog>>,
    catalog_hit: Option<bool>,
    resolver: LocationResolver<'a>,
    federation: FederationSnapshot,
    observer: Option<&'a dyn DnsObserver>,
}

#[derive(Default)]
struct RouteObservation<'a> {
    service: Option<&'a str>,
    location: Option<String>,
    assembled: bool,
}

impl Pinned<'_> {
    fn resolve_query<'a>(
        &'a self,
        query: &Query,
        mut observation: Option<&mut RouteObservation<'a>>,
    ) -> DnsResolution {
        let mut result = DnsResolution {
            reply: Reply::default(),
            config_generation: self
                .view
                .as_ref()
                .map(|view| view.config_stamp().generation),
            health_generation: self
                .view
                .as_ref()
                .map(|view| view.health_stamp().generation),
            federation_generation: self.federation.generation(),
            route: DnsRoute::Unavailable,
            candidates: Vec::new(),
        };
        let (Some(view), Some(catalog)) = (&self.view, &self.catalog) else {
            result.reply.rcode = 2;
            return result;
        };
        let qtype = query.lookup_type();
        let Some(zone) = catalog.zone(&query.question.name, qtype) else {
            result.route = DnsRoute::Refused;
            result.reply.rcode = 5;
            return result;
        };
        let signing = match (catalog.signed, &self.signing) {
            (true, Some(signing)) => Some(signing),
            (false, _) => None,
            (true, None) => {
                result.reply = servfail();
                return result;
            }
        };
        let mut initial =
            routing::select_zone(view, catalog, &self.resolver, &self.federation, zone, query);
        let valid = match (signing, &zone.routing) {
            (Some(_), Some(owner)) => {
                self.complete_signed_routing_owner(view, catalog, zone, query, owner, &mut initial)
            }
            _ => true,
        };
        if let Some(observation) = observation.as_deref_mut() {
            observation.service = initial.service;
            observation.location = initial.location.take();
            observation.assembled = initial.assembled;
        }
        if !valid {
            result.reply = servfail();
            return result;
        }
        result.route = initial.route;
        result.candidates = initial.candidates;
        if let Some(signing) = signing {
            result.reply = signing.resolve(initial.zone, query);
            return result;
        }
        result.reply = answer(query, initial.zone, |query| {
            let next = catalog.zone(&query.question.name, qtype)?;
            let routed =
                routing::select_zone(view, catalog, &self.resolver, &self.federation, next, query);
            if let Some(observation) = observation.as_deref_mut() {
                observation.assembled |= routed.assembled;
            }
            Some(routed.zone)
        });
        result
    }

    fn complete_signed_routing_owner(
        &self,
        view: &ServingView,
        catalog: &Catalog,
        zone: &zone::Zone,
        query: &Query,
        owner: &Name,
        selected: &mut RoutedZone<'_>,
    ) -> bool {
        // Each route filters cache health for a single address family. Include
        // both selections so an address or NSEC cannot reflect the wrong family.
        let (first, second) = if query.lookup_type() == AAAA {
            (AAAA, A)
        } else {
            (A, AAAA)
        };
        let select = |qtype| {
            let mut routing_query = query.clone();
            routing_query.question.name = owner.clone();
            routing_query.question.qtype = qtype;
            routing::select_zone(
                view,
                catalog,
                &self.resolver,
                &self.federation,
                zone,
                &routing_query,
            )
        };
        let first_records;
        let primary = if owner == &query.question.name && query.lookup_type() == first {
            &selected.zone.records
        } else {
            first_records = select(first);
            selected.assembled |= first_records.assembled;
            &first_records.zone.records
        };
        let records = |records: &[wire::Record], kind| {
            records
                .iter()
                .filter(|record| record.owner == *owner && record.data.record_type() == kind)
                .cloned()
                .collect::<Vec<_>>()
        };
        let alternate = select(second);
        selected.assembled |= alternate.assembled;
        let mut answer = records(primary, first);
        answer.extend(records(&alternate.zone.records, second));
        if answer.is_empty() {
            let primary_aliases = records(primary, CNAME);
            let alternate_aliases = records(&alternate.zone.records, CNAME);
            // A CNAME can replace this owner only when neither family has an
            // address. Refuse to sign conflicting aliases for the same owner.
            match (primary_aliases.as_slice(), alternate_aliases.as_slice()) {
                ([], []) => {}
                ([alias], []) | ([], [alias]) => answer.push(alias.clone()),
                ([alias], [other]) if alias == other => answer.push(alias.clone()),
                _ => return false,
            }
        } else {
            // Keep the materialized zone stable across A/AAAA query order.
            answer.sort_by_key(|record| record.data.record_type());
        }
        selected.zone.records.retain(|record| {
            record.owner != *owner
                || !matches!(record.data, RData::A(_) | RData::Aaaa(_) | RData::Cname(_))
        });
        selected.zone.records.extend(answer);
        true
    }
}

impl Resolver for Pinned<'_> {
    fn ecs_enabled(&self, question: &Question) -> bool {
        self.view
            .as_deref()
            .zip(self.catalog.as_deref())
            .is_some_and(|(view, catalog)| catalog.ecs_enabled(view.config(), &question.name))
    }

    fn resolve(&self, query: &Query) -> Reply {
        self.resolve_query(query, None).reply
    }

    fn resolve_wire(&self, query: &Query, started: Option<Instant>) -> Reply {
        let (Some(observer), Some(started)) = (self.observer, started) else {
            return self.resolve(query);
        };
        let mut labels = RouteObservation::default();
        let result = self.resolve_query(query, Some(&mut labels));
        let route = if result.reply.rcode == 2 {
            DnsRoute::Unavailable
        } else {
            result.route
        };
        observer.completed(DnsObservation {
            transport: query.transport,
            outcome: DnsOutcome::Resolved(route),
            view: self.view.as_deref(),
            service: labels.service,
            location: labels.location.as_deref(),
            elapsed: started.elapsed(),
            catalog_hit: self.catalog_hit,
            assembled: labels.assembled,
        });
        result.reply
    }
}

/// Resolve an explicitly configured unsigned zone. Useful for standalone
/// loopback fixtures, and separate from Traffic Ops routing publications.
pub struct StaticAuthority {
    zone: zone::Zone,
    ecs: bool,
    signing: Option<(Arc<SigningStore>, u64)>,
}

impl StaticAuthority {
    pub fn new(origin: Name, records: Vec<wire::Record>) -> Result<Self, &'static str> {
        let soa = records
            .iter()
            .find(|record| record.owner == origin && matches!(record.data, RData::Soa { .. }))
            .cloned()
            .ok_or("an authoritative zone requires an apex SOA")?;
        if records
            .iter()
            .any(|record| !record.owner.is_subdomain_of(&origin))
        {
            return Err("a static zone includes out-of-zone owners");
        }
        Ok(Self {
            zone: zone::Zone {
                origin,
                soa,
                records,
                routing: None,
            },
            ecs: false,
            signing: None,
        })
    }

    pub fn with_signing(mut self, signing: Arc<SigningStore>, config_generation: u64) -> Self {
        self.signing = Some((signing, config_generation));
        self
    }

    pub fn with_ecs(mut self, enabled: bool) -> Self {
        self.ecs = enabled;
        self
    }
}

struct PinnedStatic<'a> {
    authority: &'a StaticAuthority,
    signing: Option<SigningView>,
}

impl Resolver for PinnedStatic<'_> {
    fn ecs_enabled(&self, _: &Question) -> bool {
        self.authority.ecs
    }

    fn resolve(&self, query: &Query) -> Reply {
        if query
            .question
            .name
            .is_subdomain_of(&self.authority.zone.origin)
        {
            self.signing.as_ref().map_or_else(servfail, |signing| {
                signing.resolve(self.authority.zone.clone(), query)
            })
        } else {
            Reply {
                rcode: 5,
                ..Reply::default()
            }
        }
    }
}

impl Resolver for StaticAuthority {
    fn pin(&self) -> Option<Box<dyn Resolver + '_>> {
        let (store, generation) = self.signing.as_ref()?;
        Some(Box::new(PinnedStatic {
            authority: self,
            signing: store.pin(*generation),
        }))
    }

    fn ecs_enabled(&self, _: &Question) -> bool {
        self.ecs
    }

    fn resolve(&self, query: &Query) -> Reply {
        if let Some(view) = self.pin() {
            return view.resolve(query);
        }
        if query.question.name.is_subdomain_of(&self.zone.origin) {
            answer(query, self.zone.clone(), |_| None)
        } else {
            Reply {
                rcode: 5,
                ..Reply::default()
            }
        }
    }
}

pub(crate) fn answer(
    query: &Query,
    mut zone: zone::Zone,
    mut find_zone: impl FnMut(&Query) -> Option<zone::Zone>,
) -> Reply {
    let mut reply = Reply::default();
    let mut search = query.clone();
    let qtype = query.lookup_type();
    let mut visited = Vec::new();
    for _ in 0..=6 {
        let name = &search.question.name;
        if visited.contains(name) {
            break;
        }
        visited.push(name.clone());
        match zone.lookup(name, qtype) {
            Lookup::Found(records) => {
                reply.answers.extend(records);
                reply.authority.extend(
                    zone.records
                        .iter()
                        .filter(|record| {
                            record.owner == zone.origin && record.data.record_type() == NS
                        })
                        .filter(|record| {
                            !reply.answers.iter().any(|answer| {
                                answer.owner == record.owner && answer.data.record_type() == NS
                            })
                        })
                        .cloned(),
                );
                reply.aa = true;
                break;
            }
            Lookup::Alias(record) => {
                let RData::Cname(target) = &record.data else {
                    unreachable!("alias lookup is CNAME");
                };
                search.question.name = target.clone();
                reply.answers.push(record);
                if !search.question.name.is_subdomain_of(&zone.origin) {
                    let Some(next) = find_zone(&search) else {
                        break;
                    };
                    zone = next;
                }
            }
            negative => {
                reply.rcode = if matches!(negative, Lookup::Missing) {
                    3
                } else {
                    0
                };
                reply.aa = true;
                reply.authority.push(zone.negative_soa());
                break;
            }
        }
    }
    reply
}
