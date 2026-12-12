use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::hash::rank_candidates;
use crate::policy::{AnonymousDecision, AnonymousProvider, PolicyView, RegionalOutcome};
use crate::steering::{SteeringEntry, SteeringSnapshot, SteeringTarget};

use super::*;

pub struct SteeringContext<'a> {
    pub steering: &'a SteeringSnapshot,
    pub policy: &'a PolicyView,
    pub anonymous: Option<&'a dyn AnonymousProvider>,
}

#[derive(Debug)]
pub struct SteeredDecision {
    pub http: HttpDecision,
    pub entry: Option<String>,
    pub targets: Vec<String>,
    /// Java's attached delivery-service list, in response URL order.
    pub delivery_service_chain: Vec<String>,
    pub urls: Vec<String>,
    pub attempts: Vec<SteeringAttempt>,
    pub selected_caches: Vec<String>,
    pub route_status: Option<u16>,
    pub regional: Option<String>,
    pub steering_generation: u64,
}

#[derive(Debug)]
pub struct SteeringAttempt {
    pub service: String,
    /// The resolver was called with deep selection enabled.
    pub deep: bool,
    pub candidates: Option<Vec<String>>,
    pub reason: &'static str,
    pub cache_key: Option<String>,
}

impl SteeredDecision {
    pub fn to_json(&self) -> Value {
        let mut result = self.http.to_json();
        result["entry"] = json!(self.entry);
        result["targets"] = json!(self.targets);
        result["delivery_service_chain"] = json!(self.delivery_service_chain);
        result["urls"] = json!(self.urls);
        result["selected_caches"] = json!(self.selected_caches);
        result["route_status"] = json!(self.route_status);
        result["regional"] = json!(self.regional);
        result["steering_generation"] = json!(self.steering_generation);
        result["attempts"] = json!(
            self.attempts
                .iter()
                .map(|attempt| json!({
                    "service": attempt.service,
                    "deep": attempt.deep,
                    "candidates": attempt.candidates,
                    "reason": attempt.reason,
                    "cache_key": attempt.cache_key,
                }))
                .collect::<Vec<_>>()
        );
        result
    }
}

#[derive(Default)]
pub(super) struct RouteTrace {
    pub route_status: Option<u16>,
    regional: Option<String>,
    attempts: Vec<SteeringAttempt>,
}

impl RouteTrace {
    pub fn attempt(
        &mut self,
        service: &str,
        deep: bool,
        placement: &LocationDecision,
        reason: &'static str,
        cache_key: Option<String>,
    ) {
        self.attempts.push(SteeringAttempt {
            service: service.to_owned(),
            deep,
            candidates: (!placement.candidates.is_empty()).then(|| placement.candidates.clone()),
            reason,
            cache_key,
        });
    }
}

/// Evaluate against pinned serving, steering, and policy views for one request.
pub fn decide_with_steering(
    view: &ServingView,
    resolver: &LocationResolver<'_>,
    request: &HttpRequest,
    context: &SteeringContext<'_>,
    certificate_ready: impl Fn(&str) -> bool,
    mut draw: impl FnMut(usize) -> usize,
) -> Result<SteeredDecision, String> {
    let entry = view.config().matches.decide(&request.matcher).service;
    let mut trace = RouteTrace::default();
    let route = RouteInputs {
        view,
        resolver,
        request,
        context,
    };
    let steering = entry.and_then(|id| context.steering.get(id));
    let (http, outputs) = match entry.zip(steering) {
        Some((entry, steering)) if steering.client_steering() => multi_route(
            &route,
            entry,
            steering,
            certificate_ready,
            &mut draw,
            &mut trace,
        )?,
        steering => {
            let (matched, regex_override) = if let Some((id, steering)) = steering {
                single_target(&route, id, steering, &mut draw)?
            } else {
                (entry, None)
            };
            let decision = decide_single(
                view,
                resolver,
                request,
                SingleOptions {
                    matched,
                    regex_override,
                    context: Some(context),
                },
                certificate_ready,
                &mut draw,
                &mut trace,
            )?;
            let outputs = Outputs {
                urls: decision.result_url.iter().cloned().collect(),
                services: decision.routed_delivery_service.iter().cloned().collect(),
                caches: decision.winner.iter().cloned().collect(),
            };
            (decision, outputs)
        }
    };
    Ok(SteeredDecision {
        http,
        entry: entry.map(str::to_owned),
        targets: outputs
            .services
            .iter()
            .skip(usize::from(
                outputs.services.first().map(String::as_str) == entry,
            ))
            .cloned()
            .collect(),
        delivery_service_chain: outputs.services,
        urls: outputs.urls,
        attempts: trace.attempts,
        selected_caches: outputs.caches,
        route_status: trace.route_status,
        regional: trace.regional,
        steering_generation: context.steering.generation(),
    })
}

pub(super) struct RouteInputs<'a> {
    pub view: &'a ServingView,
    pub resolver: &'a LocationResolver<'a>,
    pub request: &'a HttpRequest,
    pub context: &'a SteeringContext<'a>,
}

impl RouteInputs<'_> {
    fn props(&self, id: &str) -> &Value {
        &self
            .view
            .config()
            .wire
            .get("deliveryServices")
            .expect("compiled delivery services")[id]
    }
}

fn single_target<'a>(
    route: &'a RouteInputs<'_>,
    entry: &str,
    steering: &'a SteeringEntry,
    draw: impl FnMut(usize) -> usize,
) -> Result<(Option<&'a str>, Option<&'a Value>), String> {
    let target = route.request.target();
    let services = &route.view.config().services;
    if let Some(requested) = target
        .headers
        .get("x-tc-steering-option")
        .filter(|value| !value.is_empty())
    {
        let allowed = steering
            .targets()
            .iter()
            .any(|target| target.id() == requested);
        return Ok((
            (allowed && services.contains_key(requested)).then_some(requested),
            None,
        ));
    }
    if let Some(bypass) = steering
        .path_bypass(&target.path)
        .filter(|id| services.contains_key(*id))
    {
        return Ok((Some(bypass), None));
    }
    let props = route.props(entry);
    let key = affinity_key(props, &target.path, target.query.as_deref())?;
    let candidates = steering
        .targets()
        .iter()
        .filter(|target| services.contains_key(target.id()));
    let ranked = rank_candidates(candidates.map(|target| &target.placement), Some(&key))
        .map_err(|error| error.to_string())?;
    let selected = select(&ranked, Some(Dispersion::from_service(props)), draw)
        .map_err(|error| error.to_string())?;
    let id = selected
        .first()
        .map(|candidate| candidate.candidate.id.as_str());
    let regex = props
        .get("consistentHashRegex")
        .filter(|value| value.as_str().is_some_and(|pattern| !pattern.is_empty()));
    Ok((id, regex))
}

struct ChosenTarget<'a> {
    target: &'a SteeringTarget,
    cache: &'a Cache,
    cache_id: String,
}

#[derive(Default)]
struct Outputs {
    urls: Vec<String>,
    services: Vec<String>,
    caches: Vec<String>,
}

fn multi_route(
    route: &RouteInputs<'_>,
    entry_id: &str,
    steering: &SteeringEntry,
    certificate_ready: impl Fn(&str) -> bool,
    draw: &mut impl FnMut(usize) -> usize,
    trace: &mut RouteTrace,
) -> Result<(HttpDecision, Outputs), String> {
    let RouteInputs {
        view,
        resolver,
        request,
        context,
    } = *route;
    let entry_service = &view.config().services[entry_id];
    let entry_props = route.props(entry_id);
    let mut decision = initial_decision(view, request, Some(entry_id));
    let mut output = Outputs::default();
    if tls_mismatch(request, entry_service, entry_props) {
        mark_tls_mismatch(&mut decision);
        return Ok((decision, output));
    }

    let target = request.target();
    let entry_key = affinity_key(entry_props, &target.path, target.query.as_deref())?;
    let ranked = rank_candidates(
        steering.targets().iter().map(|target| &target.placement),
        Some(&entry_key),
    )
    .map_err(|error| error.to_string())?;
    let ordered_targets: Vec<_> = ranked
        .iter()
        .filter_map(|ranked| {
            steering
                .targets()
                .iter()
                .find(|target| std::ptr::eq(&target.placement, ranked.candidate))
                .filter(|target| view.config().services.contains_key(target.id()))
        })
        .collect();
    if ordered_targets.is_empty() {
        return Ok((decision, output));
    }
    if ordered_targets.iter().any(|target| {
        tls_mismatch(
            request,
            &view.config().services[target.id()],
            route.props(target.id()),
        )
    }) {
        mark_tls_mismatch(&mut decision);
        return Ok((decision, output));
    }
    let available: Vec<_> = ordered_targets
        .into_iter()
        .filter(|target| view.service_available(target.id()) == Some(true))
        .collect();
    decision.reason = "ERROR";
    decision.detail = None;
    if available.is_empty() {
        return Ok((decision, output));
    }
    trace.route_status = Some(0);
    decision.routed_delivery_service = Some(entry_id.into());
    output.services.push(entry_id.into());

    let mut geography = RequestGeography::default();
    if flag(&entry_props["regionalGeoBlocking"]) {
        let record = resolver.policy_geo_record(view, entry_id, request.client_ip, &mut geography);
        let regional = context.policy.regional(
            entry_id,
            &request.requested_url,
            request.client_ip,
            record.as_ref(),
            false,
        );
        trace.regional = Some(regional_type(&regional.outcome).into());
        if let Some(external) = apply_regional(&mut decision, trace, &regional.outcome)? {
            output.urls.push(external);
            return finish_multi(route, entry_props, decision, output, trace);
        }
    }

    let entry_path = affinity_key(entry_props, &target.path, None)?;
    let mut selected = BTreeSet::new();
    let mut routes = Vec::new();
    for target_ds in available {
        let id = target_ds.id();
        let props = route.props(id);
        let local_key = format!(
            "{entry_path}{}",
            affinity_key(props, "", target.query.as_deref())?
        );
        let placement = target_placement(
            route,
            id,
            true,
            &mut decision,
            trace,
            &local_key,
            &mut geography,
        );
        if placement.candidates.is_empty() {
            continue;
        }
        let mut candidates = exclude_selected(&placement.candidates, &selected);
        if candidates.is_empty() {
            if decision.reason == "DEEP_CZ" {
                let retry = target_placement(
                    route,
                    id,
                    false,
                    &mut decision,
                    trace,
                    &local_key,
                    &mut geography,
                );
                candidates = exclude_selected(&retry.candidates, &selected);
                decision.reason = "DEEP_CZ";
            }
            if candidates.is_empty() {
                candidates = placement.candidates;
            }
        }
        let (cache_id, _) = choose_cache(view, props, &candidates, &local_key, &mut *draw)?;
        selected.insert(cache_id.clone());
        routes.push(ChosenTarget {
            target: target_ds,
            cache: &view.config().caches[&cache_id],
            cache_id,
        });
    }
    order_geographically(route, entry_id, &mut routes);
    for chosen in routes {
        let id = chosen.target.id();
        let service = &view.config().services[id];
        let props = route.props(id);
        let https = use_https(request, service, props, || certificate_ready(id));
        output.urls.push(cache_url(
            request,
            chosen.cache,
            id,
            props,
            https,
            service.append_query_string,
            None,
        )?);
        output.services.push(id.into());
        output.caches.push(chosen.cache_id);
    }
    if output.urls.is_empty() {
        let https = use_https(request, entry_service, entry_props, || {
            certificate_ready(entry_id)
        });
        output.urls.extend(failure_url(
            &mut decision,
            request,
            entry_props,
            https,
            entry_service.append_query_string,
        )?);
    }
    finish_multi(route, entry_props, decision, output, trace)
}

fn finish_multi(
    route: &RouteInputs<'_>,
    props: &Value,
    mut decision: HttpDecision,
    mut output: Outputs,
    trace: &RouteTrace,
) -> Result<(HttpDecision, Outputs), String> {
    output.urls = output
        .urls
        .into_iter()
        .map(|url| output_url(route.view, url))
        .collect::<Result<_, _>>()?;
    if let Some(first) = output.urls.first() {
        decision.result_url = Some(first.clone());
        decision.response = HttpResponse::multi(&output.urls, route.request, props)?;
    } else if let Some(status) = trace.route_status.filter(|code| *code != 0) {
        decision.response.status = status;
    }
    Ok((decision, output))
}

fn mark_tls_mismatch(decision: &mut HttpDecision) {
    decision.reason = "ERROR";
    decision.detail = Some("DS_TLS_MISMATCH");
}

fn exclude_selected(candidates: &[String], used: &BTreeSet<String>) -> Vec<String> {
    candidates
        .iter()
        .filter(|id| !used.contains(*id))
        .cloned()
        .collect()
}

fn target_placement(
    route: &RouteInputs<'_>,
    id: &str,
    deep: bool,
    decision: &mut HttpDecision,
    trace: &mut RouteTrace,
    key: &str,
    geography: &mut RequestGeography,
) -> LocationDecision {
    let props = route.props(id);
    let mut placement = route
        .resolver
        .resolve_http_in_request(route.view, id, route.request.client_ip, deep, geography)
        .expect("steering target exists in the pinned view");
    let mut retry = false;
    if placement.miss == Some(LocationMiss::GeographicRedirect) {
        let configured = props["geoLimitRedirectURL"]
            .as_str()
            .expect("geographic redirect configured");
        match geo_redirect(route.view, id, configured) {
            GeoRedirect::External => decision.reason = "GEO_REDIRECT",
            GeoRedirect::Invalid => {
                decision.reason = "MISS";
                decision.detail = Some("GEO_NO_CACHE_FOUND");
                placement.miss = Some(LocationMiss::NoGeographicCache);
                retry = true;
            }
            GeoRedirect::SameService => {
                retry = true;
                route.resolver.retry_http_geo_redirect(
                    route.view,
                    id,
                    route.request.client_ip,
                    &mut placement,
                );
            }
        }
    }
    apply_placement(decision, &placement, props, retry, deep);
    trace.attempt(id, deep, &placement, decision.reason, Some(key.into()));
    placement
}

fn order_geographically(route: &RouteInputs<'_>, entry: &str, chosen: &mut [ChosenTarget<'_>]) {
    if !chosen
        .iter()
        .any(|choice| choice.target.coordinates.is_some())
    {
        return;
    }
    let Some(client) =
        route
            .resolver
            .steering_coordinates(route.view, entry, route.request.client_ip)
    else {
        return;
    };
    chosen.sort_by(|left, right| geo_cmp(route.view, client, left, right));
    chosen.sort_by_key(|choice| choice.target.order());
}

fn geo_cmp(
    view: &ServingView,
    client: Coordinates,
    left: &ChosenTarget<'_>,
    right: &ChosenTarget<'_>,
) -> Ordering {
    let (left_origin, right_origin) = match (left.target.coordinates, right.target.coordinates) {
        (Some(left), Some(right)) => (left, right),
        (Some(_), None) => return Ordering::Less,
        (None, Some(_)) => return Ordering::Greater,
        (None, None) => return Ordering::Equal,
    };
    let coordinates = |cache: &Cache| {
        let location = &view.config().locations[&cache.location];
        Coordinates {
            latitude: location.latitude,
            longitude: location.longitude,
        }
    };
    let left_cache = coordinates(left.cache);
    let right_cache = coordinates(right.cache);
    if left_cache == right_cache && left_origin == right_origin {
        return left.target.geo_order.cmp(&right.target.geo_order);
    }
    let left_edge = client.distance_from(left_cache);
    let right_edge = client.distance_from(right_cache);
    let left_total = left_edge + left_cache.distance_from(left_origin);
    let right_total = right_edge + right_cache.distance_from(right_origin);
    left_total
        .total_cmp(&right_total)
        .then_with(|| left_edge.total_cmp(&right_edge))
}

pub(super) fn apply_single_policy(
    route: RouteInputs<'_>,
    decision: &mut HttpDecision,
    trace: &mut RouteTrace,
    id: &str,
    https: bool,
    cache: &Cache,
    geography: &mut RequestGeography,
) -> Result<bool, String> {
    let props = route.props(id);
    let RouteInputs {
        view,
        resolver,
        request,
        context,
    } = route;
    let anonymous = context.policy.anonymous(
        flag(&props["anonymousBlockingEnabled"]),
        request.client_ip,
        context.anonymous,
    );
    if let AnonymousDecision::Blocked { redirect } = anonymous {
        decision.reason = "ANON_BLOCK";
        trace.route_status = Some(403);
        decision.result_url = redirect.map(policy_redirect).transpose()?;
        return Ok(true);
    }
    if flag(&props["regionalGeoBlocking"]) {
        let record = resolver.policy_geo_record(view, id, request.client_ip, geography);
        let regional = context.policy.regional(
            id,
            &request.requested_url,
            request.client_ip,
            record.as_ref(),
            true,
        );
        trace.regional = Some(regional_type(&regional.outcome).into());
        decision.result_url = apply_regional(decision, trace, &regional.outcome)?;
        return match regional.outcome {
            RegionalOutcome::Allowed => Ok(false),
            RegionalOutcome::AlternateCache(path) => {
                decision.result_url = Some(cache_url(
                    request,
                    cache,
                    id,
                    props,
                    https,
                    false,
                    Some(&path),
                )?);
                Ok(true)
            }
            _ => Ok(true),
        };
    }
    Ok(false)
}

fn apply_regional(
    decision: &mut HttpDecision,
    trace: &mut RouteTrace,
    outcome: &RegionalOutcome<'_>,
) -> Result<Option<String>, String> {
    match outcome {
        RegionalOutcome::Allowed => (),
        RegionalOutcome::Denied => {
            decision.reason = "RGDENY";
            decision.detail = Some("REGIONAL_GEO_NO_RULE");
            trace.route_status = Some(520);
        }
        RegionalOutcome::AlternateCache(_) => {
            decision.reason = "RGALT";
            decision.detail = Some("REGIONAL_GEO_ALTERNATE_WITH_CACHE");
        }
        RegionalOutcome::AlternateExternal(url) => {
            decision.reason = "RGALT";
            decision.detail = Some("REGIONAL_GEO_ALTERNATE_WITHOUT_CACHE");
            return policy_redirect(url).map(Some);
        }
    }
    Ok(None)
}

fn policy_redirect(location: &str) -> Result<String, String> {
    url::redirect_target(location)?;
    Ok(url::normalize_scheme(location))
}

fn regional_type(outcome: &RegionalOutcome<'_>) -> &'static str {
    match outcome {
        RegionalOutcome::Allowed => "ALLOWED",
        RegionalOutcome::Denied => "DENIED",
        RegionalOutcome::AlternateExternal(_) => "ALTERNATE_WITHOUT_CACHE",
        RegionalOutcome::AlternateCache(_) => "ALTERNATE_WITH_CACHE",
    }
}
