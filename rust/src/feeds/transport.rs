use std::collections::BTreeMap;
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use super::{FeedKind, Published, Publisher, Reject};

#[derive(Clone, Default)]
pub struct Cancellation(Arc<AtomicBool>);

impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn check(&self) -> Result<(), FetchError> {
        if self.is_cancelled() {
            Err(FetchError::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Get,
    Post,
}

/// Bound response and decompression allocation and honor the timeout and cancellation.
/// Return the first HTTP response without redirecting or adding ambient credentials:
/// the monitor and login clients decide how to interpret it.
pub trait Transport {
    fn send(
        &mut self,
        request: &FetchRequest<'_>,
        cancel: &Cancellation,
    ) -> io::Result<FetchResponse>;
}

/// Deliberately prevents accidental debug logging of credentials and cookies.
pub struct FetchRequest<'a> {
    pub method: Method,
    pub url: &'a str,
    pub headers: BTreeMap<&'static str, &'a str>,
    pub body: &'a [u8],
    pub timeout: Duration,
    pub max_bytes: usize,
}

pub struct FetchResponse {
    pub status: u16,
    /// Lowercase header names as exposed by the transport.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum FetchError {
    Cancelled,
    Io(io::Error),
    Status(u16),
    TooLarge,
    Authentication,
    State(Reject),
}

fn bounded_send(
    transport: &mut impl Transport,
    request: &FetchRequest<'_>,
    cancel: &Cancellation,
) -> Result<FetchResponse, FetchError> {
    cancel.check()?;
    let response = transport.send(request, cancel);
    cancel.check()?;
    let response = response.map_err(FetchError::Io)?;
    if response.body.len() > request.max_bytes {
        return Err(FetchError::TooLarge);
    }
    Ok(response)
}

#[derive(Clone, Copy)]
pub struct Intervals {
    pub config_ms: u64,
    pub health_ms: u64,
}

struct Validator {
    host: String,
    modified: String,
}

#[derive(Default)]
struct StreamState {
    next_index: usize,
    checked_ms: Option<u64>,
    validator: Option<Validator>,
}

pub struct MonitorClient {
    bootstrap: Vec<String>,
    pinned: bool,
    state: [StreamState; 2],
    intervals: Intervals,
    timeout: Duration,
}

#[derive(Debug)]
pub enum Poll {
    NotDue,
    Unchanged,
    Published(Published),
}

impl MonitorClient {
    pub fn new(
        bootstrap: &str,
        pinned: bool,
        intervals: Intervals,
        timeout: Duration,
    ) -> Result<Self, Reject> {
        let mut hosts = Vec::new();
        for host in bootstrap
            .split(';')
            .map(str::trim)
            .filter(|host| !host.is_empty())
        {
            if !valid_authority(host) {
                return Err(Reject::Invalid(
                    "invalid bootstrap monitor authority".into(),
                ));
            }
            if !hosts.iter().any(|existing| existing == host) {
                hosts.push(host.to_owned());
            }
        }
        if hosts.is_empty() {
            return Err(Reject::Invalid("no bootstrap monitors".into()));
        }
        Ok(Self {
            bootstrap: hosts,
            pinned,
            state: std::array::from_fn(|_| StreamState::default()),
            intervals,
            timeout,
        })
    }

    pub fn set_pinned(&mut self, pinned: bool) {
        self.pinned = pinned;
    }

    pub fn poll(
        &mut self,
        kind: FeedKind,
        now_ms: u64,
        transport: &mut impl Transport,
        publisher: &mut Publisher,
        cancel: &Cancellation,
    ) -> Result<Poll, FetchError> {
        cancel.check()?;
        let state = &mut self.state[kind.slot()];
        let interval = match kind {
            FeedKind::Config => self.intervals.config_ms,
            FeedKind::Health => self.intervals.health_ms,
        };
        if state
            .checked_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < interval)
        {
            return Ok(Poll::NotDue);
        }
        state.checked_ms = Some(now_ms);

        let selected = if self.pinned || publisher.monitors().is_empty() {
            self.bootstrap.clone()
        } else {
            publisher.monitors().to_vec()
        };

        let mut last = None;
        for _ in 0..selected.len() {
            cancel.check()?;
            let host = &selected[state.next_index % selected.len()];
            state.next_index = (state.next_index % selected.len()) + 1;
            let ticket = publisher
                .begin(kind, host.clone(), now_ms)
                .map_err(FetchError::State)?;
            let conditional = state.validator.as_ref().filter(|value| &value.host == host);
            let path = match kind {
                FeedKind::Config => "/publish/CrConfig?json",
                FeedKind::Health => "/publish/CrStates",
            };
            let url = format!("http://{host}{path}");
            let request = FetchRequest {
                method: Method::Get,
                url: &url,
                headers: conditional
                    .into_iter()
                    .map(|value| ("If-Modified-Since", value.modified.as_str()))
                    .collect(),
                body: &[],
                timeout: self.timeout,
                max_bytes: publisher.max_feed_bytes(),
            };
            let was_conditional = conditional.is_some();
            let outcome = bounded_send(transport, &request, cancel).and_then(|response| {
                match response.status {
                    304 if was_conditional => {
                        publisher.unchanged(&ticket).map_err(FetchError::State)?;
                        Ok(Poll::Unchanged)
                    }
                    200 => {
                        let outcome = match kind {
                            FeedKind::Config => {
                                let candidate = ticket
                                    .prepare_config(response.body, publisher.max_feed_bytes())
                                    .map_err(FetchError::State)?;
                                publisher.commit_config(candidate, now_ms)
                            }
                            FeedKind::Health => {
                                publisher.commit_health(ticket.clone(), response.body, now_ms)
                            }
                        }
                        .map_err(FetchError::State)?;
                        state.validator = response
                            .headers
                            .get("last-modified")
                            .filter(|value| valid_header(value))
                            .map(|value| Validator {
                                host: host.clone(),
                                modified: value.clone(),
                            });
                        Ok(Poll::Published(outcome))
                    }
                    code => Err(FetchError::Status(code)),
                }
            });
            match outcome {
                Ok(poll) => return Ok(poll),
                Err(error) => {
                    let reason = match &error {
                        FetchError::State(reason) => reason.clone(),
                        FetchError::Cancelled => Reject::Stopped,
                        FetchError::TooLarge => Reject::TooLarge,
                        FetchError::Status(code) => {
                            Reject::Invalid(format!("upstream returned HTTP {code}"))
                        }
                        _ => Reject::Invalid("transport failed".into()),
                    };
                    publisher.reject(&ticket, reason);
                    if matches!(
                        error,
                        FetchError::Cancelled | FetchError::State(Reject::Stopped)
                    ) {
                        return Err(error);
                    }
                    last = Some(error);
                }
            }
        }
        Err(last.expect("at least one host is configured"))
    }
}

/// Configurable Traffic Ops login and cookie renewal on an unauthorized response.
struct SessionCookie {
    header: String,
    expires_at: Option<Instant>,
}

pub struct OpsClient {
    login: String,
    auth_json: Vec<u8>,
    cookie: Option<SessionCookie>,
    timeout: Duration,
    max_bytes: usize,
}

impl OpsClient {
    pub fn new(login: String, auth_json: Vec<u8>, timeout: Duration, max_bytes: usize) -> Self {
        Self {
            login,
            auth_json,
            cookie: None,
            timeout,
            max_bytes,
        }
    }

    pub fn get(
        &mut self,
        url: &str,
        transport: &mut impl Transport,
        cancel: &Cancellation,
    ) -> Result<FetchResponse, FetchError> {
        if authority(url) != authority(&self.login) || authority(url).is_none() {
            return Err(FetchError::Authentication);
        }
        if self
            .cookie
            .as_ref()
            .and_then(|cookie| cookie.expires_at)
            .is_some_and(|expires_at| expires_at <= Instant::now())
        {
            self.cookie = None;
        }
        if self.cookie.is_none() {
            self.login(transport, cancel)?;
        }
        let response = self.authorized_get(url, transport, cancel)?;
        let response = if response.status == 401 {
            self.cookie = None;
            self.login(transport, cancel)?;
            self.authorized_get(url, transport, cancel)?
        } else {
            response
        };
        if response.status == 401 {
            self.cookie = None;
        }
        if response.status != 200 && response.status != 304 {
            return Err(FetchError::Status(response.status));
        }
        self.update_cookie(&response);
        Ok(response)
    }

    fn login(
        &mut self,
        transport: &mut impl Transport,
        cancel: &Cancellation,
    ) -> Result<(), FetchError> {
        let response = bounded_send(
            transport,
            &FetchRequest {
                method: Method::Post,
                url: &self.login,
                headers: BTreeMap::from([("Content-Type", "application/json")]),
                body: &self.auth_json,
                timeout: self.timeout,
                max_bytes: self.max_bytes,
            },
            cancel,
        )?;
        if response.status != 200 {
            return Err(FetchError::Authentication);
        }
        self.update_cookie(&response);
        self.cookie
            .as_ref()
            .map(|_| ())
            .ok_or(FetchError::Authentication)
    }

    fn authorized_get(
        &self,
        url: &str,
        transport: &mut impl Transport,
        cancel: &Cancellation,
    ) -> Result<FetchResponse, FetchError> {
        let cookie = self.cookie.as_ref().ok_or(FetchError::Authentication)?;
        bounded_send(
            transport,
            &FetchRequest {
                method: Method::Get,
                url,
                headers: BTreeMap::from([("Cookie", cookie.header.as_str())]),
                body: &[],
                timeout: self.timeout,
                max_bytes: self.max_bytes,
            },
            cancel,
        )
    }

    fn update_cookie(&mut self, response: &FetchResponse) {
        if let Some(value) = response
            .headers
            .get("set-cookie")
            .filter(|value| valid_header(value))
        {
            let mut attributes = value.split(';').map(str::trim);
            let Some(cookie) = attributes.next().filter(|value| !value.is_empty()) else {
                return;
            };
            let Some((name, value)) = cookie.split_once('=') else {
                return;
            };
            let max_age = attributes
                .filter_map(|attribute| attribute.split_once('='))
                .filter(|(key, _)| key.eq_ignore_ascii_case("max-age"))
                .find_map(|(_, value)| value.parse::<i64>().ok());
            if name.is_empty() || value.is_empty() || max_age.is_some_and(|age| age <= 0) {
                self.cookie = None;
                return;
            }
            self.cookie = Some(SessionCookie {
                header: cookie.to_owned(),
                expires_at: max_age
                    .and_then(|age| Instant::now().checked_add(Duration::from_secs(age as u64))),
            });
        }
    }
}

fn authority(url: &str) -> Option<(&str, &str)> {
    let (scheme, address) = url.split_once("://")?;
    let host = address.split('/').next()?;
    if matches!(scheme, "http" | "https") && valid_authority(host) && valid_header(url) {
        Some((scheme, host))
    } else {
        None
    }
}

pub(super) fn valid_authority(host: &str) -> bool {
    !host.is_empty()
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':' | b'[' | b']')
        })
}

fn valid_header(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}
