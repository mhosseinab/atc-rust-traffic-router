//! Bounded HTTP/1.x listener for local routing and downstream endpoints.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroU16;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::listener_socket;
use crate::tcp_accept::{AcceptLoop, AcceptStop, ConnectionWorkers};

use super::{HttpRequest, HttpResponse, is_header_name_byte, url};

const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_IN_FLIGHT: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

pub struct WireRequest {
    pub method: String,
    pub host: String,
    pub raw_uri: String,
    pub path: String,
    pub query: Option<String>,
    pub peer: IpAddr,
    authority: String,
    secure: bool,
    headers: Vec<(String, String)>,
}

impl WireRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn route_request(&self) -> Result<HttpRequest, String> {
        let mut headers = serde_json::Map::new();
        for (name, value) in &self.headers {
            headers
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| json!(value));
        }
        let scheme = if self.secure { "https" } else { "http" };
        HttpRequest::from_json(&json!({
            "path": self.path,
            "raw_uri": self.raw_uri,
            "requested_url": format!("{scheme}://{}{}", self.authority, self.raw_uri),
            "query": self.query,
            "host": self.host,
            "client_ip": self.peer.to_string(),
            "secure": self.secure,
            "headers": headers,
        }))
    }
}

pub struct WireResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl WireResponse {
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: vec![],
            body: vec![],
        }
    }
}

impl From<HttpResponse> for WireResponse {
    fn from(response: HttpResponse) -> Self {
        let mut headers = Vec::new();
        for name in &response.header_order {
            if !name.eq_ignore_ascii_case("Content-Type") {
                headers.extend(
                    response
                        .headers
                        .get(name)
                        .or_else(|| {
                            // Redirects use a canonical key in the offline map.
                            if name.eq_ignore_ascii_case("Location") {
                                response.headers.get("Location")
                            } else {
                                None
                            }
                        })
                        .into_iter()
                        .flatten()
                        .map(|value| (name.clone(), value.clone())),
                );
            }
        }
        let json = response.content_type.as_deref() == Some("application/json");
        if let Some(content_type) = response.content_type {
            headers.push(("Content-Type".into(), content_type));
        }
        // Tomcat represents this internal policy denial as an empty sendError.
        if response.status == 520 {
            headers.push(("Content-Language".into(), "en".into()));
        }
        let mut body = response.body.into_bytes();
        // The pinned connector sends the buffered JSON without the servlet println newline.
        if json && body.last() == Some(&b'\n') {
            body.pop();
        }
        Self {
            status: response.status,
            headers,
            body,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireCompletion {
    StaticBypass,
    Invalid,
    Timeout,
}

pub struct LoopbackServer {
    pub routing: SocketAddr,
    pub management: SocketAddr,
    stop: Option<AcceptStop>,
    stopped: Option<Receiver<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    /// Both ephemeral listeners bind to IPv4 loopback. The management listener
    /// and exact static whitelist bypass the routing handler.
    pub fn bind(
        route: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
        downstream: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::bind_observed(route, downstream, |_, _| {})
    }

    /// Observe routing-port exits that do not invoke the route handler.
    pub fn bind_observed(
        route: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
        downstream: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
        observe: impl Fn(WireCompletion, Duration) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::bind_observed_with_reuse_port(None, route, downstream, observe)
    }

    /// Opt in to a shared routing port on Linux. Management is instance-local.
    pub(crate) fn bind_observed_with_reuse_port(
        shared_port: Option<NonZeroU16>,
        route: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
        downstream: impl Fn(&WireRequest) -> WireResponse + Send + Sync + 'static,
        observe: impl Fn(WireCompletion, Duration) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let routing = listener_socket::loopback_tcp(shared_port)?;
        let management = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        routing.set_nonblocking(true)?;
        management.set_nonblocking(true)?;
        let routing_address = routing.local_addr()?;
        let management_address = management.local_addr()?;
        let (accept, stop) = AcceptLoop::new(MAX_IN_FLIGHT)?;
        let (stopped, shutdown_ack) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("traffic-router-http".into())
            .spawn(move || {
                let handle = |(stream, peer, api_port): (TcpStream, IpAddr, bool)| {
                    serve(
                        stream,
                        peer,
                        |request| {
                            let static_bypass = matches!(
                                request.raw_uri.as_str(),
                                "/crossdomain.xml" | "/clientaccesspolicy.xml"
                            );
                            if api_port || static_bypass {
                                let started = Instant::now();
                                let response = downstream(request);
                                if !api_port {
                                    observe(WireCompletion::StaticBypass, started.elapsed());
                                }
                                response
                            } else {
                                route(request)
                            }
                        },
                        |kind, elapsed| {
                            if !api_port {
                                observe(kind, elapsed);
                            }
                        },
                    );
                };
                thread::scope(|scope| {
                    let workers = ConnectionWorkers::new();
                    'accepting: while !accept.stopped() {
                        let mut accepted = false;
                        // Give each port a turn before draining another round.
                        for (listener, api_port) in [(&routing, false), (&management, true)] {
                            if !accept.has_capacity() || accept.stopped() {
                                break;
                            }
                            let (stream, peer) = match listener.accept() {
                                Ok(connection) => connection,
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        io::ErrorKind::WouldBlock
                                            | io::ErrorKind::Interrupted
                                            | io::ErrorKind::ConnectionAborted
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => {
                                    if accept.wait_to_retry().is_err() {
                                        break 'accepting;
                                    }
                                    accepted = true;
                                    continue;
                                }
                            };
                            let slot = accept.reserve().expect("single accept thread");
                            accepted = true;
                            workers.dispatch(scope, (stream, peer.ip(), api_port), slot, &handle);
                        }
                        if !accepted {
                            let available = accept.has_capacity();
                            if accept
                                .wait(
                                    available.then_some(&routing),
                                    available.then_some(&management),
                                )
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    drop((routing, management));
                    let _ = stopped.send(());
                });
            })?;
        Ok(Self {
            routing: routing_address,
            management: management_address,
            stop: Some(stop),
            stopped: Some(shutdown_ack),
            thread: Some(thread),
        })
    }

    pub fn begin_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.stop();
        }
    }

    pub fn stop_accepting(&mut self) {
        self.begin_stop();
        if let Some(stopped) = self.stopped.take() {
            let _ = stopped.recv();
        }
    }

    /// Close both listeners before waiting for accepted requests to finish.
    pub fn shutdown(mut self) -> thread::Result<()> {
        self.stop_accepting();
        self.thread.take().expect("server thread owned").join()
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop_accepting();
    }
}

fn serve(
    mut stream: TcpStream,
    peer: IpAddr,
    handle: impl FnOnce(&WireRequest) -> WireResponse,
    observe: impl FnOnce(WireCompletion, Duration),
) {
    let started = Instant::now();
    if stream.set_write_timeout(Some(IO_TIMEOUT)).is_err() {
        return;
    }
    let (version, head, mut response) = match read_request(&mut stream, peer) {
        Ok((version, request)) => (version, request.method == "HEAD", handle(&request)),
        Err(Some(status)) => {
            let kind = if status == 408 {
                WireCompletion::Timeout
            } else {
                WireCompletion::Invalid
            };
            observe(kind, started.elapsed());
            (1, false, WireResponse::empty(status))
        }
        Err(None) => return,
    };
    if !valid_response(&response) {
        response = WireResponse::empty(500);
    }
    let _ = write_response(&mut stream, version, head, true, response);
}

fn read_request(stream: &mut TcpStream, peer: IpAddr) -> Result<(u8, WireRequest), Option<u16>> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut buffer = [0; MAX_HEAD];
    let mut len = 0;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Some(408))?;
        stream
            .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
            .map_err(|_| None)?;
        match stream.read(&mut buffer[len..]) {
            Ok(0) => return Err(None),
            Ok(read) => len += read,
            Err(ref error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Some(408));
            }
            Err(_) => return Err(None),
        }
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&buffer[..len]) {
            Ok(httparse::Status::Complete(_)) => {
                return parse_request(request, peer).ok_or(Some(400));
            }
            Ok(httparse::Status::Partial) if len < MAX_HEAD => (),
            Ok(httparse::Status::Partial) | Err(httparse::Error::TooManyHeaders) => {
                return Err(Some(431));
            }
            Err(_) => return Err(Some(400)),
        }
    }
}

/// Reuse the same HTTP head parser and response serializer over a secure stream.
/// Buffered bytes after one request remain available to the next request.
pub(crate) fn serve_secure<S: Read + Write>(
    stream: S,
    peer: IpAddr,
    read_timeout: impl Fn(&mut S, Duration) -> io::Result<()>,
    handle: impl Fn(&WireRequest) -> WireResponse,
) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    loop {
        let (version, request) = match secure_head(&mut stream, peer, &read_timeout) {
            Ok(request) => request,
            Err(Some(status)) => {
                return write_response(
                    stream.get_mut(),
                    1,
                    false,
                    true,
                    WireResponse::empty(status),
                );
            }
            Err(None) => return Ok(()),
        };
        let mut response = handle(&request);
        let invalid = !valid_response(&response);
        if invalid {
            response = WireResponse::empty(500);
        }
        let close = invalid
            || version == 0
            || request.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("Connection")
                    && value
                        .split(',')
                        .any(|option| option.trim().eq_ignore_ascii_case("close"))
            });
        write_response(
            stream.get_mut(),
            version,
            request.method == "HEAD",
            close,
            response,
        )?;
        stream.get_mut().flush()?;
        if close {
            return Ok(());
        }
    }
}

fn secure_head<S: Read>(
    stream: &mut BufReader<S>,
    peer: IpAddr,
    read_timeout: &impl Fn(&mut S, Duration) -> io::Result<()>,
) -> Result<(u8, WireRequest), Option<u16>> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut head = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Some(408))?;
        read_timeout(stream.get_mut(), remaining.max(Duration::from_millis(1)))
            .map_err(|_| None)?;
        let available = match stream.fill_buf() {
            Ok([]) => return Err(None),
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Some(408));
            }
            Err(_) => return Err(None),
        };
        let offset = head.len();
        let amount = available.len().min(MAX_HEAD - offset);
        head.extend_from_slice(&available[..amount]);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&head) {
            Ok(httparse::Status::Complete(end)) => {
                stream.consume(end - offset);
                return parse_request(request, peer).ok_or(Some(400)).map(
                    |(version, mut request)| {
                        request.secure = true;
                        (version, request)
                    },
                );
            }
            Ok(httparse::Status::Partial) if head.len() < MAX_HEAD => stream.consume(amount),
            Ok(httparse::Status::Partial) | Err(httparse::Error::TooManyHeaders) => {
                return Err(Some(431));
            }
            Err(_) => return Err(Some(400)),
        }
    }
}

fn parse_request(request: httparse::Request<'_, '_>, peer: IpAddr) -> Option<(u8, WireRequest)> {
    let target = request.path?;
    let (raw_uri, query) = target
        .split_once('?')
        .map_or((target, None), |(path, query)| (path, Some(query)));
    url::validate_target(raw_uri, query).ok()?;
    let path = decode_path(raw_uri)?;
    let mut authority = None;
    let mut has_content_length = false;
    let mut headers = Vec::new();
    for header in request.headers {
        let value = std::str::from_utf8(header.value).ok()?;
        if header.name.eq_ignore_ascii_case("Host") && authority.replace(value).is_some() {
            return None;
        }
        if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            return None;
        }
        if header.name.eq_ignore_ascii_case("Content-Length") {
            if has_content_length || value != "0" {
                return None;
            }
            has_content_length = true;
        }
        headers.push((header.name.to_owned(), value.to_owned()));
    }
    let authority = authority?;
    if authority.contains(['/', '?', '#']) {
        return None;
    }
    let url = format!("http://{authority}{raw_uri}");
    let host = url::redirect_target(&url).ok()?.host;
    Some((
        request.version?,
        WireRequest {
            method: request.method?.into(),
            host: host.into(),
            authority: authority.into(),
            secure: false,
            raw_uri: raw_uri.into(),
            path,
            query: query.map(str::to_owned),
            peer,
            headers,
        },
    ))
}

fn decode_path(raw: &str) -> Option<String> {
    let mut path = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(mut byte) = bytes.next() {
        if byte == b'%' {
            byte = (bytes.next()? as char).to_digit(16)? as u8 * 16
                + (bytes.next()? as char).to_digit(16)? as u8;
            if byte == b'/' {
                return None;
            }
        }
        if byte.is_ascii_control() || byte == b'\\' {
            return None;
        }
        path.push(byte);
    }
    // Tomcat strips path parameters and normalizes dot segments for servlet matching.
    let path = String::from_utf8(path).ok()?;
    let mut segments = Vec::new();
    for segment in path[1..].split('/') {
        let segment = segment.split(';').next().unwrap_or_default();
        match segment {
            "" | "." => (),
            ".." => {
                segments.pop()?;
            }
            _ => segments.push(segment),
        }
    }
    let mut normalized = format!("/{}", segments.join("/"));
    if !segments.is_empty()
        && path
            .split('/')
            .next_back()
            .is_some_and(|last| matches!(last.split(';').next(), Some("" | "." | "..")))
    {
        normalized.push('/');
    }
    Some(normalized)
}

fn valid_response(response: &WireResponse) -> bool {
    (200..=599).contains(&response.status)
        && response.headers.iter().all(|(name, value)| {
            !name.is_empty()
                && name.bytes().all(is_header_name_byte)
                && value
                    .chars()
                    .all(|ch| ch == '\t' || (!ch.is_control() && ch <= '\u{ff}'))
        })
}

fn write_response(
    stream: &mut impl Write,
    version: u8,
    head: bool,
    close: bool,
    response: WireResponse,
) -> io::Result<()> {
    let mut output = Vec::new();
    write!(output, "HTTP/1.{version} {} \r\n", response.status)?;
    for (name, value) in response.headers {
        if ["Content-Length", "Transfer-Encoding", "Connection"]
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key))
        {
            continue;
        }
        write!(output, "{name}: ")?;
        output.extend(value.chars().map(|ch| ch as u8));
        output.extend_from_slice(b"\r\n");
    }
    if response.status != 204 && response.status != 304 {
        write!(output, "Content-Length: {}\r\n", response.body.len())?;
    }
    if close {
        output.extend_from_slice(b"Connection: close\r\n");
    }
    output.extend_from_slice(b"\r\n");
    stream.write_all(&output)?;
    if !head && response.status != 204 && response.status != 304 {
        stream.write_all(&response.body)?;
    }
    Ok(())
}
