use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Instant;

use traffic_router::feeds::{Cancellation, FetchRequest, FetchResponse, Method, Transport};

const MAX_HEAD: usize = 32 * 1024;

pub(super) struct LoopbackHttp;

impl Transport for LoopbackHttp {
    fn send(
        &mut self,
        request: &FetchRequest<'_>,
        cancellation: &Cancellation,
    ) -> io::Result<FetchResponse> {
        let (host, path) = request
            .url
            .strip_prefix("http://")
            .and_then(|url| url.split_once('/'))
            .ok_or_else(invalid_http)?;
        let address: SocketAddr = host.parse().map_err(|_| invalid_http())?;
        if !address.ip().is_loopback() || path.bytes().any(|byte| !byte.is_ascii_graphic()) {
            return Err(invalid_http());
        }
        let deadline = Instant::now() + request.timeout;
        let mut socket = TcpStream::connect_timeout(&address, request.timeout)?;
        let method = match request.method {
            Method::Get => "GET",
            Method::Post => "POST",
        };
        let mut head = format!(
            "{method} /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
            request.body.len(),
        );
        for (name, value) in &request.headers {
            if value.contains(['\r', '\n', '\0']) {
                return Err(invalid_http());
            }
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        for block in [head.as_bytes(), request.body] {
            socket.set_write_timeout(Some(remaining(deadline, cancellation)?))?;
            socket.write_all(block)?;
        }

        let mut reader = BufReader::new(socket);
        let mut head = Vec::new();
        loop {
            reader
                .get_mut()
                .set_read_timeout(Some(remaining(deadline, cancellation)?))?;
            let buffer = reader.fill_buf()?;
            if buffer.is_empty() || head.len() == MAX_HEAD {
                return Err(invalid_http());
            }
            let part = &buffer[..buffer.len().min(MAX_HEAD - head.len())];
            let mut used = part.len();
            for (index, byte) in part.iter().enumerate() {
                head.push(*byte);
                if head.ends_with(b"\r\n\r\n") {
                    used = index + 1;
                    break;
                }
            }
            reader.consume(used);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let (status, headers) = parse_head(&head)?;
        let length = headers
            .get("content-length")
            .map(|value| value.parse::<usize>())
            .transpose()
            .map_err(|_| invalid_http())?;
        if headers.contains_key("transfer-encoding")
            || headers
                .get("content-encoding")
                .is_some_and(|value| value != "identity")
            || (status == 200 && length.is_none())
        {
            return Err(invalid_http());
        }
        if status == 304 || status == 204 {
            return Ok(FetchResponse {
                status,
                headers,
                body: Vec::new(),
            });
        }
        let length = length.unwrap_or_default();
        if length > request.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trial feed body exceeds configured limit",
            ));
        }
        let mut body = vec![0; length];
        let mut read = 0;
        while read < body.len() {
            reader
                .get_mut()
                .set_read_timeout(Some(remaining(deadline, cancellation)?))?;
            let amount = reader.read(&mut body[read..])?;
            if amount == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "trial feed body ended early",
                ));
            }
            read += amount;
        }
        Ok(FetchResponse {
            status,
            headers,
            body,
        })
    }
}

fn remaining(deadline: Instant, cancellation: &Cancellation) -> io::Result<std::time::Duration> {
    if cancellation.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "trial transfer cancelled",
        ));
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "trial feed deadline exceeded"))
}

fn parse_head(head: &[u8]) -> io::Result<(u16, BTreeMap<String, String>)> {
    let text = std::str::from_utf8(head).map_err(|_| invalid_http())?;
    let mut lines = text.trim_end_matches("\r\n").split("\r\n");
    let mut start = lines
        .next()
        .ok_or_else(invalid_http)?
        .split_ascii_whitespace();
    if !matches!(start.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(invalid_http());
    }
    let status: u16 = start
        .next()
        .ok_or_else(invalid_http)?
        .parse()
        .map_err(|_| invalid_http())?;
    if !(200..=599).contains(&status) {
        return Err(invalid_http());
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(invalid_http)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid_http());
        }
        if headers
            .insert(name.to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
            && name.eq_ignore_ascii_case("content-length")
        {
            return Err(invalid_http());
        }
    }
    Ok((status, headers))
}

fn invalid_http() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid loopback trial HTTP framing",
    )
}
