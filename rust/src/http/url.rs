use std::fmt::Write;
use std::net::Ipv6Addr;

use super::HttpRequest;

pub(super) fn validate_target(path: &str, query: Option<&str>) -> Result<(), String> {
    if !path.starts_with('/') || path.contains(['?', '#']) || !safe_url_text(path) {
        return Err(
            "request.raw_uri must be a control-free absolute path without a query or fragment"
                .into(),
        );
    }
    if query.is_some_and(|query| query.contains('#') || !safe_url_text(query)) {
        return Err("request.query contains an invalid URL character".into());
    }
    Ok(())
}

fn safe_url_text(value: &str) -> bool {
    !value.chars().any(|ch| ch.is_control() || ch == '\\')
}

fn valid_host(host: &str) -> bool {
    if let Some(address) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        return address.parse::<Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
}

pub(super) fn default_port(https: bool) -> u16 {
    if https { 443 } else { 80 }
}

pub(super) fn build(
    https: bool,
    host: &str,
    port: u16,
    request: &HttpRequest,
    append_query: bool,
) -> Result<String, String> {
    let mut url = authority(https, host, port)?;
    url.push_str(&request.raw_uri);
    if let Some(query) = request.target().query.as_deref().filter(|_| append_query) {
        url.push('?');
        url.push_str(query);
    }
    Ok(url)
}

fn authority(https: bool, host: &str, port: u16) -> Result<String, String> {
    if !valid_host(host) {
        return Err("invalid HTTP redirect host".into());
    }
    let mut url = if https {
        "https://".to_owned()
    } else {
        "http://".to_owned()
    };
    url.push_str(host);
    if port != default_port(https) {
        write!(url, ":{port}").expect("writing to String is infallible");
    }
    Ok(url)
}

pub(super) fn build_alternate(
    https: bool,
    host: &str,
    port: u16,
    path: &str,
) -> Result<String, String> {
    if !path.starts_with('/') || !safe_url_text(path) {
        return Err("invalid relative regional redirect".into());
    }
    let mut url = authority(https, host, port)?;
    url.push_str(path);
    Ok(url)
}

/// The HTTP URL parts needed to classify a configured geographic redirect and
/// apply the same literal Spring query rewriting to all output locations.
pub(super) struct Redirect<'a> {
    authority_end: usize,
    pub host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    fragment: Option<&'a str>,
}

pub(super) fn redirect_target(url: &str) -> Result<Redirect<'_>, String> {
    let invalid = || "invalid absolute HTTP redirect URL".to_owned();
    if !safe_url_text(url) {
        return Err(invalid());
    }
    let (scheme, tail) = url.split_once("://").ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid());
    }
    let end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
    let authority = &tail[..end];
    let host_end = if authority.starts_with('[') {
        authority.find(']').ok_or_else(invalid)? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let host = &authority[..host_end];
    if !valid_host(host) {
        return Err(invalid());
    }
    let port = &authority[host_end..];
    if !port.is_empty()
        && port
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .is_none()
    {
        return Err(invalid());
    }
    let (path_query, fragment) = tail[end..]
        .split_once('#')
        .map_or((&tail[end..], None), |(path, fragment)| {
            (path, Some(fragment))
        });
    let (path, query) = path_query
        .split_once('?')
        .map_or((path_query, None), |(path, query)| (path, Some(query)));
    Ok(Redirect {
        authority_end: scheme.len() + 3 + end,
        host,
        path,
        query,
        fragment,
    })
}

/// Java URL canonicalizes the protocol even when the remaining URI stays raw.
pub(super) fn normalize_scheme(url: &str) -> String {
    let (scheme, tail) = url
        .split_once("://")
        .expect("validated an absolute redirect URL");
    format!("{}://{tail}", scheme.to_ascii_lowercase())
}

pub(super) fn strip_special_query(url: &str) -> Result<String, String> {
    let target = redirect_target(url)?;
    let mut result = url[..target.authority_end].to_owned();
    uri_quote(&mut result, target.path, false);
    // Spring groups all values of each literal name by its first occurrence.
    let mut groups = Vec::<(&str, Vec<Option<&str>>)>::new();
    for (name, value) in target.query.into_iter().flat_map(|query| {
        query
            .split('&')
            .map(|pair| query_pair(pair.trim_start_matches('=')))
    }) {
        if matches!(name, "" | "fakeClientIpAddress" | "trred") {
            continue;
        }
        if let Some((_, values)) = groups.iter_mut().find(|(key, _)| *key == name) {
            values.push(value);
        } else {
            groups.push((name, vec![value]));
        }
    }
    let mut separator = '?';
    for (name, values) in groups {
        for value in values {
            result.push(separator);
            separator = '&';
            uri_quote(&mut result, name, true);
            if let Some(value) = value {
                result.push('=');
                uri_quote(&mut result, value, true);
            }
        }
    }
    if let Some(fragment) = target.fragment {
        result.push('#');
        uri_quote(&mut result, fragment, true);
    }
    Ok(result)
}

fn uri_quote(output: &mut String, text: &str, query_or_fragment: bool) {
    for ch in text.chars() {
        let allowed = !ch.is_ascii() && !ch.is_whitespace()
            || ch.is_ascii_alphanumeric()
            || "-_.!~*'();/:@&=+$,".contains(ch)
            || (query_or_fragment && "?[]".contains(ch));
        if allowed {
            output.push(ch);
        } else {
            for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                write!(output, "%{byte:02X}").expect("writing to String is infallible");
            }
        }
    }
}

fn query_pairs(query: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    query.split('&').map(query_pair)
}

fn query_pair(pair: &str) -> (&str, Option<&str>) {
    pair.split_once('=')
        .map_or((pair, None), |(key, value)| (key, Some(value)))
}

pub(super) fn parameter(query: Option<&str>, name: &[u8]) -> Option<Vec<u8>> {
    let (_, value) =
        query_pairs(query?).find(|(key, _)| form_bytes(key).as_deref() == Some(name))?;
    form_bytes(value.unwrap_or_default())
}

fn form_bytes(text: &str) -> Option<Vec<u8>> {
    let mut bytes = text.bytes();
    let mut result = Vec::with_capacity(text.len());
    while let Some(byte) = bytes.next() {
        result.push(match byte {
            b'+' => b' ',
            b'%' => {
                (char::from(bytes.next()?).to_digit(16)? * 16
                    + char::from(bytes.next()?).to_digit(16)?) as u8
            }
            byte => byte,
        });
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_redirect_only_normalizes_its_scheme() {
        let destination = "HTTPS://Restriction.example.test:8443/denied%2fregion?reason=limited";
        assert!(redirect_target(destination).is_ok());
        assert_eq!(
            normalize_scheme(destination),
            "https://Restriction.example.test:8443/denied%2fregion?reason=limited"
        );
    }
}
