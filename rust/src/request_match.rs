use std::borrow::Cow;
use std::collections::BTreeMap;

use regex::bytes::{Regex, RegexBuilder};

#[derive(Debug, Default)]
pub struct Request {
    pub host: String,
    /// Absent for DNS queries.
    pub http: Option<HttpTarget>,
}

#[derive(Debug, Default)]
pub struct HttpTarget {
    pub path: String,
    pub query: Option<String>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MatchReason {
    Fqdn,
    Matcher,
    NoMatch,
}

#[derive(Debug)]
pub struct Decision<'a> {
    pub service: Option<&'a str>,
    pub matcher_index: Option<usize>,
    pub reason: MatchReason,
}

#[derive(Default, Debug)]
pub struct MatchIndex {
    pub(crate) fqdns: BTreeMap<String, String>,
    pub(crate) ordered: Vec<Matcher>,
}

impl Request {
    pub fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let host = value
            .get("host")
            .and_then(serde_json::Value::as_str)
            .ok_or("request.host must be a string")?
            .to_owned();
        let http = match value.get("http").filter(|value| !value.is_null()) {
            Some(value) => {
                let path = value
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or("request.http.path must be a string")?
                    .to_owned();
                let query = value
                    .get("query")
                    .filter(|value| !value.is_null())
                    .map(|value| {
                        value
                            .as_str()
                            .map(str::to_owned)
                            .ok_or("request.http.query must be a string")
                    })
                    .transpose()?;
                let headers = value
                    .get("headers")
                    .map(|value| {
                        let headers = value
                            .as_object()
                            .ok_or("request.http.headers must be an object")?;
                        headers
                            .iter()
                            .map(|(name, value)| {
                                value
                                    .as_str()
                                    .map(|value| (name.clone(), value.to_owned()))
                                    .ok_or("request.http.headers values must be strings")
                            })
                            .collect::<Result<_, _>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
                Some(HttpTarget {
                    path,
                    query,
                    headers,
                })
            }
            None => None,
        };
        Ok(Self { host, http })
    }
}

impl MatchReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fqdn => "fqdn",
            Self::Matcher => "matcher",
            Self::NoMatch => "no-match",
        }
    }
}

impl MatchIndex {
    pub fn matcher_count(&self) -> usize {
        self.ordered.len()
    }

    pub fn fqdn_count(&self) -> usize {
        self.fqdns.len()
    }

    pub fn matcher_inventory(&self) -> serde_json::Value {
        serde_json::Value::Array(self.ordered.iter().enumerate().map(|(index, matcher)| {
            let clauses: Vec<_> = matcher.clauses.iter().map(|clause| {
                let (kind, header) = match &clause.target {
                    Target::Host => ("HOST", None),
                    Target::Path => ("PATH", None),
                    Target::Header(header) => ("HEADER", Some(header)),
                };
                let mut value = serde_json::json!({"kind": kind, "regex": clause.pattern});
                if let Some(header) = header {
                    value["header"] = serde_json::json!(header);
                }
                value
            }).collect();
            serde_json::json!({"service": matcher.service, "index": index, "clauses": clauses})
        }).collect())
    }

    pub(crate) fn patterns_for<'a>(&'a self, service: &'a str) -> impl Iterator<Item = &'a str> {
        self.ordered
            .iter()
            .filter(move |matcher| matcher.service == service)
            .flat_map(|matcher| matcher.clauses.iter().map(|clause| clause.pattern.as_str()))
    }

    pub fn decide(&self, request: &Request) -> Decision<'_> {
        let host = request.host.to_lowercase();
        if let Some(service) = self.fqdns.get(&host) {
            return Decision {
                service: Some(service),
                matcher_index: None,
                reason: MatchReason::Fqdn,
            };
        }
        let target = request.http.as_ref().map(|http| match &http.query {
            Some(query) => Cow::Owned(format!("{}?{query}", http.path)),
            None => Cow::Borrowed(http.path.as_str()),
        });
        for (index, matcher) in self.ordered.iter().enumerate() {
            if !matcher.clauses.is_empty()
                && matcher.clauses.iter().all(|clause| {
                    let value = match &clause.target {
                        Target::Host => Some(host.as_str()),
                        Target::Path => target.as_deref(),
                        Target::Header(header) => request
                            .http
                            .as_ref()
                            .and_then(|http| http.headers.get(header))
                            .map(String::as_str),
                    };
                    value.is_some_and(|text| clause.regex.is_match(text.as_bytes()))
                })
            {
                return Decision {
                    service: Some(&matcher.service),
                    matcher_index: Some(index),
                    reason: MatchReason::Matcher,
                };
            }
        }
        Decision {
            service: None,
            matcher_index: None,
            reason: MatchReason::NoMatch,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Matcher {
    pub service: String,
    pub clauses: Vec<Clause>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Host,
    Path,
    Header(String),
}

#[derive(Debug)]
pub(crate) struct Clause {
    pub target: Target,
    pub regex: Regex,
    pub pattern: String,
}

/// Compile the supported Java CASE_INSENSITIVE subset. In default Java mode,
/// case folding and shorthand classes are ASCII, while dot consumes Unicode.
pub(crate) fn compile_pattern(pattern: &str) -> Result<Regex, String> {
    compile_pattern_with_case(pattern, true)
}

/// Match the same validated Java subset with the caller's default case mode.
pub(crate) fn compile_pattern_with_case(
    pattern: &str,
    case_insensitive: bool,
) -> Result<Regex, String> {
    let mut translated = String::new();
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    while let Some(ch) = chars.next() {
        match ch {
            '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                return Err("unsupported literal Java line terminator in expression".into());
            }
            '\\' => {
                let next = chars.next().ok_or("unfinished escape")?;
                if !matches!(
                    next,
                    '.' | '-'
                        | '_'
                        | '/'
                        | '['
                        | ']'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '*'
                        | '+'
                        | '?'
                        | '|'
                        | '^'
                        | '$'
                        | '\\'
                        | 'w'
                        | 's'
                        | 'd'
                        | 'n'
                        | 'r'
                        | 't'
                        | 'f'
                        | 'A'
                        | 'z'
                ) {
                    return Err(format!("unsupported Java escape \\{next}"));
                }
                translated.extend(['\\', next]);
            }
            '[' if !in_class => {
                in_class = true;
                if chars.peek() == Some(&'^') {
                    return Err("unsupported negated Java character class".into());
                }
                translated.push(ch);
            }
            ']' if in_class => {
                in_class = false;
                translated.push(ch);
            }
            '[' | '&' if in_class => return Err("unsupported Java class operation".into()),
            '-' | '~' if in_class && chars.peek() == Some(&ch) => {
                return Err("unsupported Java character class operator".into());
            }
            '$' if !in_class => return Err("unsupported Java end-of-line anchor".into()),
            '(' if chars.peek() == Some(&'?') && !in_class => {
                chars.next();
                if chars.next() != Some(':') {
                    return Err("unsupported Java group, flag, or lookaround".into());
                }
                translated.push_str("(?:");
            }
            '.' if !in_class => translated.push_str(r"(?u-i:[^\r\n\x{85}\x{2028}\x{2029}])"),
            '*' | '+' | '?' | '}' if !in_class && chars.peek() == Some(&'+') => {
                return Err("unsupported Java possessive quantifier".into());
            }
            ch if !ch.is_ascii() => {
                if in_class {
                    return Err("unsupported Unicode Java character class".into());
                }
                translated.push_str(&format!(r"(?u-i:\x{{{:x}}})", ch as u32));
            }
            _ => translated.push(ch),
        }
    }
    RegexBuilder::new(&format!(r"\A(?:{translated})\z"))
        .case_insensitive(case_insensitive)
        .unicode(false)
        .size_limit(1024 * 1024)
        .build()
        .map_err(|error| error.to_string())
}
