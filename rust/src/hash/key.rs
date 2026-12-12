use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str;

use regex::{Regex, RegexBuilder};
use serde_json::Value;

#[derive(Debug)]
enum PathSelection {
    Omit,
    Raw,
    Capture(Regex),
}

/// Precompiled key extraction rules. The query policy uses decoded names.
#[derive(Debug)]
pub struct AffinityKey {
    path: PathSelection,
    significant: BTreeSet<String>,
}

#[derive(Debug)]
pub struct PatternError {
    pub expression: String,
    pub reason: String,
}

impl fmt::Display for PatternError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "consistentHashRegex {:?}: {}",
            self.expression, self.reason
        )
    }
}

impl std::error::Error for PatternError {}

#[derive(Debug, Eq, PartialEq)]
pub enum KeyError {
    InvalidEscape,
    MissingQueryName,
}

impl fmt::Display for KeyError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEscape => write!(out, "invalid percent escape in affinity query"),
            Self::MissingQueryName => {
                write!(out, "affinity query parameter has no name after splitting")
            }
        }
    }
}

impl std::error::Error for KeyError {}

impl AffinityKey {
    /// Compile the effective Java field. None models an explicitly unset
    /// runtime regex, while Some("") retains the request path.
    pub fn new(
        pattern: Option<&str>,
        significant: impl IntoIterator<Item = String>,
    ) -> Result<Self, PatternError> {
        let path = match pattern {
            None => PathSelection::Omit,
            Some("") => PathSelection::Raw,
            Some(expression) => {
                let pattern = compile_capture(expression).map_err(|reason| PatternError {
                    expression: expression.to_owned(),
                    reason,
                })?;
                PathSelection::Capture(pattern)
            }
        };
        let significant = significant
            .into_iter()
            .filter(|name| !name.is_empty())
            .collect();
        Ok(Self { path, significant })
    }

    /// The Java constructor reads omitted and null regex fields as empty strings.
    pub fn from_service(service: &Value) -> Result<Self, PatternError> {
        let field = &service["consistentHashRegex"];
        let scalar;
        let expression = match field {
            Value::String(value) => value.as_str(),
            Value::Bool(_) | Value::Number(_) => {
                scalar = field.to_string();
                &scalar
            }
            _ => "",
        };
        let names = service["consistentHashQueryParams"].as_array();
        let names = names.into_iter().flatten().filter_map(|value| match value {
            Value::String(value) => Some(value.clone()),
            Value::Bool(_) | Value::Number(_) | Value::Null => Some(value.to_string()),
            _ => None,
        });
        Self::new(Some(expression), names)
    }

    /// Hash inputs use the raw request target before output query stripping.
    pub fn extract(&self, path: &str, query: Option<&str>) -> Result<String, KeyError> {
        let mut key = String::new();
        if !path.is_empty() {
            match &self.path {
                PathSelection::Omit => {}
                PathSelection::Raw => key.push_str(path),
                PathSelection::Capture(pattern) => {
                    if let Some(matches) = pattern.captures(path).filter(|m| m.len() > 1) {
                        for index in 1..matches.len() {
                            key.push_str(
                                matches
                                    .get(index)
                                    .map_or("null", |capture| capture.as_str()),
                            );
                        }
                    } else {
                        key.push_str(path);
                    }
                }
            }
        }
        let Some(query) = query.filter(|query| !query.is_empty() && !self.significant.is_empty())
        else {
            return Ok(key);
        };
        // TreeSet uses UTF-16 ordering, including when a decoded name contains an
        // astral character that sorts before a higher BMP code point.
        let mut values = BTreeMap::new();
        for parameter in query.split('&').filter(|part| !part.is_empty()) {
            let encoded = parameter.trim_end_matches('=');
            if encoded.is_empty() {
                return Err(KeyError::MissingQueryName);
            }
            let mut fields = encoded.split('=').map(decode);
            let name = fields.next().expect("nonempty encoded parameter")?;
            let significant = self.significant.contains(&name);
            let mut value = name;
            for field in fields {
                let field = field?;
                if significant {
                    value.push('=');
                    value.push_str(&field);
                }
            }
            if significant {
                values.insert(value.encode_utf16().collect::<Vec<_>>(), value);
            }
        }
        for value in values.into_values() {
            key.push_str(&value);
        }
        Ok(key)
    }
}

pub(crate) fn decode(input: &str) -> Result<String, KeyError> {
    let mut output = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '+' => output.push(' '),
            '%' => {
                let mut bytes = vec![escaped_byte(&mut chars)?];
                while chars.next_if_eq(&'%').is_some() {
                    bytes.push(escaped_byte(&mut chars)?);
                }
                decode_java_utf8(&bytes, &mut output);
            }
            _ => output.push(ch),
        }
    }
    Ok(output)
}

fn escaped_byte(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<u8, KeyError> {
    let high = chars.next().ok_or(KeyError::InvalidEscape)?;
    let low = chars
        .next()
        .and_then(hex_digit)
        .ok_or(KeyError::InvalidEscape)?;
    match high {
        '+' => Ok(low),
        '-' if low == 0 => Ok(0),
        _ => hex_digit(high)
            .map(|digit| digit * 16 + low)
            .ok_or(KeyError::InvalidEscape),
    }
}

// The starts of decimal digit blocks accepted by pinned Java 11 Character.digit(char, 10).
// AffinityEvidence records the table from the JDK so the parity test can check it.
const JAVA_BMP_DECIMAL_STARTS: &[u16] = &[
    0x0030, 0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6,
    0x0d66, 0x0de6, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80,
    0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0,
    0xff10,
];

fn hex_digit(ch: char) -> Option<u8> {
    if let Some(value) = ch.to_digit(16) {
        return Some(value as u8);
    }
    match ch {
        'Ａ'..='Ｆ' => return Some((u32::from(ch) - u32::from('Ａ')) as u8 + 10),
        'ａ'..='ｆ' => return Some((u32::from(ch) - u32::from('ａ')) as u8 + 10),
        _ => {}
    }
    // URLDecoder parses exactly two UTF-16 code units; neither can be a
    // supplementary scalar, even if it is a digit in the JDK's int overload.
    let unit = u16::try_from(u32::from(ch)).ok()?;
    let after_start = JAVA_BMP_DECIMAL_STARTS.partition_point(|start| *start <= unit);
    let offset = unit - JAVA_BMP_DECIMAL_STARTS[after_start.checked_sub(1)?];
    (offset < 10).then_some(offset as u8)
}

fn decode_java_utf8(mut bytes: &[u8], output: &mut String) {
    loop {
        match str::from_utf8(bytes) {
            Ok(rest) => {
                output.push_str(rest);
                return;
            }
            Err(error) => {
                let (valid, invalid) = bytes.split_at(error.valid_up_to());
                output.push_str(str::from_utf8(valid).expect("validated UTF-8 prefix"));
                output.push('�');
                // Java groups a UTF-8 encoded surrogate and its continuation
                // bytes into one malformed sequence.
                let discarded = if matches!(invalid, [0xed, 0xa0..=0xbf, ..]) {
                    if matches!(invalid.get(2), Some(0x80..=0xbf)) {
                        3
                    } else {
                        2
                    }
                } else {
                    error.error_len().unwrap_or(invalid.len())
                };
                bytes = &invalid[discarded..];
            }
        }
    }
}

fn compile_capture(expression: &str) -> Result<Regex, String> {
    let mut translated = String::new();
    let mut chars = expression.chars().peekable();
    let mut in_class = false;
    let mut nested = Vec::new();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let next = chars.next().ok_or("unfinished escape")?;
                if let Some(range) = match next {
                    'd' => Some("0-9"),
                    'w' => Some("A-Za-z0-9_"),
                    's' => Some(r" \t\n\x0B\f\r"),
                    _ => None,
                } {
                    if in_class {
                        translated.push_str(range);
                    } else {
                        translated.push_str(&format!("[{range}]"));
                    }
                } else if matches!(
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
                        | 'n'
                        | 'r'
                        | 't'
                        | 'f'
                        | 'A'
                        | 'z'
                ) {
                    translated.extend(['\\', next]);
                } else {
                    return Err(format!("unsupported Java escape \\{next}"));
                }
            }
            '[' if !in_class => {
                in_class = true;
                translated.push(ch);
            }
            ']' if in_class => {
                in_class = false;
                translated.push(ch);
            }
            '[' if in_class => return Err("unsupported nested Java character class".into()),
            '&' | '-' | '~' if in_class && chars.peek() == Some(&ch) => {
                return Err("unsupported Java character class operator".into());
            }
            '(' if !in_class => {
                // In Java an earlier repetition's capture can be retained when
                // an optional descendant stops participating in a later one.
                let capturing = chars.peek() != Some(&'?');
                if let Some(parent) = nested.last_mut() {
                    *parent |= capturing;
                }
                nested.push(false);
                translated.push(ch);
                if !capturing {
                    chars.next();
                    if chars.next() != Some(':') {
                        return Err("unsupported Java group, flag, or lookaround".into());
                    }
                    translated.push_str("?:");
                }
            }
            ')' if !in_class => {
                if nested.pop().unwrap_or(false) {
                    if matches!(chars.peek(), Some('*' | '+' | '{')) {
                        return Err("unsupported repetition with nested Java captures".into());
                    }
                    if let Some(parent) = nested.last_mut() {
                        *parent = true;
                    }
                }
                translated.push(ch);
            }
            '.' if !in_class => translated.push_str(r"[^\r\n\x{85}\x{2028}\x{2029}]"),
            '$' if !in_class => return Err("unsupported Java end-of-line anchor".into()),
            '*' | '+' | '?' | '}' if !in_class && chars.peek() == Some(&'+') => {
                return Err("unsupported Java possessive quantifier".into());
            }
            _ => translated.push(ch),
        }
    }
    RegexBuilder::new(&translated)
        .size_limit(1024 * 1024)
        .build()
        .map_err(|error| error.to_string())
}
