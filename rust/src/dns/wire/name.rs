use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

/// An absolute DNS name. Equality is ASCII case-insensitive while original
/// label bytes are retained for echoing the question.
#[derive(Clone, Debug)]
pub struct Name(pub(super) Vec<Vec<u8>>);

impl Name {
    pub(crate) fn labels(&self) -> &[Vec<u8>] {
        &self.0
    }

    pub fn is_subdomain_of(&self, origin: &Self) -> bool {
        self.0
            .len()
            .checked_sub(origin.0.len())
            .is_some_and(|offset| {
                self.0[offset..]
                    .iter()
                    .zip(&origin.0)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
            })
    }

    pub fn parent(&self) -> Option<Self> {
        self.0.get(1..).map(|labels| Self(labels.to_vec()))
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn from_labels(labels: Vec<Vec<u8>>) -> Result<Self, NameError> {
        let wire_size = labels.iter().map(|label| label.len() + 1).sum::<usize>() + 1;
        if wire_size > 255
            || labels
                .iter()
                .any(|label| label.is_empty() || label.len() > 63)
        {
            return Err(NameError);
        }
        Ok(Self(labels))
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.is_subdomain_of(other)
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.len().hash(state);
        for label in &self.0 {
            label.len().hash(state);
            for byte in label {
                byte.to_ascii_lowercase().hash(state);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameError;

impl fmt::Display for NameError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("invalid DNS name")
    }
}

impl std::error::Error for NameError {}

impl FromStr for Name {
    type Err = NameError;

    fn from_str(text: &str) -> Result<Self, NameError> {
        if text == "." {
            return Ok(Self(Vec::new()));
        }
        if text.is_empty() || !text.is_ascii() {
            return Err(NameError);
        }
        let mut bytes = text.bytes();
        let mut labels = Vec::new();
        let mut label = Vec::new();
        while let Some(byte) = bytes.next() {
            match byte {
                b'.' if !label.is_empty() => labels.push(std::mem::take(&mut label)),
                b'.' => return Err(NameError),
                b'\\' => {
                    let escaped = bytes.next().ok_or(NameError)?;
                    if escaped.is_ascii_digit() {
                        let b = bytes.next().filter(u8::is_ascii_digit).ok_or(NameError)?;
                        let c = bytes.next().filter(u8::is_ascii_digit).ok_or(NameError)?;
                        let value = u16::from(escaped - b'0') * 100
                            + u16::from(b - b'0') * 10
                            + u16::from(c - b'0');
                        label.push(u8::try_from(value).map_err(|_| NameError)?);
                    } else {
                        label.push(escaped);
                    }
                }
                0..=32 | 127 => return Err(NameError),
                value => label.push(value),
            }
        }
        if !label.is_empty() {
            labels.push(label);
        }
        Self::from_labels(labels)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return output.write_str(".");
        }
        for label in &self.0 {
            for byte in label {
                match byte {
                    b'.' | b'\\' => write!(output, "\\{}", char::from(*byte))?,
                    33..=126 => write!(output, "{}", char::from(*byte))?,
                    _ => write!(output, "\\{byte:03}")?,
                }
            }
            output.write_str(".")?;
        }
        Ok(())
    }
}
