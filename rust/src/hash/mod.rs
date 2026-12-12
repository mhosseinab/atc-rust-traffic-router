//! Java-compatible cache placement for the pinned UTF-8 router lab.

mod key;
mod rank;

use md5::{Digest, Md5};

pub(crate) use key::decode as decode_form;
pub use key::{AffinityKey, KeyError, PatternError};
pub(crate) use rank::rank_candidates;
pub use rank::{
    Candidate, Dispersion, RankError, Ranked, ShuffleError, closest_point, rank, select,
};

/// The pinned Java runtime gives the unset key the same bytes as an empty key.
/// MD5 is used solely for placement interoperability.
pub fn digest(key: Option<&str>) -> [u8; 16] {
    Md5::digest(key.unwrap_or_default().as_bytes()).into()
}

/// Java interprets the digest as a positive big-endian integer before rounding.
pub fn placement_hash(key: Option<&str>) -> f64 {
    u128::from_be_bytes(digest(key)) as f64
}
