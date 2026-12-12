//! Java 11 map iteration supplies the input order for stable distance sorting.

use crate::model::CompiledConfig;

fn java_string_hash(id: &str) -> u32 {
    id.encode_utf16().fold(0u32, |hash, ch| {
        hash.wrapping_mul(31).wrapping_add(ch.into())
    })
}

// Linked bins retain insertion order. Java's adversarial collision bins can
// be treeified, whose iteration order is outside the pinned lab evidence.
fn by_bucket(ids: &mut [&str], capacity: usize, hash_offset: u32) {
    ids.sort_by_key(|id| {
        let hash = java_string_hash(id).wrapping_add(hash_offset);
        (hash ^ (hash >> 16)) as usize & (capacity - 1)
    });
}

fn capacity(size: usize, initial: usize) -> usize {
    let mut capacity = initial.max(1).next_power_of_two();
    while size > capacity * 3 / 4 {
        capacity *= 2;
    }
    capacity
}

pub(crate) fn hash_map(ids: &mut [&str]) {
    by_bucket(ids, capacity(ids.len(), 16), 0);
}

pub(super) fn location_ids(config: &CompiledConfig) -> Vec<&str> {
    let mut ids: Vec<_> = config
        .wire
        .get("edgeLocations")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flatten()
        .map(|(id, _)| id.as_str())
        .filter(|id| config.locations.contains_key(*id))
        .collect();
    let set_capacity = capacity(ids.len(), ids.len());
    // ConfigHandler's HashSet<CacheLocation>, CacheRegister's HashMap<String, …>,
    // then the new HashSet<CacheLocation> returned by getCacheLocations().
    by_bucket(&mut ids, set_capacity, 31);
    hash_map(&mut ids);
    by_bucket(&mut ids, set_capacity, 31);
    ids
}
