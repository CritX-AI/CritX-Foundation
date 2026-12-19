//! Latest current row per (unit, origin). The caller has joined the unit and verified the origin's inventory.
use std::collections::BTreeMap;

pub(super) fn record<K: Ord, V>(
    rows: &mut BTreeMap<K, V>,
    key: K,
    value: V,
    matched: bool,
    same_revision: bool,
    same_item: bool,
) -> bool {
    if matched && same_revision && same_item {
        rows.insert(key, value);
        true
    } else {
        false
    }
}
