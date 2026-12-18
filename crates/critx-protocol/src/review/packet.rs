//! Extract packet review items and expand changed elements through their graph.
mod review;
use super::{Code, Error};
use critx_wire::{
    Digest, canonical_value_bytes,
    packet::{Packet, RelationRow, Table, VocabularyProfile},
};
pub use review::{
    CoveringReview, PacketReview, ReviewDelta, ReviewInputs, Statement, WaiverSource, delta,
    review_set,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
/// One item of a packet for comparison: an occurrence, which
/// stands for its frame when it has elements, or an element.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub digest: Digest,
    pub verified: bool,
}

/// The entries of a packet by identifier: every member of the declaration
/// a rule can read, the rows the item carries or is the source of, and
/// whether its bytes verify now.
/// # Errors
/// Returns a refusal if a declaration cannot be encoded canonically.
pub fn entries(
    packet: &Packet,
    verified: &dyn Fn(usize) -> bool,
) -> Result<BTreeMap<String, Entry>, Error> {
    let rows = |id: &str| -> Vec<Value> {
        let mut rows: Vec<&RelationRow> = packet
            .relations
            .iter()
            .filter(|row| row.carrier == id || row.source == id)
            .collect();
        rows.sort_by(|left, right| left.id.cmp(&right.id));
        rows.into_iter().map(RelationRow::declaration).collect()
    };
    let digest = |value: &Value| canonical_value_bytes(value).map(|b| Digest::from_bytes(&b));
    let mut out = BTreeMap::new();
    for (index, occurrence) in packet.occurrences.iter().enumerate() {
        let verified = verified(index);
        let mut declaration = occurrence.declaration();
        if let (false, Some(map)) = (occurrence.elements.is_empty(), declaration.as_object_mut()) {
            // An occurrence with elements stands for its frame: it is
            // changed when its frame digest differs, or its declaration
            // differs in anything but `sha256`, `bytes` and its elements.
            for member in ["sha256", "bytes", "elements"] {
                map.remove(member);
            }
        }
        out.insert(
            occurrence.id.clone(),
            Entry {
                digest: digest(
                    &json!({"declaration": declaration, "relations": rows(&occurrence.id)}),
                )?,
                verified,
            },
        );
        for element in &occurrence.elements {
            // An element is identified by its `id` and is changed when its
            // digest, or its kind or role, its own or inherited from its
            // occurrence, differs: they decide its class and the relations
            // it may have. Its pointer may move.
            let (kind_name, kind, role) = occurrence.element_class(element);
            out.insert(
                element.id.clone(),
                Entry {
                    digest: digest(&json!({
                        "element": element.sha256,
                        "kind": kind,
                        "kind_name": kind_name,
                        "role": role,
                        "relations": rows(&element.id),
                    }))?,
                    verified,
                },
            );
        }
    }
    Ok(out)
}
/// Include dependencies affected through either revision, including deletions.
/// # Errors
/// Refuses invalid relation tables or an impact calculation beyond the packet limits.
pub fn affected(
    base: Option<&Packet>,
    head: &Packet,
    profile: Option<&VocabularyProfile>,
) -> Result<BTreeSet<String>, Error> {
    let before = base
        .map(|p| entries(p, &|_| true))
        .transpose()?
        .unwrap_or_default();
    let after = entries(head, &|_| true)?;
    let mut changed: BTreeSet<_> = before
        .keys()
        .chain(after.keys())
        .filter(|id| before.get(*id) != after.get(*id))
        .cloned()
        .collect();
    let mut affected = BTreeSet::new();
    for packet in base.into_iter().chain(std::iter::once(head)) {
        let table = Table::of(packet, profile);
        table.admit(packet).map_err(|e| {
            Error::new(
                if e.code == "limit_exceeded" {
                    Code::Limit
                } else {
                    Code::InvalidRelationship
                },
                None,
                format!("/relations/{}", e.row),
            )
        })?;
        let ids: Vec<_> = changed.iter().filter_map(|s| table.id(s)).collect();
        let impact = table
            .impact(&ids)
            .map_err(|_limit| Error::new(Code::Limit, None, "/relations"))?;
        affected.extend(
            impact
                .into_iter()
                .filter_map(|i| table.name(i).map(str::to_owned)),
        );
    }
    affected.append(&mut changed);
    Ok(affected)
}
