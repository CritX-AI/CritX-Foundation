//! Packet shapes, caller-selected content readers and facts over bound occurrences.
mod binder;
mod content;
mod element;
mod examine;
mod manifest;
mod plan;
mod profile;
mod read;
mod record;
mod table;

use crate::{Limits, W};
pub use binder::{
    ATTESTATION_FORMAT, Attestation, AttestationResult, BINDER_READER, Binder, Checker, Conclusion,
    DERIVATION_FORMAT, DISCLOSURE_FORMAT, Derivation, DerivationRelation, DisclosureRecord,
    MAX_BINDER_BYTES, ManifestOpening, OPENINGS_FORMAT, OccurrenceRef, Omission, Opening,
    OpeningsRecord, Principal, PrincipalClass, Statement,
};
pub use content::{
    ContentReader, ContentStatement, DIGEST_MENTION_READER, GLOSSARY_READER, GLOSSARY_ROLE, Who,
    mentions_digest,
};
pub use element::{ELEMENT_MARKER, element_digests};
pub use examine::{
    AttestationSources, ClosureFact, ContentFact, FactReason, FileState, PacketFacts, Readers,
    SelectedReader, examine,
};
pub use manifest::{
    DECLARED_READER, Disclosure, Element, Extensions, Interpretation, Kind, MAX_ELEMENTS,
    MAX_NAMES, MAX_NATIVE_BYTES, MAX_OCCURRENCES, MAX_REGIONS, MAX_RELATIONS, Name, Occurrence,
    PACKET_FORMAT, Packet, Region, RelationName, RelationRow, WITHHELD_MARKER, Withheld,
};
pub use plan::{
    Classification, DisclosureMinimum, DisclosurePlan, Experimental, MAX_PINS, MAX_PLAN_ENTRIES,
    PINS_FORMAT, PLAN_FORMAT, PLAN_ROLE, Pin, Plan as AssurancePlan, PlanClass, ReviewBasis,
    ReviewCredits, Rule, Sampled, Selector, TrustPins,
};
pub use profile::{
    DeclarativeReader, KindSpecialization, MAX_PROFILE_ENTRIES, MAX_PROFILE_STATEMENTS,
    MAX_TERM_BYTES, Namespace, PROFILE_FORMAT, PROFILE_ROLE, Pattern, PatternToken,
    Profile as VocabularyProfile, ReferencePattern, RelationSpecialization,
    StatementSpecialization,
};
pub use read::{Defect, MAX_INTEGER, UtcTime};
pub use record::{ByteBinding, ContractBinding, Level};
pub use table::{
    MAX_INFLUENCE_PAIRS, MAX_ITEMS, NotAdmitted, Table, relation_carries_influence, relation_ends,
    relation_is_functional, relation_is_strict, relation_permits,
};

/// # Errors
/// The packet is malformed, violates a shape rule or exceeds a limit.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_packet(
    bytes: &[u8],
    profile: Option<&VocabularyProfile>,
    limits: &Limits,
) -> W<Packet> {
    let mut packet = read_packet_at(bytes, limits, None)?;
    manifest::resolve_names(&mut packet, profile)?;
    Ok(packet)
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the enumerate index is inside the same path list"
)]
fn read_packet_at(bytes: &[u8], limits: &Limits, entry: Option<&crate::Key>) -> W<Packet> {
    use crate::{
        Code, Refusal,
        kernel::{custody, keys},
    };
    let packet = manifest::decode_packet(bytes, limits)?;
    let paths: Vec<_> = entry
        .iter()
        .map(|k| k.as_str().as_bytes())
        .chain(packet.occurrences.iter().map(|o| o.path.as_bytes()))
        .collect();
    if !keys::admit_keys(keys::MAX_KEY_BYTES, keys::MAX_SEGMENT_BYTES, &paths) {
        // Member grammar was checked while decoding; only the citer's key may be invalid.
        if entry.is_some_and(|k| {
            !keys::valid_key(
                keys::MAX_KEY_BYTES,
                keys::MAX_SEGMENT_BYTES,
                k.as_str().as_bytes(),
            )
        }) {
            return Err(Refusal::new(Code::MalformedInput, entry.cloned(), "/key").into());
        }
        for (i, path) in paths.iter().enumerate().skip(usize::from(entry.is_some())) {
            if paths[..i].iter().any(|known| keys::conflicts(known, path)) {
                let row = i - usize::from(entry.is_some());
                return Err(Refusal::new(
                    Code::InvalidRelationship,
                    entry.cloned(),
                    format!("/occurrences/{row}/path"),
                )
                .into());
            }
        }
        return Err(Refusal::new(Code::InvalidRelationship, entry.cloned(), "/occurrences").into());
    }
    // Check directory aliases (Docs/a, docs/b) and caller-selected byte limits as well.
    let mut index = crate::artifacts::KeyIndex::default();
    if let Some(key) = entry {
        index.insert(key.as_str(), &limits.artifacts).map_err(|e| {
            let mut r = Refusal::from(e).at_node("/key");
            r.key = Some(key.clone());
            r
        })?;
    }
    for (i, o) in packet.occurrences.iter().enumerate() {
        index.insert(&o.path, &limits.artifacts).map_err(|e| {
            let mut r = Refusal::from(e).at_node(format!("/occurrences/{i}/path"));
            r.key = entry.cloned();
            r
        })?;
    }
    let profile = custody::Profile {
        max_manifest: MAX_BINDER_BYTES.min(limits.json.max_bytes) as u64,
        max_artifact: limits.artifacts.max_file_bytes,
        max_total: limits.artifacts.max_total_bytes,
        max_sources: limits.artifacts.max_files as u64,
    };
    let sizes: Vec<_> = packet
        .occurrences
        .iter()
        .map(|o| {
            if o.withheld.is_some() {
                0
            } else {
                o.bytes.unwrap_or(0)
            }
        })
        .collect();
    if !custody::admit(&profile, bytes.len() as u64, &sizes) {
        // Parsing has already admitted manifest length and each occurrence's size.
        let name = if sizes.len() >= limits.artifacts.max_files {
            "artifacts/max_files"
        } else {
            "artifacts/max_total_bytes"
        };
        return Err(Refusal::limit(name, entry.cloned(), "/occurrences").into());
    }
    Ok(packet)
}
/// Read a cited packet in its set. Only the citer knows the manifest's own key;
/// compare it with the occurrence paths before treating the packet as a located artifact.
///
/// # Errors
/// The binding fails or the packet is invalid or over a limit.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_bound_packet(
    reference: &crate::RecordRef,
    set: &crate::ArtifactSet<'_>,
    profile: Option<&VocabularyProfile>,
    limits: &Limits,
) -> W<Packet> {
    let mut packet = bound_manifest(reference, set, limits)?;
    manifest::resolve_names(&mut packet, profile)
        .map_err(|e| crate::WireError::from(e).at_key(&reference.key))?;
    Ok(packet)
}
fn bound_manifest(
    reference: &crate::RecordRef,
    set: &crate::ArtifactSet<'_>,
    limits: &Limits,
) -> W<Packet> {
    let bytes = set.bind_expected(reference, PACKET_FORMAT)?;
    read_packet_at(bytes, limits, Some(&reference.key)).map_err(|e| e.at_key(&reference.key))
}

/// # Errors
/// The requested binder cannot be read under the format or its limits.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_binder(
    expected: &str,
    bytes: &[u8],
    profile: Option<&VocabularyProfile>,
    limits: &Limits,
) -> W<Binder> {
    Ok(binder::decode_binder(expected, bytes, profile, limits)?)
}
/// # Errors
/// The assurance plan is malformed or exceeds its limits.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_plan(
    bytes: &[u8],
    profile: Option<&VocabularyProfile>,
    limits: &Limits,
) -> W<AssurancePlan> {
    Ok(plan::decode_plan(bytes, profile, limits)?)
}
/// # Errors
/// The trust pins are malformed or exceed their limits.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_pins(bytes: &[u8], limits: &Limits) -> W<TrustPins> {
    Ok(plan::decode_pins(bytes, limits)?)
}
/// # Errors
/// The vocabulary profile is malformed or exceeds its limits.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_profile(bytes: &[u8], limits: &Limits) -> W<VocabularyProfile> {
    Ok(profile::decode_profile(bytes, limits)?)
}
