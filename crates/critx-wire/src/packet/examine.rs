//! Byte, relation and content facts. No format, role or signature confers authority.
use super::{
    AssurancePlan, BINDER_READER, Binder, ContentReader, ContentStatement, DIGEST_MENTION_READER,
    DeclarativeReader, Defect, GLOSSARY_READER, GLOSSARY_ROLE, Kind, Level, Limits, MAX_ITEMS,
    MAX_OCCURRENCES, Occurrence, OccurrenceRef, PLAN_ROLE, PROFILE_ROLE, Packet, RelationName,
    RelationRow, Table, VocabularyProfile, W, Who, binder::unhex32, bound_manifest,
    content::binder_statements, element, manifest, read_binder, read_plan, read_profile,
};
use crate::{
    ArtifactSet, Code, Digest, Key, Refusal,
    kernel::{
        Sha256,
        closure::{self, Edge, Occ, Ref},
        disclosure,
        outcome::CheckOutcome,
    },
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A key selects a pure reader and its expected declaration, never the reverse.
#[derive(Clone, Copy)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum SelectedReader<'a> {
    Binder {
        format: &'a str,
    },
    DigestMention,
    Declarative(&'a DeclarativeReader),
    Content {
        id: &'a str,
        reader: &'a dyn ContentReader,
    },
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl<'a> SelectedReader<'a> {
    fn id(self) -> &'a str {
        match self {
            Self::Binder { .. } => BINDER_READER,
            Self::DigestMention => DIGEST_MENTION_READER,
            Self::Declarative(reader) => &reader.reader_id,
            Self::Content { id, .. } => id,
        }
    }
}
impl std::fmt::Debug for SelectedReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SelectedReader").field(&self.id()).finish()
    }
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub type Readers<'a> = BTreeMap<Key, SelectedReader<'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum FileState<'a> {
    Verified(&'a [u8]),
    Missing,
    BindingMismatch,
    Withheld,
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl<'a> FileState<'a> {
    #[must_use]
    pub fn bytes(self) -> Option<&'a [u8]> {
        if let Self::Verified(bytes) = self {
            Some(bytes)
        } else {
            None
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum FactReason {
    UnmappedName,
    UndeclaredOccurrence,
    UnstatedRelation,
    WithheldSubject,
    DigestNotMentioned,
    DigestDiffers,
    LengthDiffers,
    UndeclaredRelation,
    FormatMismatch,
    UnreadableCarrier,
    UndeclaredMention,
    UnmentionedRelation,
    KindMismatch,
    NotJson,
    ElementUnresolved,
    ElementDigestDiffers,
    FrameDigestDiffers,
    OpaqueHolder,
    MissingFile,
    BindingMismatch,
    Withheld,
    WithheldRegion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum ContentFact {
    Agrees,
    Differs(FactReason),
    Unknown(FactReason),
}
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum ClosureFact {
    Bound(Vec<usize>),
    Withheld,
    Unresolved(closure::Refusal),
}

/// Indices refer to the original packet's occurrence order. Only Verified exposes bytes.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct PacketFacts<'a> {
    pub files: Vec<FileState<'a>>,
    pub profile: Option<VocabularyProfile>,
    pub plan: Option<AssurancePlan>,
    pub glossary: Option<usize>,
    pub binders: BTreeMap<usize, Binder>,
    pub elements: BTreeMap<usize, Result<(), FactReason>>,
    pub content: BTreeMap<usize, ContentFact>,
    pub statements: BTreeMap<usize, Vec<ContentStatement>>,
    pub attestations: BTreeMap<usize, AttestationSources<'a>>,
    pub functional: bool,
    pub acyclic: bool,
    pub closures: BTreeMap<String, ClosureFact>,
}
fn kernel_digest(digest: Option<&Digest>) -> Sha256 {
    digest
        .and_then(|digest| unhex32(digest.as_str().trim_start_matches("sha256:")))
        .map_or(Sha256::ZERO, Sha256::from_bytes)
}

/// The occurrence table as the kernels read it: identifiers and roles as
/// numbers, in table order. An identifier that names no occurrence gets a
/// number no table entry has, so a reference to it is missing, not a leaf.
#[derive(Clone, Debug)]
struct Numbered {
    table: Vec<Occ>,
    ids: BTreeMap<String, u32>,
    roles: BTreeMap<String, u16>,
    next: u32,
}

impl Numbered {
    fn of(packet: &Packet, states: &[FileState<'_>]) -> Self {
        let mut numbered = Self {
            table: Vec::with_capacity(packet.occurrences.len()),
            ids: BTreeMap::new(),
            roles: BTreeMap::new(),
            next: 1,
        };
        for (occurrence, state) in packet.occurrences.iter().zip(states) {
            let id = numbered.id(&occurrence.id);
            let role = numbered.role(&occurrence.role);
            numbered.table.push(Occ {
                id,
                role,
                digest: kernel_digest(occurrence.sha256.as_ref()),
                // The public kernel removes the outgoing references of withheld occurrences.
                interpreted: !occurrence.is_opaque(),
                verified: state.bytes().is_some(),
            });
        }
        numbered
    }

    fn id(&mut self, name: &str) -> u32 {
        if let Some(id) = self.ids.get(name) {
            return *id;
        }
        let id = self.next;
        self.next = self.next.saturating_add(1);
        self.ids.insert(name.to_owned(), id);
        id
    }

    fn role(&mut self, name: &str) -> u16 {
        if let Some(role) = self.roles.get(name) {
            return *role;
        }
        let role = u16::try_from(self.roles.len() + 1).unwrap_or(u16::MAX);
        self.roles.insert(name.to_owned(), role);
        role
    }

    /// A number no occurrence has: the target of an unresolved reference.
    fn dangling(&mut self) -> Ref {
        let id = self.next;
        self.next = self.next.saturating_add(1);
        Ref {
            id,
            role: 0,
            digest: Sha256::ZERO,
            interpreted: false,
        }
    }

    /// The reference to an occurrence with its declared role and with the
    /// digest given, or its declared digest.
    fn reference(&mut self, items: &Items<'_>, target: &str, digest: Option<&Digest>) -> Ref {
        let Some(named) = items.get(target) else {
            return self.dangling();
        };
        let holder = named.holder;
        let digest = if named.id == holder.id {
            digest.or(named.digest)
        } else if named.issue.is_some_and(|r| {
            !matches!(
                r,
                FactReason::Withheld
                    | FactReason::MissingFile
                    | FactReason::BindingMismatch
                    | FactReason::OpaqueHolder
            )
        }) || digest.is_some_and(|d| Some(d) != named.digest)
        {
            return self.dangling();
        } else {
            holder.sha256.as_ref()
        };
        Ref {
            id: self.id(&holder.id),
            role: self.role(&holder.role),
            digest: kernel_digest(digest),
            interpreted: false,
        }
    }
}

/// An occurrence or an element as a carrier's bytes name it, with what the
/// manifest declares for it.
struct Named<'a> {
    id: &'a str,
    holder: &'a Occurrence,
    digest: Option<&'a Digest>,
    bytes: Option<u64>,
    // Content credit is separate from whether a closure can reach the holder.
    issue: Option<FactReason>,
}
type Items<'a> = HashMap<&'a str, Named<'a>>;
fn items<'a>(packet: &'a Packet, elements: &BTreeMap<usize, Result<(), FactReason>>) -> Items<'a> {
    let mut items = Items::new();
    for (i, o) in packet.occurrences.iter().enumerate() {
        items.insert(
            &o.id,
            Named {
                id: &o.id,
                holder: o,
                digest: o.sha256.as_ref(),
                bytes: o.bytes,
                issue: None,
            },
        );
        for e in &o.elements {
            items.insert(
                &e.id,
                Named {
                    id: &e.id,
                    holder: o,
                    digest: Some(&e.sha256),
                    bytes: None,
                    issue: elements[&i].err(),
                },
            );
        }
    }
    items
}
fn resolve<'a, 'p>(
    items: &'a Items<'p>,
    carrier: &Occurrence,
    who: &Who,
) -> Result<&'a Named<'p>, FactReason> {
    let id = match who {
        Who::Carrier => carrier.id.as_str(),
        Who::Occurrence(id) => id,
        Who::Native(name) => carrier.named(name).ok_or(FactReason::UnmappedName)?,
    };
    items.get(id).ok_or(FactReason::UndeclaredOccurrence)
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ContentFact {
    fn unbound(reason: FactReason) -> Self {
        match reason {
            FactReason::Withheld
            | FactReason::OpaqueHolder
            | FactReason::MissingFile
            | FactReason::BindingMismatch => Self::Unknown(reason),
            _ => Self::Differs(reason),
        }
    }
}
fn digest_candidates<'a>(
    bytes: &'a [u8],
    prefixes: &'a HashSet<[u8; 8]>,
) -> impl Iterator<Item = &'a [u8]> {
    // Mentions may overlap or start anywhere in a longer lowercase-hex run.
    bytes
        .split(|c| !matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        .flat_map(|run| run.windows(64))
        .filter(move |window| {
            window
                .first_chunk::<8>()
                .is_some_and(|head| prefixes.contains(head))
        })
}

fn digest_mentions(items: &Items<'_>, carried: &[&RelationRow], bytes: &[u8]) -> ContentFact {
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: a typed digest has the fixed sha256 prefix"
    )]
    fn hex(d: &Digest) -> &[u8] {
        &d.as_str().as_bytes()["sha256:".len()..]
    }
    let mut needed: HashSet<_> = carried
        .iter()
        .filter_map(|r| items.get(r.target.as_str())?.digest.map(hex))
        .collect();
    if !needed.is_empty() {
        let prefixes = needed
            .iter()
            .filter_map(|d| d.first_chunk::<8>().copied())
            .collect();
        for window in digest_candidates(bytes, &prefixes) {
            if needed.remove(window) && needed.is_empty() {
                break;
            }
        }
    }
    let mut unknown = false;
    for row in carried {
        if row.relation != RelationName::Binds {
            return ContentFact::Differs(FactReason::UnstatedRelation);
        }
        match items.get(row.target.as_str()).map(|n| n.digest) {
            None => return ContentFact::Differs(FactReason::UndeclaredOccurrence),
            Some(None) => unknown = true,
            Some(Some(d)) if needed.contains(hex(d)) => {
                return ContentFact::Differs(FactReason::DigestNotMentioned);
            }
            Some(Some(_)) => (),
        }
    }
    if unknown {
        ContentFact::Unknown(FactReason::WithheldSubject)
    } else {
        ContentFact::Agrees
    }
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the resolved array has one slot per reference"
)]
#[expect(
    clippy::similar_names,
    reason = "J-INTERFACE: carrier, carried relations and named references are distinct terms of the packet format"
)]
fn content_fact(
    items: &Items<'_>,
    carried: &[&RelationRow],
    carrier: &Occurrence,
    stated: &[ContentStatement],
) -> ContentFact {
    let mut unknown = false;
    let mut issue = None;
    let mut triples = BTreeSet::new();
    for statement in stated {
        let ends = [
            (&statement.source, &statement.source_digest, None),
            (
                &statement.target,
                &statement.target_digest,
                statement.target_bytes,
            ),
        ];
        let mut resolved = [carrier.id.as_str(); 2];
        for (slot, (who, digest, length)) in ends.into_iter().enumerate() {
            let named = match resolve(items, carrier, who) {
                Ok(named) => named,
                Err(reason) => return ContentFact::Differs(reason),
            };
            issue = issue.or(named.issue);
            resolved[slot] = named.id;
            if let Some(digest) = digest {
                match named.digest {
                    None => unknown = true,
                    Some(declared) if declared == digest => {}
                    Some(_) => return ContentFact::Differs(FactReason::DigestDiffers),
                }
            }
            if length.is_some() && named.bytes.is_some() && length != named.bytes {
                return ContentFact::Differs(FactReason::LengthDiffers);
            }
        }
        if let Some(relation) = statement.relation {
            triples.insert((resolved[0], relation, resolved[1]));
        }
    }
    let declared: BTreeSet<_> = carried
        .iter()
        .map(|row| (row.source.as_str(), row.relation, row.target.as_str()))
        .collect();
    if !triples.is_subset(&declared) {
        ContentFact::Differs(FactReason::UndeclaredRelation)
    } else if !declared.is_subset(&triples) {
        ContentFact::Differs(FactReason::UnstatedRelation)
    } else if let Some(reason) = issue {
        ContentFact::unbound(reason)
    } else if unknown {
        ContentFact::Unknown(FactReason::WithheldSubject)
    } else {
        ContentFact::Agrees
    }
}

#[expect(
    clippy::similar_names,
    reason = "J-INTERFACE: carrier, carried relations and named references are distinct terms of the packet format"
)]
fn declarative_fact(
    items: &Items<'_>,
    carried: &[&RelationRow],
    carrier: &Occurrence,
    bytes: &[u8],
    reader: &DeclarativeReader,
    limits: &Limits,
) -> ContentFact {
    let Ok(document) = crate::parse_bounded_json(bytes, limits.json) else {
        return ContentFact::Differs(FactReason::UnreadableCarrier);
    };
    if reader
        .format
        .as_ref()
        .is_some_and(|f| document.get("format").and_then(serde_json::Value::as_str) != Some(f))
    {
        return ContentFact::Differs(FactReason::FormatMismatch);
    }
    compare_patterns(items, carried, carrier, &document, reader)
}
#[expect(
    clippy::similar_names,
    reason = "J-INTERFACE: carrier, carried relations and named references are distinct terms of the packet format"
)]
fn compare_patterns(
    items: &Items<'_>,
    carried: &[&RelationRow],
    carrier: &Occurrence,
    document: &serde_json::Value,
    reader: &DeclarativeReader,
) -> ContentFact {
    let mut names: Vec<&str> = reader
        .references
        .iter()
        .map(|reference| reference.relation.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut withheld = false;
    for name in names {
        // What the manifest declares for it: the targets with their digests.
        let mut declared: Vec<(&Digest, &str)> = Vec::new();
        let mut open = false;
        for row in carried.iter().filter(|row| row.written() == name) {
            match items.get(row.target.as_str()).map(|n| n.digest) {
                Some(Some(digest)) => declared.push((digest, row.target.as_str())),
                Some(None) => {
                    open = true;
                    withheld = true;
                }
                None => return ContentFact::Differs(FactReason::UndeclaredOccurrence),
            }
        }
        for reference in reader
            .references
            .iter()
            .filter(|reference| reference.relation == name)
        {
            for (holder, value) in reference.at.select(document) {
                let Some(digest) = value.as_str().and_then(|s| {
                    Digest::parse(s).ok().or_else(|| {
                        crate::Sha256Hex::parse(s)
                            .ok()
                            .map(|h| h.to_artifact_digest())
                    })
                }) else {
                    return ContentFact::Differs(FactReason::UnreadableCarrier);
                };
                let named = match &reference.name {
                    None => None,
                    Some(pointer) => {
                        let Some(native) =
                            holder.pointer(pointer).and_then(serde_json::Value::as_str)
                        else {
                            return ContentFact::Differs(FactReason::UnreadableCarrier);
                        };
                        match carrier.named(native) {
                            Some(occurrence) => Some(occurrence),
                            None => return ContentFact::Differs(FactReason::UnmappedName),
                        }
                    }
                };
                let position = declared.iter().position(|(known, target)| {
                    *known == &digest && named.is_none_or(|occurrence| occurrence == *target)
                });
                match position {
                    Some(position) => {
                        declared.swap_remove(position);
                    }
                    None if open => {} // The mention may be the withheld target's digest.
                    None => return ContentFact::Differs(FactReason::UndeclaredMention),
                }
            }
        }
        if !declared.is_empty() {
            return ContentFact::Differs(FactReason::UnmentionedRelation);
        }
    }
    // A relation the carrier is declared with and no pattern names is not
    // something its bytes were asked about.
    if carried.iter().any(|row| {
        !reader
            .references
            .iter()
            .any(|reference| reference.relation == row.written())
    }) {
        return ContentFact::Differs(FactReason::UnmentionedRelation);
    }
    if withheld {
        ContentFact::Unknown(FactReason::WithheldSubject)
    } else {
        ContentFact::Agrees
    }
}

/// Bytes at the named, digest-matched bundle and receipt occurrences, not a signature verdict.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct AttestationSources<'a> {
    pub bundle: Option<&'a [u8]>,
    pub receipt: Option<&'a [u8]>,
}

fn site(code: Code, key: &Key, at: &str) -> crate::WireError {
    Refusal::new(code, Some(key.clone()), at).into()
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the position lookup uses parallel occurrence and file rows"
)]
fn bound_role<T>(
    packet: &Packet,
    files: &[FileState<'_>],
    id: Option<&str>,
    role: &str,
    at: &'static str,
    decode: impl FnOnce(&[u8], &Key) -> W<T>,
) -> W<Option<T>> {
    let Some(id) = id else { return Ok(None) };
    let i = packet
        .occurrences
        .iter()
        .position(|o| o.id == id)
        .ok_or_else(|| Refusal::new(Code::InvalidRelationship, None, at))?;
    let o = &packet.occurrences[i];
    if o.kind != Kind::Policy || o.role != role || o.is_opaque() {
        return Err(Defect::new("inconsistent_members", at).into());
    }
    let Some(bytes) = files[i].bytes() else {
        return Ok(None);
    };
    let key = Key::parse(&o.path)?;
    decode(bytes, &key).map(Some).map_err(|e| e.at_key(&key))
}

/// Observe supplied occurrences. Never follow a reader ID to ambient code, a file or a network.
///
/// # Errors
/// The bound packet or a required admission input is missing, invalid or over a limit.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn examine<'a>(
    reference: &crate::RecordRef,
    set: &ArtifactSet<'a>,
    level: Level,
    readers: &Readers<'_>,
    limits: &Limits,
) -> W<PacketFacts<'a>> {
    let mut packet = bound_manifest(reference, set, limits)?;
    examine_members(&mut packet, set, level, readers, limits).map_err(|e| e.at_key(&reference.key))
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: fact rows use the same indices as the enumerated occurrences"
)]
#[expect(
    clippy::too_many_lines,
    reason = "J-FALSE-POSITIVE: each stage builds on the preceding facts, from file bindings through elements and content to closures"
)]
fn examine_members<'a>(
    packet: &mut Packet,
    set: &ArtifactSet<'a>,
    level: Level,
    readers: &Readers<'_>,
    limits: &Limits,
) -> W<PacketFacts<'a>> {
    let mut files = Vec::with_capacity(packet.occurrences.len());
    for (i, o) in packet.occurrences.iter().enumerate() {
        let key = Key::parse(&o.path)?;
        if let Some(reader) = readers.get(&key)
            && o.reader_id() != Some(reader.id())
        {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                None,
                format!("/occurrences/{i}/reader/reader_id"),
            )
            .into());
        }
        files.push(if o.withheld.is_some() {
            FileState::Withheld
        } else {
            match set.get(&key) {
                Ok(body)
                    if o.bytes == Some(body.len() as u64)
                        && o.sha256.as_ref() == Some(&Digest::from_bytes(body)) =>
                {
                    FileState::Verified(body)
                }
                Ok(_) => FileState::BindingMismatch,
                Err(crate::WireError::Refused(r)) if r.code == Code::MissingArtifact => {
                    FileState::Missing
                }
                Err(err) => return Err(err),
            }
        });
    }
    let profile = bound_role(
        packet,
        &files,
        packet.profile.as_deref(),
        PROFILE_ROLE,
        "/profile",
        |bytes, key| {
            let profile = read_profile(bytes, limits)?;
            if level == Level::Content
                && let Some(i) = profile.namespaces.iter().position(|n| n.required)
            {
                return Err(site(
                    Code::UnsupportedFormat,
                    key,
                    &format!("/namespaces/{i}"),
                ));
            }
            Ok(profile)
        },
    )?;
    manifest::resolve_names(packet, profile.as_ref())?;
    let mut glossary = None;
    for (i, o) in packet
        .occurrences
        .iter()
        .enumerate()
        .filter(|(_, o)| o.role == GLOSSARY_ROLE)
    {
        if glossary.replace(i).is_some() {
            return Err(Defect::new("glossary_duplicate", format!("/occurrences/{i}/role")).into());
        }
        if !matches!(o.kind, Kind::Source | Kind::Policy) {
            return Err(
                Defect::new("inconsistent_members", format!("/occurrences/{i}/kind")).into(),
            );
        }
        if o.reader_id() != Some(GLOSSARY_READER) {
            return Err(
                Defect::new("inconsistent_members", format!("/occurrences/{i}/reader")).into(),
            );
        }
    }
    let plan = bound_role(
        packet,
        &files,
        packet.plan.as_deref(),
        PLAN_ROLE,
        "/plan",
        |b, _| read_plan(b, profile.as_ref(), limits),
    )?;
    let table = Table::of(packet, profile.as_ref());
    table.admit(packet).map_err(|e| {
        if e.code == "limit_exceeded" {
            return Defect {
                node_pointer: Some("/occurrences".into()),
                ..Defect::new(e.code, "/limits/packet/table_capacity")
            };
        }
        Defect::new(
            e.code,
            match e.code {
                "profile_widens" => "/profile".into(),
                _ => format!("/relations/{}", e.row),
            },
        )
    })?;
    let mut facts = PacketFacts {
        functional: table.functional(),
        acyclic: table.acyclic(),
        files,
        profile,
        plan,
        glossary,
        binders: BTreeMap::new(),
        elements: BTreeMap::new(),
        content: BTreeMap::new(),
        statements: BTreeMap::new(),
        attestations: BTreeMap::new(),
        closures: BTreeMap::new(),
    };
    for (i, o) in packet
        .occurrences
        .iter()
        .enumerate()
        .filter(|(_, o)| !o.elements.is_empty())
    {
        let checked = match facts.files[i] {
            FileState::Verified(bytes) => {
                element::recompute(bytes, o, limits.json).and_then(|()| {
                    if o.is_opaque() {
                        Err(FactReason::OpaqueHolder)
                    } else {
                        Ok(())
                    }
                })
            }
            FileState::Withheld => Err(FactReason::Withheld),
            FileState::Missing => Err(FactReason::MissingFile),
            FileState::BindingMismatch => Err(FactReason::BindingMismatch),
        };
        facts.elements.insert(i, checked);
    }
    let items = items(packet, &facts.elements);
    let mut by_carrier = HashMap::<&str, Vec<&RelationRow>>::new();
    for row in &packet.relations {
        by_carrier.entry(&row.carrier).or_default().push(row);
    }
    let mut unreadable = Vec::new();
    let mut statements_left = limits.json.max_nodes;
    for (i, o) in packet.occurrences.iter().enumerate() {
        let key = Key::parse(&o.path)?;
        let Some(reader) = readers.get(&key) else {
            continue;
        };
        if level == Level::Content
            && let SelectedReader::Declarative(r) = reader
            && facts.profile.as_ref().and_then(|p| p.reader(&r.reader_id)) != Some(*r)
        {
            return Err(Refusal::new(
                Code::BindingMismatch,
                None,
                format!("/occurrences/{i}/reader"),
            )
            .into());
        }
        let Some(bytes) = facts.files[i].bytes() else {
            if level == Level::Content && facts.files[i] == FileState::Withheld {
                let mut reason = FactReason::Withheld;
                if let SelectedReader::Declarative(r) = reader {
                    let regions: Vec<_> = o.regions.iter().map(|r| r.pointer.as_str()).collect();
                    if r.references
                        .iter()
                        .any(|pattern| pattern.at.may_meet(&regions))
                    {
                        reason = FactReason::WithheldRegion;
                    }
                }
                facts.content.insert(i, ContentFact::Unknown(reason));
            }
            continue;
        };
        let carried = by_carrier.get(o.id.as_str()).map_or(&[][..], Vec::as_slice);
        let element_issue = carried
            .iter()
            .flat_map(|r| [&r.source, &r.target])
            .find_map(|id| items.get(id.as_str())?.issue);
        let checked_fact = |fact| match (fact, element_issue) {
            (ContentFact::Differs(_), _) | (_, None) => fact,
            (_, Some(reason)) => ContentFact::unbound(reason),
        };
        let stated = match *reader {
            SelectedReader::Binder { format } => {
                if o.format.as_ref().is_some_and(|f| f != format) {
                    return Err(Refusal::new(
                        Code::InvalidRelationship,
                        None,
                        format!("/occurrences/{i}/format"),
                    )
                    .into());
                }
                let binder = match read_binder(format, bytes, facts.profile.as_ref(), limits) {
                    Ok(b) => b,
                    Err(
                        e @ crate::WireError::Packet(Defect {
                            code: manifest::UNKNOWN_NAME,
                            ..
                        }),
                    ) => return Err(e.at_key(&key)),
                    Err(_) => {
                        if level == Level::Content {
                            facts
                                .content
                                .insert(i, ContentFact::Differs(FactReason::UnreadableCarrier));
                            unreadable.push(i);
                        }
                        continue;
                    }
                };
                if let Binder::Attestation(a) = &binder {
                    let body = |r: &OccurrenceRef| {
                        packet
                            .occurrences
                            .iter()
                            .zip(&facts.files)
                            .find(|(o, _)| {
                                o.id == r.occurrence && o.sha256.as_ref() == Some(&r.sha256)
                            })
                            .and_then(|(_, s)| s.bytes())
                    };
                    facts.attestations.insert(
                        i,
                        AttestationSources {
                            bundle: a.bundle.as_ref().and_then(body),
                            receipt: a.receipt.as_ref().and_then(body),
                        },
                    );
                }
                let binder = facts.binders.entry(i).or_insert(binder);
                if level != Level::Content {
                    continue;
                }
                match binder_statements(binder, o.kind) {
                    Ok(v) => v,
                    Err(reason) => {
                        facts.content.insert(i, ContentFact::Differs(reason));
                        unreadable.push(i);
                        continue;
                    }
                }
            }
            _ if level != Level::Content => continue,
            SelectedReader::DigestMention => {
                facts
                    .content
                    .insert(i, checked_fact(digest_mentions(&items, carried, bytes)));
                facts.statements.insert(i, Vec::new());
                continue;
            }
            SelectedReader::Declarative(reader) => {
                facts.content.insert(
                    i,
                    checked_fact(declarative_fact(&items, carried, o, bytes, reader, limits)),
                );
                continue;
            }
            SelectedReader::Content { reader, .. } => {
                if let Ok(v) = reader.statements(bytes, limits) {
                    v
                } else {
                    facts
                        .content
                        .insert(i, ContentFact::Differs(FactReason::UnreadableCarrier));
                    unreadable.push(i);
                    continue;
                }
            }
        };
        statements_left = statements_left
            .checked_sub(stated.len())
            .ok_or_else(|| Refusal::limit("json/max_nodes", Some(key.clone()), ""))?;
        facts
            .content
            .insert(i, checked_fact(content_fact(&items, carried, o, &stated)));
        facts.statements.insert(i, stated);
    }
    facts.closures = closures(packet, &items, &facts, &unreadable)?;
    Ok(facts)
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: closure rows use indices from the admitted occurrence table"
)]
#[expect(
    clippy::too_many_lines,
    reason = "J-FALSE-POSITIVE: one numbering ties declared and extracted edges to the withheld set and each root result"
)]
fn closures(
    packet: &Packet,
    items: &Items<'_>,
    facts: &PacketFacts<'_>,
    unreadable: &[usize],
) -> W<BTreeMap<String, ClosureFact>> {
    let mut numbered = Numbered::of(packet, &facts.files);
    let mut edges = Vec::new();
    for row in &packet.relations {
        let from = numbered.id(&items[row.source.as_str()].holder.id);
        edges.push((
            row.target.as_str(),
            row.relation.as_str(),
            Edge {
                from,
                to: numbered.reference(items, &row.target, None),
            },
        ));
    }
    let mut seen: HashSet<_> = edges.iter().map(|&(_, _, edge)| edge).collect();
    let mut extracted = |name, relation, edge: Edge| -> W<()> {
        if seen.insert(edge) {
            if edges.len() >= MAX_ITEMS {
                return Err(Refusal::limit("packet/closure/max_edges", None, "/relations").into());
            }
            edges.push((name, relation, edge));
        }
        Ok(())
    };
    for &i in unreadable {
        extracted(
            "",
            "",
            Edge {
                from: numbered.table[i].id,
                to: numbered.dangling(),
            },
        )?;
    }
    for (&i, statements) in &facts.statements {
        let carrier = &packet.occurrences[i];
        let from = numbered.table[i].id;
        for statement in statements {
            for (who, digest) in [
                (&statement.source, &statement.source_digest),
                (&statement.target, &statement.target_digest),
            ] {
                let (name, to) = match resolve(items, carrier, who) {
                    Ok(named) if named.id == carrier.id => continue,
                    Ok(named) => (
                        named.id,
                        numbered.reference(items, named.id, digest.as_ref()),
                    ),
                    Err(_) => ("", numbered.dangling()),
                };
                extracted(
                    name,
                    statement.relation.map_or("", RelationName::as_str),
                    Edge { from, to },
                )?;
            }
        }
    }
    // The retained traversal visits each source's references by target name, then relation.
    edges.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let edges: Vec<_> = edges.into_iter().map(|(_, _, edge)| edge).collect();
    let mut withheld = BTreeSet::new();
    for (node, file) in numbered.table.iter_mut().zip(&facts.files) {
        if *file == FileState::Withheld {
            node.verified = true; // The public kernel treats this as a declared leaf, not verified content.
            withheld.insert(node.id);
        }
    }
    let mut roots = BTreeMap::new();
    let limits = closure::Limits {
        max_nodes: MAX_OCCURRENCES,
        max_edges: MAX_ITEMS,
        max_depth: 64,
    };
    for (i, root) in packet.roots.iter().enumerate() {
        let r = numbered.reference(items, root, None);
        let is_withheld = |id| withheld.contains(&id);
        let result = if withheld.is_empty() {
            closure::admit::<MAX_OCCURRENCES, MAX_ITEMS>(&numbered.table, &edges, &[r], limits)
        } else {
            disclosure::public_admit::<MAX_OCCURRENCES, MAX_ITEMS, MAX_ITEMS, _>(
                &is_withheld,
                &numbered.table,
                &edges,
                &[r],
                limits,
            )
        };
        let status = match result {
            Ok(_)
                if !withheld.is_empty()
                    && disclosure::public_closure_outcome(
                        &is_withheld,
                        &numbered.table,
                        &result,
                    ) == Some(CheckOutcome::Unknown) =>
            {
                ClosureFact::Withheld
            }
            Ok(members) => ClosureFact::Bound(
                members
                    .member
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &inside)| inside.then_some(i))
                    .collect(),
            ),
            Err(e @ (closure::Refusal::Missing | closure::Refusal::Unverified)) => {
                ClosureFact::Unresolved(e)
            }
            Err(e) => {
                let name = match e {
                    closure::Refusal::Depth => "packet/closure/max_depth",
                    closure::Refusal::NodeBudget => "packet/closure/max_nodes",
                    closure::Refusal::EdgeBudget => "packet/closure/max_edges",
                    _ => "packet/closure/capacity",
                };
                return Err(Refusal::limit(name, None, format!("/roots/{i}")).into());
            }
        };
        roots.insert(root.clone(), status);
    }
    Ok(roots)
}

#[test]
fn only_prefix_hits_need_full_digest_probes() {
    let prefixes = HashSet::from([*b"01234567", *b"12345678"]);
    let mut hex = [b'f'; 256];
    hex[128..137].copy_from_slice(b"012345678");
    assert_eq!(
        digest_candidates(&hex, &prefixes).collect::<Vec<_>>(),
        [&hex[128..192], &hex[129..193]]
    );
}
