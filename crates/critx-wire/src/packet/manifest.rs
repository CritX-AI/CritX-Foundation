//! The packet manifest `critx-wire.packet/1`.

use serde_json::{Map, Value, json};

use super::{
    profile::Profile,
    read::{
        self, Defect, EXTENSIONS, INCONSISTENT_MEMBERS, INVALID_KEY, INVALID_VALUE, MAX_LIST,
        MAX_TEXT_BYTES, Read,
    },
    record::{ByteBinding, ContractBinding, vocabulary},
};
use crate::{Digest, kernel::keys};

/// The format of the manifest.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const PACKET_FORMAT: &str = "critx-wire.packet/1";
/// The reader that reads nothing.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const DECLARED_READER: &str = "declared";
/// The key under which a withheld region is replaced in a public file.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const WITHHELD_MARKER: &str = "critx-wire.withheld";

/// Most occurrences of one packet.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_OCCURRENCES: usize = 255;
/// Most relation rows of one packet.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_RELATIONS: usize = 4_096;
/// Most entries of one `names` table. The same ceiling applies to the other lists.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_NAMES: usize = MAX_LIST;
/// Most regions of one occurrence.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_REGIONS: usize = 256;
/// Most elements of one occurrence, and of one packet.
pub const MAX_ELEMENTS: usize = 4_096;
/// Largest native name and largest region pointer, in bytes.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_NATIVE_BYTES: usize = MAX_TEXT_BYTES;

vocabulary! {
    /// What an occurrence is: how relations may attach and which class of
    /// the plan it falls in. A kind does not select a parser.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    Kind {
        Contract => "contract",
        Verdict => "verdict",
        Outcome => "outcome",
        Orchestration => "orchestration",
        Explanation => "explanation",
        Record => "record",
        Evidence => "evidence",
        Case => "case",
        Review => "review",
        Attestation => "attestation",
        Decision => "decision",
        Derivation => "derivation",
        Requirement => "requirement",
        Source => "source",
        Report => "report",
        Policy => "policy",
    }
}

vocabulary! {
    /// How the source of a relation rests on its target.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    RelationName {
        Supersedes => "supersedes",
        DerivesFrom => "derives_from",
        Refines => "refines",
        Projects => "projects",
        Satisfies => "satisfies",
        Verifies => "verifies",
        SupportedBy => "supported_by",
        Reviews => "reviews",
        Signs => "signs",
        Decides => "decides",
        Binds => "binds",
        Explains => "explains",
        DependsOn => "depends_on",
    }
}

vocabulary! {
    /// The disclosure class, in the order `public`, `restricted`, `internal`.
    /// A restricted occurrence is withheld and its digest shown; `internal`
    /// is the class of content whose digest must not be published either,
    /// personal data first among it.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    Disclosure {
        Public => "public",
        Restricted => "restricted",
        Internal => "internal",
    }
}

/// The `extensions` member of an object: namespace identifiers and, under
/// each, whatever its owner put there. No rule reads it.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub type Extensions = Map<String, Value>;

/// One entry of a `names` table: a native name its reader extracts and the
/// occurrence it means.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Name {
    pub native: String,
    pub occurrence: String,
}

/// Whether anything interprets the file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum Interpretation {
    /// Byte custody only.
    Opaque,
    /// One reader, with the table that maps its native names.
    Reader { reader_id: String, names: Vec<Name> },
}

/// What a public packet states about an occurrence whose bytes it lacks.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Withheld {
    /// `restricted` or `internal`.
    pub class: Disclosure,
    /// Present exactly for `internal`.
    pub commitment: Option<Digest>,
}

/// A part of a public JSON occurrence that is not public.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Region {
    /// An RFC 6901 pointer into the occurrence.
    pub pointer: String,
    /// `restricted` or `internal`.
    pub class: Disclosure,
}

/// A part of a JSON occurrence that is named, compared and reviewed by
/// itself.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Element {
    /// An identifier in the same space as occurrence identifiers.
    pub id: String,
    /// An RFC 6901 pointer into the occurrence.
    pub pointer: String,
    /// The digest of the canonical JSON of the value at the pointer.
    pub sha256: Digest,
    /// The element's own kind, as written; the occurrence's when absent.
    pub kind_name: Option<String>,
    /// The core kind `kind_name` means, once the vocabulary is resolved.
    pub kind: Option<Kind>,
    /// The element's own role; the occurrence's when absent.
    pub role: Option<String>,
}

/// One file of the handoff.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Occurrence {
    pub id: String,
    /// The core kind: the kind as written, or the base of a kind the
    /// profile adds.
    pub kind: Kind,
    /// The kind as written, when it is a name the profile adds.
    pub kind_name: Option<String>,
    pub role: String,
    pub path: String,
    /// The declared length; absent exactly for a withheld internal occurrence.
    pub bytes: Option<u64>,
    /// Absent exactly when `withheld` carries a commitment.
    pub sha256: Option<Digest>,
    pub withheld: Option<Withheld>,
    pub disclosure: Disclosure,
    pub format: Option<String>,
    pub media_type: Option<String>,
    pub regions: Vec<Region>,
    pub elements: Vec<Element>,
    /// The digest of the canonical JSON of the frame; present with `elements`.
    pub frame_sha256: Option<Digest>,
    pub interpretation: Interpretation,
    pub extensions: Option<Extensions>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Occurrence {
    #[must_use]
    pub fn is_opaque(&self) -> bool {
        self.interpretation == Interpretation::Opaque
    }

    /// The kind of an element of this occurrence, the name of that kind as
    /// written, and the element's role: its own where it states them, the
    /// occurrence's otherwise.
    #[must_use]
    pub fn element_class<'a>(&'a self, element: &'a Element) -> (Option<&'a str>, Kind, &'a str) {
        let (name, kind) = match element.kind {
            Some(kind) => (element.kind_name.as_deref(), kind),
            None => (self.kind_name.as_deref(), self.kind),
        };
        (name, kind, element.role.as_deref().unwrap_or(&self.role))
    }

    /// The reader's name, when a reader interprets the file.
    #[must_use]
    pub fn reader_id(&self) -> Option<&str> {
        match &self.interpretation {
            Interpretation::Opaque => None,
            Interpretation::Reader { reader_id, .. } => Some(reader_id),
        }
    }

    #[must_use]
    pub fn names(&self) -> &[Name] {
        match &self.interpretation {
            Interpretation::Opaque => &[],
            Interpretation::Reader { names, .. } => names,
        }
    }

    /// The occurrence a native name means, by this occurrence's table.
    #[must_use]
    pub fn named(&self, native: &str) -> Option<&str> {
        self.names()
            .iter()
            .find(|name| name.native == native)
            .map(|name| name.occurrence.as_str())
    }

    /// The declaration as the closed JSON object of the manifest.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut value = self.declaration();
        if let (Some(extensions), Some(map)) = (&self.extensions, value.as_object_mut()) {
            map.insert(EXTENSIONS.into(), Value::Object(extensions.clone()));
        }
        value
    }

    /// The members a rule can read: the declaration without `extensions`.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: the JSON row is initialized as an object"
    )]
    #[must_use]
    pub fn declaration(&self) -> Value {
        let mut map = Map::new();
        map.insert("id".into(), json!(self.id));
        map.insert(
            "kind".into(),
            self.kind_name
                .as_ref()
                .map_or(json!(self.kind), |name| json!(name)),
        );
        map.insert("role".into(), json!(self.role));
        map.insert("path".into(), json!(self.path));
        if let Some(bytes) = self.bytes {
            map.insert("bytes".into(), json!(bytes));
        }
        if let Some(sha256) = &self.sha256 {
            map.insert("sha256".into(), json!(sha256));
        }
        if let Some(withheld) = &self.withheld {
            let mut inner = Map::new();
            inner.insert("class".into(), json!(withheld.class));
            if let Some(commitment) = &withheld.commitment {
                inner.insert("commitment".into(), json!(commitment));
            }
            map.insert("withheld".into(), Value::Object(inner));
        }
        map.insert("disclosure".into(), json!(self.disclosure));
        if let Some(format) = &self.format {
            map.insert("format".into(), json!(format));
        }
        if let Some(media_type) = &self.media_type {
            map.insert("media_type".into(), json!(media_type));
        }
        if !self.elements.is_empty() {
            let elements: Vec<Value> = self
                .elements
                .iter()
                .map(|element| {
                    let mut row = json!({"id": element.id, "pointer": element.pointer, "sha256": element.sha256});
                    if let Some(kind) = &element.kind_name {
                        row["kind"] = json!(kind);
                    }
                    if let Some(role) = &element.role {
                        row["role"] = json!(role);
                    }
                    row
                })
                .collect();
            map.insert("elements".into(), Value::Array(elements));
        }
        if let Some(frame) = &self.frame_sha256 {
            map.insert("frame_sha256".into(), json!(frame));
        }
        if !self.regions.is_empty() {
            let regions: Vec<Value> = self
                .regions
                .iter()
                .map(|region| json!({"pointer": region.pointer, "class": region.class}))
                .collect();
            map.insert("regions".into(), Value::Array(regions));
        }
        match &self.interpretation {
            Interpretation::Opaque => {
                map.insert("opaque".into(), json!(true));
            }
            Interpretation::Reader { reader_id, names } => {
                let names: Vec<Value> = names
                    .iter()
                    .map(|name| json!({"native": name.native, "occurrence": name.occurrence}))
                    .collect();
                map.insert(
                    "reader".into(),
                    json!({"reader_id": reader_id, "names": names}),
                );
            }
        }
        Value::Object(map)
    }
}

/// One statement that a source rests on a target, asserted by a carrier.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct RelationRow {
    pub id: String,
    pub carrier: String,
    pub source: String,
    /// The core relation: the relation as written, or the base of a
    /// relation the profile adds.
    pub relation: RelationName,
    /// The relation as written, when it is a name the profile adds.
    pub relation_name: Option<String>,
    pub target: String,
    pub extensions: Option<Extensions>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl RelationRow {
    /// The row as the closed JSON object of the manifest.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut value = self.declaration();
        if let (Some(extensions), Some(map)) = (&self.extensions, value.as_object_mut()) {
            map.insert(EXTENSIONS.into(), Value::Object(extensions.clone()));
        }
        value
    }

    /// The members a rule can read: the row without `extensions`.
    /// The relation as the manifest writes it: a name of the profile, or
    /// the core name.
    #[must_use]
    pub fn written(&self) -> &str {
        self.relation_name
            .as_deref()
            .unwrap_or(self.relation.as_str())
    }

    #[must_use]
    pub fn declaration(&self) -> Value {
        json!({
            "id": self.id,
            "carrier": self.carrier,
            "source": self.source,
            "relation": self.relation_name.as_deref().unwrap_or(self.relation.as_str()),
            "target": self.target,
        })
    }
}

/// A packet manifest that was read and found to be the closed shape.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Packet {
    pub id: String,
    pub catalog: Option<ContractBinding>,
    pub predecessor: Option<ByteBinding>,
    pub occurrences: Vec<Occurrence>,
    pub roots: Vec<String>,
    pub relations: Vec<RelationRow>,
    pub plan: Option<String>,
    /// The occurrence that is the vocabulary profile.
    pub profile: Option<String>,
    pub extensions: Option<Extensions>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Packet {
    /// The table entry an identifier names.
    /// The element an identifier names, with the occurrence that holds it.
    #[must_use]
    pub fn element(&self, id: &str) -> Option<(&Occurrence, &Element)> {
        self.occurrences.iter().find_map(|occurrence| {
            occurrence
                .elements
                .iter()
                .find(|element| element.id == id)
                .map(|element| (occurrence, element))
        })
    }

    /// The occurrence an identifier names, or the occurrence that holds the
    /// element it names: where the bytes of the item are.
    #[must_use]
    pub fn holder(&self, id: &str) -> Option<&Occurrence> {
        self.occurrence(id)
            .or_else(|| self.element(id).map(|(occurrence, _)| occurrence))
    }

    /// The declared digest of the occurrence or element an identifier names.
    /// `None` when nothing has the identifier; `Some(None)` for an internal
    /// occurrence of a public packet, which states no digest.
    #[must_use]
    pub fn digest_of(&self, id: &str) -> Option<Option<&Digest>> {
        match self.occurrence(id) {
            Some(occurrence) => Some(occurrence.sha256.as_ref()),
            None => self.element(id).map(|(_, element)| Some(&element.sha256)),
        }
    }

    #[must_use]
    pub fn occurrence(&self, id: &str) -> Option<&Occurrence> {
        self.occurrences
            .iter()
            .find(|occurrence| occurrence.id == id)
    }

    /// A packet with a withheld occurrence is a public packet.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.occurrences
            .iter()
            .any(|occurrence| occurrence.withheld.is_some())
    }

    /// The manifest as its closed JSON object.
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("format".into(), json!(PACKET_FORMAT));
        map.insert("id".into(), json!(self.id));
        if let Some(catalog) = &self.catalog {
            map.insert("catalog".into(), json!(catalog));
        }
        if let Some(predecessor) = &self.predecessor {
            map.insert("predecessor".into(), json!(predecessor));
        }
        map.insert(
            "occurrences".into(),
            Value::Array(self.occurrences.iter().map(Occurrence::to_value).collect()),
        );
        map.insert("roots".into(), json!(self.roots));
        map.insert(
            "relations".into(),
            Value::Array(self.relations.iter().map(RelationRow::to_value).collect()),
        );
        if let Some(plan) = &self.plan {
            map.insert("plan".into(), json!(plan));
        }
        if let Some(profile) = &self.profile {
            map.insert("profile".into(), json!(profile));
        }
        if let Some(extensions) = &self.extensions {
            map.insert(EXTENSIONS.into(), Value::Object(extensions.clone()));
        }
        Value::Object(map)
    }
}

/// `{bytes, sha256}`.
pub(crate) fn byte_binding(value: &Value, at: &str) -> Read<ByteBinding> {
    let object = read::object(value, at)?.closed(&["bytes", "sha256"])?;
    Ok(ByteBinding {
        bytes: object.size("bytes", read::MAX_INTEGER)?,
        sha256: object.digest("sha256")?,
    })
}

/// `{id, bytes, sha256}`.
pub(crate) fn contract_binding(value: &Value, at: &str) -> Read<ContractBinding> {
    let object = read::object(value, at)?.closed(&["id", "bytes", "sha256"])?;
    Ok(ContractBinding {
        id: object.identifier("id")?,
        bytes: object.size("bytes", read::MAX_INTEGER)?,
        sha256: object.digest("sha256")?,
    })
}

/// A class that withholds: `restricted` or `internal`.
fn withholding(text: &str) -> Option<Disclosure> {
    Disclosure::parse(text).filter(|class| *class != Disclosure::Public)
}

fn read_reader(value: &Value, at: &str) -> Read<Interpretation> {
    let object = read::object(value, at)?.closed(&["reader_id", "names"])?;
    let reader_id = read::reference(object.required("reader_id")?, &object.child("reader_id"))?;
    let names_at = object.child("names");
    let mut names = Vec::new();
    for (index, entry) in object.list("names", 0, MAX_NAMES)?.iter().enumerate() {
        let at = format!("{names_at}/{index}");
        let entry = read::object(entry, &at)?.closed(&["native", "occurrence"])?;
        names.push(Name {
            native: read::bounded_text(
                entry.required("native")?,
                &entry.child("native"),
                MAX_NATIVE_BYTES,
            )?,
            occurrence: entry.identifier("occurrence")?,
        });
    }
    read::distinct(names.iter().map(|name| name.native.as_str()), |index| {
        format!("{names_at}/{index}/native")
    })?;
    if reader_id == DECLARED_READER && !names.is_empty() {
        return Err(Defect::new(INCONSISTENT_MEMBERS, names_at));
    }
    Ok(Interpretation::Reader { reader_id, names })
}

/// The reference tokens of a pointer of the manifest, which starts with `/`.
/// An escape that RFC 6901 does not have leaves the token as written: the
/// examination, which has the document, says whether the pointer resolves.
pub(super) fn tokens(pointer: &str) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
    pointer.split('/').skip(1).map(|t| {
        if t.contains('~') {
            t.replace("~1", "/").replace("~0", "~").into()
        } else {
            t.into()
        }
    })
}

/// Only the earlier element sharing the longest prefix can meet a new pointer.
/// If the new pointer contains several elements, retain the first in manifest order.
#[expect(
    clippy::cast_possible_truncation,
    reason = "J-FALSE-POSITIVE: the compile-time assertion bounds every admitted element index to a token"
)]
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: a path candidate is an index from the same path list"
)]
fn disjoint(elements: &[Element], regions: &[Region], at: &str) -> Read<()> {
    use crate::kernel::extension::{Token, intersects};
    const _: () = assert!(MAX_ELEMENTS < Token::MAX as usize);
    let mut trie = std::collections::HashMap::new();
    let mut paths: Vec<Vec<Token>> = Vec::with_capacity(elements.len());
    let mut first_region_hit = None;
    for (i, pointer) in elements
        .iter()
        .map(|e| &e.pointer)
        .chain(regions.iter().map(|r| &r.pointer))
        .enumerate()
    {
        let element = i < elements.len();
        let mut numbered = Vec::new();
        let mut parent = 0;
        let mut candidate = None;
        for token in tokens(pointer) {
            let key = (parent, token);
            let next = trie.len() + 1;
            let &(node, first) = if element {
                &*trie.entry(key).or_insert((next, i))
            } else if let Some(known) = trie.get(&key) {
                known
            } else {
                numbered.push(Token::MAX); // distinct from every element branch here
                break;
            };
            // Sibling branches have distinct first elements. Prefix comparison never
            // needs a global token number (there may be more than 65,535 spellings).
            numbered.push(first as Token);
            if first < i {
                candidate = Some(first);
            }
            parent = node;
        }
        if let Some(j) = candidate.filter(|&j| intersects(&paths[j], &numbered)) {
            if element {
                return Err(Defect::new("elements_meet", format!("{at}/{i}/pointer")));
            }
            first_region_hit = Some(first_region_hit.map_or(j, |k: usize| k.min(j)));
        }
        if element {
            paths.push(numbered);
        }
    }
    match first_region_hit {
        Some(i) => Err(Defect::new(
            "element_meets_region",
            format!("{at}/{i}/pointer"),
        )),
        None => Ok(()),
    }
}

fn read_elements(value: &Value, at: &str) -> Read<Vec<Element>> {
    let mut elements = Vec::new();
    for (index, entry) in read::list(value, at, 1, MAX_ELEMENTS)?.iter().enumerate() {
        let at = format!("{at}/{index}");
        let entry =
            read::object(entry, &at)?.closed(&["id", "pointer", "sha256", "kind", "role"])?;
        let pointer_at = entry.child("pointer");
        let pointer =
            read::bounded_text(entry.required("pointer")?, &pointer_at, MAX_NATIVE_BYTES)?;
        if !pointer.starts_with('/') {
            return Err(Defect::new(INVALID_VALUE, pointer_at));
        }
        let kind_name = match entry.optional("kind") {
            None => None,
            Some(value) => Some(read::identifier(value, &entry.child("kind"))?),
        };
        elements.push(Element {
            id: entry.identifier("id")?,
            pointer,
            sha256: entry.digest("sha256")?,
            kind: kind_name.as_deref().and_then(Kind::parse),
            kind_name,
            role: match entry.optional("role") {
                None => None,
                Some(value) => Some(read::identifier(value, &entry.child("role"))?),
            },
        });
    }
    Ok(elements)
}

fn read_regions(value: &Value, at: &str) -> Read<Vec<Region>> {
    let mut regions = Vec::new();
    for (index, entry) in read::list(value, at, 1, MAX_REGIONS)?.iter().enumerate() {
        let at = format!("{at}/{index}");
        let entry = read::object(entry, &at)?.closed(&["pointer", "class"])?;
        let pointer_at = entry.child("pointer");
        // The empty pointer is the whole document, which is the occurrence's
        // own class and not a region of it.
        let pointer =
            read::bounded_text(entry.required("pointer")?, &pointer_at, MAX_NATIVE_BYTES)?;
        if !pointer.starts_with('/') {
            return Err(Defect::new(INVALID_VALUE, pointer_at));
        }
        regions.push(Region {
            pointer,
            class: entry.word("class", withholding)?,
        });
    }
    Ok(regions)
}

#[expect(
    clippy::too_many_lines,
    reason = "J-FALSE-POSITIVE: withholding, digest, length and region checks depend on earlier fields of the same occurrence"
)]
fn read_occurrence(value: &Value, at: &str, file_ceiling: u64) -> Read<Occurrence> {
    let object = read::object(value, at)?.closed_with_extensions(&[
        "id",
        "kind",
        "role",
        "path",
        "bytes",
        "sha256",
        "withheld",
        "disclosure",
        "format",
        "media_type",
        "regions",
        "elements",
        "frame_sha256",
        "opaque",
        "reader",
    ])?;
    let id = object.identifier("id")?;
    // A kind is a name of the core or one the profile adds; which, is
    // decided when the vocabulary is resolved.
    let written = object.identifier("kind")?;
    let (kind, kind_name) = match Kind::parse(&written) {
        Some(kind) => (kind, None),
        None => (Kind::Record, Some(written)),
    };
    let role = object.identifier("role")?;
    let path_at = object.child("path");
    let path = read::text(object.required("path")?, &path_at)?.to_owned();
    if !keys::valid_key(
        keys::MAX_KEY_BYTES,
        keys::MAX_SEGMENT_BYTES,
        path.as_bytes(),
    ) {
        return Err(Defect::new(INVALID_KEY, path_at));
    }
    let disclosure = object.word("disclosure", Disclosure::parse)?;
    let withheld = match object.optional("withheld") {
        None => None,
        Some(value) => {
            let at = object.child("withheld");
            let inner = read::object(value, &at)?.closed(&["class", "commitment"])?;
            let class = inner.word("class", withholding)?;
            let commitment = match inner.optional("commitment") {
                None => None,
                Some(value) => Some(read::digest(value, &inner.child("commitment"))?),
            };
            // An internal occurrence carries a commitment and a restricted one
            // its digest. Which class it has to be is decided with the
            // regions, below.
            if commitment.is_some() != (class == Disclosure::Internal) {
                return Err(Defect::new(INCONSISTENT_MEMBERS, at));
            }
            Some(Withheld { class, commitment })
        }
    };
    let internal = withheld
        .as_ref()
        .is_some_and(|withheld| withheld.commitment.is_some());
    // The digest and the length are absent exactly when a commitment stands
    // in for them.
    if object.has("sha256") == internal {
        return Err(Defect::new(INCONSISTENT_MEMBERS, object.child("sha256")));
    }
    if object.has("bytes") == internal {
        return Err(Defect::new(INCONSISTENT_MEMBERS, object.child("bytes")));
    }
    let (bytes, sha256) = if internal {
        (None, None)
    } else {
        (
            Some(read::size_within(
                object.required("bytes")?,
                &object.child("bytes"),
                file_ceiling,
            )?),
            Some(object.digest("sha256")?),
        )
    };
    let optional_text = |name: &str| -> Read<Option<String>> {
        match object.optional(name) {
            None => Ok(None),
            Some(value) => read::bounded_text(value, &object.child(name), 256).map(Some),
        }
    };
    let format = optional_text("format")?;
    let media_type = optional_text("media_type")?;
    let regions = match object.optional("regions") {
        None => Vec::new(),
        Some(value) => {
            let at = object.child("regions");
            // Regions belong to a public occurrence.
            if disclosure != Disclosure::Public {
                return Err(Defect::new(INCONSISTENT_MEMBERS, at));
            }
            read_regions(value, &at)?
        }
    };
    // The class withheld is the class declared, except for a public file
    // with regions, whose original is withheld beside its public projection: as `internal` when one of its regions is internal, as
    // `restricted` otherwise.
    if let Some(withheld) = &withheld {
        let expected = match (disclosure, regions.is_empty()) {
            (Disclosure::Public, false) => {
                if regions
                    .iter()
                    .any(|region| region.class == Disclosure::Internal)
                {
                    Disclosure::Internal
                } else {
                    Disclosure::Restricted
                }
            }
            _ => disclosure,
        };
        if withheld.class != expected {
            return Err(Defect::new(INCONSISTENT_MEMBERS, object.child("withheld")));
        }
    }
    let elements = match object.optional("elements") {
        None => Vec::new(),
        Some(value) => read_elements(value, &object.child("elements"))?,
    };
    let frame_sha256 = match object.optional("frame_sha256") {
        None => None,
        Some(value) => Some(read::digest(value, &object.child("frame_sha256"))?),
    };
    // The frame digest goes with the elements, and both with a declared digest.
    if frame_sha256.is_some() == elements.is_empty() || (internal && !elements.is_empty()) {
        return Err(Defect::new(
            INCONSISTENT_MEMBERS,
            object.child("frame_sha256"),
        ));
    }
    if !elements.is_empty() {
        disjoint(&elements, &regions, &object.child("elements"))?;
    }
    let interpretation = match (object.optional("opaque"), object.optional("reader")) {
        (Some(opaque), None) => {
            let at = object.child("opaque");
            if !read::boolean(opaque, &at)? {
                return Err(Defect::new(INVALID_VALUE, at));
            }
            Interpretation::Opaque
        }
        (None, Some(reader)) => read_reader(reader, &object.child("reader"))?,
        _ => return Err(Defect::new(INCONSISTENT_MEMBERS, object.child("reader"))),
    };
    Ok(Occurrence {
        id,
        kind,
        kind_name,
        role,
        path,
        bytes,
        sha256,
        withheld,
        disclosure,
        format,
        media_type,
        regions,
        elements,
        frame_sha256,
        interpretation,
        extensions: object.extensions()?.cloned(),
    })
}

fn read_relation(value: &Value, at: &str) -> Read<RelationRow> {
    let object = read::object(value, at)?
        .closed_with_extensions(&["id", "carrier", "source", "relation", "target"])?;
    let written = object.identifier("relation")?;
    let (relation, relation_name) = match RelationName::parse(&written) {
        Some(relation) => (relation, None),
        None => (RelationName::DependsOn, Some(written)),
    };
    Ok(RelationRow {
        id: object.identifier("id")?,
        carrier: object.identifier("carrier")?,
        source: object.identifier("source")?,
        relation,
        relation_name,
        target: object.identifier("target")?,
        extensions: object.extensions()?.cloned(),
    })
}

/// A packet uses no kind or relation that is neither a core name nor listed
/// in its profile: every name is given its core base, or the manifest is
/// refused, before a kernel is called.
pub(crate) fn resolve_names(packet: &mut Packet, profile: Option<&Profile>) -> Read<()> {
    let kind = |name: &str| profile.and_then(|profile| profile.base_kind(name));
    for (index, occurrence) in packet.occurrences.iter_mut().enumerate() {
        if let Some(name) = &occurrence.kind_name {
            occurrence.kind = kind(name)
                .ok_or_else(|| Defect::new(UNKNOWN_NAME, format!("/occurrences/{index}/kind")))?;
        }
        for (number, element) in occurrence.elements.iter_mut().enumerate() {
            if let (Some(name), None) = (&element.kind_name, element.kind) {
                element.kind = Some(kind(name).ok_or_else(|| {
                    Defect::new(
                        UNKNOWN_NAME,
                        format!("/occurrences/{index}/elements/{number}/kind"),
                    )
                })?);
            }
        }
    }
    for (index, row) in packet.relations.iter_mut().enumerate() {
        if let Some(name) = &row.relation_name {
            row.relation = profile
                .and_then(|profile| profile.base_relation(name))
                .ok_or_else(|| Defect::new(UNKNOWN_NAME, format!("/relations/{index}/relation")))?;
        }
    }
    Ok(())
}

/// A kind, relation or statement that is neither a name of the core nor
/// listed in the profile.
pub(crate) const UNKNOWN_NAME: &str = "unknown_name";

/// Read a manifest: closed, duplicate-free, every member of its type and
/// within its bound, identifiers distinct in each table. The declared length
/// of a file is admitted up to the profile's per-file ceiling.
///
/// What is not decided here, because it needs more than the manifest: key
/// conflicts with the manifest's own key, the custody totals, and the
/// admission of the relation table against the vocabulary.
#[expect(
    clippy::too_many_lines,
    reason = "J-FALSE-POSITIVE: keeping the table reads and cross-table checks together shows which packet defect is reported first"
)]
pub(super) fn decode_packet(bytes: &[u8], limits: &crate::Limits) -> Result<Packet, Defect> {
    let value = read::parse_record(bytes, super::MAX_BINDER_BYTES, limits)?;
    let object = read::object(&value, "")?.closed_with_extensions(&[
        "format",
        "id",
        "catalog",
        "predecessor",
        "occurrences",
        "roots",
        "relations",
        "plan",
        "profile",
    ])?;
    object.constant("format", PACKET_FORMAT)?;
    let id = object.identifier("id")?;
    let catalog = match object.optional("catalog") {
        None => None,
        Some(value) => Some(contract_binding(value, "/catalog")?),
    };
    let predecessor = match object.optional("predecessor") {
        None => None,
        Some(value) => Some(byte_binding(value, "/predecessor")?),
    };
    let mut occurrences = Vec::new();
    for (index, entry) in object
        .list("occurrences", 1, MAX_OCCURRENCES)?
        .iter()
        .enumerate()
    {
        occurrences.push(read_occurrence(
            entry,
            &format!("/occurrences/{index}"),
            limits.artifacts.max_file_bytes,
        )?);
    }
    read::distinct(occurrences.iter().map(|entry| entry.id.as_str()), |index| {
        format!("/occurrences/{index}/id")
    })?;
    let roots = read::identifiers(object.required("roots")?, "/roots", 1, MAX_OCCURRENCES)?;
    let mut relations = Vec::new();
    for (index, entry) in object
        .list("relations", 0, MAX_RELATIONS)?
        .iter()
        .enumerate()
    {
        relations.push(read_relation(entry, &format!("/relations/{index}"))?);
    }
    read::distinct(relations.iter().map(|row| row.id.as_str()), |index| {
        format!("/relations/{index}/id")
    })?;
    let profile_id = match object.optional("profile") {
        None => None,
        Some(value) => Some(read::identifier(value, "/profile")?),
    };
    // Elements share the identifier space of the occurrences, and a packet
    // holds at most 4,096 of them.
    let element_ids = occurrences.iter().enumerate().flat_map(|(index, entry)| {
        entry
            .elements
            .iter()
            .enumerate()
            .map(move |(number, element)| (index, number, element.id.as_str()))
    });
    let mut known: std::collections::BTreeSet<&str> =
        occurrences.iter().map(|entry| entry.id.as_str()).collect();
    let mut count = 0_usize;
    for (index, number, id) in element_ids {
        count += 1;
        let place = format!("/occurrences/{index}/elements/{number}/id");
        if !known.insert(id) {
            return Err(Defect::new(read::DUPLICATE_IDENTIFIER, place));
        }
        if count > MAX_ELEMENTS {
            return Err(Defect::new(read::OUT_OF_BOUNDS, place));
        }
    }
    // At most one relation row per source, relation and target, whatever
    // its carrier.
    let mut stated = std::collections::BTreeSet::new();
    for (index, row) in relations.iter().enumerate() {
        let name = row
            .relation_name
            .as_deref()
            .unwrap_or(row.relation.as_str());
        if !stated.insert((row.source.as_str(), name, row.target.as_str())) {
            return Err(Defect::new(
                "relation_duplicate",
                format!("/relations/{index}"),
            ));
        }
    }
    let plan = match object.optional("plan") {
        None => None,
        Some(value) => Some(read::identifier(value, "/plan")?),
    };
    Ok(Packet {
        id,
        catalog,
        predecessor,
        occurrences,
        roots,
        relations,
        plan,
        profile: profile_id,
        extensions: object.extensions()?.cloned(),
    })
}
