//! The vocabulary profile `critx-wire.profile/1` and its declarative readers.
//!
//! A profile adds names that specialize names of the core. It only narrows:
//! the kernels examine the image of a packet in the core vocabulary.
//!
//! Each name a profile adds may carry a `term`: the identifier of the entry
//! of the packet's glossary that defines it. A term documents a name and is
//! no part of its signature: no kernel reads it, and at the `content` level
//! the obligation `profile-terms` holds each term to the glossary.

use serde_json::Value;

use super::{
    binder::{MAX_BINDER_BYTES, Statement},
    manifest::{Kind, MAX_NATIVE_BYTES, RelationName},
    read::{self, DUPLICATE_IDENTIFIER, Defect, INVALID_VALUE, Read},
};
use crate::kernel::extension::{self, PTok, ReadSpec, Token};

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const PROFILE_FORMAT: &str = "critx-wire.profile/1";
/// The role of the occurrence that is the profile; its kind is `policy`.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const PROFILE_ROLE: &str = "profile";
/// Most kinds, relations, readers and namespaces of a profile, and most
/// references of one reader.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_PROFILE_ENTRIES: usize = 64;
/// Most statements of a profile.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_PROFILE_STATEMENTS: usize = 32;
/// Longest term: an entry identifier of a glossary, `[a-z0-9][a-z0-9-]*`,
/// of at most the bytes of an identifier.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_TERM_BYTES: usize = 128;

/// A new name that is a name of the core.
pub(crate) const SHADOWS_CORE: &str = "name_shadows_core";
/// A base that is not a name of the core: there are no chains.
pub(crate) const BASE_NOT_CORE: &str = "base_not_core";

/// A new kind and the core kind it specializes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct KindSpecialization {
    pub name: String,
    pub base: Kind,
    /// The glossary entry that defines the name.
    pub term: Option<String>,
}

/// A new relation, the core relation it specializes and, optionally, the
/// kinds it runs between, each a core kind or a kind of this profile.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct RelationSpecialization {
    pub name: String,
    pub base: RelationName,
    pub sources: Option<Vec<String>>,
    pub targets: Option<Vec<String>>,
    /// The glossary entry that defines the name.
    pub term: Option<String>,
}

/// A new attestation statement and the core statement it specializes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct StatementSpecialization {
    pub name: String,
    pub base: Statement,
    /// The glossary entry that defines the name.
    pub term: Option<String>,
}

/// One token of a pattern over RFC 6901 reference tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum PatternToken {
    /// Any member or index.
    Any,
    /// The member with this name, or the index with this spelling.
    Key(String),
}

/// A pointer in which a token `*` stands for any member or index.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Pattern {
    pub text: String,
    pub tokens: Vec<PatternToken>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Pattern {
    /// Parse a pattern: a non-empty RFC 6901 pointer whose tokens are
    /// unescaped, a token that is exactly `*` being the wildcard.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix('/')?;
        let tokens = rest
            .split('/')
            .map(|token| {
                if token == "*" {
                    return Some(PatternToken::Any);
                }
                let mut out = String::with_capacity(token.len());
                let mut characters = token.chars();
                while let Some(character) = characters.next() {
                    if character == '~' {
                        out.push(match characters.next()? {
                            '0' => '~',
                            '1' => '/',
                            _ => return None,
                        });
                    } else {
                        out.push(character);
                    }
                }
                Some(PatternToken::Key(out))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            text: text.to_owned(),
            tokens,
        })
    }

    /// Every value the pattern selects, each with the value that holds it,
    /// in document order.
    #[must_use]
    pub fn select<'a>(&self, document: &'a Value) -> Vec<(&'a Value, &'a Value)> {
        let mut found = Vec::new();
        select(&self.tokens, document, document, &mut found);
        found
    }

    /// The reference tokens of every value the pattern selects, in document
    /// order.
    #[must_use]
    pub fn paths(&self, document: &Value) -> Vec<Vec<String>> {
        let mut found = Vec::new();
        paths(&self.tokens, document, &mut Vec::new(), &mut found);
        found
    }

    /// Some instance of the pattern could meet one of the regions, by the
    /// kernel's admission of a policy read: the read is admitted only
    /// when no instance of it can meet a region.
    #[must_use]
    pub fn may_meet(&self, regions: &[&str]) -> bool {
        // The kernel compares tokens only at the same position. Encode a literal
        // match as zero and a mismatch as one; no global token space can overflow.
        let pattern: Vec<_> = self
            .tokens
            .iter()
            .map(|t| match t {
                PatternToken::Any => PTok::Any,
                PatternToken::Key(_) => PTok::Key(0),
            })
            .collect();
        regions.iter().any(|p| {
            let region: Vec<_> = super::manifest::tokens(p)
                .zip(&self.tokens)
                .map(|(s, t)| Token::from(matches!(t, PatternToken::Key(key) if key != s.as_ref())))
                .collect();
            !extension::admit_read(&[&region], ReadSpec::Pattern(&pattern))
        })
    }
}

fn select<'a>(
    tokens: &[PatternToken],
    holder: &'a Value,
    value: &'a Value,
    found: &mut Vec<(&'a Value, &'a Value)>,
) {
    let Some((first, rest)) = tokens.split_first() else {
        found.push((holder, value));
        return;
    };
    match (first, value) {
        (PatternToken::Any, Value::Object(map)) => {
            for member in map.values() {
                select(rest, value, member, found);
            }
        }
        (PatternToken::Any, Value::Array(items)) => {
            for item in items {
                select(rest, value, item, found);
            }
        }
        (PatternToken::Key(key), Value::Object(map)) => {
            if let Some(member) = map.get(key) {
                select(rest, value, member, found);
            }
        }
        (PatternToken::Key(key), Value::Array(items)) => {
            if let Some(item) = key
                .parse::<usize>()
                .ok()
                .filter(|index| index.to_string() == *key)
                .and_then(|index| items.get(index))
            {
                select(rest, value, item, found);
            }
        }
        _ => {}
    }
}

fn paths(
    tokens: &[PatternToken],
    value: &Value,
    at: &mut Vec<String>,
    found: &mut Vec<Vec<String>>,
) {
    let Some((first, rest)) = tokens.split_first() else {
        found.push(at.clone());
        return;
    };
    let mut step = |token: String, member: &Value, at: &mut Vec<String>| {
        at.push(token);
        paths(rest, member, at, found);
        at.pop();
    };
    match (first, value) {
        (PatternToken::Any, Value::Object(map)) => {
            for (name, member) in map {
                step(name.clone(), member, at);
            }
        }
        (PatternToken::Any, Value::Array(items)) => {
            for (index, item) in items.iter().enumerate() {
                step(index.to_string(), item, at);
            }
        }
        (PatternToken::Key(key), Value::Object(map)) => {
            if let Some(member) = map.get(key) {
                step(key.clone(), member, at);
            }
        }
        (PatternToken::Key(key), Value::Array(items)) => {
            if let Some(item) = key
                .parse::<usize>()
                .ok()
                .filter(|index| index.to_string() == *key)
                .and_then(|index| items.get(index))
            {
                step(key.clone(), item, at);
            }
        }
        _ => {}
    }
}

/// One reference a declarative reader extracts.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ReferencePattern {
    /// Where the digests are. Every value it selects is a string that holds
    /// a digest, as `sha256:` and 64 hexadecimal digits or as the bare digits.
    pub at: Pattern,
    /// The relation, of the core or of the profile, that the carrier is
    /// declared to have to the occurrence with that digest.
    pub relation: String,
    /// A pointer relative to the object that holds the digest; the string
    /// it selects is a native name of the carrier's `names` table.
    pub name: Option<String>,
}

/// A reader for a JSON artifact family of the user's own, in data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct DeclarativeReader {
    pub reader_id: String,
    pub format: Option<String>,
    pub references: Vec<ReferencePattern>,
}

/// A namespace of `extensions` the profile declares.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Namespace {
    pub namespace: String,
    pub required: bool,
    pub reader_id: Option<String>,
}

/// A vocabulary profile that was read and found to be the closed shape.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Profile {
    pub id: String,
    pub kinds: Vec<KindSpecialization>,
    pub relations: Vec<RelationSpecialization>,
    pub statements: Vec<StatementSpecialization>,
    pub readers: Vec<DeclarativeReader>,
    pub namespaces: Vec<Namespace>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Profile {
    /// The declarative reader with this name.
    #[must_use]
    pub fn reader(&self, reader_id: &str) -> Option<&DeclarativeReader> {
        self.readers
            .iter()
            .find(|reader| reader.reader_id == reader_id)
    }

    /// The core kind a kind name means: itself, or the base of an added kind.
    #[must_use]
    pub fn base_kind(&self, name: &str) -> Option<Kind> {
        Kind::parse(name).or_else(|| {
            self.kinds
                .iter()
                .find(|kind| kind.name == name)
                .map(|kind| kind.base)
        })
    }

    /// The core relation a relation name means.
    #[must_use]
    pub fn base_relation(&self, name: &str) -> Option<RelationName> {
        RelationName::parse(name).or_else(|| {
            self.relations
                .iter()
                .find(|relation| relation.name == name)
                .map(|relation| relation.base)
        })
    }

    /// The core statement a statement name means.
    #[must_use]
    pub fn base_statement(&self, name: &str) -> Option<Statement> {
        Statement::parse(name).or_else(|| {
            self.statements
                .iter()
                .find(|statement| statement.name == name)
                .map(|statement| statement.base)
        })
    }

    /// The glossary entries the added names have as terms, each once, in
    /// ascending byte order.
    #[must_use]
    pub fn terms(&self) -> Vec<&str> {
        let mut terms: Vec<&str> = self
            .kinds
            .iter()
            .filter_map(|kind| kind.term.as_deref())
            .chain(
                self.relations
                    .iter()
                    .filter_map(|relation| relation.term.as_deref()),
            )
            .chain(
                self.statements
                    .iter()
                    .filter_map(|statement| statement.term.as_deref()),
            )
            .collect();
        terms.sort_unstable();
        terms.dedup();
        terms
    }
}

/// A new name: an identifier that is not a name of the core and is not
/// declared twice. A base: a name of the core, never another new name. A
/// term, when the entry has one: an entry identifier of a glossary.
fn specialization<T>(
    entry: &Value,
    at: &str,
    members: &[&str],
    core: impl Fn(&str) -> Option<T>,
    seen: &mut Vec<String>,
) -> Read<(String, T, Option<String>)> {
    let object = read::object(entry, at)?.closed(members)?;
    let name = object.identifier("name")?;
    if core(&name).is_some() {
        return Err(Defect::new(SHADOWS_CORE, object.child("name")));
    }
    if seen.contains(&name) {
        return Err(Defect::new(DUPLICATE_IDENTIFIER, object.child("name")));
    }
    let base_at = object.child("base");
    let base = core(&read::identifier(object.required("base")?, &base_at)?)
        .ok_or_else(|| Defect::new(BASE_NOT_CORE, base_at))?;
    let term = match object.optional("term") {
        None => None,
        Some(value) => {
            let place = object.child("term");
            let text = read::text(value, &place)?;
            if text.len() > MAX_TERM_BYTES || !entry_id(text) {
                return Err(Defect::new(INVALID_VALUE, place));
            }
            Some(text.to_owned())
        }
    };
    seen.push(name.clone());
    Ok((name, base, term))
}

fn read_reference(entry: &Value, at: &str, relations: &[String]) -> Read<ReferencePattern> {
    let object = read::object(entry, at)?.closed(&["at", "relation", "name"])?;
    let at_place = object.child("at");
    let pattern = read::bounded_text(object.required("at")?, &at_place, MAX_NATIVE_BYTES)?;
    let pattern = Pattern::parse(&pattern).ok_or_else(|| Defect::new(INVALID_VALUE, at_place))?;
    let relation = object.identifier("relation")?;
    if RelationName::parse(&relation).is_none() && !relations.contains(&relation) {
        return Err(Defect::new(INVALID_VALUE, object.child("relation")));
    }
    let name = match object.optional("name") {
        None => None,
        Some(value) => {
            let place = object.child("name");
            let pointer = read::bounded_text(value, &place, MAX_NATIVE_BYTES)?;
            if Pattern::parse(&pointer)
                .is_none_or(|pattern| pattern.tokens.contains(&PatternToken::Any))
            {
                return Err(Defect::new(INVALID_VALUE, place));
            }
            Some(pointer)
        }
    };
    Ok(ReferencePattern {
        at: pattern,
        relation,
        name,
    })
}

/// Read a vocabulary profile: one closed JSON file of at most 1,048,576
/// bytes. What is refused here: a new name that is a name of the core or is
/// declared twice, a base that is not a name of the core, and a `term` that
/// is not an entry identifier of a glossary (`invalid_value`).
///
/// Not decided here: that a relation's `sources` and `targets` permit no
/// pair its base does not permit between the base kinds. That is the
/// narrowing check, which the vocabulary kernel makes. Nor that a
/// term names an entry of the packet's glossary, which `profile-terms` checks
/// at the `content` level.
#[expect(
    clippy::too_many_lines,
    reason = "J-FALSE-POSITIVE: relation ends use the kinds already read, and reader references use the preceding relations"
)]
pub(super) fn decode_profile(bytes: &[u8], limits: &crate::Limits) -> Result<Profile, Defect> {
    let value = read::parse_record(bytes, MAX_BINDER_BYTES, limits)?;
    let object = read::object(&value, "")?.closed_with_extensions(&[
        "format",
        "id",
        "kinds",
        "relations",
        "statements",
        "readers",
        "namespaces",
    ])?;
    object.constant("format", PROFILE_FORMAT)?;
    let mut kinds = Vec::new();
    let mut seen = Vec::new();
    for (index, entry) in object
        .list("kinds", 0, MAX_PROFILE_ENTRIES)?
        .iter()
        .enumerate()
    {
        let (name, base, term) = specialization(
            entry,
            &format!("/kinds/{index}"),
            &["name", "base", "term"],
            Kind::parse,
            &mut seen,
        )?;
        kinds.push(KindSpecialization { name, base, term });
    }
    let kind_names = seen;
    let mut relations = Vec::new();
    let mut seen = Vec::new();
    for (index, entry) in object
        .list("relations", 0, MAX_PROFILE_ENTRIES)?
        .iter()
        .enumerate()
    {
        let at = format!("/relations/{index}");
        let (name, base, term) = specialization(
            entry,
            &at,
            &["name", "base", "sources", "targets", "term"],
            RelationName::parse,
            &mut seen,
        )?;
        // The kinds a relation runs between: core kinds or kinds of this profile.
        let ends = |member: &str| -> Read<Option<Vec<String>>> {
            let Some(value) = entry.get(member) else {
                return Ok(None);
            };
            let place = format!("{at}/{member}");
            let names = read::identifiers(value, &place, 1, MAX_PROFILE_ENTRIES)?;
            match names
                .iter()
                .position(|kind| Kind::parse(kind).is_none() && !kind_names.contains(kind))
            {
                Some(unknown) => Err(Defect::new(INVALID_VALUE, format!("{place}/{unknown}"))),
                None => Ok(Some(names)),
            }
        };
        relations.push(RelationSpecialization {
            name,
            base,
            sources: ends("sources")?,
            targets: ends("targets")?,
            term,
        });
    }
    let relation_names = seen;
    let mut statements = Vec::new();
    let mut seen = Vec::new();
    for (index, entry) in object
        .list("statements", 0, MAX_PROFILE_STATEMENTS)?
        .iter()
        .enumerate()
    {
        let (name, base, term) = specialization(
            entry,
            &format!("/statements/{index}"),
            &["name", "base", "term"],
            Statement::parse,
            &mut seen,
        )?;
        statements.push(StatementSpecialization { name, base, term });
    }
    let mut readers: Vec<DeclarativeReader> = Vec::new();
    for (index, entry) in object
        .list("readers", 0, MAX_PROFILE_ENTRIES)?
        .iter()
        .enumerate()
    {
        let at = format!("/readers/{index}");
        let reader = read::object(entry, &at)?.closed(&["reader_id", "format", "references"])?;
        let id_at = reader.child("reader_id");
        let reader_id = read::reference(reader.required("reader_id")?, &id_at)?;
        if crate::format::reserved_reader_id(&reader_id) {
            return Err(Defect::new(SHADOWS_CORE, id_at));
        }
        if readers.iter().any(|known| known.reader_id == reader_id) {
            return Err(Defect::new(DUPLICATE_IDENTIFIER, id_at));
        }
        let format = match reader.optional("format") {
            None => None,
            Some(value) => Some(read::bounded_text(value, &reader.child("format"), 256)?),
        };
        let mut references = Vec::new();
        for (number, reference) in reader
            .list("references", 0, MAX_PROFILE_ENTRIES)?
            .iter()
            .enumerate()
        {
            references.push(read_reference(
                reference,
                &format!("{at}/references/{number}"),
                &relation_names,
            )?);
        }
        readers.push(DeclarativeReader {
            reader_id,
            format,
            references,
        });
    }
    let mut namespaces: Vec<Namespace> = Vec::new();
    for (index, entry) in object
        .list("namespaces", 0, MAX_PROFILE_ENTRIES)?
        .iter()
        .enumerate()
    {
        let at = format!("/namespaces/{index}");
        let entry = read::object(entry, &at)?.closed(&["namespace", "required", "reader_id"])?;
        let namespace = entry.identifier("namespace")?;
        if namespaces.iter().any(|known| known.namespace == namespace) {
            return Err(Defect::new(DUPLICATE_IDENTIFIER, entry.child("namespace")));
        }
        namespaces.push(Namespace {
            namespace,
            required: entry.boolean("required")?,
            reader_id: match entry.optional("reader_id") {
                None => None,
                Some(value) => Some(read::reference(value, &entry.child("reader_id"))?),
            },
        });
    }
    Ok(Profile {
        id: object.identifier("id")?,
        kinds,
        relations,
        statements,
        readers,
        namespaces,
    })
}

/// An entry identifier of a glossary: `[a-z0-9][a-z0-9-]*`.
fn entry_id(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}
