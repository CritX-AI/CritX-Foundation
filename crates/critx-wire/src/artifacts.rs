//! Borrow original bytes by set-root-relative logical key. Implements: DD-04.
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
};

use crate::{Code, JsonLimits, Refusal, Sha256Hex, W, WireError, sha256_hex};
use serde::{Deserialize, Deserializer, Serialize, de};
use unicode_normalization::UnicodeNormalization;

/// Original UTF-8 spelling. A logical key is not a filesystem path.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Key(String);

fn check_key(key: &str) -> W<()> {
    if key.split('/').any(|part| matches!(part, "" | "." | ".."))
        || key.contains('\\')
        || key.chars().any(char::is_control)
        || matches!(key.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..])
    {
        return Err(Refusal::new(Code::MalformedInput, None, "/key").into());
    }
    Ok(())
}

impl Key {
    /// # Errors
    /// The key violates the logical key grammar. A set or inventory charges length limits on admission.
    pub fn parse(key: &str) -> W<Self> {
        check_key(key)?;
        Ok(Self(key.to_owned()))
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Check destination *names*. A writer must also contain link traversal at open time.
    ///
    /// # Errors
    /// The key uses a name that is not portable at a filesystem destination.
    pub fn check_destination(&self) -> W<()> {
        for part in self.0.split('/') {
            let stem = part
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end_matches(' ');
            let device = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
                .iter()
                .any(|s| stem.eq_ignore_ascii_case(s))
                || stem.get(..3).is_some_and(|s| {
                    s.eq_ignore_ascii_case("COM") || s.eq_ignore_ascii_case("LPT")
                }) && matches!(
                    stem.get(3..),
                    Some(
                        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                );
            if device
                || part.ends_with(['.', ' '])
                || part.contains([':', '*', '?', '"', '<', '>', '|'])
                || stem
                    .rsplit_once('~')
                    .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(Refusal::new(Code::MalformedInput, Some(self.clone()), "/key").into());
            }
        }
        Ok(())
    }
}
impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let key = String::deserialize(d)?;
        check_key(&key).map_err(de::Error::custom)?;
        Ok(Self(key))
    }
}

// New foundation names follow the record grammar even when this build lacks that revision.
// Other owners choose their own format names; these are expectations, not a dispatch table.
mod format_id {
    use super::{Deserialize, Deserializer, de};
    pub(super) fn valid(id: &str) -> bool {
        if id.is_empty() || id.chars().any(char::is_whitespace) || id.chars().any(char::is_control)
        {
            return false;
        }
        let Some(name_rev) = id.strip_prefix("critx.") else {
            return true;
        };
        if id == "critx.native-test.lab-enrollment/1" {
            return true;
        }
        let Some((name, rev)) = name_rev.split_once('/') else {
            return false;
        };
        name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && name.split('-').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
            && rev
                .as_bytes()
                .first()
                .is_some_and(|c| matches!(c, b'1'..=b'9'))
            && rev.bytes().all(|b| b.is_ascii_digit())
    }
    pub fn serialize<S: serde::Serializer>(s: &str, ser: S) -> Result<S::Ok, S::Error> {
        if !valid(s) {
            return Err(serde::ser::Error::custom(
                "expected a record format identifier",
            ));
        }
        ser.serialize_str(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let s = String::deserialize(d)?;
        if !valid(&s) {
            return Err(de::Error::custom("expected a record format identifier"));
        }
        Ok(s)
    }
}

/// Serde structs normally also accept a positional array. Bindings are closed JSON objects.
macro_rules! binding {
    ($(#[$doc:meta])* $name:ident { $($(#[$attr:meta])* $field:ident : $ty:ty),+ }) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
        pub struct $name { $($(#[$attr])* pub $field: $ty),+ }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> de::Visitor<'de> for Object {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a binding object") }
                    fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<$name, A::Error> {
                        #[derive(Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct Fields { $($(#[$attr])* $field: $ty),+ }
                        let Fields { $($field),+ } = Fields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                        Ok($name { $($field),+ })
                    }
                }
                d.deserialize_map(Object)
            }
        }
    };
}
binding!(
    /// A binding over the original octets, never a canonical projection.
    #[cfg_attr(
        test,
        expect(
            dead_code_pub_in_binary,
            unused_attributes,
            reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
        )
    )]
    Bytes {
        byte_len: u64,
        key: Key,
        sha256: Sha256Hex
    }
);
binding!(
    /// A typed edge. `format` is an expectation, never a reader selection.
    #[cfg_attr(
        test,
        expect(
            dead_code_pub_in_binary,
            unused_attributes,
            reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
        )
    )]
    RecordRef {
        byte_len: u64,
        #[serde(with = "format_id")]
        format: String,
        key: Key,
        sha256: Sha256Hex
    }
);

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Bytes {
    #[must_use]
    pub fn of(key: Key, body: &[u8]) -> Self {
        Self {
            key,
            byte_len: body.len() as u64,
            sha256: sha256_hex(body),
        }
    }
}

/// Both the key and its immutable original bytes remain caller-owned.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct SealedArtifact<'a> {
    pub key: &'a str,
    pub bytes: &'a [u8],
}

/// Inclusive budgets for one set. Key and component bounds count original UTF-8 bytes.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ArtifactLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_key_bytes: usize,
    pub max_component_bytes: usize,
}
impl Default for ArtifactLimits {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "J-FALSE-POSITIVE: the fixed baseline count is 65,536 and fits supported targets"
    )]
    fn default() -> Self {
        Self {
            max_files: crate::kernel::custody::BASELINE.max_sources as usize,
            max_file_bytes: crate::kernel::custody::BASELINE.max_artifact,
            max_total_bytes: crate::kernel::custody::BASELINE.max_total,
            max_key_bytes: 1024,
            max_component_bytes: 128,
        }
    }
}
#[derive(Debug, Default, Clone, Copy)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Limits {
    pub artifacts: ArtifactLimits,
    pub json: JsonLimits,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ArtifactLimits {
    pub(crate) fn count(&self, files: usize) -> W<()> {
        if files > self.max_files {
            return Err(WireError::Limit {
                parameter: "artifacts/max_files",
            });
        }
        Ok(())
    }
    pub(crate) fn charge(&self, total: &mut u64, bytes: u64) -> W<()> {
        if bytes > self.max_file_bytes {
            return Err(WireError::Limit {
                parameter: "artifacts/max_file_bytes",
            });
        }
        *total = total
            .checked_add(bytes)
            .filter(|n| *n <= self.max_total_bytes)
            .ok_or(WireError::Limit {
                parameter: "artifacts/max_total_bytes",
            })?;
        Ok(())
    }
}

/// Index a folded component only within its parent. IDs avoid allocating whole folded prefixes.
#[derive(Default)]
pub(crate) struct KeyIndex<'a>(BTreeMap<(usize, String), (&'a str, Option<usize>)>);
impl<'a> KeyIndex<'a> {
    pub(crate) fn insert(&mut self, key: &'a str, limits: &ArtifactLimits) -> W<()> {
        if key.len() > limits.max_key_bytes {
            return Err(WireError::Limit {
                parameter: "artifacts/max_key_bytes",
            });
        }
        check_key(key)?;
        let mut parts = key.split('/').peekable();
        let mut parent = 0;
        while let Some(part) = parts.next() {
            if part.len() > limits.max_component_bytes {
                return Err(WireError::Limit {
                    parameter: "artifacts/max_component_bytes",
                });
            }
            let folded = if part.is_ascii() {
                part.to_ascii_lowercase()
            } else {
                unicase::UniCase::unicode(part.nfc().collect::<String>())
                    .to_folded_case()
                    .nfc()
                    .collect()
            };
            let directory = parts.peek().is_some();
            let next = self.0.len().checked_add(1).ok_or(WireError::Limit {
                parameter: "artifacts/max_files",
            })?;
            match self.0.entry((parent, folded)) {
                Entry::Vacant(entry) => {
                    entry.insert((part, directory.then_some(next)));
                    parent = next;
                }
                Entry::Occupied(entry) => match *entry.get() {
                    (spelling, Some(id)) if directory && spelling == part => parent = id,
                    _ => {
                        return Err(Refusal::new(
                            Code::InvalidRelationship,
                            Some(Key(key.to_owned())),
                            "/key",
                        )
                        .into());
                    }
                },
            }
        }
        Ok(())
    }
}

/// An index over one immutable view. Lookup never normalizes or follows a key.
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ArtifactSet<'a> {
    entries: BTreeMap<&'a str, &'a [u8]>,
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl<'a> ArtifactSet<'a> {
    /// # Errors
    /// An artifact exceeds a set limit or has an invalid, duplicate or conflicting key.
    pub fn new(artifacts: &[SealedArtifact<'a>], limits: ArtifactLimits) -> W<Self> {
        limits.count(artifacts.len())?;
        let mut entries = BTreeMap::new();
        let mut index = KeyIndex::default();
        let mut total = 0;
        for artifact in artifacts {
            let at = |e: WireError, pointer| {
                let mut r = Refusal::from(e);
                if r.key.is_none() && artifact.key.len() <= limits.max_key_bytes {
                    r.key = Key::parse(artifact.key).ok();
                }
                r.at_node(pointer)
            };
            limits
                .charge(&mut total, artifact.bytes.len() as u64)
                .map_err(|e| at(e, "/byte_len"))?;
            index
                .insert(artifact.key, &limits)
                .map_err(|e| at(e, "/key"))?;
            entries.insert(artifact.key, artifact.bytes);
        }
        Ok(Self { entries })
    }
    /// # Errors
    /// No artifact is present at the supplied key.
    pub fn get(&self, key: &Key) -> W<&'a [u8]> {
        self.entries
            .get(key.as_str())
            .copied()
            .ok_or_else(|| Refusal::new(Code::MissingArtifact, Some(key.clone()), "").into())
    }
    /// # Errors
    /// The artifact is absent or its byte length or digest differs.
    pub fn bind_bytes(&self, reference: &Bytes) -> W<&'a [u8]> {
        self.checked(&reference.key, reference.byte_len, &reference.sha256)
    }
    /// # Errors
    /// The artifact is absent or its byte length or digest differs.
    pub fn bind(&self, reference: &RecordRef) -> W<&'a [u8]> {
        if !format_id::valid(&reference.format) {
            return Err(
                Refusal::new(Code::MalformedInput, Some(reference.key.clone()), "/format").into(),
            );
        }
        self.checked(&reference.key, reference.byte_len, &reference.sha256)
    }
    pub(crate) fn bind_expected(&self, reference: &RecordRef, expected: &str) -> W<&'a [u8]> {
        if reference.format != expected {
            return Err(Refusal::new(
                Code::UnsupportedFormat,
                Some(reference.key.clone()),
                "/format",
            )
            .into());
        }
        self.bind(reference)
    }
    fn checked(&self, key: &Key, len: u64, sha256: &Sha256Hex) -> W<&'a [u8]> {
        let bytes = self.get(key)?;
        if bytes.len() as u64 != len {
            return Err(Refusal::new(Code::BindingMismatch, Some(key.clone()), "/byte_len").into());
        }
        if &sha256_hex(bytes) != sha256 {
            return Err(Refusal::new(Code::BindingMismatch, Some(key.clone()), "/sha256").into());
        }
        Ok(bytes)
    }
}
