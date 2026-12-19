//! Binder records.
//!
//! A binder restates, in the vocabulary the kernels read, what a native
//! record already says, and names that record. It is written by whoever
//! produces the packet; it is not a signature and proves nothing about its
//! principal.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use super::{
    manifest::{Disclosure, MAX_NATIVE_BYTES, UNKNOWN_NAME, byte_binding},
    profile::Profile,
    read::{
        self, DUPLICATE_IDENTIFIER, Defect, INCONSISTENT_MEMBERS, INVALID_VALUE, MAX_LIST, Object,
        Read, UtcTime,
    },
    record::{ByteBinding, vocabulary},
};
use crate::Digest;

/// The reader of every binder record.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const BINDER_READER: &str = "critx-wire.binder/1";
/// The largest binder record, in bytes.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_BINDER_BYTES: usize = 1_048_576;

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const ATTESTATION_FORMAT: &str = "critx-wire.attestation/1";
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const DERIVATION_FORMAT: &str = "critx-wire.derivation/1";
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const DISCLOSURE_FORMAT: &str = "critx-wire.disclosure/1";
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const OPENINGS_FORMAT: &str = "critx-wire.openings/1";

vocabulary! {
    /// Whether a principal is a person or a tool.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    PrincipalClass {
        Person => "person",
        Tool => "tool",
    }
}

vocabulary! {
    /// What a review concluded about one occurrence.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    Conclusion {
        Accepted => "accepted",
        Concern => "concern",
        Rejected => "rejected",
        /// The reviewer was shown the item and selected it; no conclusion
        /// was recorded.
        Visited => "visited",
    }
}

vocabulary! {
    /// What a signer states about exact bytes.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    Statement {
        Signature => "signature",
        Review => "review",
        Verdict => "verdict",
        Acceptance => "acceptance",
        Authorization => "authorization",
        Examination => "examination",
    }
}

vocabulary! {
    /// What a statement concludes.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    AttestationResult {
        Approve => "approve",
        Revise => "revise",
        Escalate => "escalate",
        Accepted => "accepted",
        Concern => "concern",
        Rejected => "rejected",
        Satisfied => "satisfied",
        Unsatisfied => "unsatisfied",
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
impl Statement {
    /// The results the statement can conclude: `approve`, `revise`,
    /// `escalate` for a verdict; `accepted`, `concern`, `rejected` for a
    /// review or an acceptance; `satisfied`, `unsatisfied` for an
    /// examination; none for a signature or an authorization.
    #[must_use]
    pub fn concludes(self, result: AttestationResult) -> bool {
        use AttestationResult as R;
        match self {
            Self::Verdict => matches!(result, R::Approve | R::Revise | R::Escalate),
            Self::Review | Self::Acceptance => {
                matches!(result, R::Accepted | R::Concern | R::Rejected)
            }
            Self::Examination => matches!(result, R::Satisfied | R::Unsatisfied),
            Self::Signature | Self::Authorization => false,
        }
    }
}

vocabulary! {
    /// How a derivative relates to its original.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    DerivationRelation {
        ValueNormalization => "value_normalization",
        DomainPreservingMigration => "domain_preserving_migration",
        ExplicitProjection => "explicit_projection",
        AuthorizedLoss => "authorized_loss",
    }
}

/// An occurrence of the same packet and the digest that occurrence has.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct OccurrenceRef {
    pub occurrence: String,
    pub sha256: Digest,
}

/// Who reviewed, decided or signed. The identifier is in the reference
/// alphabet, so that a key fingerprint or a route name fits.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Principal {
    pub id: String,
    pub class: PrincipalClass,
}

/// What a signer states about exact bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Attestation {
    pub id: String,
    /// The core statement: the statement itself, or the base of the
    /// profile's statement the record names.
    pub statement: Statement,
    /// The statement as written, when it is a name of a profile.
    pub statement_name: Option<String>,
    pub signer: Principal,
    pub subjects: Vec<OccurrenceRef>,
    pub result: Option<AttestationResult>,
    pub action: Option<String>,
    pub not_before: UtcTime,
    pub expires: Option<UtcTime>,
    pub bundle: Option<OccurrenceRef>,
    pub receipt: Option<OccurrenceRef>,
    pub source: Option<OccurrenceRef>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Checker {
    pub check: String,
    pub result: OccurrenceRef,
}

/// That one occurrence was made from another.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Derivation {
    pub id: String,
    pub original: OccurrenceRef,
    pub derivative: OccurrenceRef,
    pub relation: DerivationRelation,
    pub operation: Option<OccurrenceRef>,
    pub losses: Option<OccurrenceRef>,
    pub checker: Option<Checker>,
}

/// One occurrence or region a public packet withholds.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Omission {
    pub occurrence: String,
    /// Present for a region.
    pub pointer: Option<String>,
    /// `restricted` or `internal`.
    pub class: Disclosure,
    pub bytes: Option<u64>,
    pub sha256: Option<Digest>,
    pub commitment: Option<Digest>,
    /// The entry of the occurrence had an annotation (`extensions`) that the
    /// public manifest does not carry. Written as `annotations: true`, and
    /// never for a region.
    pub annotations: bool,
}

/// What a public projection left out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct DisclosureRecord {
    pub id: String,
    /// The salted commitment to the digest of the private manifest. The
    /// private manifest states the digests of internal occurrences, so its
    /// own digest is not published either; the openings record opens it.
    pub original: Digest,
    pub omissions: Vec<Omission>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl DisclosureRecord {
    /// The record as its closed JSON object.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let omissions: Vec<Value> = self
            .omissions
            .iter()
            .map(|omission| {
                let mut map = Map::new();
                map.insert("occurrence".into(), json!(omission.occurrence));
                if let Some(pointer) = &omission.pointer {
                    map.insert("pointer".into(), json!(pointer));
                }
                map.insert("class".into(), json!(omission.class));
                if let Some(bytes) = omission.bytes {
                    map.insert("bytes".into(), json!(bytes));
                }
                if let Some(sha256) = &omission.sha256 {
                    map.insert("sha256".into(), json!(sha256));
                }
                if let Some(commitment) = &omission.commitment {
                    map.insert("commitment".into(), json!(commitment));
                }
                if omission.annotations {
                    map.insert("annotations".into(), json!(true));
                }
                Value::Object(map)
            })
            .collect();
        json!({
            "format": DISCLOSURE_FORMAT,
            "id": self.id,
            "original": {"commitment": self.original},
            "omissions": omissions,
        })
    }
}

/// The salt and the digest that open one commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Opening {
    pub occurrence: String,
    pub pointer: Option<String>,
    pub salt: [u8; 32],
    pub sha256: Digest,
    pub bytes: u64,
}

/// The salt, the digest and the length that open the commitment of a
/// disclosure record to its private manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ManifestOpening {
    pub salt: [u8; 32],
    pub sha256: Digest,
    pub bytes: u64,
}

/// What opens the commitments of a disclosure record. It is written beside
/// the public packet and never inside it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct OpeningsRecord {
    pub id: String,
    /// The disclosure record it opens, by its bytes.
    pub disclosure: ByteBinding,
    /// The opening of the disclosure record's `original`: the private
    /// manifest.
    pub original: ManifestOpening,
    pub openings: Vec<Opening>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl OpeningsRecord {
    /// The record as its closed JSON object.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let openings: Vec<Value> = self
            .openings
            .iter()
            .map(|opening| {
                let mut map = Map::new();
                map.insert("occurrence".into(), json!(opening.occurrence));
                if let Some(pointer) = &opening.pointer {
                    map.insert("pointer".into(), json!(pointer));
                }
                map.insert("salt".into(), json!(hex(&opening.salt)));
                map.insert("sha256".into(), json!(opening.sha256));
                map.insert("bytes".into(), json!(opening.bytes));
                Value::Object(map)
            })
            .collect();
        json!({
            "format": OPENINGS_FORMAT,
            "id": self.id,
            "disclosure": self.disclosure,
            "original": {
                "salt": hex(&self.original.salt),
                "sha256": self.original.sha256,
                "bytes": self.original.bytes,
            },
            "openings": openings,
        })
    }
}

/// One binder record of one of the four binder formats.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum Binder {
    Attestation(Attestation),
    Derivation(Derivation),
    Disclosure(DisclosureRecord),
    Openings(OpeningsRecord),
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Binder {
    /// The format the record declares.
    #[must_use]
    pub fn format(&self) -> &'static str {
        match self {
            Self::Attestation(_) => ATTESTATION_FORMAT,
            Self::Derivation(_) => DERIVATION_FORMAT,
            Self::Disclosure(_) => DISCLOSURE_FORMAT,
            Self::Openings(_) => OPENINGS_FORMAT,
        }
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the two nibbles are in the 16-byte hex alphabet"
)]
pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// 64 lowercase hexadecimal digits as 32 bytes.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: 64 digits were checked before decoding pairs into the 32-byte output"
)]
pub(crate) fn unhex32(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut out = [0_u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (nibble(digits[2 * index])? << 4) | nibble(digits[2 * index + 1])?;
    }
    Some(out)
}

fn occurrence_ref(value: &Value, at: &str) -> Read<OccurrenceRef> {
    let object = read::object(value, at)?.closed(&["occurrence", "sha256"])?;
    Ok(OccurrenceRef {
        occurrence: object.identifier("occurrence")?,
        sha256: object.digest("sha256")?,
    })
}

fn optional_ref(object: Object<'_>, name: &str) -> Read<Option<OccurrenceRef>> {
    match object.optional(name) {
        None => Ok(None),
        Some(value) => occurrence_ref(value, &object.child(name)).map(Some),
    }
}

fn principal(value: &Value, at: &str) -> Read<Principal> {
    let object = read::object(value, at)?.closed(&["id", "class"])?;
    Ok(Principal {
        id: read::reference(object.required("id")?, &object.child("id"))?,
        class: object.word("class", PrincipalClass::parse)?,
    })
}

/// 1 to 4,096 occurrence references, no occurrence named twice.
fn occurrence_refs(object: Object<'_>, name: &str) -> Read<Vec<OccurrenceRef>> {
    let at = object.child(name);
    let mut refs = Vec::new();
    for (index, entry) in object.list(name, 1, MAX_LIST)?.iter().enumerate() {
        refs.push(occurrence_ref(entry, &format!("{at}/{index}"))?);
    }
    read::distinct(
        refs.iter().map(|entry| entry.occurrence.as_str()),
        |index| format!("{at}/{index}/occurrence"),
    )?;
    Ok(refs)
}

/// A statement: a name of the core, or a name the profile lists, which is
/// read as its base. Any other name is refused.
pub(crate) fn statement_word(
    value: &Value,
    at: &str,
    profile: Option<&Profile>,
) -> Read<(Statement, Option<String>)> {
    let name = read::text(value, at)?;
    if let Some(statement) = Statement::parse(name) {
        return Ok((statement, None));
    }
    profile
        .and_then(|profile| profile.base_statement(name))
        .map(|base| (base, Some(name.to_owned())))
        .ok_or_else(|| Defect::new(UNKNOWN_NAME, at))
}

fn read_attestation(object: Object<'_>, profile: Option<&Profile>) -> Read<Attestation> {
    let object = object.closed_with_extensions(&[
        "format",
        "id",
        "statement",
        "signer",
        "subjects",
        "result",
        "action",
        "not_before",
        "expires",
        "bundle",
        "receipt",
        "source",
    ])?;
    let (statement, statement_name) =
        statement_word(object.required("statement")?, "/statement", profile)?;
    let result = match object.optional("result") {
        None => None,
        Some(value) => {
            let result = read::word(value, "/result", AttestationResult::parse)?;
            if !statement.concludes(result) {
                return Err(Defect::new(INCONSISTENT_MEMBERS, "/result"));
            }
            Some(result)
        }
    };
    let action = match object.optional("action") {
        None => None,
        Some(value) => {
            // Only an authorization names an action.
            if statement != Statement::Authorization {
                return Err(Defect::new(INCONSISTENT_MEMBERS, "/action"));
            }
            Some(read::identifier(value, "/action")?)
        }
    };
    let expires = match object.optional("expires") {
        None => None,
        Some(value) => Some(read::utc(value, "/expires")?),
    };
    Ok(Attestation {
        id: object.identifier("id")?,
        statement,
        statement_name,
        signer: principal(object.required("signer")?, "/signer")?,
        subjects: occurrence_refs(object, "subjects")?,
        result,
        action,
        not_before: read::utc(object.required("not_before")?, "/not_before")?,
        expires,
        bundle: optional_ref(object, "bundle")?,
        receipt: optional_ref(object, "receipt")?,
        source: optional_ref(object, "source")?,
    })
}

fn read_derivation(object: Object<'_>) -> Read<Derivation> {
    let object = object.closed_with_extensions(&[
        "format",
        "id",
        "original",
        "derivative",
        "relation",
        "operation",
        "losses",
        "checker",
    ])?;
    let checker = match object.optional("checker") {
        None => None,
        Some(value) => {
            let inner = read::object(value, "/checker")?.closed(&["check", "result"])?;
            Some(Checker {
                check: inner.identifier("check")?,
                result: occurrence_ref(inner.required("result")?, "/checker/result")?,
            })
        }
    };
    Ok(Derivation {
        id: object.identifier("id")?,
        original: occurrence_ref(object.required("original")?, "/original")?,
        derivative: occurrence_ref(object.required("derivative")?, "/derivative")?,
        relation: object.word("relation", DerivationRelation::parse)?,
        operation: optional_ref(object, "operation")?,
        losses: optional_ref(object, "losses")?,
        checker,
    })
}

fn withholding(text: &str) -> Option<Disclosure> {
    Disclosure::parse(text).filter(|class| *class != Disclosure::Public)
}

fn optional_pointer(object: Object<'_>) -> Read<Option<String>> {
    match object.optional("pointer") {
        None => Ok(None),
        Some(value) => {
            let at = object.child("pointer");
            let pointer = read::bounded_text(value, &at, MAX_NATIVE_BYTES)?;
            if !pointer.starts_with('/') {
                return Err(Defect::new(INVALID_VALUE, at));
            }
            Ok(Some(pointer))
        }
    }
}

/// No occurrence, and no region of one, is listed twice.
fn distinct_places<'a>(
    places: impl Iterator<Item = (&'a str, Option<&'a str>)>,
    at: &str,
) -> Read<()> {
    let mut seen = BTreeSet::new();
    for (index, place) in places.enumerate() {
        if !seen.insert(place) {
            return Err(Defect::new(DUPLICATE_IDENTIFIER, format!("{at}/{index}")));
        }
    }
    Ok(())
}

fn read_disclosure(object: Object<'_>) -> Read<DisclosureRecord> {
    let object = object.closed_with_extensions(&["format", "id", "original", "omissions"])?;
    let mut omissions = Vec::new();
    for (index, entry) in object
        .list("omissions", 0, MAX_LIST * 16)?
        .iter()
        .enumerate()
    {
        let at = format!("/omissions/{index}");
        let entry = read::object(entry, &at)?.closed(&[
            "occurrence",
            "pointer",
            "class",
            "bytes",
            "sha256",
            "commitment",
            "annotations",
        ])?;
        let pointer = optional_pointer(entry)?;
        // `true` or absent, and only for a whole occurrence: a region has no
        // entry of its own in a manifest.
        let annotations = match entry.optional("annotations") {
            None => false,
            Some(Value::Bool(true)) if pointer.is_none() => true,
            Some(Value::Bool(true)) => return Err(Defect::new(INCONSISTENT_MEMBERS, at)),
            Some(Value::Bool(false)) => {
                return Err(Defect::new(INVALID_VALUE, entry.child("annotations")));
            }
            Some(_) => return Err(Defect::new(read::WRONG_TYPE, entry.child("annotations"))),
        };
        let class = entry.word("class", withholding)?;
        let bytes = match entry.optional("bytes") {
            None => None,
            Some(value) => Some(read::size(value, &entry.child("bytes"), read::MAX_INTEGER)?),
        };
        let sha256 = match entry.optional("sha256") {
            None => None,
            Some(value) => Some(read::digest(value, &entry.child("sha256"))?),
        };
        let commitment = match entry.optional("commitment") {
            None => None,
            Some(value) => Some(read::digest(value, &entry.child("commitment"))?),
        };
        // Internal: a commitment and neither length nor digest. Restricted:
        // length and digest; a restricted region also has the commitment
        // that stands in the public file.
        let internal = class == Disclosure::Internal;
        let accounted = if internal {
            commitment.is_some() && bytes.is_none() && sha256.is_none()
        } else {
            bytes.is_some() && sha256.is_some() && commitment.is_some() == pointer.is_some()
        };
        if !accounted {
            return Err(Defect::new(INCONSISTENT_MEMBERS, at));
        }
        omissions.push(Omission {
            occurrence: entry.identifier("occurrence")?,
            pointer,
            class,
            bytes,
            sha256,
            commitment,
            annotations,
        });
    }
    distinct_places(
        omissions
            .iter()
            .map(|entry| (entry.occurrence.as_str(), entry.pointer.as_deref())),
        "/omissions",
    )?;
    let original =
        read::object(object.required("original")?, "/original")?.closed(&["commitment"])?;
    Ok(DisclosureRecord {
        id: object.identifier("id")?,
        original: original.digest("commitment")?,
        omissions,
    })
}

fn read_openings(object: Object<'_>) -> Read<OpeningsRecord> {
    let object =
        object.closed_with_extensions(&["format", "id", "disclosure", "original", "openings"])?;
    // The opening of the private manifest: closed, all three members.
    let original = read::object(object.required("original")?, "/original")?
        .closed(&["salt", "sha256", "bytes"])?;
    let original = ManifestOpening {
        salt: unhex32(read::text(original.required("salt")?, "/original/salt")?)
            .ok_or_else(|| Defect::new(INVALID_VALUE, "/original/salt"))?,
        sha256: original.digest("sha256")?,
        bytes: original.size("bytes", read::MAX_INTEGER)?,
    };
    let mut openings = Vec::new();
    for (index, entry) in object
        .list("openings", 0, MAX_LIST * 16)?
        .iter()
        .enumerate()
    {
        let at = format!("/openings/{index}");
        let entry = read::object(entry, &at)?.closed(&[
            "occurrence",
            "pointer",
            "salt",
            "sha256",
            "bytes",
        ])?;
        let salt_at = entry.child("salt");
        let salt = unhex32(read::text(entry.required("salt")?, &salt_at)?)
            .ok_or_else(|| Defect::new(INVALID_VALUE, salt_at))?;
        openings.push(Opening {
            occurrence: entry.identifier("occurrence")?,
            pointer: optional_pointer(entry)?,
            salt,
            sha256: entry.digest("sha256")?,
            bytes: entry.size("bytes", read::MAX_INTEGER)?,
        });
    }
    distinct_places(
        openings
            .iter()
            .map(|entry| (entry.occurrence.as_str(), entry.pointer.as_deref())),
        "/openings",
    )?;
    Ok(OpeningsRecord {
        id: object.identifier("id")?,
        disclosure: byte_binding(object.required("disclosure")?, "/disclosure")?,
        original,
        openings,
    })
}

/// Read only the binder format the caller selected.
pub(super) fn decode_binder(
    expected: &str,
    bytes: &[u8],
    profile: Option<&Profile>,
    limits: &crate::Limits,
) -> Read<Binder> {
    let value = read::parse_record(bytes, MAX_BINDER_BYTES, limits)?;
    let object = read::object(&value, "")?;
    if !matches!(
        expected,
        ATTESTATION_FORMAT | DERIVATION_FORMAT | DISCLOSURE_FORMAT | OPENINGS_FORMAT
    ) {
        return Err(Defect::new("unsupported_format", "/format"));
    }
    object.constant("format", expected)?;
    match expected {
        ATTESTATION_FORMAT => read_attestation(object, profile).map(Binder::Attestation),
        DERIVATION_FORMAT => read_derivation(object).map(Binder::Derivation),
        DISCLOSURE_FORMAT => read_disclosure(object).map(Binder::Disclosure),
        OPENINGS_FORMAT => read_openings(object).map(Binder::Openings),
        _ => Err(Defect::new("unsupported_format", "/format")),
    }
}
