use crate::{Code, P, Refusal};
use critx_wire::{Digest, JsonLimits, canonical_json_bytes, parse_record_json};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::collections::BTreeSet;

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_ARTIFACTS: usize = 1024;
const MAX_TEXT_BYTES: usize = 16 * 1024;
pub const PROOF_SCHEMA: &[u8] = include_bytes!("../../schemas/proof.schema.json");
fn invalid(pointer: &str) -> Refusal {
    Refusal::new(Code::MalformedInput, None, pointer)
}
fn field(s: &str) -> bool {
    matches!(
        s,
        "assumptions"
            | "assumptions_checked"
            | "bounds"
            | "bytes"
            | "completed_at_ms"
            | "digest"
            | "disposition"
            | "effective_configuration"
            | "environment"
            | "exclusions"
            | "executable"
            | "execution"
            | "format"
            | "id"
            | "inputs"
            | "isolation_profile"
            | "limitations"
            | "logs"
            | "model"
            | "observation"
            | "outputs"
            | "package"
            | "receipt"
            | "revision"
            | "started_at_ms"
            | "statement"
            | "theorems"
            | "tool"
            | "version"
    )
}

// Serde reports decoded map names, including unexpected ones. Only schema field
// names and array indices may escape into a public JSON pointer.
fn proof_shape_error(error: &serde_path_to_error::Error<serde_json::Error>) -> Refusal {
    use serde_path_to_error::Segment;
    let mut pointer = String::new();
    for part in error.path() {
        match part {
            Segment::Map { key } if field(key) => {
                pointer.push('/');
                pointer.push_str(key);
            }
            Segment::Seq { index } => {
                use std::fmt::Write;
                let _ = write!(pointer, "/{index}");
            }
            _ => break,
        }
    }
    // A missing required member has no input segment in serde's path.
    let message = error.inner().to_string();
    if let Some(name) = message
        .strip_prefix("missing field `")
        .and_then(|s| s.strip_suffix('`'))
        .filter(|s| field(s))
    {
        pointer.push('/');
        pointer.push_str(name);
    }
    invalid(&pointer)
}
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

// Serde normally also accepts positional arrays for structs. The published proof shapes
// are objects at *every* nesting level, including objects inside lists.
macro_rules! object_codec {
    ($ty:ident) => {
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> de::Visitor<'de> for Object {
                    type Value = $ty;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a proof receipt object")
                    }
                    fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<$ty, A::Error> {
                        $ty::deserialize(de::value::MapAccessDeserializer::new(map))
                    }
                }
                d.deserialize_map(Object)
            }
        }
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                $ty::serialize(self, s)
            }
        }
    };
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ProofReceipt {
    /// # Errors
    /// The receipt exceeds a limit, has an invalid shape or fails a relationship check.
    pub fn decode(bytes: &[u8], limits: &critx_wire::Limits) -> P<Self> {
        let json = JsonLimits {
            max_bytes: limits.json.max_bytes.min(MAX_RECORD_BYTES),
            ..limits.json
        };
        let payload = parse_record_json(bytes, json, |_, name| field(name)).map_err(|e| {
            let mut r = Refusal::from(e);
            if r.pointer == "/limits/json/max_bytes" && json.max_bytes == MAX_RECORD_BYTES {
                r.pointer = "/limits/proof/max_record_bytes".into();
            }
            r
        })?;
        Self::from_payload(payload)
    }
    /// Use after decoding an envelope with a caller-pinned proof spec.
    ///
    /// # Errors
    /// The supplied JSON does not have a valid proof-receipt shape or relationships.
    pub fn from_payload(value: serde_json::Value) -> P<Self> {
        let format = value
            .get("format")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("/format"))?;
        if format != Self::FORMAT {
            return Err(Refusal::new(Code::UnsupportedFormat, None, "/format"));
        }
        let receipt: Self =
            serde_path_to_error::deserialize(value).map_err(|error| proof_shape_error(&error))?;
        receipt.validate()?;
        Ok(receipt)
    }
    /// Decode a caller-selected native proof envelope and its typed payload.
    ///
    /// # Errors
    /// The native envelope or its proof-receipt payload does not satisfy the expected contract.
    pub fn decode_native(
        bytes: &[u8],
        limits: &critx_wire::Limits,
        release: critx_wire::ReleaseBinding<'_>,
        capabilities: &[&str],
    ) -> P<Self> {
        let envelope = critx_wire::decode_native_record_envelope(
            bytes,
            limits.json,
            critx_wire::NativeRecordSpec {
                kind: "proof_receipt",
                schema_id: Self::FORMAT,
                schema_sha256: &crate::PROOF.schema_sha256,
                release,
                supported_capabilities: capabilities,
                max_payload_bytes: MAX_RECORD_BYTES,
            },
            |parent, name| match parent {
                "" => matches!(
                    name,
                    "format"
                        | "payload"
                        | "schema"
                        | "producer"
                        | "kind"
                        | "record_id"
                        | "canonical_release"
                        | "required_capabilities"
                ),
                "/schema" => matches!(name, "id" | "sha256"),
                "/producer" => matches!(name, "package" | "version"),
                path => (path == "/payload" || path.starts_with("/payload/")) && field(name),
            },
        )?;
        let proof = Self::from_payload(envelope.payload).map_err(|mut r| {
            if r.code == Code::Limit {
                r.node_pointer
                    .get_or_insert_with(String::new)
                    .insert_str(0, "/payload");
            } else {
                r.pointer.insert_str(0, "/payload");
            }
            r
        })?;
        if proof.id != envelope.record_id {
            return Err(Refusal::new(Code::BindingMismatch, None, "/record_id"));
        }
        Ok(proof)
    }
    /// # Errors
    /// The receipt fails validation or cannot be serialized.
    pub fn encode(&self) -> P<Vec<u8>> {
        self.validate()?;
        let bytes = canonical_json_bytes(self)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Refusal::new(
                Code::Limit,
                None,
                "/limits/proof/max_record_bytes",
            ));
        }
        Ok(bytes)
    }
}
fn id(value: &str, at: &str) -> P<()> {
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(invalid(at));
    }
    Ok(())
}
fn texts(values: &[String], at: &str) -> P<()> {
    if values.len() > MAX_ARTIFACTS {
        return Err(Refusal::limit("proof/max_artifacts", None, at));
    }
    for (i, v) in values.iter().enumerate() {
        if v.len() > MAX_TEXT_BYTES || v.contains('\0') {
            return Err(invalid(&format!("{at}/{i}")));
        }
    }
    Ok(())
}
fn unique_ids<'a>(values: impl Iterator<Item = &'a str>, at: &str) -> P<()> {
    let mut seen = BTreeSet::new();
    for (i, s) in values.enumerate() {
        if !seen.insert(s) {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                None,
                format!("{at}/{i}"),
            ));
        }
    }
    Ok(())
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ArtifactBinding {
    pub id: String,
    pub format: String,
    pub digest: Digest,
    pub bytes: u64,
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ArtifactBinding {
    fn validate_at(&self, at: &str) -> P<()> {
        id(&self.id, &format!("{at}/id"))?;
        id(&self.format, &format!("{at}/format"))?;
        if self.bytes > 512 * 1024 * 1024 {
            return Err(invalid(&format!("{at}/bytes")));
        }
        Ok(())
    }
    #[must_use]
    pub fn matches(&self, bytes: &[u8]) -> bool {
        self.bytes == bytes.len() as u64 && self.digest == Digest::from_bytes(bytes)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofDisposition {
    Proved,
    Disproved,
    Unknown,
    Error,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ProofTool {
    pub package: String,
    pub version: String,
    pub executable: ArtifactBinding,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ProofExecution {
    #[serde(deserialize_with = "nullable")]
    pub receipt: Option<ArtifactBinding>,
    pub environment: ArtifactBinding,
    pub isolation_profile: String,
    #[serde(deserialize_with = "nullable")]
    pub observation: Option<ArtifactBinding>,
    #[serde(deserialize_with = "nullable")]
    pub started_at_ms: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub completed_at_ms: Option<u64>,
    pub assumptions_checked: Vec<ArtifactBinding>,
    pub bounds: Vec<ArtifactBinding>,
    pub limitations: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ProofReceipt {
    pub format: String,
    pub id: String,
    pub revision: u64,
    pub statement: ArtifactBinding,
    #[serde(deserialize_with = "nullable")]
    pub model: Option<ArtifactBinding>,
    pub assumptions: Vec<ArtifactBinding>,
    pub theorems: Vec<String>,
    pub tool: ProofTool,
    pub effective_configuration: Digest,
    pub inputs: Vec<ArtifactBinding>,
    pub outputs: Vec<ArtifactBinding>,
    pub logs: Vec<ArtifactBinding>,
    pub disposition: ProofDisposition,
    pub execution: ProofExecution,
    pub exclusions: Vec<String>,
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ProofReceipt {
    pub const FORMAT: &'static str = critx_wire::PROOF_RECEIPT_FORMAT;
    /// # Errors
    /// A receipt field or relationship does not satisfy the proof-receipt contract.
    pub fn validate(&self) -> P<()> {
        if self.format != Self::FORMAT {
            return Err(Refusal::new(Code::UnsupportedFormat, None, "/format"));
        }
        if !(1..=9_007_199_254_740_991).contains(&self.revision) {
            return Err(invalid("/revision"));
        }
        id(&self.id, "/id")?;
        self.statement.validate_at("/statement")?;
        if let Some(model) = &self.model {
            model.validate_at("/model")?;
        }
        for (at, refs) in [
            ("/assumptions", &self.assumptions),
            ("/inputs", &self.inputs),
            ("/outputs", &self.outputs),
            ("/logs", &self.logs),
            (
                "/execution/assumptions_checked",
                &self.execution.assumptions_checked,
            ),
            ("/execution/bounds", &self.execution.bounds),
        ] {
            if refs.len() > MAX_ARTIFACTS {
                return Err(invalid(at));
            }
            unique_ids(refs.iter().map(|r| r.id.as_str()), at)?;
            for (i, r) in refs.iter().enumerate() {
                r.validate_at(&format!("{at}/{i}"))?;
            }
        }
        if !(1..=10_000).contains(&self.theorems.len()) {
            return Err(invalid("/theorems"));
        }
        unique_ids(self.theorems.iter().map(String::as_str), "/theorems")?;
        for (i, name) in self.theorems.iter().enumerate() {
            id(name, &format!("/theorems/{i}"))?;
        }
        id(&self.tool.package, "/tool/package")?;
        id(&self.tool.version, "/tool/version")?;
        self.tool.executable.validate_at("/tool/executable")?;
        self.execution
            .environment
            .validate_at("/execution/environment")?;
        id(
            &self.execution.isolation_profile,
            "/execution/isolation_profile",
        )?;
        if let Some(r) = &self.execution.receipt {
            r.validate_at("/execution/receipt")?;
        }
        if let Some(r) = &self.execution.observation {
            r.validate_at("/execution/observation")?;
        }
        if self
            .execution
            .completed_at_ms
            .zip(self.execution.started_at_ms)
            .is_some_and(|(end, start)| end < start)
        {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                None,
                "/execution/completed_at_ms",
            ));
        }
        if [self.execution.started_at_ms, self.execution.completed_at_ms]
            .into_iter()
            .flatten()
            .any(|n| n > 9_007_199_254_740_991)
        {
            return Err(invalid("/execution"));
        }
        for checked in &self.execution.assumptions_checked {
            if !self.assumptions.contains(checked) {
                return Err(Refusal::new(
                    Code::InvalidRelationship,
                    None,
                    "/execution/assumptions_checked",
                ));
            }
        }
        texts(&self.execution.limitations, "/execution/limitations")?;
        texts(&self.exclusions, "/exclusions")
    }
}

object_codec!(ArtifactBinding);
object_codec!(ProofExecution);
object_codec!(ProofTool);
object_codec!(ProofReceipt);
