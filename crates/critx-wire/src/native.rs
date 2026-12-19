use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{
    JsonLimits, Sha256Hex, WireError, parse_record_json, validate_bounded_text,
    validate_identifier, validate_reference,
};

/// All enclosing bytes outside the raw payload, including header whitespace.
pub const MAX_NATIVE_HEADER_BYTES: usize = 32 * 1024;

#[derive(Deserialize)]
struct RawPayload<'a> {
    #[serde(borrow)]
    payload: &'a serde_json::value::RawValue,
}

/// The native envelope version is independent of producer package `SemVer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeFormat {
    #[serde(rename = "critx-native/2")]
    V2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaBinding {
    pub id: String,
    pub sha256: Sha256Hex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub package: String,
    pub version: String,
}

/// Untrusted data, including the producer and requested capabilities.
///
/// Header validation does not authenticate the producer, validate the payload,
/// establish a Claim, grant authority or fetch the schema named in this record.
/// Hash the original enclosing bytes externally, never a self-referential field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeEnvelope {
    pub format: NativeFormat,
    pub kind: String,
    pub record_id: String,
    pub schema: SchemaBinding,
    pub producer: Producer,
    #[serde(deserialize_with = "required_release")]
    pub canonical_release: Option<String>,
    pub required_capabilities: Vec<String>,
    pub payload: Value,
}

fn required_release<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

/// External reader policy, never selected by the ingested envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseBinding<'a> {
    Independent,
    Named(&'a str),
}

/// The caller pins a supported record kind, payload-schema bytes and capabilities.
#[derive(Debug, Clone, Copy)]
pub struct NativeRecordSpec<'a> {
    pub kind: &'a str,
    pub schema_id: &'a str,
    pub schema_sha256: &'a Sha256Hex,
    pub release: ReleaseBinding<'a>,
    pub supported_capabilities: &'a [&'a str],
    /// Exact encoded payload bytes, including its internal whitespace.
    pub max_payload_bytes: usize,
}

/// Decode bounded unique-key JSON and validate its closed header against `spec`.
///
/// The caller must independently validate the payload with the exact pinned
/// schema and its semantic checker before treating the record as structurally
/// admissible. Successful decoding is never an authenticated capability.
///
/// # Errors
/// The envelope is malformed, exceeds a limit or disagrees with the pinned header.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn decode_native_envelope(
    input: &[u8],
    limits: JsonLimits,
    spec: NativeRecordSpec<'_>,
) -> Result<NativeEnvelope, WireError> {
    decode_native_record_envelope(input, limits, spec, |_, _| true)
}

/// Decode an envelope, limiting parser locations to fixed header and payload fields.
///
/// # Errors
/// The envelope is malformed, exceeds a limit or disagrees with the pinned header.
pub fn decode_native_record_envelope(
    input: &[u8],
    limits: JsonLimits,
    spec: NativeRecordSpec<'_>,
    field: fn(&str, &str) -> bool,
) -> Result<NativeEnvelope, WireError> {
    limits.check_input(input.len())?;
    // Borrow before allocating the payload tree; the full bounded parse below
    // still rejects duplicate/unknown headers and every oversized nested value.
    let raw: RawPayload<'_> =
        serde_json::from_slice(input).map_err(|source| WireError::JsonParse { source })?;
    if raw.payload.get().len() > spec.max_payload_bytes {
        return Err(WireError::JsonLimitExceeded {
            limit: "native_payload_bytes",
            maximum: spec.max_payload_bytes,
            node_pointer: Some("/payload".into()),
        });
    }
    if input.len() - raw.payload.get().len() > MAX_NATIVE_HEADER_BYTES {
        return Err(WireError::JsonLimitExceeded {
            limit: "native_header_bytes",
            maximum: MAX_NATIVE_HEADER_BYTES,
            node_pointer: None,
        });
    }
    let value = parse_record_json(input, limits, field)?;
    // A derived struct also deserializes from a sequence, member by position.
    // The envelope and its two nested headers are objects and nothing else.
    require_object(Some(&value), "envelope")?;
    require_object(value.get("schema"), "schema")?;
    require_object(value.get("producer"), "producer")?;
    let envelope: NativeEnvelope =
        serde_json::from_value(value).map_err(|source| WireError::JsonParse { source })?;
    envelope.validate_header(spec)?;
    Ok(envelope)
}

impl NativeEnvelope {
    /// Validate a constructed or decoded header; this performs no schema fetch.
    ///
    /// # Errors
    /// An envelope field disagrees with the expected header or is not valid.
    #[expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: native envelope errors identify the fixed producer version field"
    )]
    pub fn validate_header(&self, spec: NativeRecordSpec<'_>) -> Result<(), WireError> {
        token(&self.kind, "kind")?;
        token(&self.record_id, "record_id")?;
        token(&self.schema.id, "schema.id")?;
        validate_identifier(&self.producer.package, "producer.package")?;
        validate_bounded_text(&self.producer.version, 128, "producer.version")?;
        semver::Version::parse(&self.producer.version).map_err(|_| WireError::NativeField {
            field: "producer.version",
            reason: "expected an exact semantic version",
        })?;
        if self.kind != spec.kind {
            return Err(WireError::NativeField {
                field: "kind",
                reason: "unsupported record kind",
            });
        }
        if self.schema.id != spec.schema_id || &self.schema.sha256 != spec.schema_sha256 {
            return Err(WireError::NativeField {
                field: "schema",
                reason: "schema identity differs from the pinned reader contract",
            });
        }
        match (spec.release, self.canonical_release.as_deref()) {
            (ReleaseBinding::Independent, None) => {}
            (ReleaseBinding::Named(expected), Some(actual)) if expected == actual => {
                token(actual, "canonical_release")?;
            }
            _ => {
                return Err(WireError::NativeField {
                    field: "canonical_release",
                    reason: "release binding differs from the selected record contract",
                });
            }
        }
        if self.required_capabilities.len() > 128 {
            return Err(WireError::NativeField {
                field: "required_capabilities",
                reason: "at most 128 capabilities are allowed",
            });
        }
        let mut seen = BTreeSet::new();
        for capability in &self.required_capabilities {
            token(capability, "required_capabilities")?;
            if !seen.insert(capability.as_str()) {
                return Err(WireError::NativeField {
                    field: "required_capabilities",
                    reason: "duplicate capability identity",
                });
            }
            if !spec.supported_capabilities.contains(&capability.as_str()) {
                return Err(WireError::UnsupportedRequiredCapability {
                    name: capability.clone(),
                });
            }
        }
        Ok(())
    }
}

/// An absent member is left to the closed decoder, which names it as missing.
fn require_object(value: Option<&Value>, field: &'static str) -> Result<(), WireError> {
    match value {
        Some(value) if !value.is_object() => Err(WireError::NativeField {
            field,
            reason: "expected a JSON object",
        }),
        _ => Ok(()),
    }
}

fn token(value: &str, field: &'static str) -> Result<(), WireError> {
    validate_bounded_text(value, 128, field)?;
    validate_reference(value, field)?;
    Ok(())
}
