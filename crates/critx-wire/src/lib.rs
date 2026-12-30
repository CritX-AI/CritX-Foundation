//! Bounded readers and original-byte identities for supplied artifacts.

mod artifacts;
mod bounded;
mod digest;
mod error;
mod format;
mod inventory;
mod json;
// The bounded Kani checks start with constructed kernel arguments. They do
// not cover packet adapters or end-to-end parsing. See proofs/README.md for
// the properties, input domains and exclusions.
pub mod kernel;
mod native;
pub mod packet;
mod time;

pub use artifacts::{ArtifactLimits, ArtifactSet, Bytes, Key, Limits, RecordRef, SealedArtifact};
pub use error::{Action, Code, JsonPosition, Refusal};
pub type W<T> = Result<T, WireError>;

pub use bounded::{
    JsonLimits, parse_bounded_json, parse_bounded_json_with_budget, parse_record_json,
    parse_record_json_with_budget,
};
pub use digest::{Digest, Sha256Hex, sha256_digest, sha256_hex};
pub use format::{Format, PROOF_RECEIPT_FORMAT, formats};
pub use inventory::{
    BodyStatus, INVENTORY_FORMAT, inventory_bytes, read_bound_inventory,
    read_bound_inventory_with_budget, read_inventory, verify_inventory,
};
pub use json::{
    canonical_json_bytes, canonical_value_bytes, parse_unique_json, validate_bounded_text,
    validate_bounded_utf8, validate_identifier, validate_reference,
};
pub use native::{
    MAX_NATIVE_HEADER_BYTES, NativeEnvelope, NativeFormat, NativeRecordSpec, Producer,
    ReleaseBinding, SchemaBinding, decode_native_envelope, decode_native_record_envelope,
};

pub use packet::{
    AssurancePlan, Binder, ContentReader, ContentStatement, Level, Packet, PacketFacts, Readers,
    SelectedReader, TrustPins, VocabularyProfile, examine, read_binder, read_packet, read_pins,
    read_plan, read_profile,
};
pub use time::{format_utc_millis, parse_utc_micros, validate_utc_timestamp};
/// The largest identifier accepted by [`validate_identifier`], in UTF-8 bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 128;

/// The largest resource/reference accepted by [`validate_reference`], in UTF-8 bytes.
pub const MAX_REFERENCE_BYTES: usize = 256;

/// Errors produced while decoding or encoding a wire value.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error(transparent)]
    Packet(#[from] packet::Defect),
    #[error("{parameter} exceeded; reduce the selection")]
    Limit { parameter: &'static str },
    /// The text does not have the exact `sha256:<64 lowercase hex>` form.
    #[error("invalid SHA-256 digest; expected sha256:<64 lowercase hexadecimal characters>")]
    InvalidDigest { value: String },

    /// A JSON object repeats one decoded member name.
    #[error("duplicate JSON key at #{}; keep one occurrence", error::label(.pointer))]
    DuplicateJsonKey { key: String, pointer: String },

    /// The JSON document is syntactically or semantically invalid.
    #[error("{}", error::json_parse(.source))]
    JsonParse {
        /// The parser's source error, retained for diagnostics.
        #[source]
        source: serde_json::Error,
    },

    /// A serializable Rust value could not be represented as JSON.
    #[error("JSON serialization failed; check the value and object key types")]
    JsonSerialize {
        /// The serializer's source error, retained for diagnostics.
        #[source]
        source: serde_json::Error,
    },

    /// A bounded byte input was not valid UTF-8.
    #[error("{} is not valid UTF-8; check the source encoding", error::label(.field))]
    InvalidUtf8 { field: String },

    /// A UTC timestamp was not in the strict RFC-3339 form.
    #[error("invalid UTC timestamp for {}; use RFC 3339 UTC", error::label(.field))]
    InvalidTimestamp { field: String, value: String },

    /// A raw unprefixed SHA-256 digest did not have the exact lowercase form.
    #[error("invalid raw SHA-256 digest; expected 64 lowercase hexadecimal characters")]
    InvalidSha256Hex { value: String },

    /// A text field exceeds its caller-supplied byte bound.
    #[error("{} exceeds the {max_bytes}-byte bound (observed {actual_bytes} bytes); shorten the text", error::label(.field))]
    TextTooLong {
        field: String,
        max_bytes: usize,
        actual_bytes: usize,
    },

    /// A text field contains a Unicode C0/C1 or DEL control character.
    #[error("remove control character U+{codepoint:04X} from {}", error::label(.field))]
    ControlCharacter { field: String, codepoint: u32 },

    /// A required text value is empty.
    #[error("{} must not be empty", error::label(.field))]
    EmptyText { field: String },

    /// A value is not a valid identifier.
    #[error("{} is not a bounded identifier; check its length and characters", error::label(.field))]
    InvalidIdentifier { field: String, value: String },

    /// A value is not a bounded resource/reference token.
    #[error("{} is not a bounded reference; check its length and characters", error::label(.field))]
    InvalidReference { field: String, value: String },

    /// A bounded parser exhausted one explicitly selected resource dimension.
    #[error("input exceeds {limit} limit {maximum}{}; reduce the input", error::location(.node_pointer.as_deref(), None))]
    JsonLimitExceeded {
        limit: &'static str,
        maximum: usize,
        node_pointer: Option<String>,
    },

    /// Parser profiles must contain finite positive bounds and depth at most 64.
    #[error("invalid parser limits: {reason}")]
    InvalidJsonLimits { reason: &'static str },

    /// A native header differs from its explicitly selected record contract.
    #[error("invalid native field {field}: {reason}")]
    NativeField {
        field: &'static str,
        reason: &'static str,
    },

    /// A required capability is not supported by the selected reader.
    #[error(
        "unsupported required capability; select a reader supporting the declared capabilities"
    )]
    UnsupportedRequiredCapability { name: String },
}
#[cfg(test)]
mod tests;
