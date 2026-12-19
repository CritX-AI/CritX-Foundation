//! Check saved judgments against independently selected original bytes and requirements.
//!
//! Implements: FND-04. A visit, a waiver, and a judgment are distinct observations.
//! Route witnesses bind supplied records without establishing reviewer independence.
mod check;
pub mod graph;
pub mod locate;
mod model;
pub mod packet;
pub mod reduction;
mod requirements;
mod review_judgement;
pub mod route;
mod validate;

pub use check::{
    Coverage, LOCATION_BUDGET, Unjudged, check, check_published, check_with_budget, closed_remarks,
};
pub use critx_wire::{ArtifactSet, Bytes, Key, Limits, RecordRef, Refusal as Error, Sha256Hex};
use critx_wire::{Code, canonical_json_bytes, parse_bounded_json};
pub use locate::{Location, locate};
pub use model::*;
pub use requirements::{REQUIREMENTS_FORMAT, Requirement, Requirements, derive_requirements};

pub const FORMAT: &str = "critx.review/1";

/// Read a bounded, closed review and validate its local references.
///
/// # Errors
/// Refuses unsupported formats, malformed records, invalid relationships, and limit violations.
pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Review, Error> {
    let mut nodes = limits.json.max_nodes;
    decode_remaining(bytes, limits, &mut nodes)
}
fn decode_remaining(bytes: &[u8], limits: &Limits, nodes: &mut usize) -> Result<Review, Error> {
    let value = critx_wire::parse_bounded_json_with_budget(bytes, limits.json, nodes)?;
    require_format(&value, FORMAT)?;
    let review = decode_shape(value)?;
    validate::validate(&review)?;
    Ok(review)
}

fn require_format(value: &serde_json::Value, expected: &str) -> Result<(), Error> {
    match value.get("format").and_then(serde_json::Value::as_str) {
        Some(f) if f == expected => Ok(()),
        Some(_) => Err(Error::new(Code::UnsupportedFormat, None, "/format")),
        None => Err(Error::new(Code::MalformedInput, None, "/format")),
    }
}

fn decode_shape<'de, T: serde::Deserialize<'de>>(
    value: impl serde::Deserializer<'de, Error = serde_json::Error>,
) -> Result<T, Error> {
    serde_path_to_error::deserialize(value).map_err(|e| {
        use serde_path_to_error::Segment;
        use std::fmt::Write as _;
        let mut pointer = String::new();
        for segment in e.path() {
            match segment {
                Segment::Seq { index } => {
                    let _ = write!(pointer, "/{index}");
                }
                Segment::Map { key } => {
                    pointer.push('/');
                    pointer.push_str(&crate::codec::escape(key));
                }
                _ => (),
            }
        }
        crate::codec::append_member(&mut pointer, &e);
        Error::new(Code::MalformedInput, None, pointer)
    })
}

/// Encode a validated review without changing the saved revision or its bindings.
///
/// # Errors
/// Returns a refusal if local validation or canonical encoding fails.
pub fn canonical_bytes(review: &Review) -> Result<Vec<u8>, Error> {
    validate::validate(review)?;
    Ok(canonical_json_bytes(review)?)
}
