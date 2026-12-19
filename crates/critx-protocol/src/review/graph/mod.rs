//! Pure, bounded review semantics. Declarations are not authenticated decisions.
//!
//! All source bytes and policy/evidence inputs are supplied by the caller. This
//! module has no filesystem, network, executor, state-store or authority handle.

mod index;
mod risk;
mod transfer;
mod traversal;
#[expect(
    clippy::struct_field_names,
    reason = "J-INTERFACE: The borrowed rows retain wire names such as scope_id, path_id, and edge_id."
)]
mod views;

pub use index::{
    Graph, InventoryUnit, ReferenceComponent, SourceArtifact, SourceSet, UnitInventory, UnitSyntax,
};
pub use risk::{
    AssessedObligation, Assessment, Criterion, EvidenceAssessment, EvidenceBasis, EvidenceOutcome,
    HostPrincipal, Obligation, ObligationClass, Policy, PrincipalClass, RiskEvaluator,
};
pub use transfer::ChangeImpact;
pub use traversal::{Coverage, Depth, Frontier, Population, TraversalAnalysis};

use std::collections::BTreeSet;

use critx_wire::{Digest, WireError, parse_utc_micros};
use serde_json::Value;

/// In-memory view roles. None is an on-disk format or a dispatch key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewRecordKind {
    Graph,
    Traversal,
    Risk,
    Gaps,
}

/// Explicit caller limits may narrow, never enlarge, the selected review profile.
#[derive(Debug, Clone, Copy)]
pub struct ReviewLimits {
    pub max_steps: usize,
    pub max_frontier: usize,
}

impl Default for ReviewLimits {
    fn default() -> Self {
        Self {
            max_steps: 32_000_000,
            max_frontier: 50_000,
        }
    }
}

/// A caller-controlled cancellation callback; no clock, thread or service is owned.
pub struct ReviewBudget<'a> {
    remaining: usize,
    max_frontier: usize,
    cancelled: &'a dyn Fn() -> bool,
}

impl std::fmt::Debug for ReviewBudget<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReviewBudget")
            .field("remaining", &self.remaining)
            .field("max_frontier", &self.max_frontier)
            .finish_non_exhaustive()
    }
}

impl<'a> ReviewBudget<'a> {
    /// # Errors
    /// Refuses zero or above-profile work and frontier limits.
    pub fn new(limits: ReviewLimits, cancelled: &'a dyn Fn() -> bool) -> Result<Self, ReviewError> {
        if limits.max_steps == 0
            || limits.max_steps > 32_000_000
            || limits.max_frontier == 0
            || limits.max_frontier > 50_000
        {
            return Err(ReviewError::Invalid {
                code: "invalid_limits",
                id: "review_profile".into(),
            });
        }
        Ok(Self {
            remaining: limits.max_steps,
            max_frontier: limits.max_frontier,
            cancelled,
        })
    }

    fn step(&mut self) -> Result<(), ReviewError> {
        if (self.cancelled)() {
            return Err(ReviewError::Cancelled);
        }
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(ReviewError::LimitExceeded("steps"))?;
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReviewError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("{code}: {}; check the referenced review item", review_label(.id))]
    Invalid { code: &'static str, id: String },
    #[error("review computation exceeded {0}; frontier/population is incomplete")]
    LimitExceeded(&'static str),
    #[error("review computation cancelled; no completeness or eligibility established")]
    Cancelled,
}

fn review_label(id: &str) -> impl std::fmt::Display {
    let (prefix, rest) = id.split_at(id.floor_char_boundary(256));
    let suffix = if rest.is_empty() { "" } else { "…" };
    std::fmt::from_fn(move |f| write!(f, "{}{suffix}", prefix.escape_debug()))
}

fn invalid(code: &'static str, id: &str) -> ReviewError {
    ReviewError::Invalid {
        code,
        id: id.into(),
    }
}

fn identifier(value: &str) -> Result<(), ReviewError> {
    critx_wire::validate_bounded_text(value, 128, "review_identifier")?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(invalid("invalid_identifier", value));
    }
    Ok(())
}

/// Closed, byte-bounded data with an exact original digest, not a native grant.
#[derive(Debug)]
pub struct ReviewDocument {
    kind: ReviewRecordKind,
    raw_sha256: Digest,
    payload: Value,
}

impl ReviewDocument {
    /// Validate a caller-decoded view. `raw_sha256` identifies the source bytes,
    /// not the serialization of this value. No format selects a reader.
    /// # Errors
    /// Refuses malformed views, invalid calendar times, and excessive nesting or size.
    pub fn new(
        kind: ReviewRecordKind,
        payload: Value,
        raw_sha256: Digest,
    ) -> Result<Self, ReviewError> {
        check_calendar_times(&payload)?;
        views::decode(kind, &payload)?;
        Ok(Self {
            kind,
            raw_sha256,
            payload,
        })
    }
    #[must_use]
    pub fn kind(&self) -> ReviewRecordKind {
        self.kind
    }
    #[must_use]
    pub fn raw_sha256(&self) -> &Digest {
        &self.raw_sha256
    }
    #[must_use]
    pub fn value(&self) -> &Value {
        &self.payload
    }

    fn require(&self, kind: ReviewRecordKind) -> Result<&Value, ReviewError> {
        if self.kind != kind {
            return Err(invalid(
                "wrong_record_kind",
                text(&self.payload, "record_id")?,
            ));
        }
        Ok(&self.payload)
    }

    fn matches(&self, reference: &Value) -> Result<(), ReviewError> {
        if text(reference, "record_id")? != text(&self.payload, "record_id")?
            || text(reference, "format")? != text(&self.payload, "format")?
            || number(reference, "revision")? != number(&self.payload, "revision")?
            || text(reference, "digest")? != self.raw_sha256.as_str()
        {
            return Err(invalid(
                "record_binding_mismatch",
                text(reference, "record_id")?,
            ));
        }
        Ok(())
    }
}

fn check_calendar_times(root: &Value) -> Result<(), ReviewError> {
    // Bound the caller-built value before Serde buffers a tagged alternative.
    fn visit(v: &Value, depth: usize, left: &mut usize) -> Result<(), ReviewError> {
        let limit = || ReviewError::LimitExceeded("review_view");
        if depth > 32 {
            return Err(limit());
        }
        *left = left.checked_sub(32).ok_or_else(limit)?;
        match v {
            Value::String(s) => *left = left.checked_sub(s.len()).ok_or_else(limit)?,
            Value::Object(row) => {
                for (k, v) in row {
                    *left = left.checked_sub(k.len()).ok_or_else(limit)?;
                    if (k.ends_with("_at") || k == "not_before" || k == "expires")
                        && let Some(s) = v.as_str()
                    {
                        parse_time_nanos(s, k)?;
                    }
                    visit(v, depth + 1, left)?;
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, depth + 1, left)?;
                }
            }
            _ => (),
        }
        Ok(())
    }
    visit(root, 0, &mut (64 << 20))
}

/// Review schemas permit UTC fractions through nanoseconds; no rounding of
/// expiry or not-before boundaries. The wire's calendar parser validates the
/// whole-second prefix without changing its independently frozen profile.
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "J-INTERFACE: The 22 to 30 byte timestamp check bounds all slices and the fraction to nine digits."
)]
fn parse_time_nanos(value: &str, field: &str) -> Result<i128, ReviewError> {
    if value.len() == 20 {
        return Ok(parse_utc_micros(value, field)? * 1_000);
    }
    let bytes = value.as_bytes();
    if !(22..=30).contains(&bytes.len()) || bytes[19] != b'.' || bytes.last() != Some(&b'Z') {
        return Err(invalid("invalid_review_timestamp", field));
    }
    let fraction = &bytes[20..bytes.len() - 1];
    if !fraction.iter().all(u8::is_ascii_digit) {
        return Err(invalid("invalid_review_timestamp", field));
    }
    let mut whole = [b'Z'; 20];
    whole[..19].copy_from_slice(&bytes[..19]);
    let whole =
        std::str::from_utf8(&whole).map_err(|_utf8| invalid("invalid_review_timestamp", field))?;
    let nanos = fraction
        .iter()
        .fold(0i128, |value, digit| value * 10 + i128::from(digit - b'0'))
        * 10i128.pow(9 - fraction.len() as u32);
    Ok(parse_utc_micros(whole, field)? * 1_000 + nanos)
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, ReviewError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing_text", key))
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], ReviewError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("missing_array", key))
}

fn number(value: &Value, key: &str) -> Result<u64, ReviewError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("missing_count", key))
}

fn item_text(value: &Value) -> Result<&str, ReviewError> {
    value
        .as_str()
        .ok_or_else(|| invalid("missing_identifier", "array_item"))
}

fn unique_ids<'a>(values: &'a [Value], key: &str) -> Result<BTreeSet<&'a str>, ReviewError> {
    let mut ids = BTreeSet::new();
    for value in values {
        let id = text(value, key)?;
        if !ids.insert(id) {
            return Err(invalid("duplicate_identity", id));
        }
    }
    Ok(ids)
}

fn same_review(left: &Value, right: &Value) -> Result<(), ReviewError> {
    for key in ["mission_id", "review_id"] {
        if text(left, key)? != text(right, key)? {
            return Err(invalid("review_identity_mismatch", key));
        }
    }
    Ok(())
}
