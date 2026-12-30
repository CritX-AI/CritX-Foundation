//! Byte citations into supplied originals. Implements: FND-10.

use crate::{
    Code, P, Refusal,
    codec::{check_size, record_shape_error},
    evidence::{self, Fields, Wire, closed_object, conflict},
};
use critx_wire::{ArtifactSet, JsonLimits, Key, Limits, Sha256Hex, sha256_hex};
use serde::{Deserialize, Deserializer};
use std::{collections::BTreeSet, num::NonZeroU64, ops::Range};

pub const MAX_RANGE_BYTES: u64 = 16_384;
pub const MAX_RANGE_WORK: u64 = 64 * 1024 * 1024;
pub const MAX_SPAN_BYTES: usize = 2_048;
const BYTE_LIMIT: &str = "/limits/span/max_bytes";
const LIMITS: JsonLimits = JsonLimits {
    max_bytes: MAX_SPAN_BYTES,
    max_nodes: 9,
    max_depth: 1,
    max_container_entries: 4,
    max_string_bytes: 1024,
};

closed_object! {
    /// A zero-based, end-exclusive interval. The digest covers the selected bytes.
    #[derive(Eq, PartialOrd, Ord)]
    pub struct SessionSpanRef {
        pub source_key: Key,
        pub byte_offset: u64,
        pub byte_len: NonZeroU64,
        pub sha256: Sha256Hex,
    }
}

pub(super) fn citations<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SessionSpanRef>, D::Error> {
    Vec::<Wire<SessionSpanRef>>::deserialize(d)
        .map(|rows| rows.into_iter().map(|Wire(row)| row).collect())
}

/// Check both arithmetic domains before indexing a supplied original.
pub(crate) fn checked_range(
    offset: u64,
    len: NonZeroU64,
    source_len: usize,
) -> Option<Range<usize>> {
    if len.get() > MAX_RANGE_BYTES {
        return None;
    }
    let end = usize::try_from(offset.checked_add(len.get())?).ok()?;
    let start = usize::try_from(offset).ok()?;
    (end <= source_len).then_some(start..end)
}

impl SessionSpanRef {
    /// # Errors
    /// The standalone object violates its shape or limits.
    pub fn decode(bytes: &[u8], limits: &Limits) -> P<Self> {
        let mut remaining = limits.json.max_nodes;
        Self::decode_with_budget(bytes, limits, &mut remaining)
    }

    /// # Errors
    /// Stop on parse, shape or range refusal. A successful parse consumes nine nodes.
    pub fn decode_with_budget(bytes: &[u8], limits: &Limits, remaining: &mut usize) -> P<Self> {
        let value = evidence::parse(bytes, limits, remaining, LIMITS, BYTE_LIMIT, |_, name| {
            Self::admits(name)
        })?;
        let Wire(span): Wire<Self> = serde_path_to_error::deserialize(value)
            .map_err(|error| record_shape_error(&error, Self::admits))?;
        span.validate()?;
        Ok(span)
    }

    /// # Errors
    /// The key, range or canonical size exceeds its bound.
    pub fn validate(&self) -> P<()> {
        self.check("")?;
        check_size(self, MAX_SPAN_BYTES, BYTE_LIMIT)
    }

    fn check(&self, at: &str) -> P<()> {
        evidence::key(&self.source_key, &format!("{at}/source_key"))?;
        if self.byte_len.get() > MAX_RANGE_BYTES {
            return Err(Refusal::limit(
                "span/max_range_bytes",
                None,
                format!("{at}/byte_len"),
            ));
        }
        if self.byte_offset.checked_add(self.byte_len.get()).is_none() {
            return Err(conflict(format!("{at}/byte_offset")));
        }
        Ok(())
    }

    /// # Errors
    /// The constructed span violates its limits.
    pub fn encode(&self) -> P<Vec<u8>> {
        self.validate()?;
        Ok(critx_wire::canonical_json_bytes(self)?)
    }

    /// Return the cited octets, including any partial UTF-8 sequences.
    ///
    /// # Errors
    /// The span is invalid or extends beyond the source.
    pub fn slice_bytes<'a>(&self, source: &'a [u8]) -> P<&'a [u8]> {
        self.validate()?;
        checked_range(self.byte_offset, self.byte_len, source.len())
            .and_then(|range| source.get(range))
            .ok_or_else(|| conflict("/byte_offset"))
    }

    /// Check the range digest after the caller has bound the full original.
    ///
    /// # Errors
    /// The interval is invalid or its digest differs.
    pub fn verify_bytes(&self, source: &[u8]) -> P<()> {
        if sha256_hex(self.slice_bytes(source)?) != self.sha256 {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(self.source_key.clone()),
                "/sha256",
            ));
        }
        Ok(())
    }
}

/// One examination charges each distinct interval before hashing it. Conflicting
/// digests for the same interval also constitute a duplicate.
#[derive(Debug, Default)]
pub struct CitationBudget<'a> {
    seen: BTreeSet<(&'a Key, u64, NonZeroU64)>,
    bytes: u64,
}

impl<'a> CitationBudget<'a> {
    /// # Errors
    /// A citation is invalid, repeated, or exceeds the shared 64 MiB ceiling.
    pub fn charge(&mut self, span: &'a SessionSpanRef) -> P<()> {
        self.charge_at(span, "")
    }

    pub(super) fn charge_at(&mut self, span: &'a SessionSpanRef, at: &str) -> P<()> {
        span.check(at)?;
        let bytes = self
            .bytes
            .checked_add(span.byte_len.get())
            .filter(|&n| n <= MAX_RANGE_WORK)
            .ok_or_else(|| Refusal::limit("span/max_range_work", None, at))?;
        if !self
            .seen
            .insert((&span.source_key, span.byte_offset, span.byte_len))
        {
            return Err(conflict(at));
        }
        self.bytes = bytes;
        Ok(())
    }
}

/// Verify a complete batch against the caller's inventory originals.
///
/// # Errors
/// A source is missing, a range or digest is invalid, or the batch exceeds its budget.
pub fn verify_batch<'a>(
    spans: impl IntoIterator<Item = &'a SessionSpanRef>,
    originals: &ArtifactSet<'_>,
) -> P<()> {
    let mut budget = CitationBudget::default();
    for span in spans {
        budget.charge(span)?;
        span.verify_bytes(originals.get(&span.source_key)?)?;
    }
    Ok(())
}
