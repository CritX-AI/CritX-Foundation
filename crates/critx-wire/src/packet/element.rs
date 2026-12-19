//! Elements of a JSON occurrence: the canonical digests of
//! the values at their pointers, and of the frame that remains.

use serde_json::{Value, json};

use super::{FactReason, manifest::Occurrence, read};
use crate::{Digest, canonical_value_bytes};

/// The key under which an element's value is replaced in the frame.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const ELEMENT_MARKER: &str = "critx-wire.element";

/// The digest of the canonical JSON of each element's value, in the order
/// given, and the digest of the canonical JSON of the frame: the document
/// with each element's value replaced by `{"critx-wire.element": "<id>"}`.
///
/// `elements` are `(id, pointer)` pairs whose pointers do not meet. The
/// error is the position of the first pointer that does not resolve.
///
/// # Errors
/// Returns the index of an unresolved element or the element count if the frame cannot be serialized.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: packet facts expose the failed element or fixed fact reason, not serialization or reader errors"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn element_digests(
    document: &Value,
    elements: &[(&str, &str)],
) -> Result<(Vec<Digest>, Digest), usize> {
    let mut frame = document.clone();
    let mut digests = Vec::with_capacity(elements.len());
    for (index, (id, pointer)) in elements.iter().enumerate() {
        if pointer.is_empty()
            || pointer
                .split('~')
                .skip(1)
                .any(|s| !s.starts_with(['0', '1']))
        {
            return Err(index);
        }
        let slot = frame.pointer_mut(pointer).ok_or(index)?;
        let content = canonical_value_bytes(slot).map_err(|_| index)?;
        digests.push(Digest::from_bytes(&content));
        *slot = json!({ELEMENT_MARKER: id});
    }
    let frame = canonical_value_bytes(&frame).map_err(|_| elements.len())?;
    Ok((digests, Digest::from_bytes(&frame)))
}

/// `elements:<occurrence>`: recompute every element digest and the frame
/// digest from the verified bytes; the reason of the first difference.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: packet facts expose the failed element or fixed fact reason, not serialization or reader errors"
)]
pub(crate) fn recompute(
    bytes: &[u8],
    occurrence: &Occurrence,
    limits: crate::JsonLimits,
) -> Result<(), FactReason> {
    let document = read::parse_json(bytes, limits).map_err(|_| FactReason::NotJson)?;
    let declared: Vec<(&str, &str)> = occurrence
        .elements
        .iter()
        .map(|element| (element.id.as_str(), element.pointer.as_str()))
        .collect();
    let (digests, frame) =
        element_digests(&document, &declared).map_err(|_| FactReason::ElementUnresolved)?;
    if digests
        .iter()
        .zip(&occurrence.elements)
        .any(|(computed, element)| *computed != element.sha256)
    {
        return Err(FactReason::ElementDigestDiffers);
    }
    if occurrence.frame_sha256.as_ref() != Some(&frame) {
        return Err(FactReason::FrameDigestDiffers);
    }
    Ok(())
}
