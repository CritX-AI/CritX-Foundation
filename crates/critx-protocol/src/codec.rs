//! Bounded closed decoding; the caller selects the reader.
use crate::{Code, P, Record, Refusal};
use critx_wire::{Limits, canonical_json_bytes, parse_bounded_json_with_budget};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use serde_path_to_error::Segment;

pub(crate) fn escape(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}
pub(crate) fn unsupported() -> Refusal {
    Refusal::new(Code::UnsupportedFormat, None, "/format")
}
// Missing members have no key event. Buffered enums can also report an
// unknown member at its parent. A decoded member can itself contain backticks.
pub(crate) fn append_member(
    pointer: &mut String,
    error: &serde_path_to_error::Error<serde_json::Error>,
) {
    let message = error.inner().to_string();
    let member = if let Some(missing) = message.strip_prefix("missing field `") {
        missing.strip_suffix('`')
    } else if let Some(unknown) = message.strip_prefix("unknown field `") {
        unknown.rsplit_once("`, expected ").map(|(key, _)| key).filter(|key| {
            !matches!(error.path().iter().next_back(), Some(Segment::Map { key: last }) if last == key)
        })
    } else {
        None
    };
    if let Some(key) = member {
        pointer.push('/');
        pointer.push_str(&escape(key));
    }
}

// Serde reports decoded map names, including unexpected ones. Only schema field
// names and array indices may escape into a public JSON pointer.
pub(crate) fn record_shape_error(
    error: &serde_path_to_error::Error<serde_json::Error>,
    field: impl Fn(&str) -> bool,
) -> Refusal {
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
    Refusal::new(Code::MalformedInput, None, pointer)
}

// For caller-constructed records, charge the compact JSON size (including escapes)
// before indexing bindings or building Wire's canonical tree. Sorting keys has no
// effect on the byte count. This sink stores no bytes and performs no external I/O.
struct Remaining(usize);

impl std::io::Write for Remaining {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(data.len())
            .ok_or(std::io::ErrorKind::FileTooLarge)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn check_size(value: &impl Serialize, max: usize, at: &str) -> P<()> {
    serde_json::to_writer(Remaining(max), value)
        .map_err(|_full| Refusal::new(Code::Limit, None, at))
}

// Each array item contributes a value, each map entry a key and a value.
// Count these while sizing a constructed record, without building another tree.
struct Nodes<'a>(&'a mut usize);

impl serde_json::ser::Formatter for Nodes<'_> {
    fn begin_array_value<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        *self.0 = self.0.saturating_add(1);
        serde_json::ser::CompactFormatter.begin_array_value(writer, first)
    }

    fn begin_object_key<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        *self.0 = self.0.saturating_add(2);
        serde_json::ser::CompactFormatter.begin_object_key(writer, first)
    }
}

pub(crate) fn check_record_size(
    value: &impl Serialize,
    limits: critx_wire::JsonLimits,
    at: &str,
) -> P<()> {
    let mut nodes = 1;
    value
        .serialize(&mut serde_json::Serializer::with_formatter(
            Remaining(limits.max_bytes),
            Nodes(&mut nodes),
        ))
        .map_err(|_full| Refusal::new(Code::Limit, None, at))?;
    crate::evidence::bound(nodes, limits.max_nodes, "json/max_nodes", "")
}

pub(crate) fn typed<T: DeserializeOwned>(value: Value) -> P<T> {
    serde_path_to_error::deserialize(value).map_err(|e| {
        let mut path = String::new();
        for part in e.path() {
            let field = match part {
                Segment::Seq { index } => index.to_string(),
                Segment::Map { key } => escape(key),
                Segment::Enum { variant } => escape(variant),
                Segment::Unknown => continue,
            };
            path.push('/');
            path.push_str(&field);
        }
        append_member(&mut path, &e);
        Refusal::new(Code::MalformedInput, None, path)
    })
}
/// Decode the closed shape and, for round answers, check its local scope and times.
/// This does not check custody or policy. Unsupported readers have no fallback.
///
/// # Errors
/// The input has the wrong format, exceeds a limit or violates the record contract.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn decode(expected: &str, bytes: &[u8], limits: &Limits) -> P<Record> {
    let mut nodes = limits.json.max_nodes;
    let record = decode_with_budget(expected, bytes, limits, &mut nodes)?;
    if let Record::ReleaseAuthorizationV2(a) = &record {
        crate::rules::round_answer(a)?;
    }
    Ok(record)
}
pub(crate) fn decode_with_budget(
    expected: &str,
    bytes: &[u8],
    limits: &Limits,
    nodes: &mut usize,
) -> P<Record> {
    if !matches!(
        expected,
        crate::Plan::FORMAT
            | crate::Run::FORMAT
            | crate::Decision::FORMAT
            | crate::Profile::FORMAT
            | crate::CriticVerdict::FORMAT
            | crate::ReleaseAuthorization::FORMAT
            | crate::ReleaseAuthorizationV2::FORMAT
    ) {
        return Err(unsupported());
    }
    let mut value = parse_bounded_json_with_budget(bytes, limits.json, nodes)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| Refusal::new(Code::MalformedInput, None, ""))?;
    let format = object
        .remove("format")
        .ok_or_else(|| Refusal::new(Code::MalformedInput, None, "/format"))?;
    if format.as_str() != Some(expected) {
        return Err(unsupported());
    }
    Record::from_value(expected, value)
}
/// Serialize compact canonical JSON without changing any original-byte binding.
///
/// # Errors
/// The record fails local validation or cannot be serialized.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn encode(record: &Record) -> P<Vec<u8>> {
    if let Record::ReleaseAuthorizationV2(a) = record {
        crate::rules::round_answer(a)?;
    }
    Ok(canonical_json_bytes(record)?)
}
