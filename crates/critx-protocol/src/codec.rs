//! Bounded closed decoding; the caller selects the reader.
use crate::{Code, P, Record, Refusal};
use critx_wire::{Limits, canonical_json_bytes, parse_bounded_json_with_budget};
use serde::de::DeserializeOwned;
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
    field: fn(&str) -> bool,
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

// Serde normally also accepts positional arrays for structs. These record shapes
// are objects at *every* nesting level, including objects inside lists.
macro_rules! object_codec {
    ($ty:ident, $expected:literal) => {
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> serde::de::Visitor<'de> for Object {
                    type Value = $ty;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str($expected)
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        map: A,
                    ) -> Result<$ty, A::Error> {
                        $ty::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    }
                }
                d.deserialize_map(Object)
            }
        }
        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                $ty::serialize(self, s)
            }
        }
    };
}
pub(crate) use object_codec;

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
