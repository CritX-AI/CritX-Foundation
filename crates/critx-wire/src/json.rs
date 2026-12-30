use std::str;

use serde::Serialize;
use serde_json::Value;

use crate::{MAX_IDENTIFIER_BYTES, MAX_REFERENCE_BYTES, WireError};

// serde_json refuses this decoded key at the start of any object in a RawValue.
pub(crate) const RAW_VALUE_KEY: &str = "$serde_json::private::RawValue";

// A unit variant's normal Serde representation also admits {"word": null}.
// Bind both directions to the same spelling and require a JSON string.
macro_rules! string_enum {
    ($(#[$attr:meta])* pub enum $name:ident { $($variant:ident => $word:literal),+ $(,)? }) => {
        $(#[$attr])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
        pub enum $name { $(#[serde(rename = $word)] $variant),+ }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let word = <String as serde::Deserialize>::deserialize(d)?;
                match word.as_str() {
                    $($word => Ok(Self::$variant),)+
                    _ => Err(serde::de::Error::unknown_variant(&word, &[$($word),+])),
                }
            }
        }
    };
}
pub(crate) use string_enum;

/// Serialize any serde value to deterministic, recursively key-sorted JSON bytes.
///
/// The function only defines representation. It does not validate a domain
/// schema, infer authority, or decide whether the value is acceptable to an
/// adapter.
///
/// # Errors
/// The value cannot be serialized to JSON.
pub fn canonical_json_bytes<T>(value: &T) -> Result<Vec<u8>, WireError>
where
    T: Serialize,
{
    let value =
        serde_json::to_value(value).map_err(|source| WireError::JsonSerialize { source })?;
    canonical_value_bytes(&value)
}

/// Serialize an already parsed value without cloning its tree.
///
/// # Errors
/// The value cannot be serialized to JSON.
pub fn canonical_value_bytes(value: &Value) -> Result<Vec<u8>, WireError> {
    let mut output = Vec::new();
    write_canonical_json(value, &mut output)?;
    Ok(output)
}

/// Parse one unique-key JSON value under the baseline bounded input profile.
///
/// Use [`crate::parse_bounded_json`] to select another explicit profile.
///
/// # Errors
/// The input is malformed, repeats a decoded key or exceeds a default limit.
pub fn parse_unique_json(input: &[u8]) -> Result<Value, WireError> {
    crate::parse_bounded_json(input, crate::JsonLimits::default())
}

/// Validate UTF-8 bytes and a byte bound, returning the borrowed text.
///
/// # Errors
/// The bytes are not UTF-8 or the decoded text violates a text limit.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: the wire error carries the bad UTF-8 offset and field rather than the std error"
)]
pub fn validate_bounded_utf8<'a>(
    bytes: &'a [u8],
    max_bytes: usize,
    field: &str,
) -> Result<&'a str, WireError> {
    let text = str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8 {
        field: field.to_owned(),
    })?;
    validate_bounded_text(text, max_bytes, field)
}

/// Validate a bounded string and reject C0, C1, and DEL control characters.
///
/// # Errors
/// The text violates the supplied length or line bounds.
pub fn validate_bounded_text<'a>(
    text: &'a str,
    max_bytes: usize,
    field: &str,
) -> Result<&'a str, WireError> {
    if text.len() > max_bytes {
        return Err(WireError::TextTooLong {
            field: field.to_owned(),
            max_bytes,
            actual_bytes: text.len(),
        });
    }
    if let Some(character) = text
        .chars()
        .find(|character| character.is_control() || (0x7f..=0x9f).contains(&(*character as u32)))
    {
        return Err(WireError::ControlCharacter {
            field: field.to_owned(),
            codepoint: character as u32,
        });
    }
    Ok(text)
}

/// Validate an identifier: ASCII alphanumeric, `-`, `_`, or `.`.
///
/// # Errors
/// The text is not a valid identifier.
pub fn validate_identifier<'a>(text: &'a str, field: &str) -> Result<&'a str, WireError> {
    validate_bounded_text(text, MAX_IDENTIFIER_BYTES, field)?;
    if text.is_empty() {
        return Err(WireError::EmptyText {
            field: field.to_owned(),
        });
    }
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(WireError::InvalidIdentifier {
            field: field.to_owned(),
            value: text.to_owned(),
        });
    }
    Ok(text)
}

/// Validate a bounded resource/reference token.
///
/// References use a deliberately separate alphabet from identifiers so values
/// such as `native:collector` remain representable without weakening ID checks.
///
/// # Errors
/// The text is not a valid reference.
pub fn validate_reference<'a>(text: &'a str, field: &str) -> Result<&'a str, WireError> {
    validate_bounded_text(text, MAX_REFERENCE_BYTES, field)?;
    if text.is_empty() {
        return Err(WireError::EmptyText {
            field: field.to_owned(),
        });
    }
    if !text.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/' | b'@' | b'+' | b'=')
    }) {
        return Err(WireError::InvalidReference {
            field: field.to_owned(),
            value: text.to_owned(),
        });
    }
    Ok(text)
}

fn write_canonical_json(value: &Value, output: &mut Vec<u8>) -> Result<(), WireError> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(value) => {
            if *value {
                output.extend_from_slice(b"true");
            } else {
                output.extend_from_slice(b"false");
            }
        }
        Value::Number(value) => {
            // An embedding may store an arbitrary-precision spelling instead of a scalar.
            let result = if let Some(n) = value.as_u64() {
                serde_json::to_writer(output, &n)
            } else if let Some(n) = value.as_i64().filter(|n| *n != 0) {
                serde_json::to_writer(output, &n)
            } else if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                serde_json::to_writer(output, &n)
            } else {
                Err(serde::ser::Error::custom(
                    "number outside finite binary64 range",
                ))
            };
            result.map_err(|source| WireError::JsonSerialize { source })?;
        }
        Value::String(value) => serde_json::to_writer(&mut *output, value)
            .map_err(|source| WireError::JsonSerialize { source })?,
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_json(value, output)?;
            }
            output.push(b']');
        }
        Value::Object(values) => {
            output.push(b'{');
            if values.keys().is_sorted() {
                write_members(values.iter(), output)?;
            } else {
                // Feature unification can select serde_json's insertion-ordered map.
                // Only that unsorted case needs a temporary reference index.
                let mut entries: Vec<_> = values.iter().collect();
                entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
                write_members(entries.into_iter(), output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn write_members<'a>(
    entries: impl Iterator<Item = (&'a String, &'a Value)>,
    output: &mut Vec<u8>,
) -> Result<(), WireError> {
    for (index, (key, value)) in entries.enumerate() {
        if index == 0 && key == RAW_VALUE_KEY {
            return Err(WireError::JsonSerialize {
                source: serde::ser::Error::custom("canonical object starts with a RawValue marker"),
            });
        }
        if index != 0 {
            output.push(b',');
        }
        serde_json::to_writer(&mut *output, key)
            .map_err(|source| WireError::JsonSerialize { source })?;
        output.push(b':');
        write_canonical_json(value, output)?;
    }
    Ok(())
}
