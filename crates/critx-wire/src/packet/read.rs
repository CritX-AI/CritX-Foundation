//! Strict reading of closed JSON shapes.
//!
//! Every reader of this module tree parses with the crate's bounded parser,
//! which refuses duplicate keys before anything else is looked at, and then
//! walks the value by hand. Nothing is deserialized through a derived
//! `Deserialize`, because a derived struct also accepts a sequence in place
//! of an object.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::{
    Digest, JsonLimits, WireError, kernel::lexical, parse_record_json, parse_utc_micros,
    validate_bounded_text, validate_identifier, validate_reference,
};

/// Why a document was not admitted: a code of the refusal vocabulary and the
/// place. For a limit, `at` names the limit and `node_pointer` locates the input site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Defect {
    pub code: &'static str,
    pub at: String,
    pub position: Option<crate::JsonPosition>,
    pub node_pointer: Option<String>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Defect {
    pub(crate) fn new(code: &'static str, at: impl Into<String>) -> Self {
        Self {
            code,
            at: at.into(),
            position: None,
            node_pointer: None,
        }
    }
}

impl std::fmt::Display for Defect {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} at #{}{}",
            self.code,
            crate::error::label(&self.at),
            crate::error::location(self.node_pointer.as_deref(), self.position.as_ref())
        )
    }
}

impl std::error::Error for Defect {}

pub(crate) type Read<T> = Result<T, Defect>;

pub(crate) const NOT_JSON: &str = "not_json";
pub(crate) const DUPLICATE_KEY: &str = "duplicate_key";
pub(crate) const LIMIT_EXCEEDED: &str = "limit_exceeded";
pub(crate) const UNKNOWN_MEMBER: &str = "unknown_member";
pub(crate) const MISSING_MEMBER: &str = "missing_member";
pub(crate) const WRONG_TYPE: &str = "wrong_type";
pub(crate) const INVALID_SIZE: &str = "invalid_size";
pub(crate) const INVALID_IDENTIFIER: &str = "invalid_identifier";
pub(crate) const INVALID_DIGEST: &str = "invalid_digest";
pub(crate) const INVALID_TIME: &str = "invalid_time";
pub(crate) const INVALID_VALUE: &str = "invalid_value";
pub(crate) const OUT_OF_BOUNDS: &str = "out_of_bounds";
pub(crate) const DUPLICATE_IDENTIFIER: &str = "duplicate_identifier";
pub(crate) const INVALID_KEY: &str = "invalid_key";
pub(crate) const INCONSISTENT_MEMBERS: &str = "inconsistent_members";
pub(crate) const NULL_VALUE: &str = "null_value";
pub(crate) const INVALID_NUMBER: &str = "invalid_number";
/// The largest integer of a packet shape: 2^63 - 1, the largest that every
/// representation of the shapes holds.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_INTEGER: u64 = i64::MAX as u64;
/// The member every object of a packet shape admits and no rule reads.
pub(crate) const EXTENSIONS: &str = "extensions";
pub(crate) const CUSTODY_EXCEEDED: &str = "custody_exceeded";

/// Largest text member of the shapes: a justification statement.
pub(crate) const MAX_TEXT_BYTES: usize = 16_384;
/// Largest list of the shapes: relations, reviewed entries, items, subjects.
pub(crate) const MAX_LIST: usize = 4_096;

/// Parse one closed record: UTF-8 JSON, no duplicate key, within the bound,
/// and no `null` anywhere. No shape uses `null`: a member that has nothing
/// to say is omitted.
pub(crate) fn parse_record(bytes: &[u8], max_bytes: usize, limits: &crate::Limits) -> Read<Value> {
    let caller = limits.json;
    let fixed = JsonLimits {
        max_bytes,
        max_depth: 16,
        max_nodes: 1_048_576,
        max_string_bytes: 65_536,
        max_container_entries: 65_536,
    };
    let value = parse_json(
        bytes,
        JsonLimits {
            max_bytes: caller.max_bytes.min(fixed.max_bytes),
            max_depth: caller.max_depth.min(fixed.max_depth),
            max_nodes: caller.max_nodes.min(fixed.max_nodes),
            max_string_bytes: caller.max_string_bytes.min(fixed.max_string_bytes),
            max_container_entries: caller
                .max_container_entries
                .min(fixed.max_container_entries),
        },
    )
    .map_err(|mut d| {
        // At a tie, increasing the caller's budget cannot help.
        if let Some(name) = d.at.strip_prefix("/limits/json/") {
            let format_ceiling = match name {
                "max_bytes" => caller.max_bytes >= fixed.max_bytes,
                "max_depth" => caller.max_depth >= fixed.max_depth,
                "max_nodes" => caller.max_nodes >= fixed.max_nodes,
                "max_string_bytes" => caller.max_string_bytes >= fixed.max_string_bytes,
                "max_container_entries" => {
                    caller.max_container_entries >= fixed.max_container_entries
                }
                _ => false,
            };
            if format_ceiling {
                d.at = format!("/limits/packet/{name}");
            }
        }
        d
    })?;
    match unrepresentable(&value) {
        Some(defect) => Err(defect),
        None => Ok(value),
    }
}

// Fixed spellings available before shape admission; unknown fields are located at their parent.
const RECORD_FIELDS: &str = concat!(
    "action admits annotations apart at base bundle bytes carrier catalog check checker class ",
    "classes commitment credits default derivative disclosure elements experimental expires ",
    "family floor format frame_sha256 id kind kinds losses media_type min min_signers minimum ",
    "name names namespace namespaces native not_before occurrence occurrences omissions ",
    "opaque openings operation original path person pins plan pointer predecessor profile ",
    "queue reader reader_id readers receipt references regions relation relations required ",
    "result review reviewed role roles roots rules salt sampled sha256 signer source sources ",
    "statement statements subject subjects target targets term units verified withheld ",
    "work_id",
);

/// The first value of a document, in document order, that not every
/// representation of the shapes holds: a `null`, a floating-point number, or
/// an integer above 2^63 - 1 or below -2^63.
fn unrepresentable(value: &Value) -> Option<Defect> {
    match value {
        Value::Null => Some(Defect::new(NULL_VALUE, "")),
        Value::Number(n)
            if !(n.as_u64().is_some_and(|u| u <= MAX_INTEGER) || n.as_i64().is_some()) =>
        {
            Some(Defect::new(INVALID_NUMBER, ""))
        }
        Value::Array(items) => items.iter().enumerate().find_map(|(i, v)| {
            let mut d = unrepresentable(v)?;
            d.at = format!("/{i}{}", d.at);
            Some(d)
        }),
        Value::Object(map) => map.iter().find_map(|(name, v)| {
            let mut d = unrepresentable(v)?;
            // This pass precedes shape admission. Name only fixed fields, never an input
            // member or namespace. An unfamiliar field is located at its containing object.
            d.at = if name == EXTENSIONS {
                "/extensions".into()
            } else if record_field(name) {
                format!("/{name}{}", d.at)
            } else {
                String::new()
            };
            Some(d)
        }),
        _ => None,
    }
}

fn record_field(name: &str) -> bool {
    name == EXTENSIONS
        || RECORD_FIELDS
            .split_ascii_whitespace()
            .any(|fixed| fixed == name)
}

pub(crate) fn parse_json(bytes: &[u8], limits: JsonLimits) -> Read<Value> {
    parse_record_json(bytes, limits, |parent, name| {
        !parent.ends_with("/extensions") && record_field(name)
    })
    .map_err(|error| match error {
        // Before shape admission the only known site is the whole input.
        WireError::DuplicateJsonKey { .. } => Defect::new(DUPLICATE_KEY, ""),
        e @ (WireError::JsonLimitExceeded { .. } | WireError::JsonParse { .. }) => {
            let code = if matches!(e, WireError::JsonParse { .. }) {
                NOT_JSON
            } else {
                LIMIT_EXCEEDED
            };
            let r = crate::Refusal::from(e);
            Defect {
                code,
                at: r.pointer,
                position: r.position,
                node_pointer: r.node_pointer,
            }
        }
        _ => Defect::new(NOT_JSON, ""),
    })
}

/// One JSON object being read as a closed shape.
#[derive(Clone, Copy)]
pub(crate) struct Object<'a> {
    map: &'a Map<String, Value>,
    at: &'a str,
}

/// A JSON object and nothing else: an array in its place is refused.
pub(crate) fn object<'a>(value: &'a Value, at: &'a str) -> Read<Object<'a>> {
    value
        .as_object()
        .map(|map| Object { map, at })
        .ok_or_else(|| Defect::new(WRONG_TYPE, at))
}

impl<'a> Object<'a> {
    /// Refuse a member the shape does not list.
    pub(crate) fn closed(self, allowed: &[&str]) -> Read<Self> {
        match self.map.keys().find(|key| !allowed.contains(&key.as_str())) {
            Some(_) => Err(Defect::new(UNKNOWN_MEMBER, self.at)),
            None => Ok(self),
        }
    }

    /// Refuse a member the shape does not list, for an object that admits
    /// `extensions`: an object whose keys are namespace identifiers and whose
    /// values are any JSON. Its content is checked no further and read by no rule.
    pub(crate) fn closed_with_extensions(self, allowed: &[&str]) -> Read<Self> {
        if self
            .map
            .keys()
            .any(|key| key.as_str() != EXTENSIONS && !allowed.contains(&key.as_str()))
        {
            return Err(Defect::new(UNKNOWN_MEMBER, self.at));
        }
        self.extensions().map(|_| self)
    }

    /// The `extensions` member, when the object has one.
    pub(crate) fn extensions(self) -> Read<Option<&'a Map<String, Value>>> {
        let Some(value) = self.map.get(EXTENSIONS) else {
            return Ok(None);
        };
        let at = self.child(EXTENSIONS);
        let namespaces = value
            .as_object()
            .ok_or_else(|| Defect::new(WRONG_TYPE, at.as_str()))?;
        match namespaces
            .keys()
            .find(|namespace| validate_identifier(namespace, EXTENSIONS).is_err())
        {
            Some(_) => Err(Defect::new(INVALID_IDENTIFIER, at)),
            None => Ok(Some(namespaces)),
        }
    }

    pub(crate) fn child(self, name: &str) -> String {
        format!("{}/{name}", self.at)
    }

    pub(crate) fn has(self, name: &str) -> bool {
        self.map.contains_key(name)
    }

    pub(crate) fn optional(self, name: &str) -> Option<&'a Value> {
        self.map.get(name)
    }

    pub(crate) fn required(self, name: &str) -> Read<&'a Value> {
        self.map
            .get(name)
            .ok_or_else(|| Defect::new(MISSING_MEMBER, self.child(name)))
    }

    /// The member is the constant the shape fixes.
    pub(crate) fn constant(self, name: &str, expected: &str) -> Read<()> {
        let at = self.child(name);
        if text(self.required(name)?, &at)? == expected {
            Ok(())
        } else {
            Err(Defect::new(
                if name == "format" {
                    "unsupported_format"
                } else {
                    INVALID_VALUE
                },
                at,
            ))
        }
    }

    pub(crate) fn identifier(self, name: &str) -> Read<String> {
        identifier(self.required(name)?, &self.child(name))
    }

    pub(crate) fn digest(self, name: &str) -> Read<Digest> {
        digest(self.required(name)?, &self.child(name))
    }

    pub(crate) fn size(self, name: &str, maximum: u64) -> Read<u64> {
        size(self.required(name)?, &self.child(name), maximum)
    }

    pub(crate) fn boolean(self, name: &str) -> Read<bool> {
        boolean(self.required(name)?, &self.child(name))
    }

    pub(crate) fn list(self, name: &str, minimum: usize, maximum: usize) -> Read<&'a [Value]> {
        list(self.required(name)?, &self.child(name), minimum, maximum)
    }

    pub(crate) fn word<T>(self, name: &str, parse: impl Fn(&str) -> Option<T>) -> Read<T> {
        word(self.required(name)?, &self.child(name), parse)
    }
}

pub(crate) fn text<'a>(value: &'a Value, at: &str) -> Read<&'a str> {
    value.as_str().ok_or_else(|| Defect::new(WRONG_TYPE, at))
}

/// Text of 1 to `maximum` bytes without control characters.
pub(crate) fn bounded_text(value: &Value, at: &str, maximum: usize) -> Read<String> {
    let text = text(value, at)?;
    if text.is_empty() || validate_bounded_text(text, maximum, at).is_err() {
        return Err(Defect::new(INVALID_VALUE, at));
    }
    Ok(text.to_owned())
}

/// 1 to 128 bytes of `A-Z a-z 0-9 . _ -`.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: packet defects expose a fixed code and pointer without parser details"
)]
pub(crate) fn identifier(value: &Value, at: &str) -> Read<String> {
    let text = text(value, at)?;
    validate_identifier(text, at)
        .map(str::to_owned)
        .map_err(|_| Defect::new(INVALID_IDENTIFIER, at))
}

/// 1 to 256 bytes of the reference alphabet: a principal or a reader name.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: packet defects expose a fixed code and pointer without parser details"
)]
pub(crate) fn reference(value: &Value, at: &str) -> Read<String> {
    let text = text(value, at)?;
    validate_reference(text, at)
        .map(str::to_owned)
        .map_err(|_| Defect::new(INVALID_VALUE, at))
}

/// `sha256:` followed by 64 lowercase hexadecimal digits.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: packet defects expose a fixed code and pointer without parser details"
)]
pub(crate) fn digest(value: &Value, at: &str) -> Read<Digest> {
    Digest::parse(text(value, at)?).map_err(|_| Defect::new(INVALID_DIGEST, at))
}

/// A size, count or offset: a JSON integer whose text is the decimal of part
/// A, at most `maximum`. The bounded parser keeps a number as an unsigned
/// integer only when its text has no sign, fraction or exponent, and JSON
/// itself has no padded integer; every other number reaches this function as
/// a float or a negative and its rendering is refused by the lexical kernel.
pub(crate) fn size(value: &Value, at: &str, maximum: u64) -> Read<u64> {
    let Value::Number(number) = value else {
        return Err(Defect::new(WRONG_TYPE, at));
    };
    lexical::parse_decimal(maximum, number.to_string().as_bytes())
        .ok_or_else(|| Defect::new(INVALID_SIZE, at))
}

/// The declared length of a file. Its maximum is the custody ceiling: a
/// length that is a size and lies above the ceiling is a custody refusal, not
/// a spelling defect.
pub(crate) fn size_within(value: &Value, at: &str, ceiling: u64) -> Read<u64> {
    let length = size(value, at, MAX_INTEGER)?;
    match size(value, at, ceiling) {
        Ok(admitted) => Ok(admitted),
        Err(_) if length > ceiling => Err(Defect {
            node_pointer: Some(at.into()),
            ..Defect::new(CUSTODY_EXCEEDED, "/limits/artifacts/max_file_bytes")
        }),
        Err(defect) => Err(defect),
    }
}

/// A count: a size that does not admit 0.
pub(crate) fn count(value: &Value, at: &str, maximum: u64) -> Read<u64> {
    match size(value, at, maximum)? {
        0 => Err(Defect::new(INVALID_SIZE, at)),
        count => Ok(count),
    }
}

pub(crate) fn boolean(value: &Value, at: &str) -> Read<bool> {
    value.as_bool().ok_or_else(|| Defect::new(WRONG_TYPE, at))
}

pub(crate) fn list<'a>(
    value: &'a Value,
    at: &str,
    minimum: usize,
    maximum: usize,
) -> Read<&'a [Value]> {
    let items = value
        .as_array()
        .ok_or_else(|| Defect::new(WRONG_TYPE, at))?;
    if items.len() < minimum || items.len() > maximum {
        return Err(Defect::new(OUT_OF_BOUNDS, at));
    }
    Ok(items)
}

/// One word of a closed vocabulary.
pub(crate) fn word<T>(value: &Value, at: &str, parse: impl Fn(&str) -> Option<T>) -> Read<T> {
    parse(text(value, at)?).ok_or_else(|| Defect::new(INVALID_VALUE, at))
}

/// A strict UTC time; the text as written and its microseconds since the epoch.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: packet defects expose a fixed code and pointer without parser details"
)]
pub(crate) fn utc(value: &Value, at: &str) -> Read<UtcTime> {
    let text = text(value, at)?;
    parse_utc_micros(text, at)
        .map(|micros| UtcTime {
            text: text.to_owned(),
            micros,
        })
        .map_err(|_| Defect::new(INVALID_TIME, at))
}

/// A UTC time as its record wrote it, with its value.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct UtcTime {
    pub text: String,
    /// Microseconds since the Unix epoch.
    pub micros: i128,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl UtcTime {
    /// Whole milliseconds since the epoch, rounded toward the past.
    #[must_use]
    pub fn millis(&self) -> i128 {
        self.micros.div_euclid(1_000)
    }
}

/// A list of distinct identifiers.
pub(crate) fn identifiers(
    value: &Value,
    at: &str,
    minimum: usize,
    maximum: usize,
) -> Read<Vec<String>> {
    let items = list(value, at, minimum, maximum)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let place = format!("{at}/{index}");
        let id = identifier(item, &place)?;
        if !seen.insert(id.clone()) {
            return Err(Defect::new(DUPLICATE_IDENTIFIER, place));
        }
        out.push(id);
    }
    Ok(out)
}

/// A list of distinct words of one closed vocabulary.
pub(crate) fn words<T: Copy + Ord>(
    value: &Value,
    at: &str,
    minimum: usize,
    maximum: usize,
    parse: impl Fn(&str) -> Option<T>,
) -> Read<Vec<T>> {
    let items = list(value, at, minimum, maximum)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let place = format!("{at}/{index}");
        let value = word(item, &place, &parse)?;
        if !seen.insert(value) {
            return Err(Defect::new(DUPLICATE_IDENTIFIER, place));
        }
        out.push(value);
    }
    Ok(out)
}

/// Refuse the second use of an identifier within one table.
pub(crate) fn distinct<'a>(
    ids: impl Iterator<Item = &'a str>,
    at: impl Fn(usize) -> String,
) -> Read<()> {
    let mut seen = BTreeSet::new();
    for (index, id) in ids.enumerate() {
        if !seen.insert(id) {
            return Err(Defect::new(DUPLICATE_IDENTIFIER, at(index)));
        }
    }
    Ok(())
}
