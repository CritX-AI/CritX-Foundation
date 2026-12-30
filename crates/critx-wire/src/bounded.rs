use std::cell::{Cell, RefCell};

use serde::{
    Deserialize,
    de::{self, DeserializeSeed},
};
use serde_json::Value;

use crate::WireError;

/// Explicit parser limits. Counts include values and object/mapping keys.
///
/// A root has depth zero. Strings are measured after decoding in UTF-8 bytes.
/// The byte bound also bounds the parser's temporary escaped-string storage.
/// Each raw subtree is scanned before visiting its children: the work is bounded by
/// input bytes times (depth + 1), not just input bytes.
/// No allocation is sized from an untrusted collection length hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_string_bytes: usize,
    pub max_container_entries: usize,
}

impl Default for JsonLimits {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_nodes: 4_194_304,
            max_string_bytes: 8 * 1024 * 1024,
            max_container_entries: 1_048_576,
        }
    }
}

impl JsonLimits {
    pub(crate) fn check_input(self, bytes: usize) -> Result<(), WireError> {
        if self.max_bytes == 0
            || self.max_nodes == 0
            || self.max_string_bytes == 0
            || self.max_container_entries == 0
            || self.max_depth > 64
        {
            return Err(WireError::InvalidJsonLimits {
                reason: "byte/node/string/container bounds must be positive; depth must be at most 64",
            });
        }
        if bytes > self.max_bytes {
            return Err(WireError::JsonLimitExceeded {
                limit: "json/max_bytes",
                maximum: self.max_bytes,
                node_pointer: None,
            });
        }
        Ok(())
    }
}

/// Parse exactly one bounded JSON value, rejecting duplicate decoded member names.
///
/// Integers use i64/u64 where representable and otherwise finite binary64, as
/// with `serde_json`'s ordinary number reader. This is independent of additive
/// `arbitrary_precision` features in an embedding and is not a lossless codec.
/// Raw artifact identity always hashes the original bytes.
///
/// # Errors
/// The input is malformed, repeats a decoded key or exceeds a JSON limit.
pub fn parse_bounded_json(input: &[u8], limits: JsonLimits) -> Result<Value, WireError> {
    let mut remaining = limits.max_nodes;
    parse_bounded_json_with_budget(input, limits, &mut remaining)
}

/// Parse one document, charging successful parses against a shared node allowance.
///
/// # Errors
/// The input is malformed, repeats a decoded key or exceeds a JSON limit.
pub fn parse_bounded_json_with_budget(
    input: &[u8],
    limits: JsonLimits,
    remaining: &mut usize,
) -> Result<Value, WireError> {
    parse_with_fields(input, limits, remaining, |_, _| true)
}

/// Parse JSON, locating refused nodes only through indices and fields admitted by
/// `field(parent_pointer, decoded_name)`. The first other field ends the pointer.
///
/// # Errors
/// The input is malformed, repeats a key or exceeds a limit.
pub fn parse_record_json(
    input: &[u8],
    limits: JsonLimits,
    field: fn(&str, &str) -> bool,
) -> Result<Value, WireError> {
    let mut remaining = limits.max_nodes;
    parse_record_json_with_budget(input, limits, &mut remaining, field)
}

/// Parse a record with field-restricted diagnostics and a shared node allowance.
/// Only a successful parse debits the allowance. Stop the handoff on error.
///
/// # Errors
/// The input is malformed, repeats a decoded key or exceeds either budget.
pub fn parse_record_json_with_budget(
    input: &[u8],
    limits: JsonLimits,
    remaining: &mut usize,
    field: fn(&str, &str) -> bool,
) -> Result<Value, WireError> {
    parse_with_fields(input, limits, remaining, field)
}

fn parse_with_fields(
    input: &[u8],
    mut limits: JsonLimits,
    remaining: &mut usize,
    field: fn(&str, &str) -> bool,
) -> Result<Value, WireError> {
    limits.check_input(input.len())?;
    limits.max_nodes = limits.max_nodes.min(*remaining);
    let budget = Budget::new(limits);
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let result = JsonSeed {
        budget: &budget,
        depth: 0,
        path: None,
        field,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    let value = result.map_err(|source| {
        budget
            .take_failure()
            .unwrap_or(WireError::JsonParse { source })
    })?;
    *remaining -= limits.max_nodes - budget.remaining.get();
    Ok(value)
}

pub(crate) struct Budget {
    pub(crate) limits: JsonLimits,
    remaining: Cell<usize>,
    failure: RefCell<Option<WireError>>,
}

impl Budget {
    pub(crate) fn new(limits: JsonLimits) -> Self {
        Self {
            limits,
            remaining: Cell::new(limits.max_nodes),
            failure: RefCell::new(None),
        }
    }

    pub(crate) fn fail<E: de::Error>(&self, error: WireError) -> E {
        let mut failure = self.failure.borrow_mut();
        if failure.is_none() {
            *failure = Some(error);
        }
        E::custom("bounded input contract rejected the value")
    }

    pub(crate) fn take_failure(&self) -> Option<WireError> {
        self.failure.borrow_mut().take()
    }

    pub(crate) fn limit<E: de::Error>(&self, name: &'static str, maximum: usize) -> E {
        self.fail(WireError::JsonLimitExceeded {
            limit: name,
            maximum,
            node_pointer: None,
        })
    }

    pub(crate) fn node<E: de::Error>(&self, depth: usize) -> Result<(), E> {
        if depth > self.limits.max_depth {
            return Err(self.limit("json/max_depth", self.limits.max_depth));
        }
        let remaining = self.remaining.get();
        if remaining == 0 {
            return Err(self.limit("json/max_nodes", self.limits.max_nodes));
        }
        self.remaining.set(remaining - 1);
        Ok(())
    }

    pub(crate) fn string<E: de::Error>(&self, value: &str) -> Result<(), E> {
        if value.len() > self.limits.max_string_bytes {
            return Err(self.limit("json/max_string_bytes", self.limits.max_string_bytes));
        }
        Ok(())
    }

    pub(crate) fn entry<E: de::Error>(&self, count: usize) -> Result<(), E> {
        if count >= self.limits.max_container_entries {
            return Err(self.limit(
                "json/max_container_entries",
                self.limits.max_container_entries,
            ));
        }
        Ok(())
    }
}

enum Segment<'a> {
    Key(&'a str),
    Index(usize),
}
struct Path<'a>(Option<&'a Path<'a>>, Segment<'a>);
impl Path<'_> {
    fn append(&self, out: &mut String, field: fn(&str, &str) -> bool) -> bool {
        if self.0.is_some_and(|parent| !parent.append(out, field))
            || matches!(self.1, Segment::Key(key) if !field(out, key))
        {
            return false;
        }
        out.push('/');
        match self.1 {
            Segment::Key(s) => {
                for c in s.chars() {
                    match c {
                        '~' => out.push_str("~0"),
                        '/' => out.push_str("~1"),
                        _ => out.push(c),
                    }
                }
            }
            Segment::Index(i) => {
                use std::fmt::Write;
                let _ = write!(out, "{i}");
            }
        }
        true
    }
}
#[derive(Clone, Copy)]
struct JsonSeed<'a> {
    budget: &'a Budget,
    depth: usize,
    path: Option<&'a Path<'a>>,
    field: fn(&str, &str) -> bool,
}

impl JsonSeed<'_> {
    // Materialize the path only on refusal. Before key admission it names the parent.
    fn locate<E>(self, error: E) -> E {
        if let Some(WireError::JsonLimitExceeded { node_pointer, .. }) =
            &mut *self.budget.failure.borrow_mut()
        {
            let mut pointer = String::new();
            if let Some(path) = self.path {
                path.append(&mut pointer, self.field);
            }
            *node_pointer = Some(pointer);
        }
        error
    }

    fn child(self) -> Self {
        Self {
            depth: self.depth + 1,
            ..self
        }
    }
}

impl<'de> DeserializeSeed<'de> for JsonSeed<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.budget.node(self.depth).map_err(|e| self.locate(e))?;
        // Additive serde_json features may deliver decimal tokens through a
        // synthetic map. Borrow the validated raw value to distinguish genuine
        // JSON types; a literal Number marker remains an object. Container/key
        // admission still uses the same bounded visitors.
        let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?;
        let text = raw.get().trim_matches([' ', '\t', '\r', '\n']);
        let mut nested = serde_json::Deserializer::from_str(text);
        let value = match text.as_bytes().first().copied() {
            Some(b'{') => de::Deserializer::deserialize_map(&mut nested, self),
            Some(b'[') => de::Deserializer::deserialize_seq(&mut nested, self),
            Some(b'"') => de::Deserializer::deserialize_str(&mut nested, self),
            Some(b't' | b'f') => de::Deserializer::deserialize_bool(&mut nested, self),
            Some(b'n') => de::Deserializer::deserialize_unit(&mut nested, self),
            Some(b'-' | b'0'..=b'9') => {
                if !text.contains(['.', 'e', 'E']) && text != "-0" {
                    if text.starts_with('-') {
                        if let Ok(value) = text.parse::<i64>() {
                            return de::Visitor::visit_i64(self, value);
                        }
                    } else if let Ok(value) = text.parse::<u64>() {
                        return de::Visitor::visit_u64(self, value);
                    }
                }
                let value = serde_json::from_str::<f64>(text).map_err(de::Error::custom)?;
                return de::Visitor::visit_f64(self, value);
            }
            _ => return Err(de::Error::custom("invalid raw JSON value")),
        };
        value.map_err(de::Error::custom)
    }
}

impl<'de> de::Visitor<'de> for JsonSeed<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a bounded unique-key JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        self.budget.string(value).map_err(|e| self.locate(e))?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        self.budget.string(&value).map_err(|e| self.locate(e))?;
        Ok(Value::String(value))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(SequenceElement {
            seed: self.child(),
            count: values.len(),
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut mapping: A) -> Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        let mut has_raw_marker = false;
        while let Some(key) = mapping.next_key_seed(JsonKey {
            seed: self.child(),
            count: values.len(),
        })? {
            let path = Path(self.path, Segment::Key(&key));
            if values.contains_key(&key) {
                let mut pointer = String::new();
                let key = if path.append(&mut pointer, self.field) {
                    key
                } else {
                    String::new()
                };
                return Err(self
                    .budget
                    .fail(WireError::DuplicateJsonKey { key, pointer }));
            }
            let value = mapping.next_value_seed(JsonSeed {
                path: Some(&path),
                ..self.child()
            })?;
            has_raw_marker |= key == crate::json::RAW_VALUE_KEY;
            values.insert(key, value);
        }
        // RawValue checks input order. Sorting must not make an accepted object
        // unreadable, even when feature unification preserves insertion order.
        if has_raw_marker
            && values
                .keys()
                .all(|k| k.as_str() >= crate::json::RAW_VALUE_KEY)
        {
            return Err(de::Error::custom(
                "canonical object starts with a RawValue marker",
            ));
        }
        Ok(Value::Object(values))
    }
}

struct SequenceElement<'a> {
    seed: JsonSeed<'a>,
    count: usize,
}

impl<'de> DeserializeSeed<'de> for SequenceElement<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        let path = Path(self.seed.path, Segment::Index(self.count));
        let seed = JsonSeed {
            path: Some(&path),
            ..self.seed
        };
        seed.budget.entry(self.count).map_err(|e| seed.locate(e))?;
        seed.deserialize(deserializer)
    }
}

struct JsonKey<'a> {
    seed: JsonSeed<'a>,
    count: usize,
}

impl<'de> DeserializeSeed<'de> for JsonKey<'_> {
    type Value = String;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        self.seed
            .budget
            .entry(self.count)
            .map_err(|e| self.seed.locate(e))?;
        self.seed
            .budget
            .node(self.seed.depth)
            .map_err(|e| self.seed.locate(e))?;
        deserializer.deserialize_str(self)
    }
}

impl de::Visitor<'_> for JsonKey<'_> {
    type Value = String;
    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a bounded JSON member name")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
        self.seed
            .budget
            .string(value)
            .map_err(|e| self.seed.locate(e))?;
        Ok(value.to_owned())
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<String, E> {
        self.seed
            .budget
            .string(&value)
            .map_err(|e| self.seed.locate(e))?;
        Ok(value)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[derive(Debug)]
    struct Rejected;

    impl std::fmt::Display for Rejected {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("rejected")
        }
    }

    impl std::error::Error for Rejected {}
    impl de::Error for Rejected {
        fn custom<T: std::fmt::Display>(_: T) -> Self {
            Self
        }
    }

    /// Finite budget-transition proof, not a proof of serde or a whole parser.
    #[kani::proof]
    fn node_admission_never_wraps_or_charges_a_rejected_node() {
        let maximum: usize = kani::any();
        let remaining: usize = kani::any();
        let depth: usize = kani::any();
        let maximum_depth: usize = kani::any();
        kani::assume(remaining <= maximum);
        let limits = JsonLimits {
            max_bytes: 1,
            max_depth: maximum_depth,
            max_nodes: maximum,
            max_string_bytes: 1,
            max_container_entries: 1,
        };
        let budget = Budget {
            limits,
            remaining: Cell::new(remaining),
            failure: RefCell::new(None),
        };
        let result = budget.node::<Rejected>(depth);
        kani::cover!(
            result.is_ok() && remaining > 0 && budget.remaining.get() == remaining - 1,
            "admission charges one node"
        );
        kani::cover!(
            result.is_err() && depth > maximum_depth && remaining > 0,
            "depth ceiling"
        );
        kani::cover!(
            result.is_err() && depth <= maximum_depth && remaining == 0,
            "node budget exhausted"
        );
        if depth <= maximum_depth && remaining > 0 {
            assert!(result.is_ok());
            assert_eq!(budget.remaining.get(), remaining - 1);
            assert!(budget.failure.borrow().is_none());
        } else {
            assert!(result.is_err());
            assert_eq!(budget.remaining.get(), remaining);
            assert!(budget.failure.borrow().is_some());
        }
    }
}
