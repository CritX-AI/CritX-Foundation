//! A refusal describes input or custody, not a failed obligation.
use crate::{Key, WireError};
use serde::{Deserialize, Serialize};
use std::fmt;

// Keep the full label in the typed error, never in an unbounded terminal line.
pub(crate) fn label(text: &str) -> impl fmt::Display {
    let (prefix, rest) = text.split_at(text.floor_char_boundary(256));
    fmt::from_fn(move |f| {
        write!(f, "{}", prefix.escape_debug())?;
        if !rest.is_empty() {
            f.write_str("…")?;
        }
        Ok(())
    })
}

fn json_position(source: &serde_json::Error) -> Option<JsonPosition> {
    // Deserializing an already parsed value has no source coordinates.
    (source.line() > 0).then(|| JsonPosition {
        line: source.line(),
        column: source.column(),
    })
}

pub(crate) fn json_parse(source: &serde_json::Error) -> impl fmt::Display {
    fmt::from_fn(move |f| {
        let (problem, remedy) = if source.is_data() {
            ("invalid JSON structure", "check the input shape")
        } else {
            ("invalid JSON", "check the input syntax")
        };
        f.write_str(problem)?;
        if let Some(p) = json_position(source) {
            write!(f, " at line {}, byte column {}", p.line, p.column)?;
        }
        write!(f, "; {remedy}")
    })
}

pub(crate) fn location(node: Option<&str>, position: Option<&JsonPosition>) -> impl fmt::Display {
    fmt::from_fn(move |f| {
        if let Some(site) = node {
            write!(f, " at #{}", label(site))?;
        }
        if let Some(p) = position.filter(|p| p.line > 0) {
            write!(f, " (line {}, byte column {})", p.line, p.column)?;
        }
        Ok(())
    })
}

crate::json::string_enum! {
    pub enum Code {
        UnsupportedFormat => "unsupported_format",
        MalformedInput => "malformed_input",
        Limit => "limit",
        MissingArtifact => "missing_artifact",
        BindingMismatch => "binding_mismatch",
        InvalidRelationship => "invalid_relationship",
    }
}

crate::json::string_enum! {
    pub enum Action {
        NeedsFeature => "needs_feature",
        FixInput => "fix_input",
        SelectLess => "select_less",
        SupplyArtifact => "supply_artifact",
    }
}

/// Serde JSON source coordinates (column is a byte column, zero for an empty line at EOF).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonPosition {
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub code: Code,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<Key>,
    pub pointer: String,
    /// Input site for a limit; `pointer` names the limit itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_pointer: Option<String>,
    /// Bound inventory containing the row when `key` names its member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_key: Option<Box<Key>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<JsonPosition>,
    pub next: Action,
}

impl std::error::Error for Refusal {}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self.code {
            Code::UnsupportedFormat => "unsupported_format",
            Code::MalformedInput => "malformed_input",
            Code::Limit => "limit",
            Code::MissingArtifact => "missing_artifact",
            Code::BindingMismatch => "binding_mismatch",
            Code::InvalidRelationship => "invalid_relationship",
        };
        let next = match self.next {
            Action::NeedsFeature => "select a reader that supports this format or feature",
            Action::FixInput => "correct the input at the indicated location",
            Action::SelectLess => "reduce the selection to fit the limit",
            Action::SupplyArtifact => "supply the matching original",
        };
        write!(f, "{code}: ")?;
        if let Some(inventory) = &self.inventory_key {
            write!(f, "inventory {}, member ", label(inventory.as_str()))?;
        }
        if let Some(key) = &self.key {
            write!(f, "{}", label(key.as_str()))?;
        }
        write!(
            f,
            "#{}{}; {next}",
            label(&self.pointer),
            location(self.node_pointer.as_deref(), self.position.as_ref())
        )
    }
}

impl Refusal {
    /// A limit's name and its input site occupy separate fields.
    pub fn limit(parameter: &str, key: Option<Key>, site: impl Into<String>) -> Self {
        Self::new(Code::Limit, key, format!("/limits/{parameter}")).at_node(site)
    }

    pub(crate) fn at_node(mut self, site: impl Into<String>) -> Self {
        if self.code == Code::Limit {
            self.node_pointer = Some(site.into());
        } else {
            self.pointer = site.into();
        }
        self
    }

    pub fn new(code: Code, key: Option<Key>, pointer: impl Into<String>) -> Self {
        let next = match code {
            Code::UnsupportedFormat => Action::NeedsFeature,
            Code::Limit => Action::SelectLess,
            Code::MissingArtifact | Code::BindingMismatch => Action::SupplyArtifact,
            Code::MalformedInput | Code::InvalidRelationship => Action::FixInput,
        };
        Self {
            code,
            key,
            pointer: pointer.into(),
            position: None,
            node_pointer: None,
            inventory_key: None,
            next,
        }
    }
}

// Primitive readers also accept arbitrary diagnostic labels. They are not JSON pointers.
fn field_pointer(field: &str) -> &'static str {
    match field {
        "kind" => "/kind",
        "record_id" => "/record_id",
        "schema" => "/schema",
        "schema.id" => "/schema/id",
        "producer" => "/producer",
        "producer.package" => "/producer/package",
        "producer.version" => "/producer/version",
        "canonical_release" => "/canonical_release",
        "required_capabilities" => "/required_capabilities",
        _ => "",
    }
}

impl From<WireError> for Refusal {
    fn from(error: WireError) -> Self {
        let (code, pointer) = match error {
            WireError::DuplicateJsonKey { pointer, .. } => {
                return Self::new(Code::MalformedInput, None, pointer);
            }
            WireError::JsonParse { source } => {
                let mut r = Self::new(Code::MalformedInput, None, "");
                r.position = json_position(&source);
                return r;
            }
            WireError::Refused(refusal) => return refusal,
            WireError::Packet(defect) => {
                let mut r = Self::new(
                    match defect.code {
                        "custody_exceeded" | "limit_exceeded" => Code::Limit,
                        "unsupported_format" => Code::UnsupportedFormat,
                        "relation_duplicate"
                        | "relation_kind_pair"
                        | "relation_undeclared_end"
                        | "relation_opaque_end"
                        | "profile_widens" => Code::InvalidRelationship,
                        _ => Code::MalformedInput,
                    },
                    None,
                    defect.at,
                );
                r.position = defect.position;
                r.node_pointer = defect.node_pointer;
                return r;
            }
            WireError::JsonLimitExceeded {
                limit,
                node_pointer,
                ..
            } => {
                let mut r = Self::new(Code::Limit, None, format!("/limits/{limit}"));
                r.node_pointer = node_pointer;
                return r;
            }
            WireError::Limit { parameter } => {
                return Self::new(Code::Limit, None, format!("/limits/{parameter}"));
            }
            WireError::TextTooLong { field, .. } => {
                let site = field_pointer(&field);
                let mut r = Self::new(Code::Limit, None, "/limits/text/max_bytes");
                if !site.is_empty() {
                    r.node_pointer = Some(site.into());
                }
                return r;
            }
            WireError::InvalidUtf8 { field }
            | WireError::EmptyText { field }
            | WireError::InvalidIdentifier { field, .. }
            | WireError::InvalidReference { field, .. }
            | WireError::InvalidTimestamp { field, .. }
            | WireError::ControlCharacter { field, .. } => {
                (Code::MalformedInput, field_pointer(&field))
            }
            WireError::UnsupportedRequiredCapability { .. } => {
                (Code::UnsupportedFormat, "/required_capabilities")
            }
            WireError::NativeField { field, .. } => (Code::MalformedInput, field_pointer(field)),
            _ => (Code::MalformedInput, ""),
        };
        Self::new(code, None, pointer)
    }
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl WireError {
    /// Attach the citing site only when a more specific member hasn't already named itself.
    pub(crate) fn at_key(self, key: &Key) -> Self {
        let mut refusal = Refusal::from(self);
        refusal.key.get_or_insert_with(|| key.clone());
        refusal.into()
    }
}
