//! Attributed review data. References bind original octets, never rendered text.
use super::{Bytes, Key, RecordRef, Sha256Hex};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::fmt;

// Serde's struct derive also accepts positional arrays. Records are named objects.
macro_rules! object {
    ($(#[$doc:meta])* $name:ident { $($(#[$attr:meta])* $field:ident: $ty:ty),* $(,)? }) => {
        $(#[$doc])* #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
        pub struct $name { $($(#[$attr])* pub $field: $ty),* }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> de::Visitor<'de> for Object {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($name), " object")) }
                    fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<$name, M::Error> {
                        #[derive(Deserialize)] #[serde(deny_unknown_fields)]
                        struct Fields { $($field: $ty),* }
                        let Fields { $($field),* } = Fields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                        Ok($name { $($field),* })
                    }
                }
                d.deserialize_map(Object)
            }
        }
    };
}
pub(super) use object;
macro_rules! words {
    ($name:ident { $($word:ident),+ }) => {
        crate::evidence::string_enum!("snake_case", pub enum $name { $($word),+ });
    };
}
words!(Purpose {
    Draft,
    DeliveredChange
});
words!(ActorKind { Person, Agent });
words!(Observed {
    Rendered,
    Opened,
    Examined
});
words!(Verdict { Clean, Finding });
words!(WaiverClass {
    Mechanical,
    Sampled,
    Excluded
});
object!(Waiver {
    actor: String,
    unit: String,
    revision: Bytes,
    item_sha256: Sha256Hex,
    class: WaiverClass,
    reason: String
});
words!(Severity {
    Info,
    Minor,
    Major,
    Blocking
});

object!(Review {
    format: String, work_id: String, id: String, revision: u64,
    purpose: Purpose, profile: RecordRef, scope: Scope,
    subjects: Vec<Subject>, baselines: Vec<Subject>, evidence: Vec<Evidence>,
    units: Vec<Unit>, observations: Vec<Observation>, judgements: Vec<Judgement>,
    waivers: Vec<Waiver>,
    actors: Vec<Actor>, origins: Vec<Origin>, remarks: Vec<Remark>, comments: Vec<Comment>,
    proposals: Vec<Proposal>, dispositions: Vec<Disposition>, edits: Vec<Edit>,
});
object!(Scope { subjects: Vec<Key>, criteria: Vec<String>, #[serde(skip_serializing_if="Option::is_none")] plan: Option<RecordRef> });
object!(
    /// Logical document and retained version in the original set.
    Subject {
        path: Key,
        original: Bytes
    }
);
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Evidence {
    Record(RecordRef),
    Raw(Bytes),
}
impl Evidence {
    #[must_use]
    pub fn key(&self) -> &Key {
        match self {
            Self::Record(r) => &r.key,
            Self::Raw(b) => &b.key,
        }
    }
}
object!(Anchor {
    document: Key,
    revision: Bytes,
    target: Target
});
object!(Span {
    start: u64,
    end: u64
});
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Span {
        span: Span,
    },
    Quote {
        quote: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        section: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        occurrence: Option<u64>,
    },
    /// Parser-selected source span, valid only in this bound original.
    Element {
        id: String,
        span: Span,
        sha256: Sha256Hex,
    },
    Section {
        heading: String,
    },
}
object!(Unit { id: String, subject: Key, anchor: Anchor, item_sha256: Sha256Hex,
    #[serde(skip_serializing_if="Option::is_none")] criterion: Option<String>, consequential: bool });
object!(Observation { actor: String, unit: String, revision: Bytes, view: String, observed: Observed,
    #[serde(skip_serializing_if="Option::is_none")] selection: Option<Span> });
object!(Judgement { origin: String, unit: String, revision: Bytes, item_sha256: Sha256Hex, verdict: Verdict, remarks: Vec<String>, #[serde(skip_serializing_if="Option::is_none")] note: Option<String> });
object!(Actor { id: String, kind: ActorKind, user: String,
    #[serde(skip_serializing_if="Option::is_none")] role: Option<String>, #[serde(skip_serializing_if="Option::is_none")] organization: Option<String> });
crate::evidence::string_enum! {
    "PascalCase",
    pub enum SessionProvenance {
        #[serde(rename = "local-session")]
        LocalSession,
    }
}
object!(Origin { id: String, actor: String, run_id: String, source: RecordRef,
    #[serde(skip_serializing_if="Option::is_none")] session: Option<SessionProvenance>,
    #[serde(skip_serializing_if="Option::is_none")] agent: Option<AgentRun> });
object!(AgentRun { harness: String, model: String, effort: String,
    #[serde(skip_serializing_if="Option::is_none")] route_receipt: Option<RecordRef>,
    #[serde(skip_serializing_if="Option::is_none")] run: Option<RecordRef> });
object!(Remark { id: String, origin: String, kind: String, severity: Severity, text: String, anchor: Anchor,
    /// A person's finding endorsing these same-document remarks, without reattributing them.
    #[serde(skip_serializing_if="Option::is_none")] cites: Option<Vec<String>>,
    #[serde(skip_serializing_if="Option::is_none")] unmatched_reason: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")] unit: Option<String>, #[serde(skip_serializing_if="Option::is_none")] criterion: Option<String>, evidence: Vec<Key> });
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentTarget {
    Anchor(Anchor),
    Remark(String),
}
object!(Comment { id: String, actor: String, target: CommentTarget, #[serde(skip_serializing_if="Option::is_none")] parent: Option<String>, text: String });
object!(Proposal {
    id: String,
    origin: String,
    target: Anchor,
    expected_sha256: Sha256Hex,
    suggestion: Suggestion
});
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Suggestion {
    Disposition(String),
    Replacement(String),
    Insertion(String),
}
object!(Disposition {
    id: String,
    actor: String,
    remark: String,
    action: Action
});
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Accept,
    Apply { proposal: String, edit: String },
    Reject { reason: String },
    Defer { reason: String, to: String },
    Resolve { reason: String, support: Resolution },
}
impl<'de> Deserialize<'de> for Action {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ActionVisitor;
        impl<'de> de::Visitor<'de> for ActionVisitor {
            type Value = Action;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(r#""accept" or a single review action with an object payload"#)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Action, E> {
                match value {
                    "accept" => Ok(Action::Accept),
                    _ => Err(E::unknown_variant(value, &["accept"])),
                }
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Action, M::Error> {
                #[derive(Deserialize)]
                #[serde(field_identifier, rename_all = "snake_case")]
                enum Kind {
                    Apply,
                    Reject,
                    Defer,
                    Resolve,
                }

                // Read the payload through the original map so errors retain the action key.
                let Some(kind) = map.next_key()? else {
                    return Err(de::Error::invalid_length(0, &self));
                };
                let action = match kind {
                    Kind::Apply => {
                        object!(Apply {
                            proposal: String,
                            edit: String
                        });
                        let Apply { proposal, edit } = map.next_value()?;
                        Action::Apply { proposal, edit }
                    }
                    Kind::Reject => {
                        object!(Reject { reason: String });
                        let Reject { reason } = map.next_value()?;
                        Action::Reject { reason }
                    }
                    Kind::Defer => {
                        object!(Defer {
                            reason: String,
                            to: String
                        });
                        let Defer { reason, to } = map.next_value()?;
                        Action::Defer { reason, to }
                    }
                    Kind::Resolve => {
                        object!(Resolve {
                            reason: String,
                            support: Resolution
                        });
                        let Resolve { reason, support } = map.next_value()?;
                        Action::Resolve { reason, support }
                    }
                };
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(2, &self));
                }
                Ok(action)
            }
        }
        d.deserialize_any(ActionVisitor)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    Edit(String),
    Disposition(String),
}
object!(Edit {
    id: String,
    actor: String,
    document: Key,
    before: Bytes,
    after: Bytes,
    replacements: Vec<Replacement>
});
object!(Replacement {
    target: Target,
    replacement: String
});
