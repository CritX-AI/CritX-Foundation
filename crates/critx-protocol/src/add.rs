//! Shared Assurance-Driven Design bundle contract. Implements: FND-06.
//!
//! Select this reader explicitly. A consistent declaration still needs an independent
//! check against the original bytes and the examiner's policy.

use crate::{
    Code, P, Refusal,
    codec::{object_codec, record_shape_error, unsupported},
};
use critx_wire::{Bytes, INVENTORY_FORMAT, JsonLimits, Key, Limits, RecordRef, Sha256Hex};
use semver::Version;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{IntoDeserializer, MapAccess, Visitor, value::MapAccessDeserializer},
};
use serde_json::Value;
use std::{collections::BTreeMap, num::NonZeroU64};

/// Format identifier for explicit handoff decoding.
pub const ADD_BUNDLE_FORMAT: &str = "critx.add-bundle/1";
/// Packaged Draft 2020-12 schema for the parsed JSON value.
pub const ADD_BUNDLE_SCHEMA: &[u8] = include_bytes!("../schemas/add-bundle.schema.json");
/// Inclusive byte ceiling for a supplied document or a canonical encoding.
pub const MAX_ADD_BUNDLE_BYTES: usize = 1024 * 1024;
const BYTE_LIMIT: &str = "/limits/add/max_bundle_bytes";

/// The producer's declared outcome for one gate.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum AddGateStatus {
    Pass,
    Unmet,
    Deferred,
}

/// Coverage and outstanding issues for the selected revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AddTraceSummary {
    pub requirements_total: u64,
    pub implemented_count: u64,
    pub verified_count: u64,
    pub stale_forged_notes: u64,
    pub unresolved_challenges: u64,
}

/// One rule and its original evidence, ordered by logical key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AddGateRow {
    pub rule_id: String,
    #[serde(deserialize_with = "status")]
    pub status: AddGateStatus,
    pub evidence: Vec<Bytes>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub note: Option<String>,
}

/// Both fields must be present and false, regardless of the gate outcomes.
///
/// ```compile_fail
/// fn bypass<'de, T: serde::Deserialize<'de>>() {}
/// bypass::<critx_protocol::add::AddAuthorityBoundary>();
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AddAuthorityBoundary {
    pub domain_acceptance: bool,
    pub release_authorized: bool,
}

/// A producer's technical readiness declaration. Decode untrusted bytes with
/// [`Self::decode`]; [`Self`] omits [`serde::Deserialize`] so callers cannot bypass
/// bounded parsing or relationship validation.
///
/// ```compile_fail
/// fn bypass<'de, T: serde::Deserialize<'de>>() {}
/// bypass::<critx_protocol::add::AddBundle>();
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AddBundle {
    pub format: String,
    pub id: String,
    pub revision: NonZeroU64,
    pub policy_version: String,
    pub guidelines_lock: Bytes,
    pub assurance_case: RecordRef,
    pub repo_graph: RecordRef,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub repo_graph_forge: Option<RecordRef>,
    pub trace_summary: AddTraceSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transformations: Vec<RecordRef>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub infra_inventory: Option<RecordRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviews: Vec<RecordRef>,
    pub gates: Vec<AddGateRow>,
    #[serde(deserialize_with = "authority_boundary")]
    pub authority_boundary: AddAuthorityBoundary,
}

object_codec!(AddTraceSummary, "a trace summary object");
object_codec!(AddGateRow, "a gate object");

impl Serialize for AddAuthorityBoundary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, s)
    }
}

impl Serialize for AddBundle {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, s)
    }
}

struct WireAddBundle(AddBundle);

impl<'de> Deserialize<'de> for WireAddBundle {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = WireAddBundle;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an ADD bundle object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                AddBundle::deserialize(MapAccessDeserializer::new(map)).map(WireAddBundle)
            }
        }
        d.deserialize_map(Object)
    }
}

fn authority_boundary<'de, D: Deserializer<'de>>(d: D) -> Result<AddAuthorityBoundary, D::Error> {
    struct Object;
    impl<'de> Visitor<'de> for Object {
        type Value = AddAuthorityBoundary;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an authority boundary object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            AddAuthorityBoundary::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object)
}

// Omission is distinct from an explicit null. Unit variants must be JSON strings.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
fn status<'de, D: Deserializer<'de>>(d: D) -> Result<AddGateStatus, D::Error> {
    AddGateStatus::deserialize(String::deserialize(d)?.into_deserializer())
}

fn field(name: &str) -> bool {
    matches!(
        name,
        "format"
            | "id"
            | "revision"
            | "policy_version"
            | "guidelines_lock"
            | "assurance_case"
            | "repo_graph"
            | "repo_graph_forge"
            | "trace_summary"
            | "requirements_total"
            | "implemented_count"
            | "verified_count"
            | "stale_forged_notes"
            | "unresolved_challenges"
            | "transformations"
            | "infra_inventory"
            | "reviews"
            | "gates"
            | "rule_id"
            | "status"
            | "evidence"
            | "note"
            | "authority_boundary"
            | "domain_acceptance"
            | "release_authorized"
            | "key"
            | "byte_len"
            | "sha256"
    )
}

fn malformed(at: impl Into<String>) -> Refusal {
    Refusal::new(Code::MalformedInput, None, at)
}
fn conflict(at: impl Into<String>) -> Refusal {
    Refusal::new(Code::InvalidRelationship, None, at)
}

impl AddBundle {
    pub const FORMAT: &'static str = ADD_BUNDLE_FORMAT;

    /// Read one unique-key document under both the caller's JSON limits and the bundle cap.
    ///
    /// # Errors
    /// The document exceeds a limit or violates the bundle contract.
    pub fn decode(bytes: &[u8], limits: &Limits) -> P<Self> {
        let json = JsonLimits {
            max_bytes: limits.json.max_bytes.min(MAX_ADD_BUNDLE_BYTES),
            ..limits.json
        };
        let value =
            critx_wire::parse_record_json(bytes, json, |_, name| field(name)).map_err(|e| {
                let mut r = Refusal::from(e);
                if r.pointer == "/limits/json/max_bytes" && json.max_bytes == MAX_ADD_BUNDLE_BYTES {
                    r.pointer = BYTE_LIMIT.into();
                }
                r
            })?;
        Self::from_payload(value)
    }

    /// Check a payload already parsed under a unique-key input budget.
    ///
    /// # Errors
    /// The format, shape or declared relationships violate the bundle contract.
    pub fn from_payload(value: Value) -> P<Self> {
        let format = value
            .get("format")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("/format"))?;
        if format != Self::FORMAT {
            return Err(unsupported());
        }
        let WireAddBundle(bundle) = serde_path_to_error::deserialize(value)
            .map_err(|error| record_shape_error(&error, field))?;
        bundle.validate()?;
        Ok(bundle)
    }

    /// # Errors
    /// The bundle is inconsistent or its canonical encoding exceeds the bundle cap.
    pub fn encode(&self) -> P<Vec<u8>> {
        self.validate()?;
        let bytes = critx_wire::canonical_json_bytes(self)?;
        if bytes.len() > MAX_ADD_BUNDLE_BYTES {
            return Err(Refusal::new(Code::Limit, None, BYTE_LIMIT));
        }
        Ok(bytes)
    }

    /// # Errors
    /// A declaration violates a field constraint or conflicts with another declaration.
    pub fn validate(&self) -> P<()> {
        self.checked_bindings().map(|_| ())
    }

    /// Return one binding per logical key in inventory order. The caller verifies the bodies.
    ///
    /// # Errors
    /// The bundle is invalid, including two different originals claimed at one key.
    pub fn all_bindings(&self) -> P<Vec<Bytes>> {
        Ok(self
            .checked_bindings()?
            .0
            .into_iter()
            .map(|(key, (byte_len, sha256, _))| Bytes {
                key: key.clone(),
                byte_len,
                sha256: sha256.clone(),
            })
            .collect())
    }

    fn checked_bindings(&self) -> P<Bindings<'_>> {
        if self.format != Self::FORMAT {
            return Err(unsupported());
        }
        if matches!(self.id.as_str(), "." | "..")
            || critx_wire::validate_identifier(&self.id, "/id").is_err()
        {
            return Err(malformed("/id"));
        }
        if !Version::parse(&self.policy_version).is_ok_and(|v| v >= Version::new(1, 3, 0)) {
            return Err(malformed("/policy_version"));
        }
        if self.authority_boundary.domain_acceptance || self.authority_boundary.release_authorized {
            return Err(conflict("/authority_boundary"));
        }
        let summary = &self.trace_summary;
        if summary.implemented_count > summary.requirements_total {
            return Err(conflict("/trace_summary/implemented_count"));
        }
        if summary.verified_count > summary.requirements_total {
            return Err(conflict("/trace_summary/verified_count"));
        }
        if !(1..=64).contains(&self.gates.len()) {
            return Err(malformed("/gates"));
        }
        let mut bindings = Bindings::default();
        bindings.lock(&self.guidelines_lock, "/guidelines_lock")?;
        bindings.record(
            &self.assurance_case,
            "/assurance_case",
            &["critx.assurance-case/2", "critx.assurance-set/1"],
        )?;
        bindings.record(&self.repo_graph, "/repo_graph", &["critx.repo-graph/1"])?;
        if let Some(forge) = &self.repo_graph_forge {
            bindings.record(forge, "/repo_graph_forge", &["critx.repo-graph-forge/1"])?;
        }
        bindings.records(&self.transformations, "/transformations", &[])?;
        if let Some(inventory) = &self.infra_inventory {
            bindings.record(inventory, "/infra_inventory", &[INVENTORY_FORMAT])?;
        }
        bindings.records(
            &self.reviews,
            "/reviews",
            &["critx.review/1", "critx.critic-verdict/1"],
        )?;
        for (i, row) in self.gates.iter().enumerate() {
            row.check(i, summary)?;
            for (j, evidence) in row.evidence.iter().enumerate() {
                bindings.raw(evidence, &format!("/gates/{i}/evidence/{j}"))?;
            }
        }
        if !self.gates.iter().is_sorted_by(|a, b| a.rule_id < b.rule_id) {
            return Err(conflict("/gates"));
        }
        Ok(bindings)
    }
}

impl AddGateRow {
    fn check(&self, i: usize, summary: &AddTraceSummary) -> P<()> {
        if !self.rule_id.strip_prefix("CX-ADD-").is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'-')
        }) {
            return Err(malformed(format!("/gates/{i}/rule_id")));
        }
        if !self.evidence.iter().is_sorted_by(|a, b| a.key < b.key) {
            return Err(conflict(format!("/gates/{i}/evidence")));
        }
        if self.note.as_ref().is_some_and(|s| {
            s.is_empty() || s.len() > 4096 || s.trim() != s || s.chars().any(char::is_control)
        }) {
            return Err(malformed(format!("/gates/{i}/note")));
        }
        if self.status == AddGateStatus::Deferred
            && !self
                .note
                .as_ref()
                .is_some_and(|s| s.starts_with("J-DEFERRED: "))
        {
            return Err(conflict(format!("/gates/{i}/note")));
        }
        if self.status == AddGateStatus::Pass
            && match self.rule_id.as_str() {
                "CX-ADD-GRAPH-IMPACT" => summary.stale_forged_notes > 0,
                "CX-ADD-CHALLENGE" => summary.unresolved_challenges > 0,
                _ => false,
            }
        {
            return Err(conflict("/gates"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role<'a> {
    Lock,
    Record(&'a str),
}

// Borrow the originals during validation. Only inventory callers need owned copies.
#[derive(Default)]
struct Bindings<'a>(BTreeMap<&'a Key, (u64, &'a Sha256Hex, Option<Role<'a>>)>);

impl<'a> Bindings<'a> {
    fn insert(
        &mut self,
        key: &'a Key,
        len: u64,
        digest: &'a Sha256Hex,
        role: Option<Role<'a>>,
        at: &str,
    ) -> P<()> {
        if let Some((old_len, old_digest, old_role)) = self.0.get_mut(key) {
            if *old_len != len || *old_digest != digest {
                return Err(conflict(at));
            }
            if let Some(next) = role
                && old_role.replace(next).is_some_and(|prev| prev != next)
            {
                return Err(conflict(at));
            }
        } else {
            self.0.insert(key, (len, digest, role));
        }
        Ok(())
    }

    fn lock(&mut self, bytes: &'a Bytes, at: &str) -> P<()> {
        self.insert(
            &bytes.key,
            bytes.byte_len,
            &bytes.sha256,
            Some(Role::Lock),
            at,
        )
    }

    fn raw(&mut self, bytes: &'a Bytes, at: &str) -> P<()> {
        self.insert(&bytes.key, bytes.byte_len, &bytes.sha256, None, at)
    }

    fn record(&mut self, r: &'a RecordRef, at: &str, formats: &[&str]) -> P<()> {
        // Transformations admit any Wire format. Reuse its serializer's grammar
        // for references constructed directly by producers.
        let valid = if formats.is_empty() {
            serde_json::to_writer(std::io::sink(), r).is_ok()
        } else {
            formats.contains(&r.format.as_str())
        };
        if !valid {
            return Err(malformed(format!("{at}/format")));
        }
        self.insert(
            &r.key,
            r.byte_len,
            &r.sha256,
            Some(Role::Record(r.format.as_str())),
            at,
        )
    }

    fn records(&mut self, refs: &'a [RecordRef], at: &str, formats: &[&str]) -> P<()> {
        if !refs.iter().is_sorted_by(|a, b| a.key < b.key) {
            return Err(conflict(at));
        }
        for (i, r) in refs.iter().enumerate() {
            self.record(r, &format!("{at}/{i}"), formats)?;
        }
        Ok(())
    }
}

#[test]
fn golden_bundle_projects_three_originals() -> Result<(), Box<dyn std::error::Error>> {
    let schema: Value = serde_json::from_slice(ADD_BUNDLE_SCHEMA)?;
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(AddBundle::FORMAT)
    );
    let bytes = include_bytes!("../tests/golden/add-bundle.json");
    let bundle = AddBundle::decode(bytes, &Limits::default())?;
    assert_eq!(bundle.encode()?, bytes);
    let entries = bundle.all_bindings()?;
    assert_eq!(
        entries.iter().map(|b| b.key.as_str()).collect::<Vec<_>>(),
        [
            "assurance-case.json",
            "critx-guidelines.lock",
            "repo-graph.json"
        ]
    );
    Ok(())
}
