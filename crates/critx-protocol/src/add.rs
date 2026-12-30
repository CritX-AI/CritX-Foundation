//! Shared Assurance-Driven Design bundle contract. Implements: FND-06.
//!
//! Select this reader explicitly. A consistent declaration still needs an independent
//! check against the original bytes and the examiner's policy.

use crate::{
    P,
    codec::{check_size, unsupported},
    evidence::{
        self, Bindings, closed_object, conflict, identifier, malformed, nested, present, token,
    },
    repo_graph::{GraphOverlay, RepoGraph},
};
use critx_wire::{Bytes, INVENTORY_FORMAT, JsonLimits, Limits, RecordRef};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::num::NonZeroU64;

/// Format identifier for explicit handoff decoding.
pub const ADD_BUNDLE_FORMAT: &str = "critx.add-bundle/2";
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

closed_object! {
    plain
    /// Coverage and outstanding issues for the selected revision.
    #[derive(Eq)]
    pub struct AddTraceSummary {
        pub requirements_total: u64,
        pub implemented_count: u64,
        pub verified_count: u64,
        pub stale_overlay_notes: u64,
        pub unresolved_challenges: u64,
    }
}

closed_object! {
    plain
    /// One rule and its original evidence, ordered by logical key.
    #[derive(Eq)]
    pub struct AddGateRow {
        pub rule_id: String,
        #[serde(deserialize_with = "token")]
        pub status: AddGateStatus,
        pub evidence: Vec<Bytes>,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        pub note: Option<String>,
    }
}

closed_object! {
    /// Both fields must be present and false, regardless of the gate outcomes.
    ///
    /// ```compile_fail
    /// fn bypass<'de, T: serde::Deserialize<'de>>() {}
    /// bypass::<critx_protocol::add::AddAuthorityBoundary>();
    /// ```
    #[derive(Eq)]
    pub struct AddAuthorityBoundary {
        pub domain_acceptance: bool,
        pub release_authorized: bool,
    }
}

closed_object! {
    /// A producer's technical readiness declaration. Decode untrusted bytes with
    /// [`Self::decode`]; [`Self`] omits [`serde::Deserialize`] so callers cannot bypass
    /// bounded parsing or relationship validation.
    ///
    /// ```compile_fail
    /// fn bypass<'de, T: serde::Deserialize<'de>>() {}
    /// bypass::<critx_protocol::add::AddBundle>();
    /// ```
    #[derive(Eq)]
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
        pub repo_graph_overlay: Option<RecordRef>,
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
        #[serde(deserialize_with = "nested")]
        pub authority_boundary: AddAuthorityBoundary,
    }
}

fn field(name: &str) -> bool {
    use crate::evidence::Fields;
    AddBundle::admits(name)
        || AddGateRow::admits(name)
        || AddTraceSummary::admits(name)
        || AddAuthorityBoundary::admits(name)
        || matches!(name, "key" | "byte_len" | "sha256")
}

impl AddAuthorityBoundary {
    pub(crate) const fn admitted(&self) -> bool {
        !self.domain_acceptance && !self.release_authorized
    }

    pub(crate) fn validate(&self) -> P<()> {
        if self.admitted() {
            Ok(())
        } else {
            Err(conflict("/authority_boundary"))
        }
    }
}

impl AddBundle {
    pub const FORMAT: &'static str = ADD_BUNDLE_FORMAT;

    /// Read one unique-key document under both the caller's JSON limits and the bundle cap.
    ///
    /// # Errors
    /// The document exceeds a limit or violates the bundle contract.
    pub fn decode(bytes: &[u8], limits: &Limits) -> P<Self> {
        let mut remaining = limits.json.max_nodes;
        Self::decode_with_budget(bytes, limits, &mut remaining)
    }

    /// Debit a single parsed tree against the shared handoff allowance.
    ///
    /// # Errors
    /// Stop the handoff if parsing or bundle validation fails.
    pub fn decode_with_budget(bytes: &[u8], limits: &Limits, remaining: &mut usize) -> P<Self> {
        let bundle: Self = evidence::read_with_budget(
            bytes,
            limits,
            remaining,
            JsonLimits {
                max_bytes: MAX_ADD_BUNDLE_BYTES,
                max_string_bytes: 4096,
                ..limits.json
            },
            BYTE_LIMIT,
            Self::FORMAT,
            |_, name| field(name),
        )?;
        bundle.validate()?;
        Ok(bundle)
    }

    /// Check a payload already parsed under a unique-key input budget.
    ///
    /// # Errors
    /// The format, shape or declared relationships violate the bundle contract.
    pub fn from_payload(value: Value) -> P<Self> {
        let bundle: Self = evidence::payload(value, Self::FORMAT, field)?;
        bundle.validate()?;
        Ok(bundle)
    }

    /// # Errors
    /// The bundle is inconsistent or its canonical encoding exceeds the bundle cap.
    pub fn encode(&self) -> P<Vec<u8>> {
        self.validate()?;
        Ok(critx_wire::canonical_json_bytes(self)?)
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
        Ok(self.checked_bindings()?.originals().collect())
    }

    fn checked_bindings(&self) -> P<Bindings<'_>> {
        if self.format != Self::FORMAT {
            return Err(unsupported());
        }
        identifier(&self.id, "/id")?;
        evidence::bound(
            self.policy_version.len(),
            4096,
            "json/max_string_bytes",
            "/policy_version",
        )?;
        if !Version::parse(&self.policy_version).is_ok_and(|v| v >= Version::new(1, 3, 0)) {
            return Err(malformed("/policy_version"));
        }
        self.authority_boundary.validate()?;
        let summary = &self.trace_summary;
        if summary.implemented_count > summary.requirements_total {
            return Err(conflict("/trace_summary/implemented_count"));
        }
        if summary.verified_count > summary.requirements_total {
            return Err(conflict("/trace_summary/verified_count"));
        }
        evidence::bound(self.gates.len(), 64, "add/max_gates", "/gates")?;
        if self.gates.is_empty() {
            return Err(malformed("/gates"));
        }
        for (i, item) in self.transformations.iter().enumerate() {
            evidence::bound(
                item.format.len(),
                4096,
                "json/max_string_bytes",
                &format!("/transformations/{i}/format"),
            )?;
        }
        let mut bindings = Bindings::repository();
        bindings.lock(&self.guidelines_lock, "/guidelines_lock")?;
        bindings.record(
            &self.assurance_case,
            "/assurance_case",
            &[
                crate::contracts::ASSURANCE_CASE_FORMAT,
                crate::contracts::ASSURANCE_SET_FORMAT,
            ],
        )?;
        bindings.record(&self.repo_graph, "/repo_graph", &[RepoGraph::FORMAT])?;
        if let Some(overlay) = &self.repo_graph_overlay {
            bindings.record(overlay, "/repo_graph_overlay", &[GraphOverlay::FORMAT])?;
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
        check_size(self, MAX_ADD_BUNDLE_BYTES, BYTE_LIMIT)?;
        Ok(bindings)
    }
}

impl AddGateRow {
    fn check(&self, i: usize, summary: &AddTraceSummary) -> P<()> {
        evidence::bound(
            self.rule_id.len(),
            4096,
            "json/max_string_bytes",
            &format!("/gates/{i}/rule_id"),
        )?;
        if let Some(note) = &self.note {
            evidence::bound(
                note.len(),
                4096,
                "json/max_string_bytes",
                &format!("/gates/{i}/note"),
            )?;
        }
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
        if self
            .note
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.trim() != s || s.chars().any(char::is_control))
        {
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
                "CX-ADD-GRAPH-IMPACT" => {
                    summary.stale_overlay_notes > 0
                        || summary.requirements_total == 0
                        || summary.implemented_count != summary.requirements_total
                        || summary.verified_count != summary.requirements_total
                }
                "CX-ADD-CHALLENGE" => summary.unresolved_challenges > 0,
                _ => false,
            }
        {
            return Err(conflict("/gates"));
        }
        Ok(())
    }
}

#[test]
fn golden_bundle_projects_graph_and_originals() -> Result<(), Box<dyn std::error::Error>> {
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
            "Cargo.toml",
            "assurance-case.json",
            "critx-guidelines.lock",
            "repo-graph.json",
            "src/lib.rs",
        ]
    );
    Ok(())
}
