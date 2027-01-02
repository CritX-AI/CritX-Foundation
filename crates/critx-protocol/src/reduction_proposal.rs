//! A proposed reduction over named originals. The reader checks the listed
//! population. The examiner independently derives the inventory population,
//! checks evidence and decides compatibility of imported contracts.
//! Implements: FND-05.

use crate::{
    P,
    add::{AddAuthorityBoundary, AddBundle},
    codec::{check_size, unsupported},
    contracts::ASSURANCE_SET_FORMAT,
    evidence::{
        self, Bindings, Fields, closed_object, conflict, id, malformed, nested, ordered, present,
        prose, string_enum,
    },
    repo_graph::{GraphOverlay, RepoGraph},
};
use critx_wire::{
    Bytes, INVENTORY_FORMAT, JsonLimits, Key, Limits, RecordRef, Sha256Hex, canonical_json_bytes,
    kernel::{
        morphism::{ContractKernelSpec, MorphismViolation, check_morphism},
        partition::{
            GroupInteraction, Segment, SupportTouch, admit_grouped_units, scan_exact_cover,
        },
    },
    sha256_hex,
};
use semver::Version;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

pub const REDUCTION_PROPOSAL_FORMAT: &str = "critx.reduction-proposal/1";
pub const REDUCTION_PROPOSAL_SCHEMA: &[u8] =
    include_bytes!("../schemas/reduction-proposal.schema.json");
/// Inclusive limit on both the original and canonical JSON. Each decoded
/// string is at most 4,096 UTF-8 bytes. Caller JSON limits can lower either.
pub const MAX_REDUCTION_PROPOSAL_BYTES: usize = 4 * 1024 * 1024;
const BYTE_LIMIT: &str = "/limits/reduction_proposal/max_bytes";
const TEXT: usize = 4096;

string_enum! {
    "snake_case",
    #[derive(PartialOrd, Ord)]
    pub enum ProposalSide { Base, Candidate }
}
string_enum! {
    "snake_case",
    pub enum ProposalStratum {
        ExactCopy, Generated, Representation, InternalBehavior,
        Dependency, Contract, Requirement, Assurance,
    }
}
string_enum! {
    "snake_case",
    pub enum DischargeRuleKind {
        ExactCarry, RegenPreservation, InstrumentationEquivalence,
        TargetMeasurement, DependencyPolicy, InternalRefinement,
    }
}
string_enum! {
    "snake_case",
    pub enum SemanticEventKind {
        FileAdded, FileRemoved, EmptyFileAdded, EmptyFileRemoved,
        GraphEdgeAdded, GraphEdgeRemoved, GoalChanged, AwayGoalChanged,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct RepoComparison {
        pub repo_id: String,
        pub base_inventory: RecordRef,
        pub candidate_inventory: RecordRef,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub base_repo_graph: Option<RecordRef>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub candidate_repo_graph: Option<RecordRef>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub candidate_overlay: Option<RecordRef>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub add_bundle: Option<RecordRef>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalOccurrence {
        pub id: String,
        pub repo_id: String,
        pub side: ProposalSide,
        pub original: Bytes,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalByteSegment {
        pub occurrence_id: String,
        pub lo: u64,
        pub hi: u64,
        pub unit_id: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalSemanticEvent {
        pub id: String,
        pub repo_id: String,
        pub kind: SemanticEventKind,
        pub subject: Key,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
        pub unit_id: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalUnit {
        pub id: String,
        pub group_id: String,
        pub stratum: ProposalStratum,
        pub summary: String,
        pub touches: Vec<String>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalInteraction {
        pub id: String,
        pub left_group_id: String,
        pub right_group_id: String,
        pub shared_support: String,
        pub question_id: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalDischargeWitness {
        pub id: String,
        pub unit_id: String,
        pub facet: String,
        pub rule: DischargeRuleKind,
        pub inputs: Vec<Bytes>,
        pub evidence: Vec<RecordRef>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }
}

closed_object! {
    plain #[derive(Eq, PartialOrd, Ord)]
    pub struct QualifiedGoalRef {
        pub case_id: String,
        pub goal_id: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalContractMorphism {
        pub id: String,
        pub consumer: QualifiedGoalRef,
        pub provider: QualifiedGoalRef,
        pub expected: ContractKernelSpec,
        pub supplied: ContractKernelSpec,
        pub evidence: Vec<RecordRef>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ProposalOwnerQuestion {
        pub id: String,
        pub title: String,
        pub proposition: String,
        pub changed_behavior: String,
        pub required_guarantee: String,
        pub counterexample: String,
        pub residual_risk: String,
        pub goals: Vec<QualifiedGoalRef>,
        pub evidence: Vec<Bytes>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub prior_question_sha256: Option<Sha256Hex>,
    }
}

closed_object! {
    /// Select [`Self::decode`] explicitly for a bounded, unique-key read.
    ///
    /// ```compile_fail
    /// fn bypass<'de, T: serde::Deserialize<'de>>() {}
    /// bypass::<critx_protocol::reduction_proposal::ReductionProposal>();
    /// ```
    #[derive(Eq)]
    pub struct ReductionProposal {
        pub format: String,
        pub id: String,
        pub revision: NonZeroU64,
        pub policy_version: String,
        pub guidelines_lock: Bytes,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub base_assurance_set: Option<RecordRef>,
        pub candidate_assurance_set: RecordRef,
        pub repositories: Vec<RepoComparison>,
        pub occurrences: Vec<ProposalOccurrence>,
        pub segments: Vec<ProposalByteSegment>,
        pub events: Vec<ProposalSemanticEvent>,
        pub units: Vec<ProposalUnit>,
        pub interactions: Vec<ProposalInteraction>,
        pub witnesses: Vec<ProposalDischargeWitness>,
        pub morphisms: Vec<ProposalContractMorphism>,
        pub owner_questions: Vec<ProposalOwnerQuestion>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub producer_summary: Option<String>,
        #[serde(deserialize_with = "nested")]
        pub authority_boundary: AddAuthorityBoundary,
    }
}

fn field(name: &str) -> bool {
    ReductionProposal::admits(name)
        || RepoComparison::admits(name)
        || ProposalOccurrence::admits(name)
        || ProposalByteSegment::admits(name)
        || ProposalSemanticEvent::admits(name)
        || ProposalUnit::admits(name)
        || ProposalInteraction::admits(name)
        || ProposalDischargeWitness::admits(name)
        || QualifiedGoalRef::admits(name)
        || ProposalContractMorphism::admits(name)
        || ProposalOwnerQuestion::admits(name)
        || AddAuthorityBoundary::admits(name)
        || matches!(
            name,
            "key"
                | "byte_len"
                | "sha256"
                | "min_input"
                | "max_input"
                | "min_output"
                | "max_output"
                | "refusal_mask"
                | "latches_fault"
                | "max_timestamp_ns"
                | "scale_ns_per_unit"
                | "quantization"
                | "max_age_units"
        )
}

impl ProposalOwnerQuestion {
    /// Check statement-level continuity across deliveries. The digest binds
    /// the question ID, stated proposition, behavior, guarantee, risk, goals
    /// and policy digest. Check the original bytes and contracts separately
    /// with [`objective_obligation_sha256`] before carrying a review.
    ///
    /// # Errors
    /// The canonical question exceeds the proposal budget or cannot be encoded.
    pub fn question_sha256(&self, policy_lock: &Bytes) -> P<Sha256Hex> {
        let identity = (
            &self.id,
            &self.proposition,
            &self.changed_behavior,
            &self.required_guarantee,
            &self.residual_risk,
            &self.goals,
            &policy_lock.sha256,
        );
        check_size(&identity, MAX_REDUCTION_PROPOSAL_BYTES, BYTE_LIMIT)?;
        Ok(sha256_hex(&canonical_json_bytes(&identity)?))
    }
}

/// Bind an independently selected obligation to its goals, original bytes,
/// directional contract pairs and policy digest. Goals sort by case and goal,
/// originals by (key, byte length, digest). Contract pairs retain caller order.
/// Proposal wording and proposal-local identifiers do not enter this digest.
///
/// # Errors
/// The input exceeds the proposal byte budget or cannot be encoded.
pub fn objective_obligation_sha256(
    goals: &[QualifiedGoalRef],
    bound_originals: &[Bytes],
    contracts: &[(ContractKernelSpec, ContractKernelSpec)],
    policy_lock: &Bytes,
) -> P<Sha256Hex> {
    const DOMAIN: &str = "critx.objective-obligation/1";
    let policy = &policy_lock.sha256;
    // Charge the full bindings before allocating the shorter tuple projection.
    check_size(
        &(DOMAIN, goals, bound_originals, contracts, policy),
        MAX_REDUCTION_PROPOSAL_BYTES,
        BYTE_LIMIT,
    )?;
    let mut goals: Vec<_> = goals.iter().collect();
    goals.sort_unstable();
    let mut originals: Vec<_> = bound_originals
        .iter()
        .map(|b| (&b.key, b.byte_len, &b.sha256))
        .collect();
    originals.sort_unstable();
    Ok(sha256_hex(&canonical_json_bytes(&(
        DOMAIN, goals, originals, contracts, policy,
    ))?))
}

impl ReductionProposal {
    pub const FORMAT: &'static str = REDUCTION_PROPOSAL_FORMAT;

    /// # Errors
    /// The original exceeds a budget or violates the proposal contract.
    pub fn decode(bytes: &[u8], limits: &Limits) -> P<Self> {
        let mut remaining = limits.json.max_nodes;
        Self::decode_with_budget(bytes, limits, &mut remaining)
    }

    /// Charge the parsed tree against the shared handoff budget.
    ///
    /// # Errors
    /// Parsing, limits or a declared relationship failed.
    pub fn decode_with_budget(bytes: &[u8], limits: &Limits, remaining: &mut usize) -> P<Self> {
        let proposal: Self = evidence::read_with_budget(
            bytes,
            limits,
            remaining,
            JsonLimits {
                max_bytes: MAX_REDUCTION_PROPOSAL_BYTES,
                max_string_bytes: TEXT,
                ..limits.json
            },
            BYTE_LIMIT,
            Self::FORMAT,
            |_, name| field(name),
        )?;
        proposal.validate()?;
        Ok(proposal)
    }

    /// Check a value parsed under a unique-key input budget.
    ///
    /// # Errors
    /// The value violates the format, shape or relationships.
    pub fn from_payload(value: Value) -> P<Self> {
        let proposal: Self = evidence::payload(value, Self::FORMAT, field)?;
        proposal.validate()?;
        Ok(proposal)
    }

    /// # Errors
    /// The proposal is invalid or cannot be canonically encoded.
    pub fn encode(&self) -> P<Vec<u8>> {
        self.validate()?;
        Ok(canonical_json_bytes(self)?)
    }

    /// # Errors
    /// A declaration violates a bound or contradicts another declaration.
    pub fn validate(&self) -> P<()> {
        self.checked_bindings().map(|_| ())
    }

    /// Return all declared originals once per key, in inventory order.
    ///
    /// # Errors
    /// The proposal is invalid, including inconsistent bindings at one key.
    pub fn all_bindings(&self) -> P<Vec<Bytes>> {
        Ok(self.checked_bindings()?.originals().collect())
    }

    fn checked_bindings(&self) -> P<Bindings<'_>> {
        if self.format != Self::FORMAT {
            return Err(unsupported());
        }
        check_size(self, MAX_REDUCTION_PROPOSAL_BYTES, BYTE_LIMIT)?;
        self.authority_boundary.validate()?;
        id(&self.id, "/id")?;
        evidence::bound(
            self.policy_version.len(),
            TEXT,
            "json/max_string_bytes",
            "/policy_version",
        )?;
        if !Version::parse(&self.policy_version).is_ok_and(|v| v >= Version::new(1, 3, 0)) {
            return Err(malformed("/policy_version"));
        }
        if let Some(summary) = &self.producer_summary {
            prose(summary, TEXT, "/producer_summary")?;
        }
        let mut bindings = Bindings::repository();
        bindings.lock(&self.guidelines_lock, "/guidelines_lock")?;
        if let Some(base) = &self.base_assurance_set {
            bindings.record(base, "/base_assurance_set", &[ASSURANCE_SET_FORMAT])?;
        }
        bindings.record(
            &self.candidate_assurance_set,
            "/candidate_assurance_set",
            &[ASSURANCE_SET_FORMAT],
        )?;
        let repos = index(&self.repositories, "/repositories", |r| &r.repo_id)?;
        for (i, repo) in self.repositories.iter().enumerate() {
            repo.check(&mut bindings, &format!("/repositories/{i}"))?;
        }
        let units = index(&self.units, "/units", |u| &u.id)?;
        let questions = index(&self.owner_questions, "/owner_questions", |q| &q.id)?;
        self.check_cover(&mut bindings, &repos, &units)?;
        self.check_groups(&units, &questions)?;
        self.check_evidence(&mut bindings, &units)?;
        Ok(bindings)
    }

    fn check_cover<'a>(
        &'a self,
        bindings: &mut Bindings<'a>,
        repos: &Index<'_>,
        units: &Index<'_>,
    ) -> P<()> {
        use SemanticEventKind::{EmptyFileAdded, EmptyFileRemoved, FileAdded, FileRemoved};
        ordered_ids(&self.events, "/events", |e| &e.id)?;
        let mut structural = BTreeSet::new();
        for (i, event) in self.events.iter().enumerate() {
            let at = format!("/events/{i}");
            lookup(repos, &event.repo_id, &format!("{at}/repo_id"))?;
            lookup(units, &event.unit_id, &format!("{at}/unit_id"))?;
            evidence::key(&event.subject, &format!("{at}/subject"))?;
            if let Some(detail) = &event.detail {
                prose(detail, TEXT, &format!("{at}/detail"))?;
            }
            let side = match event.kind {
                EmptyFileAdded | FileAdded => ProposalSide::Candidate,
                EmptyFileRemoved | FileRemoved => ProposalSide::Base,
                _ => continue,
            };
            structural.insert((&event.repo_id, side, &event.subject));
        }

        ordered_ids(&self.occurrences, "/occurrences", |o| &o.id)?;
        ordered(
            &self.segments,
            |a, b| (&a.occurrence_id, a.lo) < (&b.occurrence_id, b.lo),
            "/segments",
        )?;
        let mut segments = self.segments.iter().enumerate().peekable();
        let mut spans = Vec::new();
        let mut seen = BTreeSet::new();
        for (i, occurrence) in self.occurrences.iter().enumerate() {
            let at = format!("/occurrences/{i}");
            lookup(repos, &occurrence.repo_id, &format!("{at}/repo_id"))?;
            let original = &occurrence.original;
            bindings.raw(original, &format!("{at}/original"))?;
            let key = (&occurrence.repo_id, occurrence.side, &original.key);
            if !seen.insert(key) {
                return Err(conflict(at));
            }
            if original.byte_len == 0 && !structural.contains(&key) {
                return Err(conflict("/events"));
            }
            spans.clear();
            while let Some((j, row)) = segments.next_if(|(_, s)| s.occurrence_id == occurrence.id) {
                let unit = lookup(units, &row.unit_id, &format!("/segments/{j}/unit_id"))?;
                spans.push(Segment {
                    lo: row.lo,
                    hi: row.hi,
                    unit,
                });
            }
            scan_exact_cover(original.byte_len, &spans).map_err(|_defect| conflict("/segments"))?;
        }
        if let Some((i, _)) = segments.next() {
            return Err(conflict(format!("/segments/{i}/occurrence_id")));
        }
        Ok(())
    }

    fn check_groups(&self, units: &Index<'_>, questions: &Index<'_>) -> P<()> {
        let mut groups = Index::new();
        let mut supports = Index::new();
        let mut unit_groups = Vec::new();
        let mut touches = Vec::new();
        let mut group_support = BTreeSet::new();
        for (i, row) in self.units.iter().enumerate() {
            let at = format!("/units/{i}");
            id(&row.group_id, &format!("{at}/group_id"))?;
            prose(&row.summary, TEXT, &format!("{at}/summary"))?;
            let unit = lookup(units, &row.id, &at)?;
            let group = intern(&mut groups, &row.group_id)?;
            unit_groups.push((unit, group));
            ordered(&row.touches, |a, b| a < b, &format!("{at}/touches"))?;
            for (j, name) in row.touches.iter().enumerate() {
                prose(name, TEXT, &format!("{at}/touches/{j}"))?;
                let support = intern(&mut supports, name)?;
                touches.push(SupportTouch { unit, support });
                group_support.insert((group, support));
            }
        }
        ordered_ids(&self.interactions, "/interactions", |r| &r.id)?;
        let mut covered = Vec::new();
        for (i, row) in self.interactions.iter().enumerate() {
            let at = format!("/interactions/{i}");
            let left_group = lookup(&groups, &row.left_group_id, &format!("{at}/left_group_id"))?;
            let right_group = lookup(
                &groups,
                &row.right_group_id,
                &format!("{at}/right_group_id"),
            )?;
            let support = lookup(
                &supports,
                &row.shared_support,
                &format!("{at}/shared_support"),
            )?;
            lookup(questions, &row.question_id, &format!("{at}/question_id"))?;
            if left_group == right_group
                || !group_support.contains(&(left_group, support))
                || !group_support.contains(&(right_group, support))
            {
                return Err(conflict(at));
            }
            covered.push(GroupInteraction {
                left_group,
                right_group,
                support,
            });
        }
        if !admit_grouped_units(&unit_groups, &touches, &covered) {
            return Err(conflict("/interactions"));
        }
        Ok(())
    }

    fn check_evidence<'a>(&'a self, bindings: &mut Bindings<'a>, units: &Index<'_>) -> P<()> {
        ordered_ids(&self.witnesses, "/witnesses", |w| &w.id)?;
        for (i, witness) in self.witnesses.iter().enumerate() {
            let at = format!("/witnesses/{i}");
            lookup(units, &witness.unit_id, &format!("{at}/unit_id"))?;
            prose(&witness.facet, TEXT, &format!("{at}/facet"))?;
            if let Some(note) = &witness.note {
                prose(note, TEXT, &format!("{at}/note"))?;
            }
            originals(bindings, &witness.inputs, &format!("{at}/inputs"))?;
            records(bindings, &witness.evidence, &format!("{at}/evidence"))?;
        }
        ordered_ids(&self.morphisms, "/morphisms", |m| &m.id)?;
        for (i, m) in self.morphisms.iter().enumerate() {
            let at = format!("/morphisms/{i}");
            m.consumer.check(&format!("{at}/consumer"))?;
            m.provider.check(&format!("{at}/provider"))?;
            // A well-formed proposal can exhibit a failed import. Preserve
            // both contracts so the examiner can present the actual witness.
            if check_morphism(&m.expected, &m.supplied) == Err(MorphismViolation::InvalidParameters)
            {
                return Err(malformed(at));
            }
            records(bindings, &m.evidence, &format!("{at}/evidence"))?;
        }
        for (i, q) in self.owner_questions.iter().enumerate() {
            let at = format!("/owner_questions/{i}");
            for (field, value) in [
                ("title", &q.title),
                ("proposition", &q.proposition),
                ("changed_behavior", &q.changed_behavior),
                ("required_guarantee", &q.required_guarantee),
                ("counterexample", &q.counterexample),
                ("residual_risk", &q.residual_risk),
            ] {
                prose(value, TEXT, &format!("{at}/{field}"))?;
            }
            ordered(&q.goals, |a, b| a < b, &format!("{at}/goals"))?;
            for (j, goal) in q.goals.iter().enumerate() {
                goal.check(&format!("{at}/goals/{j}"))?;
            }
            originals(bindings, &q.evidence, &format!("{at}/evidence"))?;
        }
        Ok(())
    }
}

impl QualifiedGoalRef {
    fn check(&self, at: &str) -> P<()> {
        id(&self.case_id, &format!("{at}/case_id"))?;
        id(&self.goal_id, &format!("{at}/goal_id"))
    }
}

impl RepoComparison {
    fn check<'a>(&'a self, bindings: &mut Bindings<'a>, at: &str) -> P<()> {
        bindings.record(
            &self.base_inventory,
            &format!("{at}/base_inventory"),
            &[INVENTORY_FORMAT],
        )?;
        bindings.record(
            &self.candidate_inventory,
            &format!("{at}/candidate_inventory"),
            &[INVENTORY_FORMAT],
        )?;
        for (field, record, format) in [
            ("base_repo_graph", &self.base_repo_graph, RepoGraph::FORMAT),
            (
                "candidate_repo_graph",
                &self.candidate_repo_graph,
                RepoGraph::FORMAT,
            ),
            (
                "candidate_overlay",
                &self.candidate_overlay,
                GraphOverlay::FORMAT,
            ),
            ("add_bundle", &self.add_bundle, AddBundle::FORMAT),
        ] {
            if let Some(r) = record {
                bindings.record(r, &format!("{at}/{field}"), &[format])?;
            }
        }
        Ok(())
    }
}

type Index<'a> = BTreeMap<&'a str, u32>;

fn ordered_ids<T>(rows: &[T], at: &str, name: fn(&T) -> &str) -> P<()> {
    ordered(rows, |a, b| name(a) < name(b), at)?;
    for (i, row) in rows.iter().enumerate() {
        id(name(row), &format!("{at}/{i}"))?;
    }
    Ok(())
}

fn index<'a, T>(rows: &'a [T], at: &str, name: fn(&T) -> &str) -> P<Index<'a>> {
    ordered_ids(rows, at, name)?;
    let mut ids = Index::new();
    for row in rows {
        intern(&mut ids, name(row))?;
    }
    Ok(ids)
}

fn intern<'a>(ids: &mut Index<'a>, name: &'a str) -> P<u32> {
    let next = u32::try_from(ids.len()).map_err(|_overflow| conflict("/units"))?;
    Ok(*ids.entry(name).or_insert(next))
}

fn lookup(ids: &Index<'_>, name: &str, at: &str) -> P<u32> {
    ids.get(name).copied().ok_or_else(|| conflict(at))
}

fn originals<'a>(bindings: &mut Bindings<'a>, rows: &'a [Bytes], at: &str) -> P<()> {
    ordered(rows, |a, b| a.key < b.key, at)?;
    for (i, row) in rows.iter().enumerate() {
        bindings.raw(row, &format!("{at}/{i}"))?;
    }
    Ok(())
}

fn records<'a>(bindings: &mut Bindings<'a>, rows: &'a [RecordRef], at: &str) -> P<()> {
    for (i, row) in rows.iter().enumerate() {
        evidence::bound(
            row.format.len(),
            TEXT,
            "json/max_string_bytes",
            &format!("{at}/{i}/format"),
        )?;
    }
    bindings.records(rows, at, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Code;
    use serde_json::json;

    const ORIGINAL: &[u8] = include_bytes!("../tests/golden/reduction-proposal.json");
    type Test = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn proposal_binds_both_sides_and_preserves_a_failed_import() -> Test {
        let limits = Limits::default();
        let mut proposal = ReductionProposal::decode(ORIGINAL, &limits)?;
        assert_eq!(proposal.encode()?, ORIGINAL);
        let bindings = proposal.all_bindings()?;
        assert_eq!(
            bindings.iter().map(|b| b.key.as_str()).collect::<Vec<_>>(),
            [
                "base.json",
                "base/clock.rs",
                "candidate.json",
                "candidate/clock.rs",
                "candidate/marker",
                "critx-guidelines.lock",
                "model.json",
                "proof.json",
                "set.json",
            ]
        );
        let mut input: Value = serde_json::from_slice(ORIGINAL)?;
        *input
            .pointer_mut("/morphisms/0/supplied/quantization")
            .ok_or("missing rounding")? = json!("nearest");
        proposal = ReductionProposal::from_payload(input)?;
        let import = proposal.morphisms.first().ok_or("missing import")?;
        assert!(matches!(
            check_morphism(&import.expected, &import.supplied),
            Err(MorphismViolation::QuantizationAcceptsExcessAge { .. })
        ));
        Ok(())
    }

    #[test]
    fn horizon_witness_round_trips_as_unsigned_nanoseconds() -> Test {
        let gate = |max_timestamp_ns| ContractKernelSpec::QuantizedAgeGate {
            max_timestamp_ns,
            scale_ns_per_unit: 1,
            quantization: critx_wire::kernel::morphism::Quantization::Floor,
            max_age_units: 0,
            refusal_mask: 0,
            latches_fault: false,
        };
        let violation = check_morphism(&gate(u64::MAX), &gate(u64::MAX - 1))
            .err()
            .ok_or("accepted a narrower horizon")?;
        let encoded = serde_json::to_value(violation)?;
        assert_eq!(
            encoded,
            json!({
                "violation": "timestamp_horizon_narrowed",
                "witness_timestamp_ns": u64::MAX,
            })
        );
        assert_eq!(
            serde_json::from_value::<MorphismViolation>(encoded)?,
            violation
        );
        Ok(())
    }

    #[test]
    fn question_identity_follows_the_proposition_and_policy() -> Test {
        let mut proposal = ReductionProposal::decode(ORIGINAL, &Limits::default())?;
        let q = proposal
            .owner_questions
            .first_mut()
            .ok_or("missing question")?;
        let lock = &mut proposal.guidelines_lock;
        let digest = q.question_sha256(lock)?;
        q.evidence.clear();
        q.prior_question_sha256 = Some(digest.clone());
        q.title.push('!');
        q.counterexample.push('!');
        proposal.producer_summary = None;
        assert_eq!(q.question_sha256(lock)?, digest);
        let original = q.proposition.clone();
        q.proposition.push('!');
        assert_ne!(q.question_sha256(lock)?, digest);
        q.proposition = original;
        lock.sha256 = sha256_hex(b"other policy");
        assert_ne!(q.question_sha256(lock)?, digest);
        Ok(())
    }

    #[test]
    fn objective_identity_follows_the_bound_obligation() -> Test {
        let mut proposal = ReductionProposal::decode(ORIGINAL, &Limits::default())?;
        let mut originals = proposal.all_bindings()?;
        let q = proposal
            .owner_questions
            .first_mut()
            .ok_or("missing question")?;
        let import = proposal.morphisms.first_mut().ok_or("missing import")?;
        let mut policy = proposal.guidelines_lock;
        let digest = |q: &ProposalOwnerQuestion,
                      originals: &[Bytes],
                      import: &ProposalContractMorphism,
                      policy: &Bytes| {
            objective_obligation_sha256(
                &q.goals,
                originals,
                &[(import.expected, import.supplied)],
                policy,
            )
        };
        let initial = digest(q, &originals, import, &policy)?;
        q.id.push('2');
        q.proposition.push('!');
        q.residual_risk.push('!');
        import.id.push('2');
        q.goals.reverse();
        originals.reverse();
        assert_eq!(digest(q, &originals, import, &policy)?, initial);
        for i in 0..originals.len() {
            let mut changed = originals.clone();
            changed.get_mut(i).ok_or("missing original")?.sha256 = sha256_hex(b"changed");
            assert_ne!(digest(q, &changed, import, &policy)?, initial);
        }
        let mut changed = originals.clone();
        changed.first_mut().ok_or("missing original")?.byte_len += 1;
        assert_ne!(digest(q, &changed, import, &policy)?, initial);
        let mut changed = originals.clone();
        changed.first_mut().ok_or("missing original")?.key = Key::parse("other")?;
        assert_ne!(digest(q, &changed, import, &policy)?, initial);
        let mut changed = import.clone();
        let ContractKernelSpec::QuantizedAgeGate { max_age_units, .. } = &mut changed.supplied
        else {
            return Err("missing age gate".into());
        };
        *max_age_units += 1;
        assert_ne!(digest(q, &originals, &changed, &policy)?, initial);
        let mut changed = q.clone();
        changed
            .goals
            .first_mut()
            .ok_or("missing goal")?
            .goal_id
            .push('2');
        assert_ne!(digest(&changed, &originals, import, &policy)?, initial);
        policy.sha256 = sha256_hex(b"other policy");
        assert_ne!(digest(q, &originals, import, &policy)?, initial);
        Ok(())
    }

    #[test]
    fn missing_ownership_and_conflicting_references_refuse() -> Test {
        let good: Value = serde_json::from_slice(ORIGINAL)?;
        for (path, value) in [
            ("/authority_boundary/domain_acceptance", json!(true)),
            ("/authority_boundary/release_authorized", json!(true)),
            ("/segments/0/hi", json!(8)),
            ("/segments/2/lo", json!(4)),
            ("/segments/2/lo", json!(6)),
            ("/segments/2/unit_id", json!("missing")),
            ("/segments/2/occurrence_id", json!("c")),
            ("/events", json!([])),
            ("/events/0/subject", json!("other")),
            ("/events/0/kind", json!("empty_file_removed")),
            ("/units/1/id", json!("convert")),
            ("/interactions", json!([])),
            ("/interactions/0/question_id", json!("missing")),
            ("/witnesses/0/inputs/0/byte_len", json!(1)),
            ("/witnesses/0/unit_id", json!("missing")),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).ok_or("missing fixture field")? = value;
            let error = ReductionProposal::decode(&serde_json::to_vec(&bad)?, &Limits::default())
                .err()
                .ok_or_else(|| format!("accepted mutation at {path}"))?;
            assert_eq!(error.code, Code::InvalidRelationship, "{path}");
        }
        Ok(())
    }

    #[test]
    fn original_and_shared_node_limits_apply_before_admission() -> Test {
        let limits = Limits::default();
        let mut input = ORIGINAL.to_vec();
        input.resize(MAX_REDUCTION_PROPOSAL_BYTES, b' ');
        ReductionProposal::decode(&input, &limits)?;
        input.push(b' ');
        let refusal = ReductionProposal::decode(&input, &limits)
            .err()
            .ok_or("oversized input")?;
        assert_eq!(refusal.code, Code::Limit);
        assert_eq!(refusal.pointer, BYTE_LIMIT);
        let mut remaining = 1;
        let refusal = ReductionProposal::decode_with_budget(ORIGINAL, &limits, &mut remaining)
            .err()
            .ok_or("exceeded shared budget")?;
        assert_eq!(refusal.code, Code::Limit);
        Ok(())
    }
}
