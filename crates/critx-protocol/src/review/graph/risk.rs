use std::collections::{BTreeMap, BTreeSet};

use super::parse_time_nanos;
use critx_wire::{Digest, canonical_value_bytes, sha256_digest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ReviewRecordKind;
use super::identifier as validate_identifier;
use super::traversal::same_reference;
use super::{
    Graph, ReviewBudget, ReviewDocument, ReviewError, SourceSet, TraversalAnalysis, array, invalid,
    item_text, number, same_review, text,
};

const NON_WAIVABLE: &[&str] = &[
    "identity",
    "authority",
    "integrity",
    "schema",
    "operand_destination",
    "prohibited_operation",
    "independent_human",
    "mandatory_review",
];
const TYPES: &[&str] = &[
    "derivation",
    "configuration",
    "template",
    "model",
    "policy",
    "resource",
    "reference",
    "support",
    "identity",
    "authority",
    "integrity",
    "schema",
    "operand_destination",
    "prohibited_operation",
    "independent_human",
    "mandatory_review",
];

const ALTERNATIVE_METHODS: &[&str] = &[
    "validated_test",
    "bound_formal_result",
    "equivalent_current_review",
    "independent_assessment",
    "scoped_source_exclusion",
];
/// Exact operator-selected rule data. It cannot register code or authorize effects.
#[derive(Debug)]
pub struct Policy {
    definition: PolicyDefinition,
    raw_sha256: Digest,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyDefinition {
    format: String,
    record_id: String,
    revision: u64,
    mission_id: String,
    review_id: String,
    graph_digest: Digest,
    scope_canonical_sha256: Digest,
    obligations: Vec<Obligation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub obligation_id: String,
    #[serde(rename = "type")]
    pub obligation_type: String,
    pub policy_rule_id: String,
    pub class: ObligationClass,
    pub criterion: Criterion,
    /// Exact subject selected by this rule, independent of the evidence bytes.
    pub subject_digest: Digest,
    pub occurrence_ids: Vec<String>,
    pub selector_ids: Vec<String>,
    pub gap_ids: Vec<String>,
    pub required_evidence_methods: Vec<String>,
    pub allowed_alternative_methods: Vec<String>,
    pub require_human: bool,
    pub minimum_principals: u16,
    pub require_distinct_people: bool,
    pub max_age_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationClass {
    NonWaivable,
    JustifiableReviewGap,
    Advisory,
}

impl ObligationClass {
    fn name(self) -> &'static str {
        match self {
            Self::NonWaivable => "non_waivable",
            Self::JustifiableReviewGap => "justifiable_review_gap",
            Self::Advisory => "advisory",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Criterion {
    ReviewedUnits,
    QualifiedEvidence,
}

impl Policy {
    /// # Errors
    /// Refuses a malformed or inconsistent review policy.
    pub fn new(value: Value, raw_sha256: Digest) -> Result<Self, ReviewError> {
        let definition = serde_json::from_value(value)
            .map_err(|_invalid| invalid("review_policy_schema", "policy"))?;
        Self::from_definition(definition, raw_sha256)
    }
    pub(super) fn from_definition(
        definition: PolicyDefinition,
        raw_sha256: Digest,
    ) -> Result<Self, ReviewError> {
        validate_identifier(&definition.format)?;
        if definition.revision == 0
            || definition.revision > 9_007_199_254_740_991
            || definition.obligations.is_empty()
            || definition.obligations.len() > 10_000
        {
            return Err(invalid("review_policy_profile", &definition.record_id));
        }
        for id in [
            &definition.record_id,
            &definition.mission_id,
            &definition.review_id,
        ] {
            validate_identifier(id)?;
        }
        let mut ids = BTreeSet::new();
        for rule in &definition.obligations {
            for id in [&rule.obligation_id, &rule.policy_rule_id] {
                validate_identifier(id)?;
            }
            if !ids.insert(&rule.obligation_id)
                || !TYPES.contains(&rule.obligation_type.as_str())
                || rule.minimum_principals > 256
                || rule.max_age_seconds == 0
                || rule.max_age_seconds > 31_536_000
            {
                return Err(invalid("invalid_policy_obligation", &rule.obligation_id));
            }
            if NON_WAIVABLE.contains(&rule.obligation_type.as_str())
                && rule.class != ObligationClass::NonWaivable
            {
                return Err(invalid(
                    "non_waivable_policy_downgrade",
                    &rule.obligation_id,
                ));
            }
            if rule.class != ObligationClass::JustifiableReviewGap
                && !rule.allowed_alternative_methods.is_empty()
            {
                return Err(invalid(
                    "alternative_on_non_justifiable_rule",
                    &rule.obligation_id,
                ));
            }
            if rule
                .allowed_alternative_methods
                .iter()
                .any(|method| !ALTERNATIVE_METHODS.contains(&method.as_str()))
            {
                return Err(invalid(
                    "unsupported_alternative_method",
                    &rule.obligation_id,
                ));
            }
            if rule.criterion == Criterion::ReviewedUnits
                && rule.occurrence_ids.is_empty()
                && rule.selector_ids.is_empty()
            {
                return Err(invalid("empty_review_obligation", &rule.obligation_id));
            }
            if rule.criterion == Criterion::QualifiedEvidence
                && rule.class != ObligationClass::Advisory
                && rule.required_evidence_methods.is_empty()
            {
                return Err(invalid("empty_evidence_obligation", &rule.obligation_id));
            }
            if rule.require_distinct_people && (!rule.require_human || rule.minimum_principals < 2)
            {
                return Err(invalid(
                    "invalid_independence_requirement",
                    &rule.obligation_id,
                ));
            }
            for values in [
                &rule.occurrence_ids,
                &rule.selector_ids,
                &rule.gap_ids,
                &rule.required_evidence_methods,
                &rule.allowed_alternative_methods,
            ] {
                let mut unique = BTreeSet::new();
                for id in values {
                    validate_identifier(id)?;
                    if !unique.insert(id) {
                        return Err(invalid("duplicate_policy_identity", id));
                    }
                }
            }
        }
        Ok(Self {
            definition,
            raw_sha256,
        })
    }

    #[must_use]
    pub fn raw_sha256(&self) -> &Digest {
        &self.raw_sha256
    }
    #[must_use]
    pub fn obligations(&self) -> &[Obligation] {
        &self.definition.obligations
    }

    fn bind(&self, graph: &Graph<'_>, risk: &Value) -> Result<Digest, ReviewError> {
        let reference = &risk["policy"];
        if text(reference, "record_id")? != self.definition.record_id
            || text(reference, "format")? != self.definition.format
            || number(reference, "revision")? != self.definition.revision
            || text(reference, "digest")? != self.raw_sha256.as_str()
            || graph.document.raw_sha256() != &self.definition.graph_digest
            || text(risk, "mission_id")? != self.definition.mission_id
            || text(risk, "review_id")? != self.definition.review_id
        {
            return Err(invalid(
                "policy_binding_mismatch",
                &self.definition.record_id,
            ));
        }
        let scope = sha256_digest(&canonical_value_bytes(&risk["scope"])?);
        if scope != self.definition.scope_canonical_sha256 {
            return Err(invalid("policy_scope_mismatch", &self.definition.record_id));
        }
        Ok(scope)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceOutcome {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceBasis {
    HostObservation,
    QualifiedValidation,
    AuthenticatedNativeDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalClass {
    Human,
    Agent,
}

/// Native host attestation, not a deserializable identity proof or capability.
#[derive(Debug)]
pub struct HostPrincipal<'a> {
    pub principal_id: &'a str,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub classification: PrincipalClass,
}

/// Host-selected checked evidence facts. No Deserialize implementation exists.
///
/// The caller must obtain these through its enrolled verifier/native state seam,
/// not construct them from a producer's `passed`, principal, freshness or role
/// fields. This module verifies exact scope/identity/time/population bindings;
/// it does not authenticate the host or issue its effect capability.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "J-INTERFACE: Each independent host assessment is a distinct fact, not a mutually exclusive state."
)]
pub struct EvidenceAssessment<'a> {
    pub evidence: &'a Value,
    /// Exact checked subject; native acceptance binds the submitted declaration,
    /// never a later projection containing that decision's own reference.
    pub subject_digest: &'a Digest,
    pub obligation_id: &'a str,
    pub method: &'a str,
    pub graph_digest: &'a Digest,
    pub traversal_digest: &'a Digest,
    pub policy_digest: &'a Digest,
    pub scope_canonical_sha256: &'a Digest,
    pub gap_ids: &'a [&'a str],
    pub selector_ids: &'a [&'a str],
    pub outcome: EvidenceOutcome,
    pub basis: EvidenceBasis,
    pub evaluated_at_micros: i128,
    pub expires_at_micros: i128,
    pub revoked: bool,
    pub current_heads: bool,
    pub submitted_by: Option<&'a HostPrincipal<'a>>,
    pub principals: &'a [HostPrincipal<'a>],
    /// A native enrollment/separation assessment, never inferred from IDs.
    pub distinct_people_established: bool,
    /// Native correlation check including the submitter, not merely approvers.
    pub submitter_separation_established: bool,
}

#[derive(Debug)]
pub struct RiskEvaluator<'a> {
    implementation: &'a Value,
    rules: &'a Value,
    configuration: &'a Value,
    now: i128,
    facts: BTreeMap<(&'a str, &'a str), &'a EvidenceAssessment<'a>>,
}

#[derive(Debug, Serialize)]
pub struct AssessedObligation<'a> {
    pub obligation_id: &'a str,
    pub class: ObligationClass,
    pub disposition: &'static str,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Assessment<'a> {
    pub obligations: Vec<AssessedObligation<'a>>,
    pub claim_mismatches: Vec<&'static str>,
    pub required_obligations_satisfied: bool,
    pub native_admission: &'static str,
    pub authority: &'static str,
    pub domain_acceptance: &'static str,
}

impl<'a> RiskEvaluator<'a> {
    /// # Errors
    /// Refuses invalid evidence identities, duplicate assessments, and invalid timestamps.
    pub fn new(
        implementation: &'a Value,
        rules: &'a Value,
        configuration: &'a Value,
        now: &str,
        facts: &'a [EvidenceAssessment<'a>],
    ) -> Result<Self, ReviewError> {
        if facts.len() > 10_000 {
            return Err(ReviewError::LimitExceeded("native_evidence_facts"));
        }
        let mut index = BTreeMap::new();
        for fact in facts {
            validate_identifier(fact.obligation_id)?;
            validate_identifier(fact.method)?;
            let digest = text(fact.evidence, "digest")?;
            Digest::parse(digest)?;
            if fact.expires_at_micros <= fact.evaluated_at_micros
                || fact.principals.len() > 256
                || fact.gap_ids.len() > 10_000
                || fact.selector_ids.len() > 10_000
            {
                return Err(invalid(
                    "invalid_native_evidence_bounds",
                    fact.obligation_id,
                ));
            }
            if index.insert((fact.obligation_id, digest), fact).is_some() {
                return Err(invalid("duplicate_native_evidence", fact.obligation_id));
            }
            for principal in fact.principals.iter().chain(fact.submitted_by) {
                for id in [principal.principal_id, principal.issuer, principal.subject] {
                    validate_identifier(id)?;
                }
            }
        }
        Ok(Self {
            implementation,
            rules,
            configuration,
            now: parse_time_nanos(now, "evaluation_time")?,
            facts: index,
        })
    }

    // Each independent input has a distinct trust/identity binding.
    /// # Errors
    /// Refuses inconsistent bindings, invalid obligations, and exhausted work.
    pub fn assess<'r>(
        &self,
        graph: &'r Graph<'_>,
        traversal: &'r TraversalAnalysis<'_>,
        risk_document: &'r ReviewDocument,
        policy: &'r Policy,
        sources: &SourceSet<'_>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<Assessment<'r>, ReviewError> {
        bind_traversal(graph, traversal)?;
        let risk = risk_document.require(ReviewRecordKind::Risk)?;
        same_review(graph.document.value(), risk)?;
        graph.document.matches(&risk["graph"])?;
        traversal.document.matches(&risk["traversal"])?;
        let scope_digest = policy.bind(graph, risk)?;
        self.check_evaluator(risk, sources)?;
        let RiskIndex {
            gaps,
            findings,
            obligations,
            evidence,
            classified,
        } = index_risk(graph, traversal, risk, policy, budget)?;
        let mut covered_gaps = BTreeSet::new();
        let mut results = Vec::with_capacity(policy.obligations().len());
        let mut mismatch = Vec::new();
        if !traversal.claims_match() {
            mismatch.push("traversal_claims_inconsistent");
        }
        if !classified {
            mismatch.push("unclassified_frontier");
        }
        if !risk_populations_match(graph, traversal, risk)? {
            mismatch.push("risk_population_mismatch");
        }
        for rule in policy.obligations() {
            budget.step()?;
            let declared = obligations
                .get(rule.obligation_id.as_str())
                .ok_or_else(|| invalid("missing_policy_obligation", &rule.obligation_id))?;
            if declared["type"] != rule.obligation_type
                || declared["policy_rule_id"] != rule.policy_rule_id
                || declared["class"] != rule.class.name()
                || !strings_equal(array(declared, "gap_ids")?, &rule.gap_ids)?
            {
                return Err(invalid("obligation_policy_mismatch", &rule.obligation_id));
            }
            require_ids(array(declared, "gap_ids")?, &gaps)?;
            require_ids(array(declared, "finding_ids")?, &findings)?;
            require_ids(array(declared, "evidence_ids")?, &evidence)?;
            for id in &rule.gap_ids {
                covered_gaps.insert(id.as_str());
            }
            for id in &rule.occurrence_ids {
                graph.node(id)?;
                if !traversal.reachable.contains(id.as_str()) {
                    return Err(invalid("policy_subject_outside_roots", id));
                }
            }
            for id in &rule.selector_ids {
                if !graph.units.contains_key(id.as_str()) {
                    return Err(invalid("policy_selector_missing", id));
                }
            }
            let (disposition, reason) = if rule.class == ObligationClass::Advisory {
                ("reported_advisory", "explicit_policy_advisory")
            } else if risk["status"] != "current" || !traversal.claims_match() {
                ("unknown", "current_consistent_review_required")
            } else {
                self.evaluate_rule(
                    graph,
                    traversal,
                    policy,
                    &scope_digest,
                    rule,
                    declared,
                    &evidence,
                    sources,
                    budget,
                )?
            };
            if declared["disposition"] != disposition {
                mismatch.push("obligation_disposition_mismatch");
            }
            results.push(AssessedObligation {
                obligation_id: &rule.obligation_id,
                class: rule.class,
                disposition,
                reason,
            });
        }
        if covered_gaps.len() != gaps.len() {
            mismatch.push("unclassified_gap");
        }
        mismatch.sort_unstable();
        mismatch.dedup();
        let required_obligations_satisfied = mismatch.is_empty()
            && results
                .iter()
                .all(|rule| matches!(rule.disposition, "satisfied" | "reported_advisory"));
        Ok(Assessment {
            obligations: results,
            claim_mismatches: mismatch,
            required_obligations_satisfied,
            native_admission: "not_established",
            authority: "not_established",
            domain_acceptance: "not_established",
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "J-INTERFACE: Rule evaluation borrows the same bound inputs and the prechecked evidence ID index."
    )]
    fn evaluate_rule(
        &self,
        graph: &Graph<'_>,
        traversal: &TraversalAnalysis<'_>,
        policy: &Policy,
        scope_digest: &Digest,
        rule: &Obligation,
        declared: &Value,
        evidence: &BTreeMap<&str, &Value>,
        sources: &SourceSet<'_>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<(&'static str, &'static str), ReviewError> {
        let mut methods = BTreeSet::new();
        let mut failed_methods = BTreeSet::new();
        // Host-selected negatives remain relevant when the declaration omits
        // them or labels them stale. Only exact current scope bindings count.
        for (_, fact) in self
            .facts
            .range((rule.obligation_id.as_str(), "")..=(rule.obligation_id.as_str(), "\u{10ffff}"))
        {
            budget.step()?;
            if fact.outcome == EvidenceOutcome::Fail
                && fact.method != "justification_acceptance"
                && equal_string_sets(fact.gap_ids, &rule.gap_ids)
                && equal_string_sets(fact.selector_ids, &rule.selector_ids)
                && self
                    .fact(
                        rule,
                        fact.evidence,
                        graph,
                        traversal,
                        policy,
                        scope_digest,
                        sources,
                    )?
                    .is_some()
            {
                failed_methods.insert(fact.method);
            }
        }
        let mut any_failed = !failed_methods.is_empty();
        for id in array(declared, "evidence_ids")? {
            budget.step()?;
            let key = item_text(id)?;
            let item = *evidence
                .get(key)
                .ok_or_else(|| invalid("dangling_reference", key))?;
            if !array(item, "obligation_ids")?
                .iter()
                .any(|id| id == &rule.obligation_id)
            {
                return Err(invalid("unrelated_obligation_evidence", item_text(id)?));
            }
            if !strings_equal(array(item, "gap_ids")?, &rule.gap_ids)?
                || !strings_equal(array(item, "selector_ids")?, &rule.selector_ids)?
            {
                return Err(invalid(
                    "unrelated_gap_or_selector_evidence",
                    item_text(id)?,
                ));
            }
            if let Some(fact) = self.fact(
                rule,
                &item["artifact"],
                graph,
                traversal,
                policy,
                scope_digest,
                sources,
            )? {
                if item["method"] != fact.method {
                    return Err(invalid("evidence_method_mismatch", item_text(id)?));
                }
                match fact.outcome {
                    EvidenceOutcome::Pass => {
                        methods.insert(fact.method);
                    }
                    EvidenceOutcome::Fail => any_failed = true,
                    EvidenceOutcome::Unknown => {}
                }
            }
        }
        if !declared["native_decision"].is_null()
            && let Some(fact) = self.fact(
                rule,
                &declared["native_decision"],
                graph,
                traversal,
                policy,
                scope_digest,
                sources,
            )?
            && fact.method != "justification_acceptance"
        {
            match fact.outcome {
                EvidenceOutcome::Pass => {
                    methods.insert(fact.method);
                }
                EvidenceOutcome::Fail => any_failed = true,
                EvidenceOutcome::Unknown => {}
            }
        }
        rule_result(rule, traversal, &methods, any_failed)
    }

    fn check_evaluator(&self, risk: &Value, sources: &SourceSet<'_>) -> Result<(), ReviewError> {
        for key in ["operands", "destinations"] {
            for reference in array(&risk["scope"], key)? {
                if sources.bytes(reference)?.is_none() {
                    return Err(invalid("unbound_scope_subject", key));
                }
            }
        }
        let evaluator = &risk["evaluator"];
        for (name, expected) in [
            ("implementation", self.implementation),
            ("rules", self.rules),
            ("configuration", self.configuration),
        ] {
            same_reference(expected, &evaluator[name])?;
            if sources.bytes(expected)?.is_none() {
                return Err(invalid("unbound_evaluator", name));
            }
        }
        if evaluator["mode"] != "deterministic_rules" {
            return Err(invalid("advisory_not_policy_evaluator", "evaluator"));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "J-INTERFACE: Each independent evidence binding must match its own reference."
    )]
    fn fact(
        &self,
        rule: &Obligation,
        reference: &Value,
        graph: &Graph<'_>,
        traversal: &TraversalAnalysis<'_>,
        policy: &Policy,
        scope_digest: &Digest,
        sources: &SourceSet<'_>,
    ) -> Result<Option<&EvidenceAssessment<'a>>, ReviewError> {
        let Some(fact) = self
            .facts
            .get(&(rule.obligation_id.as_str(), text(reference, "digest")?))
        else {
            return Ok(None);
        };
        same_reference(reference, fact.evidence)?;
        if !matches!(
            fact.method,
            "justification_acceptance" | "reviewer_authentication"
        ) && fact.subject_digest != &rule.subject_digest
        {
            return Ok(None);
        }
        let (Some(evaluated_at_nanos), Some(expires_at_nanos)) = (
            fact.evaluated_at_micros.checked_mul(1_000),
            fact.expires_at_micros.checked_mul(1_000),
        ) else {
            return Ok(None);
        };
        let Some(max_age_deadline_nanos) = i128::from(rule.max_age_seconds)
            .checked_mul(1_000_000_000)
            .and_then(|max_age_nanos| evaluated_at_nanos.checked_add(max_age_nanos))
        else {
            return Ok(None);
        };
        if sources.bytes(reference)?.is_none()
            || fact.graph_digest != graph.document.raw_sha256()
            || fact.traversal_digest != traversal.document.raw_sha256()
            || fact.policy_digest != policy.raw_sha256()
            || fact.scope_canonical_sha256 != scope_digest
            || fact.revoked
            || !fact.current_heads
            || self.now < evaluated_at_nanos
            || self.now >= expires_at_nanos
            || self.now > max_age_deadline_nanos
        {
            return Ok(None);
        }
        if !equal_string_sets(fact.gap_ids, &rule.gap_ids)
            || !equal_string_sets(fact.selector_ids, &rule.selector_ids)
        {
            return Err(invalid(
                "native_evidence_population_mismatch",
                &rule.obligation_id,
            ));
        }
        let identities: BTreeSet<_> = fact
            .principals
            .iter()
            .map(|principal| (principal.issuer, principal.subject))
            .collect();
        if identities.len() != fact.principals.len()
            || identities.len() < usize::from(rule.minimum_principals)
            || rule.require_human
                && fact
                    .principals
                    .iter()
                    .any(|principal| principal.classification != PrincipalClass::Human)
            || rule.require_distinct_people && !fact.distinct_people_established
        {
            return Ok(None);
        }
        if matches!(
            rule.obligation_type.as_str(),
            "identity" | "authority" | "independent_human"
        ) && (fact.basis != EvidenceBasis::AuthenticatedNativeDecision
            || fact.principals.is_empty())
        {
            return Ok(None);
        }
        if rule.obligation_type == "independent_human"
            && fact
                .principals
                .iter()
                .any(|principal| principal.classification != PrincipalClass::Human)
        {
            return Ok(None);
        }
        if fact.method == "reviewer_authentication" {
            let Some(principal) = fact.submitted_by else {
                return Ok(None);
            };
            if fact.basis != EvidenceBasis::AuthenticatedNativeDecision
                || fact.subject_digest != traversal.document.raw_sha256()
                || !principal_matches(principal, &traversal.document.value()["reviewer"])?
            {
                return Ok(None);
            }
        }
        Ok(Some(fact))
    }
}

struct RiskIndex<'a> {
    gaps: BTreeMap<&'a str, &'a Value>,
    findings: BTreeMap<&'a str, &'a Value>,
    obligations: BTreeMap<&'a str, &'a Value>,
    evidence: BTreeMap<&'a str, &'a Value>,
    classified: bool,
}
fn index_risk<'a>(
    graph: &Graph<'_>,
    traversal: &TraversalAnalysis<'_>,
    risk: &'a Value,
    policy: &Policy,
    budget: &mut ReviewBudget<'_>,
) -> Result<RiskIndex<'a>, ReviewError> {
    let gaps = value_index(array(risk, "gaps")?, "gap_id")?;
    let findings = value_index(array(risk, "findings")?, "finding_id")?;
    let evidence = value_index(array(risk, "compensating_evidence")?, "evidence_id")?;
    let obligations = value_index(array(risk, "obligations")?, "obligation_id")?;
    let frontiers = value_index(
        array(traversal.document.value(), "frontier")?,
        "frontier_id",
    )?;
    if obligations.len() != policy.obligations().len() {
        return Err(invalid("policy_obligation_population", "obligations"));
    }
    let mut covered_frontiers = BTreeSet::new();
    for (&id, gap) in &gaps {
        budget.step()?;
        for frontier_id in array(gap, "frontier_ids")? {
            let frontier_id = item_text(frontier_id)?;
            let frontier = frontiers
                .get(frontier_id)
                .ok_or_else(|| invalid("dangling_frontier", frontier_id))?;
            if gap["reason"] != frontier["reason"] {
                return Err(invalid("gap_reason_mismatch", id));
            }
            covered_frontiers.insert(frontier_id);
        }
        for node in array(gap, "occurrence_ids")? {
            graph.node(item_text(node)?)?;
        }
        for selector in array(gap, "selector_ids")? {
            if !graph.units.contains_key(item_text(selector)?) {
                return Err(invalid("dangling_gap_selector", item_text(selector)?));
            }
        }
        for dependency in array(gap, "dependency_ids")? {
            if !graph.dependencies.contains_key(item_text(dependency)?) {
                return Err(invalid("dangling_gap_dependency", item_text(dependency)?));
            }
        }
        for transform in array(gap, "missing_transformation_evidence")? {
            if graph.node(item_text(transform)?)?["node_kind"] != "transformation" {
                return Err(invalid("gap_not_transformation", item_text(transform)?));
            }
        }
    }
    for finding in findings.values() {
        require_ids(array(finding, "gap_ids")?, &gaps)?;
        require_ids(array(finding, "obligation_ids")?, &obligations)?;
    }
    for item in evidence.values() {
        require_ids(array(item, "gap_ids")?, &gaps)?;
        require_ids(array(item, "obligation_ids")?, &obligations)?;
        for selector in array(item, "selector_ids")? {
            if !graph.units.contains_key(item_text(selector)?) {
                return Err(invalid("dangling_evidence_selector", item_text(selector)?));
            }
        }
    }
    Ok(RiskIndex {
        gaps,
        findings,
        obligations,
        evidence,
        classified: covered_frontiers.len() == frontiers.len(),
    })
}
fn rule_result(
    rule: &Obligation,
    traversal: &TraversalAnalysis<'_>,
    methods: &BTreeSet<&str>,
    any_failed: bool,
) -> Result<(&'static str, &'static str), ReviewError> {
    let review_covered = rule
        .occurrence_ids
        .iter()
        .all(|id| traversal.reviewed_whole.contains(id.as_str()))
        && rule
            .selector_ids
            .iter()
            .all(|id| traversal.reviewed_selectors.contains(id.as_str()));
    let concerns = array(traversal.document.value(), "reviewed_units")?
        .iter()
        .any(|declaration| {
            let selector = &declaration["selector"];
            let selected = rule
                .occurrence_ids
                .iter()
                .any(|id| selector["occurrence_id"] == *id)
                || rule
                    .selector_ids
                    .iter()
                    .any(|id| selector["selector_id"] == *id);
            selected
                && declaration["level"] == "reviewed"
                && declaration["conclusion"] != "accepted"
        });
    let required_methods = rule
        .required_evidence_methods
        .iter()
        .all(|method| methods.contains(method.as_str()));
    let satisfied = !any_failed
        && required_methods
        && match rule.criterion {
            Criterion::ReviewedUnits => {
                review_covered && !concerns && methods.contains("reviewer_authentication")
            }
            Criterion::QualifiedEvidence => true,
        };
    if satisfied {
        return Ok(("satisfied", "exact_qualified_support"));
    }
    if rule.class == ObligationClass::NonWaivable {
        return Ok(if any_failed || concerns {
            ("unmet", "required_evidence_failed")
        } else {
            ("unknown", "required_qualified_support_missing")
        });
    }
    Ok(if any_failed || concerns {
        ("unmet", "review_gap_unresolved")
    } else {
        ("unknown", "review_gap_unresolved")
    })
}

fn bind_traversal(graph: &Graph<'_>, traversal: &TraversalAnalysis<'_>) -> Result<(), ReviewError> {
    if traversal.graph_digest != graph.document.raw_sha256() {
        return Err(invalid("traversal_graph_mismatch", "graph"));
    }
    graph
        .document
        .matches(&traversal.document.value()["graph"])?;
    Ok(())
}

fn principal_matches(principal: &HostPrincipal<'_>, declared: &Value) -> Result<bool, ReviewError> {
    Ok(principal.principal_id == text(declared, "principal_id")?
        && principal.issuer == text(declared, "issuer")?
        && principal.subject == text(declared, "subject")?
        && text(declared, "classification")?
            == match principal.classification {
                PrincipalClass::Human => "human",
                PrincipalClass::Agent => "agent",
            })
}

fn value_index<'a>(
    values: &'a [Value],
    key: &str,
) -> Result<BTreeMap<&'a str, &'a Value>, ReviewError> {
    let mut result = BTreeMap::new();
    for value in values {
        let id = text(value, key)?;
        if result.insert(id, value).is_some() {
            return Err(invalid("duplicate_identity", id));
        }
    }
    Ok(result)
}

fn require_ids(values: &[Value], inventory: &BTreeMap<&str, &Value>) -> Result<(), ReviewError> {
    for value in values {
        let id = item_text(value)?;
        if !inventory.contains_key(id) {
            return Err(invalid("dangling_reference", id));
        }
    }
    Ok(())
}

fn strings_equal(values: &[Value], expected: &[String]) -> Result<bool, ReviewError> {
    let mut actual = BTreeSet::new();
    for value in values {
        if !actual.insert(item_text(value)?) {
            return Ok(false);
        }
    }
    Ok(actual.len() == expected.len() && expected.iter().all(|id| actual.contains(id.as_str())))
}

fn equal_string_sets(values: &[&str], expected: &[String]) -> bool {
    let actual: BTreeSet<_> = values.iter().copied().collect();
    actual.len() == values.len()
        && actual.len() == expected.len()
        && expected.iter().all(|id| actual.contains(id.as_str()))
}

fn risk_populations_match(
    graph: &Graph<'_>,
    traversal: &TraversalAnalysis<'_>,
    risk: &Value,
) -> Result<bool, ReviewError> {
    let mut missing_nodes = BTreeSet::new();
    let mut missing_edges = BTreeSet::new();
    for frontier in &traversal.frontier {
        if frontier.reason != "missing" {
            continue;
        }
        match frontier.target_kind {
            "node" if graph.node(frontier.target_id)?["node_kind"] == "artifact" => {
                missing_nodes.insert(frontier.target_id);
            }
            "edge" => {
                missing_edges.insert(frontier.target_id);
                let edge = graph
                    .edges
                    .get(frontier.target_id)
                    .ok_or_else(|| invalid("dangling_frontier_edge", frontier.target_id))?;
                missing_nodes.insert(text(edge, "from")?);
            }
            _ => {}
        }
    }
    for (&id, edge) in &graph.edges {
        if traversal.reachable.contains(text(edge, "from")?)
            && traversal.reachable.contains(text(edge, "to")?)
            && (missing_nodes.contains(text(edge, "from")?)
                || missing_nodes.contains(text(edge, "to")?))
        {
            missing_edges.insert(id);
        }
    }
    let missing_units = graph
        .units
        .values()
        .filter(|unit| text(unit, "occurrence_id").is_ok_and(|id| missing_nodes.contains(id)))
        .count();
    let populations = &risk["populations"];
    let matches = |population: &super::Population, value: &Value, missing: usize| {
        value["known"].as_u64() == Some(population.known)
            && value["total"].as_u64() == population.total
            && value["unreviewed"].as_u64() == Some(population.known - population.reviewed)
            && value["missing"].as_u64() == Some(missing as u64)
            && value["basis"] == population.basis
    };
    if !matches(
        &traversal.coverage.artifact_occurrences,
        &populations["artifact_occurrences"],
        missing_nodes.len(),
    ) || !matches(
        &traversal.coverage.units,
        &populations["units"],
        missing_units,
    ) || !matches(
        &traversal.coverage.edges,
        &populations["edges"],
        missing_edges.len(),
    ) {
        return Ok(false);
    }
    let mut types = BTreeSet::new();
    for item in array(populations, "typed_obligations")? {
        let kind = text(item, "obligation_type")?;
        if !types.insert(kind) {
            return Ok(false);
        }
        let Some(population) = traversal.coverage.typed_obligations.get(kind) else {
            return Ok(false);
        };
        let mut missing = 0;
        for &id in &missing_edges {
            let edge = graph
                .edges
                .get(id)
                .ok_or_else(|| invalid("dangling_frontier_edge", id))?;
            let relation = edge["relation"].as_str();
            if relation
                == Some(if kind == "derivation" {
                    "derived"
                } else {
                    kind
                })
            {
                missing += 1;
            }
        }
        if !matches(population, &item["population"], missing) {
            return Ok(false);
        }
    }
    Ok(types.len() == traversal.coverage.typed_obligations.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::review::graph::{ReviewLimits, SourceArtifact};
    use critx_wire::parse_utc_micros;
    use serde_json::json;

    fn fixture_policy(
        graph_digest: &Digest,
        scope_digest: &Digest,
        subject_digest: &Digest,
    ) -> Result<Policy, Box<dyn std::error::Error>> {
        let policy_val = json!({
            "format": "critx-review-policy/1",
            "record_id": "policy-1",
            "revision": 1,
            "mission_id": "fixture-mission",
            "review_id": "fixture-review",
            "graph_digest": graph_digest.as_str(),
            "scope_canonical_sha256": scope_digest.as_str(),
            "obligations": [{
                "obligation_id": "ob-1",
                "type": "derivation",
                "policy_rule_id": "rule-1",
                "class": "justifiable_review_gap",
                "criterion": "qualified_evidence",
                "subject_digest": subject_digest.as_str(),
                "occurrence_ids": ["summary"],
                "selector_ids": [],
                "gap_ids": [],
                "required_evidence_methods": ["validated_test"],
                "allowed_alternative_methods": [],
                "require_human": false,
                "minimum_principals": 0,
                "require_distinct_people": false,
                "max_age_seconds": 60
            }]
        });
        let policy_bytes = serde_json::to_vec(&policy_val)?;
        Ok(Policy::new(policy_val, sha256_digest(&policy_bytes))?)
    }

    #[test]
    fn evidence_max_age_rejects_500ns_past_deadline_without_truncation()
    -> Result<(), Box<dyn std::error::Error>> {
        let graph_bytes = include_bytes!("../../../tests/golden/review/graph.synthetic.json");
        let graph_doc = ReviewDocument::new(
            ReviewRecordKind::Graph,
            serde_json::from_slice(graph_bytes)?,
            sha256_digest(graph_bytes),
        )?;
        let mut traversal_val: Value = serde_json::from_slice(include_bytes!(
            "../../../tests/golden/review/traversal.synthetic.json"
        ))?;
        *traversal_val
            .pointer_mut("/graph/digest")
            .ok_or("missing traversal graph digest")? = json!(graph_doc.raw_sha256().as_str());
        let traversal_bytes = serde_json::to_vec(&traversal_val)?;
        let traversal_doc = ReviewDocument::new(
            ReviewRecordKind::Traversal,
            traversal_val,
            sha256_digest(&traversal_bytes),
        )?;

        let evidence_bytes = br#"{"result":"ok"}"#;
        let evidence_digest = sha256_digest(evidence_bytes);
        let evidence_ref = json!({
            "kind": "evidence",
            "record_id": "ev-1",
            "format": "test-evidence/1",
            "revision": 1,
            "digest": evidence_digest.as_str(),
        });
        let subject_digest = sha256_digest(b"subject");
        let scope_digest = sha256_digest(&canonical_value_bytes(&graph_doc.value()["scope"])?);
        let policy = fixture_policy(graph_doc.raw_sha256(), &scope_digest, &subject_digest)?;
        let rule = policy.obligations().first().ok_or("missing obligation")?;

        let source_artifacts = [SourceArtifact {
            record_id: "ev-1",
            format: "test-evidence/1",
            bytes: evidence_bytes,
            units: None,
            projection: None,
        }];
        let sources = SourceSet::new(&source_artifacts)?;
        let mut budget = ReviewBudget::new(ReviewLimits::default(), &|| false)?;
        let graph = Graph::new(&graph_doc, &mut budget)?;
        let traversal = graph.analyze_traversal(&traversal_doc, &sources, &mut budget)?;

        let evaluated_at_micros = parse_utc_micros("2026-10-24T00:00:00Z", "evaluated_at")?;
        let expires_at_micros = parse_utc_micros("2026-10-24T00:02:00Z", "expires_at")?;
        let facts = [EvidenceAssessment {
            evidence: &evidence_ref,
            subject_digest: &subject_digest,
            obligation_id: "ob-1",
            method: "validated_test",
            graph_digest: graph_doc.raw_sha256(),
            traversal_digest: traversal_doc.raw_sha256(),
            policy_digest: policy.raw_sha256(),
            scope_canonical_sha256: &scope_digest,
            gap_ids: &[],
            selector_ids: &[],
            outcome: EvidenceOutcome::Pass,
            basis: EvidenceBasis::QualifiedValidation,
            evaluated_at_micros,
            expires_at_micros,
            revoked: false,
            current_heads: true,
            submitted_by: None,
            principals: &[],
            distinct_people_established: false,
            submitter_separation_established: false,
        }];
        let evaluator_meta = json!({
            "kind": "evaluator",
            "record_id": "eval-1",
            "format": "eval/1",
            "revision": 1,
            "digest": evidence_digest.as_str(),
        });

        for (now, expected) in [
            ("2026-10-24T00:01:00Z", true),
            ("2026-10-24T00:01:00.000000500Z", false),
            ("2026-10-23T23:59:59.999999500Z", false),
        ] {
            let evaluator = RiskEvaluator::new(
                &evaluator_meta,
                &evaluator_meta,
                &evaluator_meta,
                now,
                &facts,
            )?;
            let observed = evaluator
                .fact(
                    rule,
                    &evidence_ref,
                    &graph,
                    &traversal,
                    &policy,
                    &scope_digest,
                    &sources,
                )?
                .is_some();
            assert_eq!(observed, expected, "unexpected admission at {now}");
        }
        Ok(())
    }
}
