//! Typed admission of caller-selected views. Strings borrow the supplied value;
//! lists retain only their length unless uniqueness needs a temporary index.
use super::{ReviewError, ReviewRecordKind};
use serde::{
    Deserialize, Deserializer,
    de::{self, Error as _},
};
use serde_json::Value;
use std::{collections::BTreeSet, fmt, marker::PhantomData};

macro_rules! string {
    ($name:ident, |$s:ident| $valid:expr) => {
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        struct $name<'a>(&'a str);
        impl<'de: 'a, 'a> Deserialize<'de> for $name<'a> {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let $s = <&str>::deserialize(d)?;
                if $valid {
                    Ok(Self($s))
                } else {
                    Err(D::Error::custom(stringify!($name)))
                }
            }
        }
    };
}
macro_rules! words { ($name:ident: $($s:literal)|+) => {string!($name, |s| matches!(s,$($s)|+));}; }
string!(Id, |s| s.len() <= 128
    && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
    && s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b)));
string!(Text, |s| !s.is_empty()
    && s.len() <= 16_384
    && !s.contains('\0'));
string!(Expression, |s| s.len() <= 16_384 && !s.contains('\0'));
fn hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}
string!(Hex, |s| hex(s));
string!(Digest, |s| s.strip_prefix("sha256:").is_some_and(hex));
string!(Timestamp, |s| (20..=30).contains(&s.len())); // calendar checked after shape

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Num<const MIN: u64, const MAX: u64>(u64);
impl<'de, const MIN: u64, const MAX: u64> Deserialize<'de> for Num<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = u64::deserialize(d)?;
        if (MIN..=MAX).contains(&n) {
            Ok(Self(n))
        } else {
            Err(D::Error::custom("integer out of bounds"))
        }
    }
}
type Revision = Num<1, 9_007_199_254_740_991>;
type Count = Num<0, 9_007_199_254_740_991>;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct List<T, const MIN: usize, const MAX: usize, const UNIQUE: bool>(usize, PhantomData<T>);
impl<'de, T: Deserialize<'de> + Ord, const MIN: usize, const MAX: usize, const UNIQUE: bool>
    Deserialize<'de> for List<T, MIN, MAX, UNIQUE>
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(Items(PhantomData))
    }
}
struct Items<T>(PhantomData<T>);
impl<'de, T: Deserialize<'de> + Ord, const MIN: usize, const MAX: usize, const UNIQUE: bool>
    de::Visitor<'de> for Items<List<T, MIN, MAX, UNIQUE>>
{
    type Value = List<T, MIN, MAX, UNIQUE>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded view array")
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if seq.size_hint().is_some_and(|n| !(MIN..=MAX).contains(&n)) {
            return Err(A::Error::custom("array length"));
        }
        let mut seen = BTreeSet::new();
        let mut n = 0;
        while let Some(v) = seq.next_element::<T>()? {
            n += 1;
            if n > MAX || (UNIQUE && !seen.insert(v)) {
                return Err(A::Error::custom("array length or duplicate"));
            }
        }
        if n < MIN {
            return Err(A::Error::custom("array length"));
        }
        Ok(List(n, PhantomData))
    }
}
// Explicit deserialize_with also makes nullable members required.
fn member<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    T::deserialize(d)
}
macro_rules! row {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? } $(, |$r:ident| $valid:expr)?) => {
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        struct $name<'a> { $($field: $ty),*, _borrow: PhantomData<&'a ()> }
        impl<'de:'a,'a> Deserialize<'de> for $name<'a> {
            fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
                struct Object<'a>(PhantomData<&'a ()>);
                impl<'de:'a,'a> de::Visitor<'de> for Object<'a>{
                    type Value=$name<'a>;
                    fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str(stringify!($name))}
                    fn visit_map<M:de::MapAccess<'de>>(self,m:M)->Result<Self::Value,M::Error>{
                        #[derive(Deserialize)] #[serde(deny_unknown_fields,bound(deserialize="'de:'a"))]
                        struct Fields<'a>{$(#[serde(deserialize_with="member")] $field:$ty),*, #[serde(skip)] _borrow: PhantomData<&'a ()>}
                        let Fields{$($field),*,_borrow}=Fields::deserialize(de::value::MapAccessDeserializer::new(m))?;
                        let result=$name{$($field),*,_borrow};
                        $(let $r=&result; if !($valid){return Err(M::Error::custom(stringify!($name)));})?
                        Ok(result)
                    }
                }
                d.deserialize_map(Object(PhantomData))
            }
        }
    }
}

macro_rules! artifact_ref { ($name:ident,$kind:ident) => {row!($name { kind: $kind<'a>, record_id: Id<'a>, format: Id<'a>, digest: Digest<'a> });}; }
macro_rules! record_ref { ($name:ident,$kind:ident) => {row!($name { kind: $kind<'a>, record_id: Id<'a>, revision: Revision, format: Id<'a>, digest: Digest<'a> });}; }
words!(CritxReviewBounded1Tag: "critx-review.bounded/1");
words!(Kind: "mission" | "review" | "claim" | "action");
words!(OperandTag: "operand");
artifact_ref!(OperandArtifact, OperandTag);
words!(DestinationTag: "destination");
artifact_ref!(DestinationArtifact, DestinationTag);
row!(Scope {
    scope_id: Id<'a>,
    kind: Kind<'a>,
    statement: Text<'a>,
    operands: List<OperandArtifact<'a>, 0, 10000, true>,
    destinations: List<DestinationArtifact<'a>, 0, 10000, true>,
});
words!(InventoryTag: "inventory");
artifact_ref!(InventoryArtifact, InventoryTag);
words!(ArtifactTag: "artifact");
artifact_ref!(ArtifactArtifact, ArtifactTag);
words!(Access: "public" | "read_authorization_required");
words!(Availability: "available" | "unavailable" | "denied" | "missing");
row!(ArtifactNode {
    node_kind: ArtifactTag<'a>,
    occurrence_id: Id<'a>,
    artifact: ArtifactArtifact<'a>,
    media_type: Text<'a>,
    profile: Id<'a>,
    scope_id: Id<'a>,
    role: Id<'a>,
    access: Access<'a>,
    availability: Availability<'a>,
});
words!(TransformationTag: "transformation");
words!(Operation: "summary" | "abstraction" | "transformation");
words!(Observation: "planned" | "observed");
words!(AdapterTag: "adapter");
artifact_ref!(AdapterArtifact, AdapterTag);
words!(ToolTag: "tool");
artifact_ref!(ToolArtifact, ToolTag);
words!(ModelTag: "model");
artifact_ref!(ModelArtifact, ModelTag);
words!(ProviderTag: "provider");
artifact_ref!(ProviderArtifact, ProviderTag);
words!(PromptTag: "prompt");
artifact_ref!(PromptArtifact, PromptTag);
words!(ConfigurationTag: "configuration");
artifact_ref!(ConfigurationArtifact, ConfigurationTag);
row!(SchemaBinding {
    id: Id<'a>,
    sha256: Hex<'a>,
});
words!(ArtifactReferenceKind: "artifact" | "inventory" | "adapter" | "tool" | "model" | "provider" | "configuration" | "template" | "policy" | "resource" | "prompt" | "assurance" | "execution_receipt" | "authorization_receipt" | "unit_inventory" | "supporting_evidence" | "operand" | "destination");
artifact_ref!(ArtifactReference, ArtifactReferenceKind);
row!(RoleBinding {
    occurrence_id: Id<'a>,
    role: Id<'a>,
});
words!(LossKind: "omitted" | "redacted" | "normalized" | "unsupported" | "unknown");
row!(Loss {
    loss_id: Id<'a>,
    kind: LossKind<'a>,
    selectors: List<Id<'a>, 0, 10000, true>,
    description: Text<'a>,
});
words!(AssuranceTag: "assurance");
artifact_ref!(AssuranceArtifact, AssuranceTag);
words!(ExecutionReceiptTag: "execution_receipt");
artifact_ref!(ExecutionReceiptArtifact, ExecutionReceiptTag);
words!(AuthorizationReceiptTag: "authorization_receipt");
artifact_ref!(AuthorizationReceiptArtifact, AuthorizationReceiptTag);
words!(Determinism: "declared_deterministic" | "nondeterministic" | "unknown");
row!(TransformationNode {
    node_kind: TransformationTag<'a>,
    occurrence_id: Id<'a>,
    operation: Operation<'a>,
    observation: Observation<'a>,
    adapter: AdapterArtifact<'a>,
    tool: Option<ToolArtifact<'a>>,
    model: Option<ModelArtifact<'a>>,
    provider: Option<ProviderArtifact<'a>>,
    prompt: Option<PromptArtifact<'a>>,
    configurations: List<ConfigurationArtifact<'a>, 0, 10000, true>,
    schemas: List<SchemaBinding<'a>, 0, 10000, true>,
    resources: List<ArtifactReference<'a>, 0, 10000, true>,
    inputs: List<RoleBinding<'a>, 1, 10000, true>,
    outputs: List<RoleBinding<'a>, 1, 10000, true>,
    losses: List<Loss<'a>, 0, 10000, false>,
    assurance_report: Option<AssuranceArtifact<'a>>,
    execution_receipt: Option<ExecutionReceiptArtifact<'a>>,
    disclosure_authority: Option<AuthorizationReceiptArtifact<'a>>,
    determinism: Determinism<'a>,
    unavailable_internals: List<Text<'a>, 0, 10000, true>,
    scope_id: Id<'a>,
});
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(untagged, bound(deserialize = "'de:'a"))]
#[expect(
    clippy::large_enum_variant,
    reason = "J-PERFORMANCE: The visitor checks and discards one borrowed node at a time; boxing would allocate per transformation."
)]
enum Node<'a> {
    ArtifactNode(ArtifactNode<'a>),
    TransformationNode(TransformationNode<'a>),
}
words!(Relation: "derived" | "configuration" | "template" | "model" | "policy" | "resource" | "reference" | "support");
row!(Edge {
    edge_id: Id<'a>,
    r#from: Id<'a>,
    to: Id<'a>,
    relation: Relation<'a>,
    observation: Observation<'a>,
    role: Id<'a>,
    mapping_ids: List<Id<'a>, 0, 10000, true>,
    evidence: List<ArtifactReference<'a>, 0, 10000, true>,
});
words!(OccurrenceTag: "occurrence");
row!(WholeOccurrence {
    kind: OccurrenceTag<'a>,
});
words!(UnitTag: "unit");
words!(UnitInventoryTag: "unit_inventory");
artifact_ref!(UnitInventoryArtifact, UnitInventoryTag);
row!(GraphUnit {
    kind: UnitTag<'a>,
    unit_id: Id<'a>,
    universe: UnitInventoryArtifact<'a>,
});
words!(Utf8RangeTag: "utf8_range");
row!(Utf8Range {
    kind: Utf8RangeTag<'a>,
    start: Count,
    end: Num<1,9_007_199_254_740_991>,
});
words!(StructuredTag: "structured");
words!(Syntax: "json_pointer" | "unit_path");
row!(GraphExpression {
    kind: StructuredTag<'a>,
    syntax: Syntax<'a>,
    expression: Expression<'a>,
    source_binding: UnitInventoryArtifact<'a>,
});
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(untagged, bound(deserialize = "'de:'a"))]
enum GraphSelectorKind<'a> {
    WholeOccurrence(WholeOccurrence<'a>),
    GraphUnit(GraphUnit<'a>),
    Utf8Range(Utf8Range<'a>),
    GraphExpression(GraphExpression<'a>),
}
row!(Selector {
    selector_id: Id<'a>,
    occurrence_id: Id<'a>,
    artifact_digest: Digest<'a>,
    selection: GraphSelectorKind<'a>,
});
words!(MappingKind: "exact" | "many_to_many" | "unknown");
words!(Basis: "declared" | "checked");
row!(Mapping {
    mapping_id: Id<'a>,
    transformation_id: Id<'a>,
    kind: MappingKind<'a>,
    inputs: List<Id<'a>, 0, 10000, true>,
    outputs: List<Id<'a>, 1, 10000, true>,
    basis: Basis<'a>,
    reason: Option<Text<'a>>,
    evidence: List<ArtifactReference<'a>, 0, 10000, true>,
}, |r| if r.kind.0 == "unknown" {r.reason.is_some()} else {r.inputs.0 > 0});
words!(Declaration: "declared_complete" | "declared_partial" | "unknown");
words!(Status: "unavailable" | "denied" | "missing" | "unsupported_mapping" | "unknown");
row!(UnknownDependenciesItem {
    dependency_id: Id<'a>,
    consumer_id: Id<'a>,
    relation: Relation<'a>,
    target_occurrence_id: Option<Id<'a>>,
    status: Status<'a>,
    reason: Text<'a>,
});
words!(Dimension: "bytes" | "depth" | "occurrences" | "edges" | "units" | "paths" | "provider_visibility");
words!(GraphStatus: "within_limit" | "limit_exceeded" | "unknown");
row!(ExtractionLimitsItem {
    limit_id: Id<'a>,
    dimension: Dimension<'a>,
    limit: Count,
    observed: Option<Count>,
    status: GraphStatus<'a>,
    affected_ids: List<Id<'a>, 0, 10000, true>,
});
row!(Closure {
    declaration: Declaration<'a>,
    declared_by: Id<'a>,
    host_observed_inventory: Option<InventoryArtifact<'a>>,
    unknown_dependencies: List<UnknownDependenciesItem<'a>, 0, 50000, false>,
    extraction_limits: List<ExtractionLimitsItem<'a>, 0, 10000, false>,
});
words!(NotEstablishedTag: "not_established");
row!(GraphView {
    format: Id<'a>,
    profile: CritxReviewBounded1Tag<'a>,
    record_id: Id<'a>,
    revision: Revision,
    mission_id: Id<'a>,
    review_id: Id<'a>,
    scope: Scope<'a>,
    inventory: InventoryArtifact<'a>,
    nodes: List<Node<'a>, 1, 10000, false>,
    edges: List<Edge<'a>, 0, 50000, false>,
    units: List<Selector<'a>, 0, 10000, false>,
    mappings: List<Mapping<'a>, 0, 50000, false>,
    closure: Closure<'a>,
    created_at: Timestamp<'a>,
    authority: NotEstablishedTag<'a>,
});
words!(ReviewGraphTag: "review_graph");
record_ref!(ReviewGraphReference, ReviewGraphTag);
record_ref!(InventoryReference, InventoryTag);
words!(LensTag: "lens");
record_ref!(LensReference, LensTag);
words!(PolicyTag: "policy");
record_ref!(PolicyReference, PolicyTag);
words!(Classification: "human" | "agent" | "unknown");
words!(Authentication: "self_asserted" | "host_authenticated_assertion");
words!(AuthenticationReceiptTag: "authentication_receipt");
record_ref!(AuthenticationReceiptReference, AuthenticationReceiptTag);
row!(Principal {
    principal_id: Id<'a>,
    issuer: Id<'a>,
    subject: Id<'a>,
    classification: Classification<'a>,
    authentication: Authentication<'a>,
    authentication_evidence: List<AuthenticationReceiptReference<'a>, 0, 10000, true>,
}, |r| r.authentication.0 != "host_authenticated_assertion" || r.authentication_evidence.0 > 0);
row!(BranchStopsItem {
    root_id: Id<'a>,
    at_occurrence_id: Id<'a>,
    path_id: Id<'a>,
    reason: Text<'a>,
});
row!(VisitSelection {
    desired_depth: Num<0,64>,
    branch_stops: List<BranchStopsItem<'a>, 0, 10000, false>,
    purpose: Text<'a>,
    comfort_competence: Text<'a>,
});
record_ref!(UnitInventoryReference, UnitInventoryTag);
row!(TraversalUnit {
    kind: UnitTag<'a>,
    unit_id: Id<'a>,
    universe: UnitInventoryReference<'a>,
});
row!(TraversalExpression {
    kind: StructuredTag<'a>,
    syntax: Syntax<'a>,
    expression: Expression<'a>,
    source_binding: UnitInventoryReference<'a>,
});
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(untagged, bound(deserialize = "'de:'a"))]
enum TraversalSelectorKind<'a> {
    WholeOccurrence(WholeOccurrence<'a>),
    TraversalUnit(TraversalUnit<'a>),
    Utf8Range(Utf8Range<'a>),
    TraversalExpression(TraversalExpression<'a>),
}
row!(TraversalSelector {
    selector_id: Id<'a>,
    occurrence_id: Id<'a>,
    artifact_digest: Digest<'a>,
    selection: TraversalSelectorKind<'a>,
});
words!(Level: "opened" | "explicitly_examined" | "reviewed" | "not_examined");
words!(Conclusion: "accepted" | "concern" | "rejected" | "undecided");
words!(FindingTag: "finding");
record_ref!(FindingReference, FindingTag);
row!(ReviewedUnit {
    declaration_id: Id<'a>,
    selector: TraversalSelector<'a>,
    level: Level<'a>,
    conclusion: Option<Conclusion<'a>>,
    statement: Text<'a>,
    findings: List<FindingReference<'a>, 0, 10000, true>,
}, |r| (r.level.0 == "reviewed") == r.conclusion.is_some());
row!(Path {
    path_id: Id<'a>,
    root_id: Id<'a>,
    occurrence_ids: List<Id<'a>, 1, 65, false>,
    edge_ids: List<Id<'a>, 0, 64, false>,
});
row!(MinimumDistancesItem {
    occurrence_id: Id<'a>,
    depth: Num<0,64>,
});
row!(Depth {
    root_id: Id<'a>,
    observed_maximum: Num<0,64>,
    minimum_distances: List<MinimumDistancesItem<'a>, 1, 10000, false>,
});
words!(TraversalKind: "node" | "edge" | "dependency" | "selector");
row!(Target {
    kind: TraversalKind<'a>,
    id: Id<'a>,
});
words!(Reason: "unreviewed" | "intentionally_stopped" | "missing" | "inaccessible" | "unsupported_mapping" | "limit_exceeded" | "stale" | "invalid_derivation");
row!(Frontier {
    frontier_id: Id<'a>,
    root_id: Id<'a>,
    target: Target<'a>,
    reason: Reason<'a>,
    detail: Text<'a>,
});
words!(TraversalBasis: "declared_inventory" | "host_observed_inventory" | "unknown");
row!(Population {
    known: Count,
    total: Option<Count>,
    reviewed: Count,
    basis: TraversalBasis<'a>,
}, |r| r.basis.0 != "unknown" || r.total.is_none());
words!(ObligationType: "derivation" | "configuration" | "template" | "model" | "policy" | "resource" | "reference" | "support" | "identity" | "authority" | "integrity" | "schema" | "operand_destination" | "prohibited_operation" | "independent_human" | "mandatory_review");
row!(TypedObligationsItem {
    obligation_type: ObligationType<'a>,
    population: Population<'a>,
});
row!(Coverage {
    artifact_occurrences: Population<'a>,
    units: Population<'a>,
    edges: Population<'a>,
    typed_obligations: List<TypedObligationsItem<'a>, 0, 10000, false>,
});
words!(TraversalReferenceKind: "review_graph" | "traversal" | "inventory" | "lens" | "policy" | "finding" | "supporting_evidence" | "authentication_receipt" | "justification" | "unit_inventory");
record_ref!(TraversalEvidenceRef, TraversalReferenceKind);
words!(JustificationTag: "justification");
record_ref!(JustificationReference, JustificationTag);
words!(TraversalStatus: "current" | "superseded");
words!(TraversalTag: "traversal");
record_ref!(TraversalReference, TraversalTag);
words!(NonFormalReviewDeclarationTag: "non_formal_review_declaration");
row!(TraversalView {
    format: Id<'a>,
    profile: CritxReviewBounded1Tag<'a>,
    record_id: Id<'a>,
    revision: Revision,
    mission_id: Id<'a>,
    review_id: Id<'a>,
    graph: ReviewGraphReference<'a>,
    graph_inventory: InventoryReference<'a>,
    roots: List<Id<'a>, 1, 256, true>,
    lens: Option<LensReference<'a>>,
    policy: Option<PolicyReference<'a>>,
    reviewer: Principal<'a>,
    selection: VisitSelection<'a>,
    reviewed_units: List<ReviewedUnit<'a>, 1, 10000, false>,
    paths: List<Path<'a>, 0, 10000, false>,
    depths: List<Depth<'a>, 1, 256, false>,
    frontier: List<Frontier<'a>, 0, 50000, false>,
    coverage: Coverage<'a>,
    supporting_evidence: List<TraversalEvidenceRef<'a>, 0, 10000, true>,
    justifications: List<JustificationReference<'a>, 0, 10000, true>,
    created_at: Timestamp<'a>,
    status: TraversalStatus<'a>,
    supersedes: Option<TraversalReference<'a>>,
    assurance: NonFormalReviewDeclarationTag<'a>,
    authority: NotEstablishedTag<'a>,
});
words!(RiskKind: "claim" | "action");
words!(Consequence: "routine" | "consequential" | "severe");
record_ref!(OperandReference, OperandTag);
record_ref!(DestinationReference, DestinationTag);
row!(RiskScope {
    scope_id: Id<'a>,
    kind: RiskKind<'a>,
    statement: Text<'a>,
    consequence: Consequence<'a>,
    operands: List<OperandReference<'a>, 1, 10000, true>,
    destinations: List<DestinationReference<'a>, 0, 10000, true>,
}, |r| r.kind.0 != "action" || r.destinations.0 > 0);
words!(DeterministicRulesTag: "deterministic_rules");
words!(ImplementationTag: "implementation");
record_ref!(ImplementationReference, ImplementationTag);
words!(RulesTag: "rules");
record_ref!(RulesReference, RulesTag);
record_ref!(ConfigurationReference, ConfigurationTag);
row!(Evaluator {
    mode: DeterministicRulesTag<'a>,
    implementation: ImplementationReference<'a>,
    rules: RulesReference<'a>,
    configuration: ConfigurationReference<'a>,
});
row!(RiskPopulation {
    known: Count,
    total: Option<Count>,
    unreviewed: Count,
    missing: Count,
    basis: TraversalBasis<'a>,
}, |r| r.basis.0 != "unknown" || r.total.is_none());
row!(RiskTypedObligationsItem {
    obligation_type: ObligationType<'a>,
    population: RiskPopulation<'a>,
});
row!(Populations {
    artifact_occurrences: RiskPopulation<'a>,
    units: RiskPopulation<'a>,
    edges: RiskPopulation<'a>,
    typed_obligations: List<RiskTypedObligationsItem<'a>, 0, 10000, false>,
});
words!(Relevance: "relevant" | "not_relevant" | "unknown");
words!(RiskConsequence: "routine" | "consequential" | "severe" | "unknown");
words!(Freshness: "current" | "stale" | "expired" | "unknown");
words!(SensitiveData: "present" | "absent" | "unknown");
row!(Gap {
    gap_id: Id<'a>,
    frontier_ids: List<Id<'a>, 0, 10000, true>,
    occurrence_ids: List<Id<'a>, 0, 10000, true>,
    selector_ids: List<Id<'a>, 0, 10000, true>,
    dependency_ids: List<Id<'a>, 0, 10000, true>,
    reason: Reason<'a>,
    relevance: Relevance<'a>,
    consequence: RiskConsequence<'a>,
    freshness: Freshness<'a>,
    sensitive_data: SensitiveData<'a>,
    external_effects: SensitiveData<'a>,
    provenance_uncertainty: Text<'a>,
    missing_transformation_evidence: List<Id<'a>, 0, 10000, true>,
});
words!(FindingKind: "review_gap" | "provenance" | "transformation" | "freshness" | "identity" | "authority" | "integrity" | "scope" | "sensitive_data" | "external_effect" | "policy");
words!(FindingResult: "satisfied" | "concern" | "blocking" | "unknown" | "advisory");
words!(RiskReferenceKind: "review_graph" | "traversal" | "risk" | "policy" | "rules" | "implementation" | "configuration" | "evidence" | "justification" | "native_decision" | "advisory_assessment" | "operand" | "destination");
record_ref!(RiskEvidenceRef, RiskReferenceKind);
row!(Finding {
    finding_id: Id<'a>,
    rule_id: Id<'a>,
    kind: FindingKind<'a>,
    gap_ids: List<Id<'a>, 0, 10000, true>,
    obligation_ids: List<Id<'a>, 0, 10000, true>,
    result: FindingResult<'a>,
    explanation: Text<'a>,
    evidence: List<RiskEvidenceRef<'a>, 0, 10000, true>,
});
words!(EvidenceTag: "evidence");
record_ref!(EvidenceReference, EvidenceTag);
words!(Method: "validated_test" | "bound_formal_result" | "equivalent_current_review" | "independent_assessment" | "scoped_source_exclusion");
row!(Evidence {
    evidence_id: Id<'a>,
    artifact: EvidenceReference<'a>,
    method: Method<'a>,
    gap_ids: List<Id<'a>, 1, 10000, true>,
    obligation_ids: List<Id<'a>, 1, 10000, true>,
    selector_ids: List<Id<'a>, 0, 10000, true>,
    coverage: Text<'a>,
    limitations: Text<'a>,
    freshness: Freshness<'a>,
});
words!(Class: "non_waivable" | "justifiable_review_gap" | "advisory");
words!(Disposition: "satisfied" | "unmet" | "unknown" | "justification_pending" | "justified" | "reported_advisory");
words!(NativeDecisionTag: "native_decision");
record_ref!(NativeDecisionReference, NativeDecisionTag);
row!(Obligation {
    obligation_id: Id<'a>,
    r#type: ObligationType<'a>,
    policy_rule_id: Id<'a>,
    class: Class<'a>,
    gap_ids: List<Id<'a>, 0, 10000, true>,
    finding_ids: List<Id<'a>, 0, 10000, true>,
    evidence_ids: List<Id<'a>, 0, 10000, true>,
    disposition: Disposition<'a>,
    justification: Option<JustificationReference<'a>>,
    native_decision: Option<NativeDecisionReference<'a>>,
    explanation: Text<'a>,
}, |r| (!matches!(r.r#type.0,"identity"|"authority"|"integrity"|"schema"|"operand_destination"|"prohibited_operation"|"independent_human"|"mandatory_review") || r.class.0 == "non_waivable") && match r.class.0 {
 "non_waivable" => matches!(r.disposition.0,"satisfied"|"unmet"|"unknown") && r.justification.is_none(),
 "advisory" => r.disposition.0 == "reported_advisory" && r.justification.is_none() && r.native_decision.is_none(),
 _ => match r.disposition.0 { "justified"|"justification_pending" => r.justification.is_some() && r.evidence_ids.0>0 && r.gap_ids.0>0 && (r.disposition.0!="justified" || r.native_decision.is_some()), "reported_advisory"=>false,_=>true }
 });
words!(AdvisoryAssessmentTag: "advisory_assessment");
record_ref!(AdvisoryAssessmentReference, AdvisoryAssessmentTag);
words!(AdvisoryOnlyTag: "advisory_only");
row!(Advice {
    artifact: AdvisoryAssessmentReference<'a>,
    assessor_id: Id<'a>,
    classification: Classification<'a>,
    scope_id: Id<'a>,
    gap_ids: List<Id<'a>, 0, 10000, true>,
    limitations: Text<'a>,
    r#use: AdvisoryOnlyTag<'a>,
});
words!(RiskTag: "risk");
record_ref!(RiskReference, RiskTag);
row!(RiskView {
    format: Id<'a>,
    profile: CritxReviewBounded1Tag<'a>,
    record_id: Id<'a>,
    revision: Revision,
    mission_id: Id<'a>,
    review_id: Id<'a>,
    graph: ReviewGraphReference<'a>,
    traversal: TraversalReference<'a>,
    scope: RiskScope<'a>,
    policy: PolicyReference<'a>,
    evaluator: Evaluator<'a>,
    populations: Populations<'a>,
    gaps: List<Gap<'a>, 0, 50000, false>,
    findings: List<Finding<'a>, 0, 10000, false>,
    compensating_evidence: List<Evidence<'a>, 0, 10000, false>,
    obligations: List<Obligation<'a>, 1, 10000, false>,
    advisory_assessments: List<Advice<'a>, 0, 10000, false>,
    created_at: Timestamp<'a>,
    status: TraversalStatus<'a>,
    supersedes: Option<RiskReference<'a>>,
    authority: NotEstablishedTag<'a>,
});
row!(Gaps { format: Id<'a>, record_id: Id<'a>, revision: Revision, risk_digest: Digest<'a>, gap_ids: List<Id<'a>,0,10000,true>, obligation_ids: List<Id<'a>,0,10000,true> });

pub(super) fn decode(kind: ReviewRecordKind, value: &Value) -> Result<(), ReviewError> {
    match kind {
        ReviewRecordKind::Graph => super::super::decode_shape::<GraphView<'_>>(value).map(drop),
        ReviewRecordKind::Traversal => {
            super::super::decode_shape::<TraversalView<'_>>(value).map(drop)
        }
        ReviewRecordKind::Risk => super::super::decode_shape::<RiskView<'_>>(value).map(drop),
        ReviewRecordKind::Gaps => super::super::decode_shape::<Gaps<'_>>(value).map(drop),
    }
    .map_err(|e| ReviewError::Invalid {
        code: "review_view_shape",
        id: e.pointer,
    })
}

#[test]
fn only_gaps_admit_unknown_consequences() {
    for (word, scope, gap) in [
        ("consequential", true, true),
        ("severe", true, true),
        ("high_consequence", false, false),
        ("unknown", false, true),
    ] {
        let value = Value::from(word);
        assert_eq!(Consequence::deserialize(&value).is_ok(), scope, "{word}");
        assert_eq!(RiskConsequence::deserialize(&value).is_ok(), gap, "{word}");
    }
}
