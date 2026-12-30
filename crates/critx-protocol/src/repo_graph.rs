//! Observed repository facts and independently authored architectural declarations. Implements: FND-10.

use crate::{
    P,
    add::AddAuthorityBoundary,
    evidence::{
        bound, closed_object, conflict, id, key, malformed, nested, ordered, present, prose,
        repository_record, strings, token,
    },
    span::{CitationBudget, SessionSpanRef, citations},
};
use critx_wire::{Bytes, JsonLimits, Key, Sha256Hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod resolve;
pub use resolve::{Origin, ResolvedGraph, ResolvedRelation, Trace, resolve, trace};

pub const REPO_GRAPH_FORMAT: &str = "critx.repo-graph/2";
pub const REPO_GRAPH_SCHEMA: &[u8] = include_bytes!("../schemas/repo-graph.schema.json");
pub const MAX_REPO_GRAPH_BYTES: usize = 16 * 1024 * 1024;
const MAX_NODES: usize = 32_768;
const MAX_SUBSYSTEMS: usize = 512;
// Resolving a declaration adds relations only. Each subsystem adds one node.
const _: () = assert!(MAX_NODES + MAX_SUBSYSTEMS <= 65_536);

const REPO_GRAPH_LIMITS: JsonLimits = JsonLimits {
    max_bytes: MAX_REPO_GRAPH_BYTES,
    max_nodes: 2_097_152,
    max_depth: 16,
    max_container_entries: 131_072,
    max_string_bytes: 4096,
};

repository_record!(
    RepoGraph,
    REPO_GRAPH_FORMAT,
    REPO_GRAPH_LIMITS,
    "/limits/repo_graph/max_bytes",
    GraphNode,
    SymbolEntry,
    GraphEdge,
    BuildTarget,
    InputBinding,
    UnresolvedInput
);

pub const GRAPH_OVERLAY_FORMAT: &str = "critx.repo-graph-overlay/1";
pub const GRAPH_OVERLAY_SCHEMA: &[u8] = include_bytes!("../schemas/repo-graph-overlay.schema.json");
pub const MAX_GRAPH_OVERLAY_BYTES: usize = 4 * 1024 * 1024;
const GRAPH_OVERLAY_LIMITS: JsonLimits = JsonLimits {
    max_bytes: MAX_GRAPH_OVERLAY_BYTES,
    max_nodes: 524_288,
    max_depth: 16,
    max_container_entries: 16_384,
    max_string_bytes: 4096,
};

repository_record!(
    GraphOverlay,
    GRAPH_OVERLAY_FORMAT,
    GRAPH_OVERLAY_LIMITS,
    "/limits/graph_overlay/max_bytes",
    OverlaySubsystem,
    BoundAnnotation,
    DeclaredLink,
    DeclaredInput,
    SessionSpanRef
);

// Declaration order follows the wire tokens for lexicographic set comparisons.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Asset,
    Contract,
    GsnGoal,
    GsnSolution,
    Module,
    Package,
    Requirement,
    Subsystem,
    Target,
    Test,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Contains,
    DeclaredLink,
    DependsOn,
    EvidencesGoal,
    ImplementsRequirement,
    Imports,
    ReadsInput,
    VerifiesRequirement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetScope {
    Bench,
    Bin,
    BuildScript,
    Doc,
    Gate,
    Lib,
    Test,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    BuildRead,
    Catalog,
    Embed,
    Fixture,
    PathModule,
    Policy,
    RerunIfChanged,
    Runtime,
    Source,
    Template,
    WorkspaceConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapKind {
    Ambiguous,
    Dynamic,
    Missing,
    Unowned,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Author {
    Agent,
    Human,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    Allows,
    ArchitecturalContract,
    DependsOn,
    Forbids,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnotationStatus {
    Fresh,
    Stale,
    TargetMissing,
    Unbound,
}

closed_object! {
    #[derive(Eq)]
    pub struct RepoGraph {
        pub format: String,
        pub workspace_id: String,
        pub manifest_sha256: Sha256Hex,
        pub include_roots: Vec<Key>,
        pub complete: bool,
        pub omitted_sources: Vec<Key>,
        pub nodes: Vec<GraphNode>,
        pub edges: Vec<GraphEdge>,
        pub targets: Vec<BuildTarget>,
        pub inputs: Vec<InputBinding>,
        pub unresolved: Vec<UnresolvedInput>,
        #[serde(deserialize_with = "nested")]
        pub authority_boundary: AddAuthorityBoundary,
    }
}

closed_object! {
    #[derive(Eq)]
    pub struct GraphOverlay {
        pub format: String,
        pub workspace_id: String,
        pub subsystems: Vec<OverlaySubsystem>,
        pub annotations: Vec<BoundAnnotation>,
        pub links: Vec<DeclaredLink>,
        pub inputs: Vec<DeclaredInput>,
        #[serde(deserialize_with = "nested")]
        pub authority_boundary: AddAuthorityBoundary,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct GraphNode {
        pub id: String,
        #[serde(deserialize_with = "token")]
        pub kind: NodeKind,
        pub label: String,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub source: Option<Bytes>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub line: Option<u32>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub language: Option<String>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub package: Option<String>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub summary: Option<String>,
        pub symbols: Vec<SymbolEntry>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct SymbolEntry {
        pub name: String,
        pub kind: String,
        pub line: u32,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct GraphEdge {
        pub id: String,
        pub from: String,
        pub to: String,
        #[serde(deserialize_with = "token")]
        pub kind: EdgeKind,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct BuildTarget {
        pub id: String,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub package: Option<String>,
        pub name: String,
        #[serde(deserialize_with = "token")]
        pub scope: TargetScope,
        pub triple: String,
        pub features: Vec<String>,
        pub default_features: bool,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub entry: Option<String>,
        pub profile: String,
    }
}

closed_object! {
    plain #[derive(Eq, PartialOrd, Ord)]
    pub struct InputBinding {
        pub target_id: String,
        pub source_id: String,
        #[serde(deserialize_with = "token")]
        pub kind: InputKind,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub site_id: Option<String>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub line: Option<u32>,
    }
}

closed_object! {
    plain #[derive(Eq, PartialOrd, Ord)]
    pub struct UnresolvedInput {
        pub source_id: String,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub target_id: Option<String>,
        #[serde(deserialize_with = "token")]
        pub reason: GapKind,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct OverlaySubsystem {
        pub id: String,
        pub title: String,
        pub summary: String,
        pub members: Vec<String>,
        pub invariants: Vec<String>,
        pub closed: bool,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct BoundAnnotation {
        pub id: String,
        pub target_id: String,
        #[serde(deserialize_with = "token")]
        pub author: Author,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        pub summary: String,
        pub invariants: Vec<String>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub bound_sha256: Option<Sha256Hex>,
        #[serde(deserialize_with = "citations")]
        pub citations: Vec<SessionSpanRef>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct DeclaredLink {
        pub id: String,
        pub from: String,
        pub to: String,
        #[serde(deserialize_with = "token")]
        pub relation: Relation,
        pub rationale: String,
        #[serde(deserialize_with = "token")]
        pub author: Author,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct DeclaredInput {
        pub id: String,
        pub target_id: String,
        pub key: Key,
        pub tree: bool,
        #[serde(deserialize_with = "token")]
        pub kind: InputKind,
        pub rationale: String,
        #[serde(deserialize_with = "token")]
        pub author: Author,
    }
}

fn positive(line: Option<u32>, at: &str) -> P<()> {
    if line == Some(0) {
        return Err(malformed(format!("{at}/line")));
    }
    Ok(())
}

fn keys(rows: &[Key], max: usize, limit: &str, at: &str) -> P<()> {
    bound(rows.len(), max, limit, at)?;
    ordered(rows, |a, b| a < b, at)?;
    for (i, k) in rows.iter().enumerate() {
        key(k, &format!("{at}/{i}"))?;
    }
    Ok(())
}

type Nodes<'a> = BTreeMap<&'a str, &'a GraphNode>;

fn endpoint<'a>(nodes: &Nodes<'a>, name: &str, at: &str) -> P<&'a GraphNode> {
    id(name, at)?;
    nodes.get(name).copied().ok_or_else(|| conflict(at))
}

fn require_kind(nodes: &Nodes<'_>, name: &str, expected: NodeKind, at: &str) -> P<()> {
    if endpoint(nodes, name, at)?.kind != expected {
        return Err(conflict(at));
    }
    Ok(())
}

fn require_source(nodes: &Nodes<'_>, name: &str, at: &str) -> P<()> {
    if endpoint(nodes, name, at)?.original().is_none() {
        return Err(conflict(at));
    }
    Ok(())
}

impl GraphNode {
    fn original(&self) -> Option<&Bytes> {
        match self.kind {
            NodeKind::Target | NodeKind::GsnGoal | NodeKind::GsnSolution => None,
            _ => self.source.as_ref(),
        }
    }

    fn check(&self, at: &str) -> P<()> {
        id(&self.id, &format!("{at}/id"))?;
        if self.kind == NodeKind::Subsystem {
            return Err(conflict(format!("{at}/kind")));
        }
        prose(&self.label, 256, &format!("{at}/label"))?;
        if let Some(source) = &self.source {
            if self.kind == NodeKind::Target {
                return Err(conflict(format!("{at}/source")));
            }
            key(&source.key, &format!("{at}/source/key"))?;
        } else if matches!(
            self.kind,
            NodeKind::Module | NodeKind::Package | NodeKind::Contract | NodeKind::Asset
        ) {
            return Err(conflict(format!("{at}/source")));
        }
        positive(self.line, at)?;
        if let Some(language) = &self.language {
            prose(language, 256, &format!("{at}/language"))?;
        }
        if let Some(summary) = &self.summary {
            prose(summary, 4096, &format!("{at}/summary"))?;
        }
        let site = format!("{at}/symbols");
        bound(
            self.symbols.len(),
            4096,
            "repo_graph/max_module_symbols",
            &site,
        )?;
        if !self.symbols.is_empty() && self.kind != NodeKind::Module {
            return Err(conflict(site));
        }
        ordered(
            &self.symbols,
            |a, b| (a.line, &a.kind, &a.name) < (b.line, &b.kind, &b.name),
            &site,
        )?;
        for (i, symbol) in self.symbols.iter().enumerate() {
            let at = format!("{site}/{i}");
            positive(Some(symbol.line), &at)?;
            prose(&symbol.kind, 256, &format!("{at}/kind"))?;
            prose(&symbol.name, 256, &format!("{at}/name"))?;
        }
        Ok(())
    }
}

impl GraphEdge {
    /// Logical identity excludes the producer's display ID.
    #[must_use]
    pub fn identity(&self) -> (EdgeKind, &str, &str, Option<&str>) {
        (self.kind, &self.from, &self.to, self.detail.as_deref())
    }

    /// Stable ID for producers without a short named edge.
    ///
    /// # Errors
    /// The logical tuple cannot be encoded.
    pub fn derived_id(&self) -> P<String> {
        let bytes = critx_wire::canonical_json_bytes(&self.identity())?;
        Ok(format!("edge:{}", critx_wire::sha256_hex(&bytes)))
    }

    fn check(&self, nodes: &Nodes<'_>, at: &str) -> P<()> {
        use NodeKind::{GsnGoal, GsnSolution, Module, Requirement, Test};
        id(&self.id, &format!("{at}/id"))?;
        if let Some(detail) = &self.detail {
            prose(detail, 4096, &format!("{at}/detail"))?;
        }
        let from = endpoint(nodes, &self.from, &format!("{at}/from"))?;
        let to = endpoint(nodes, &self.to, &format!("{at}/to"))?;
        let allowed = match self.kind {
            EdgeKind::Contains | EdgeKind::DependsOn | EdgeKind::Imports => true,
            EdgeKind::ImplementsRequirement => from.kind == Module && to.kind == Requirement,
            EdgeKind::VerifiesRequirement => {
                matches!(from.kind, Module | Test) && to.kind == Requirement
            }
            EdgeKind::EvidencesGoal => match to.kind {
                GsnSolution => from.original().is_some() && to.source.is_some(),
                GsnGoal => {
                    from.kind == GsnGoal || (from.kind == GsnSolution && from.source.is_some())
                }
                _ => false,
            },
            EdgeKind::DeclaredLink | EdgeKind::ReadsInput => false,
        };
        if !allowed {
            return Err(conflict(format!("{at}/kind")));
        }
        Ok(())
    }
}

impl RepoGraph {
    /// # Errors
    /// Rejects inconsistent originals, ordering, endpoints, containment or limits.
    pub fn validate(&self) -> P<()> {
        resolve(self, None).map(|_| ())
    }

    fn index(&self) -> P<Nodes<'_>> {
        self.check_header()?;
        keys(
            &self.include_roots,
            64,
            "repo_graph/max_include_roots",
            "/include_roots",
        )?;
        keys(
            &self.omitted_sources,
            16_384,
            "repo_graph/max_omitted_sources",
            "/omitted_sources",
        )?;
        bound(
            self.nodes.len(),
            MAX_NODES,
            "repo_graph/max_nodes",
            "/nodes",
        )?;
        bound(
            self.targets.len(),
            4096,
            "repo_graph/max_targets",
            "/targets",
        )?;
        bound(
            self.edges.len().saturating_add(self.inputs.len()),
            131_072,
            "repo_graph/max_edges_inputs",
            "/edges",
        )?;
        bound(
            self.unresolved.len(),
            16_384,
            "repo_graph/max_unresolved",
            "/unresolved",
        )?;
        ordered(&self.nodes, |a, b| a.id < b.id, "/nodes")?;
        ordered(&self.edges, |a, b| a.id < b.id, "/edges")?;
        ordered(&self.targets, |a, b| a.id < b.id, "/targets")?;
        ordered(&self.inputs, |a, b| a < b, "/inputs")?;
        ordered(&self.unresolved, |a, b| a < b, "/unresolved")?;

        let mut nodes = BTreeMap::new();
        let mut originals = crate::evidence::Bindings::default();
        let mut symbols = 0usize;
        for (i, node) in self.nodes.iter().enumerate() {
            let at = format!("/nodes/{i}");
            node.check(&at)?;
            if let Some(bytes) = &node.source {
                originals.raw(bytes, &format!("{at}/source"))?;
            }
            symbols = symbols.saturating_add(node.symbols.len());
            bound(
                symbols,
                65_536,
                "repo_graph/max_symbols",
                &format!("{at}/symbols"),
            )?;
            nodes.insert(node.id.as_str(), node);
        }
        for (i, node) in self.nodes.iter().enumerate() {
            if let Some(name) = &node.package {
                require_kind(
                    &nodes,
                    name,
                    NodeKind::Package,
                    &format!("/nodes/{i}/package"),
                )?;
            }
        }
        let mut identities = BTreeSet::new();
        for (i, edge) in self.edges.iter().enumerate() {
            let at = format!("/edges/{i}");
            edge.check(&nodes, &at)?;
            if nodes.contains_key(edge.id.as_str()) || !identities.insert(edge.identity()) {
                return Err(conflict(at));
            }
        }
        self.check_targets(&nodes)?;
        Ok(nodes)
    }

    fn check_targets(&self, nodes: &Nodes<'_>) -> P<()> {
        for (i, target) in self.targets.iter().enumerate() {
            let at = format!("/targets/{i}");
            let node = endpoint(nodes, &target.id, &format!("{at}/id"))?;
            if node.kind != NodeKind::Target {
                return Err(conflict(format!("{at}/id")));
            }
            if let Some(package) = &target.package {
                require_kind(nodes, package, NodeKind::Package, &format!("{at}/package"))?;
            }
            if node.package.is_some() && node.package != target.package {
                return Err(conflict(format!("{at}/package")));
            }
            if let Some(entry) = &target.entry {
                require_kind(nodes, entry, NodeKind::Module, &format!("{at}/entry"))?;
            }
            prose(&target.name, 256, &format!("{at}/name"))?;
            prose(&target.triple, 256, &format!("{at}/triple"))?;
            prose(&target.profile, 256, &format!("{at}/profile"))?;
            strings(
                &target.features,
                128,
                256,
                "repo_graph/max_features",
                &format!("{at}/features"),
            )?;
        }
        if self.targets.len()
            != self
                .nodes
                .iter()
                .filter(|n| n.kind == NodeKind::Target)
                .count()
        {
            return Err(conflict("/targets"));
        }
        for (i, input) in self.inputs.iter().enumerate() {
            let at = format!("/inputs/{i}");
            require_kind(
                nodes,
                &input.target_id,
                NodeKind::Target,
                &format!("{at}/target_id"),
            )?;
            require_source(nodes, &input.source_id, &format!("{at}/source_id"))?;
            if let Some(site) = &input.site_id {
                require_source(nodes, site, &format!("{at}/site_id"))?;
            }
            positive(input.line, &at)?;
        }
        for (i, gap) in self.unresolved.iter().enumerate() {
            let at = format!("/unresolved/{i}");
            require_source(nodes, &gap.source_id, &format!("{at}/source_id"))?;
            if let Some(target) = &gap.target_id {
                require_kind(nodes, target, NodeKind::Target, &format!("{at}/target_id"))?;
            }
        }
        Ok(())
    }
}

impl GraphOverlay {
    /// Check authored rows without requiring a snapshot. External references
    /// are checked by [`resolve`].
    ///
    /// # Errors
    /// A declaration violates a limit, ordering, identity or containment rule.
    pub fn validate(&self) -> P<()> {
        self.check_rows()?;
        resolve::containment(
            self.subsystems.iter().flat_map(|group| {
                group
                    .members
                    .iter()
                    .map(|member| (group.id.as_str(), member.as_str()))
            }),
            "/subsystems",
        )
    }

    fn check_rows(&self) -> P<()> {
        self.check_header()?;
        bound(
            self.subsystems.len(),
            MAX_SUBSYSTEMS,
            "graph_overlay/max_subsystems",
            "/subsystems",
        )?;
        bound(
            self.annotations.len(),
            4096,
            "graph_overlay/max_annotations",
            "/annotations",
        )?;
        bound(self.links.len(), 8192, "graph_overlay/max_links", "/links")?;
        bound(
            self.inputs.len(),
            4096,
            "graph_overlay/max_inputs",
            "/inputs",
        )?;
        ordered(&self.subsystems, |a, b| a.id < b.id, "/subsystems")?;
        ordered(&self.annotations, |a, b| a.id < b.id, "/annotations")?;
        ordered(&self.links, |a, b| a.id < b.id, "/links")?;
        ordered(&self.inputs, |a, b| a.id < b.id, "/inputs")?;
        let mut memberships = 0usize;
        let mut ids = BTreeSet::new();
        for (i, group) in self.subsystems.iter().enumerate() {
            let at = format!("/subsystems/{i}");
            id(&group.id, &format!("{at}/id"))?;
            ids.insert(&group.id);
            prose(&group.title, 256, &format!("{at}/title"))?;
            prose(&group.summary, 4096, &format!("{at}/summary"))?;
            memberships = memberships.saturating_add(group.members.len());
            bound(
                memberships,
                16_384,
                "graph_overlay/max_memberships",
                &format!("{at}/members"),
            )?;
            strings(
                &group.members,
                16_384,
                128,
                "graph_overlay/max_memberships",
                &format!("{at}/members"),
            )?;
            invariants(&group.invariants, &at)?;
        }
        let mut citations = CitationBudget::default();
        for (i, note) in self.annotations.iter().enumerate() {
            let at = format!("/annotations/{i}");
            id(&note.id, &format!("{at}/id"))?;
            if !ids.insert(&note.id) {
                return Err(conflict(format!("{at}/id")));
            }
            id(&note.target_id, &format!("{at}/target_id"))?;
            if let Some(role) = &note.role {
                prose(role, 256, &format!("{at}/role"))?;
            }
            prose(&note.summary, 4096, &format!("{at}/summary"))?;
            invariants(&note.invariants, &at)?;
            let site = format!("{at}/citations");
            bound(
                note.citations.len(),
                16,
                "graph_overlay/max_citations",
                &site,
            )?;
            ordered(&note.citations, |a, b| a < b, &site)?;
            for (j, span) in note.citations.iter().enumerate() {
                citations.charge_at(span, &format!("{site}/{j}"))?;
            }
        }
        for (i, link) in self.links.iter().enumerate() {
            let at = format!("/links/{i}");
            id(&link.id, &format!("{at}/id"))?;
            if !ids.insert(&link.id) {
                return Err(conflict(format!("{at}/id")));
            }
            id(&link.from, &format!("{at}/from"))?;
            id(&link.to, &format!("{at}/to"))?;
            prose(&link.rationale, 4096, &format!("{at}/rationale"))?;
        }
        for (i, input) in self.inputs.iter().enumerate() {
            let at = format!("/inputs/{i}");
            id(&input.id, &format!("{at}/id"))?;
            if !ids.insert(&input.id) {
                return Err(conflict(format!("{at}/id")));
            }
            id(&input.target_id, &format!("{at}/target_id"))?;
            key(&input.key, &format!("{at}/key"))?;
            prose(&input.rationale, 4096, &format!("{at}/rationale"))?;
        }
        Ok(())
    }
}

fn invariants(values: &[String], at: &str) -> P<()> {
    strings(
        values,
        64,
        4096,
        "graph_overlay/max_invariants",
        &format!("{at}/invariants"),
    )
}

#[test]
fn golden_handoff_uses_one_snapshot() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{add::AddBundle, repo_brief::RepoBrief, span::verify_batch};
    use critx_wire::{ArtifactSet, Limits, SealedArtifact, sha256_hex};
    let limits = Limits::default();
    let graph_bytes = include_bytes!("../tests/golden/repo-graph.json");
    let overlay_bytes = include_bytes!("../tests/golden/repo-graph-overlay.json");
    let brief_bytes = include_bytes!("../tests/golden/repo-brief.json");
    let graph = RepoGraph::decode(graph_bytes, &limits)?;
    let overlay = GraphOverlay::decode(overlay_bytes, &limits)?;
    let brief = RepoBrief::decode(brief_bytes, &limits)?;
    let bundle = AddBundle::decode(include_bytes!("../tests/golden/add-bundle.json"), &limits)?;
    assert_eq!(graph.encode()?, graph_bytes);
    assert_eq!(overlay.encode()?, overlay_bytes);
    assert_eq!(brief.encode()?, brief_bytes);
    assert_eq!(bundle.repo_graph.sha256, sha256_hex(graph_bytes));
    assert_eq!(brief.graph_sha256, bundle.repo_graph.sha256);
    assert_eq!(brief.overlay_sha256, Some(sha256_hex(overlay_bytes)));
    assert_eq!(brief.manifest_sha256, graph.manifest_sha256);
    let view = resolve(&graph, Some(&overlay))?;
    assert_eq!(view.graph(), &graph);
    assert_eq!(view.overlay(), Some(&overlay));
    assert_eq!(view.relations().len(), 8);
    assert_eq!(
        view.annotations().get("note"),
        Some(&AnnotationStatus::Fresh)
    );
    let source = b"pub fn read() {}\n";
    assert_eq!(
        view.current_digests().get("module"),
        Some(&sha256_hex(source))
    );
    assert!(trace(&view).passes);
    let edge = graph.edges.first().ok_or("missing edge")?;
    let mut renamed = edge.clone();
    renamed.id = "renamed".into();
    assert_eq!(edge.derived_id()?, renamed.derived_id()?);
    let originals = ArtifactSet::new(
        &[SealedArtifact {
            key: "src/lib.rs",
            bytes: source,
        }],
        limits.artifacts,
    )?;
    let note = overlay.annotations.first().ok_or("missing note")?;
    verify_batch(&note.citations, &originals)?;
    let span = note.citations.first().ok_or("missing citation")?;
    assert_eq!(&SessionSpanRef::decode(&span.encode()?, &limits)?, span);
    Ok(())
}
