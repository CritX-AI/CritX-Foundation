//! Pure snapshot join and trace closure. Implements: FND-10.

use super::{
    AnnotationStatus, BoundAnnotation, DeclaredInput, DeclaredLink, EdgeKind, GraphEdge,
    GraphOverlay, InputBinding, NodeKind, Nodes, OverlaySubsystem, RepoGraph, require_kind,
};
use crate::{
    P,
    evidence::{bound, conflict},
    formal,
};
use critx_wire::{Sha256Hex, canonical_json_bytes, sha256_hex};
use std::collections::{BTreeMap, BTreeSet};

/// Retain the defining row of every relationship. Only observed edges earn trace credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin<'a> {
    Observed(&'a GraphEdge),
    Binding(&'a InputBinding),
    Membership(&'a OverlaySubsystem),
    Link(&'a DeclaredLink),
    Declaration(&'a DeclaredInput),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedRelation<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub kind: EdgeKind,
    pub origin: Origin<'a>,
}

/// A validated join borrows both originals. Its derived arrays are read-only.
#[derive(Debug)]
pub struct ResolvedGraph<'a> {
    graph: &'a RepoGraph,
    overlay: Option<&'a GraphOverlay>,
    relations: Vec<ResolvedRelation<'a>>,
    statuses: BTreeMap<&'a str, AnnotationStatus>,
    digests: BTreeMap<&'a str, Sha256Hex>,
}

impl<'a> ResolvedGraph<'a> {
    #[must_use]
    pub fn graph(&self) -> &'a RepoGraph {
        self.graph
    }

    #[must_use]
    pub fn overlay(&self) -> Option<&'a GraphOverlay> {
        self.overlay
    }

    #[must_use]
    pub fn relations(&self) -> &[ResolvedRelation<'a>] {
        &self.relations
    }

    /// Note ID to recomputed status, including commentary and missing targets.
    #[must_use]
    pub fn annotations(&self) -> &BTreeMap<&'a str, AnnotationStatus> {
        &self.statuses
    }

    /// Current bindings for present annotation targets, by target ID.
    #[must_use]
    pub fn current_digests(&self) -> &BTreeMap<&'a str, Sha256Hex> {
        &self.digests
    }

    fn annotate(
        &mut self,
        note: &'a BoundAnnotation,
        nodes: &Nodes<'_>,
        groups: &BTreeMap<&str, &OverlaySubsystem>,
    ) -> P<()> {
        let target = note.target_id.as_str();
        // Many notes can cite one large row. Hash that row at most once.
        if !self.digests.contains_key(target) {
            let hash = if let Some(node) = nodes.get(target) {
                if node.kind == NodeKind::Target {
                    let targets = &self.graph.targets;
                    let definition = targets
                        .binary_search_by(|row| row.id.as_str().cmp(target))
                        .ok()
                        .and_then(|index| targets.get(index))
                        .ok_or_else(|| conflict("/targets"))?;
                    sha256_hex(&canonical_json_bytes(definition)?)
                } else if let Some(source) = &node.source {
                    source.sha256.clone()
                } else {
                    sha256_hex(&canonical_json_bytes(*node)?)
                }
            } else if let Some(group) = groups.get(target) {
                sha256_hex(&canonical_json_bytes(*group)?)
            } else {
                self.statuses
                    .insert(&note.id, AnnotationStatus::TargetMissing);
                return Ok(());
            };
            self.digests.insert(target, hash);
        }
        let status =
            AnnotationStatus::classify(note.bound_sha256.as_ref(), self.digests.get(target));
        self.statuses.insert(&note.id, status);
        Ok(())
    }

    fn join(&mut self, overlay: &'a GraphOverlay, nodes: &Nodes<'a>) -> P<()> {
        overlay.check_rows()?;
        if self.graph.workspace_id != overlay.workspace_id {
            return Err(conflict("/workspace_id"));
        }
        let groups: BTreeMap<_, _> = overlay
            .subsystems
            .iter()
            .map(|g| (g.id.as_str(), g))
            .collect();
        let exists = |name: &str| nodes.contains_key(name) || groups.contains_key(name);
        for (i, group) in overlay.subsystems.iter().enumerate() {
            if nodes.contains_key(group.id.as_str()) {
                return Err(conflict(format!("/subsystems/{i}/id")));
            }
            for (j, member) in group.members.iter().enumerate() {
                if !exists(member) {
                    return Err(conflict(format!("/subsystems/{i}/members/{j}")));
                }
                self.relations.push(ResolvedRelation {
                    from: &group.id,
                    to: member,
                    kind: EdgeKind::Contains,
                    origin: Origin::Membership(group),
                });
            }
        }
        for (i, link) in overlay.links.iter().enumerate() {
            if !exists(&link.from) || !exists(&link.to) {
                return Err(conflict(format!("/links/{i}")));
            }
            self.relations.push(ResolvedRelation {
                from: &link.from,
                to: &link.to,
                kind: EdgeKind::DeclaredLink,
                origin: Origin::Link(link),
            });
        }
        for note in &overlay.annotations {
            self.annotate(note, nodes, &groups)?;
        }
        self.expand_inputs(overlay, nodes)
    }

    fn expand_inputs(&mut self, overlay: &'a GraphOverlay, nodes: &Nodes<'a>) -> P<()> {
        let mut sources: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for node in &self.graph.nodes {
            if let Some(source) = node.original() {
                sources
                    .entry(source.key.as_str())
                    .or_default()
                    .push(&node.id);
            }
        }
        for (i, input) in overlay.inputs.iter().enumerate() {
            let at = format!("/inputs/{i}");
            require_kind(
                nodes,
                &input.target_id,
                NodeKind::Target,
                &format!("{at}/target_id"),
            )?;
            let key = input.key.as_str();
            let prefix = if input.tree {
                format!("{key}/")
            } else {
                key.to_owned()
            };
            let before = self.relations.len();
            // The first nonmatching key ends the contiguous subtree. Skip unrelated
            // keys even when a declaration expands to nothing.
            for (name, ids) in sources.range(prefix.as_str()..) {
                let matches = if input.tree {
                    name.starts_with(&prefix)
                } else {
                    *name == key
                };
                if !matches {
                    break;
                }
                bound(
                    self.relations.len().saturating_add(ids.len()),
                    262_144,
                    "repo_graph/max_relations",
                    &at,
                )?;
                self.relations.extend(ids.iter().map(|to| ResolvedRelation {
                    from: &input.target_id,
                    to,
                    kind: EdgeKind::ReadsInput,
                    origin: Origin::Declaration(input),
                }));
            }
            if self.relations.len() == before {
                return Err(conflict(format!("{at}/key")));
            }
        }
        Ok(())
    }
}

impl AnnotationStatus {
    /// Compare a declared binding with the current source or defining-row digest.
    #[must_use]
    pub fn classify(bound: Option<&Sha256Hex>, current: Option<&Sha256Hex>) -> Self {
        Self::from_observations(current.is_some(), bound.is_some(), bound == current)
    }

    pub(crate) const fn from_observations(present: bool, bound: bool, equal: bool) -> Self {
        if !present {
            Self::TargetMissing
        } else if !bound {
            Self::Unbound
        } else if equal {
            Self::Fresh
        } else {
            Self::Stale
        }
    }

    #[must_use]
    pub const fn counts_as_stale(self) -> bool {
        matches!(self, Self::Stale | Self::TargetMissing)
    }
}

/// Validate a scan and optionally resolve architectural declarations against it.
///
/// # Errors
/// A record is invalid, an endpoint is missing, containment is invalid, or the
/// workspace identities or expansion budgets disagree.
pub fn resolve<'a>(
    graph: &'a RepoGraph,
    overlay: Option<&'a GraphOverlay>,
) -> P<ResolvedGraph<'a>> {
    let nodes = graph.index()?;
    let mut view = ResolvedGraph {
        graph,
        overlay,
        relations: Vec::new(),
        statuses: BTreeMap::new(),
        digests: BTreeMap::new(),
    };
    view.relations
        .extend(graph.edges.iter().map(|e| ResolvedRelation {
            from: &e.from,
            to: &e.to,
            kind: e.kind,
            origin: Origin::Observed(e),
        }));
    view.relations
        .extend(graph.inputs.iter().map(|b| ResolvedRelation {
            from: &b.target_id,
            to: &b.source_id,
            kind: EdgeKind::ReadsInput,
            origin: Origin::Binding(b),
        }));
    if let Some(overlay) = overlay {
        view.join(overlay, &nodes)?;
    }
    containment(
        view.relations
            .iter()
            .filter(|r| r.kind == EdgeKind::Contains)
            .map(|r| (r.from, r.to)),
        "/edges",
    )?;
    Ok(view)
}

#[derive(Default)]
struct Vertex<'a> {
    parents: usize,
    depth: usize,
    children: Vec<&'a str>,
}

// Kahn's algorithm propagates the longest path before admitting a child.
// Counts are bounded by the validated relation budget and depth by 64 edges.
pub(super) fn containment<'a>(edges: impl Iterator<Item = (&'a str, &'a str)>, at: &str) -> P<()> {
    let mut vertices = BTreeMap::<_, Vertex<'_>>::new();
    for (from, to) in edges {
        vertices.entry(from).or_default().children.push(to);
        vertices.entry(to).or_default().parents += 1;
    }
    let mut ready: Vec<_> = vertices
        .iter()
        .filter_map(|(&k, v)| (v.parents == 0).then_some(k))
        .collect();
    while let Some(name) = ready.pop() {
        let parent = vertices.remove(name).ok_or_else(|| conflict(at))?;
        for child in parent.children {
            let v = vertices.get_mut(child).ok_or_else(|| conflict(at))?;
            v.depth = v.depth.max(parent.depth + 1);
            bound(v.depth, 64, "repo_graph/max_depth", at)?;
            v.parents -= 1;
            if v.parents == 0 {
                ready.push(child);
            }
        }
    }
    if !vertices.is_empty() {
        return Err(conflict(at));
    }
    Ok(())
}

/// Distinct coverage sets, independent of edge counts or the producer's summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace<'a> {
    pub requirements: BTreeSet<&'a str>,
    pub implemented: BTreeSet<&'a str>,
    pub verified: BTreeSet<&'a str>,
    pub stale_overlay_notes: usize,
    pub passes: bool,
}

/// Recompute the structural graph-impact gate. Test outcomes remain separate.
#[must_use]
pub fn trace<'a>(view: &ResolvedGraph<'a>) -> Trace<'a> {
    let requirements: BTreeSet<_> = view
        .graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Requirement)
        .map(|n| n.id.as_str())
        .collect();
    let covered = |kind| {
        view.graph
            .edges
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.to.as_str())
            .collect::<BTreeSet<_>>()
    };
    let implemented = covered(EdgeKind::ImplementsRequirement);
    let verified = covered(EdgeKind::VerifiesRequirement);
    let stale_overlay_notes = view
        .statuses
        .values()
        .filter(|s| s.counts_as_stale())
        .count();
    let passes = formal::graph_impact(
        view.graph.complete,
        view.graph.omitted_sources.len(),
        requirements.len(),
        implemented == requirements,
        verified == requirements,
        stale_overlay_notes,
    );
    Trace {
        requirements,
        implemented,
        verified,
        stale_overlay_notes,
        passes,
    }
}
