use std::collections::{BTreeMap, BTreeSet};

use petgraph::{Direction, visit::EdgeRef};
use serde::Serialize;
use serde_json::Value;

use super::ReviewRecordKind;
use super::{
    Graph, ReviewBudget, ReviewDocument, ReviewError, SourceSet, array, invalid, item_text, number,
    same_review, text, unique_ids,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Population {
    pub known: u64,
    pub total: Option<u64>,
    pub reviewed: u64,
    pub basis: &'static str,
}

impl Population {
    fn new(known: usize, reviewed: usize, complete: bool) -> Self {
        Self {
            known: known as u64,
            total: complete.then_some(known as u64),
            reviewed: reviewed as u64,
            basis: if complete {
                "declared_inventory"
            } else {
                "unknown"
            },
        }
    }

    fn matches(&self, value: &Value) -> bool {
        value["known"].as_u64() == Some(self.known)
            && value["total"].as_u64() == self.total
            && value["reviewed"].as_u64() == Some(self.reviewed)
            && value["basis"] == self.basis
    }
}

#[derive(Debug, Serialize)]
pub struct Coverage<'a> {
    pub artifact_occurrences: Population,
    pub units: Population,
    pub edges: Population,
    pub typed_obligations: BTreeMap<&'a str, Population>,
}

impl Coverage<'_> {
    fn matches(&self, value: &Value) -> Result<bool, ReviewError> {
        if !self
            .artifact_occurrences
            .matches(&value["artifact_occurrences"])
            || !self.units.matches(&value["units"])
            || !self.edges.matches(&value["edges"])
        {
            return Ok(false);
        }
        let mut observed = BTreeSet::new();
        for entry in array(value, "typed_obligations")? {
            let kind = text(entry, "obligation_type")?;
            if !observed.insert(kind)
                || !self
                    .typed_obligations
                    .get(kind)
                    .is_some_and(|population| population.matches(&entry["population"]))
            {
                return Ok(false);
            }
        }
        Ok(observed.len() == self.typed_obligations.len())
    }
}

#[derive(Debug, Serialize)]
pub struct Depth<'a> {
    pub root_id: &'a str,
    pub observed_maximum: u16,
    pub minimum_distances: BTreeMap<&'a str, u16>,
}

/// Canonical semantic identity, independent of arbitrary authored frontier IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Frontier<'a> {
    pub root_id: &'a str,
    pub target_kind: &'static str,
    pub target_id: &'a str,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct TraversalAnalysis<'a> {
    #[serde(skip)]
    pub(super) document: &'a ReviewDocument,
    pub graph_digest: &'a critx_wire::Digest,
    pub depths: Vec<Depth<'a>>,
    pub frontier: BTreeSet<Frontier<'a>>,
    pub coverage: Coverage<'a>,
    pub claim_mismatches: Vec<&'static str>,
    pub incomplete_reason: Option<&'static str>,
    pub authentication: &'static str,
    pub authority: &'static str,
    #[serde(skip)]
    pub(super) reviewed_whole: BTreeSet<&'a str>,
    #[serde(skip)]
    pub(super) reviewed_selectors: BTreeSet<&'a str>,
    #[serde(skip)]
    pub(super) reachable: BTreeSet<&'a str>,
}

impl TraversalAnalysis<'_> {
    /// Consistency is not authenticity, sufficiency for a gate, or acceptance.
    #[must_use]
    pub fn claims_match(&self) -> bool {
        self.claim_mismatches.is_empty()
    }
    #[must_use]
    pub fn document(&self) -> &ReviewDocument {
        self.document
    }
    #[must_use]
    pub fn reviewed_occurrences(&self) -> &BTreeSet<&str> {
        &self.reviewed_whole
    }
}

struct UnitCoverage<'a> {
    opened: BTreeSet<&'a str>,
    reviewed_whole: BTreeSet<&'a str>,
    reviewed_selectors: BTreeSet<&'a str>,
}
#[derive(Default)]
struct TraversalState<'a> {
    depths: Vec<Depth<'a>>,
    depth_entries: usize,
    frontier: BTreeSet<Frontier<'a>>,
    reachable: BTreeSet<&'a str>,
    selected_edges: BTreeSet<&'a str>,
    unknown: bool,
    stale: bool,
}
struct Consumers<'a> {
    dependency_consumers: BTreeSet<&'a str>,
    unsupported_consumers: BTreeSet<&'a str>,
}
struct Branch<'a> {
    root: &'a str,
    closure: BTreeSet<&'a str>,
    distances: BTreeMap<&'a str, u16>,
}
fn transformation_missing(
    node: &Value,
    sources: &SourceSet<'_>,
    budget: &mut ReviewBudget<'_>,
) -> Result<bool, ReviewError> {
    let mut missing = false;
    for key in [
        "adapter",
        "tool",
        "model",
        "provider",
        "prompt",
        "assurance_report",
        "execution_receipt",
    ] {
        if !node[key].is_null() && sources.bytes(&node[key])?.is_none() {
            missing = true;
        }
    }
    for key in ["configurations", "resources"] {
        for reference in array(node, key)? {
            budget.step()?;
            if sources.bytes(reference)?.is_none() {
                missing = true;
            }
        }
    }
    Ok(missing)
}

impl Graph<'_> {
    /// # Errors
    /// Refuses invalid references or cancellation. Budget exhaustion returns incomplete coverage.
    pub fn analyze_traversal<'a>(
        &'a self,
        document: &'a ReviewDocument,
        sources: &SourceSet<'_>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<TraversalAnalysis<'a>, ReviewError> {
        match self.analyze_traversal_inner(document, sources, budget) {
            Err(ReviewError::LimitExceeded(reason)) => {
                let value = document.require(ReviewRecordKind::Traversal)?;
                same_review(self.document.value(), value)?;
                self.document.matches(&value["graph"])?;
                let roots = root_ids(self, array(value, "roots")?)?;
                let frontier = roots
                    .iter()
                    .take(budget.max_frontier)
                    .map(|&root| Frontier {
                        root_id: root,
                        target_kind: "node",
                        target_id: root,
                        reason: "limit_exceeded",
                    })
                    .collect();
                let coverage = Coverage {
                    artifact_occurrences: Population::new(roots.len(), 0, false),
                    units: Population::new(0, 0, false),
                    edges: Population::new(0, 0, false),
                    typed_obligations: [
                        "derivation",
                        "configuration",
                        "template",
                        "model",
                        "policy",
                        "resource",
                        "reference",
                        "support",
                    ]
                    .into_iter()
                    .map(|kind| (kind, Population::new(0, 0, false)))
                    .collect(),
                };
                Ok(TraversalAnalysis {
                    document,
                    graph_digest: self.document.raw_sha256(),
                    depths: Vec::new(),
                    frontier,
                    coverage,
                    claim_mismatches: vec!["analysis_incomplete"],
                    incomplete_reason: Some(reason),
                    authentication: "not_established",
                    authority: "not_established",
                    reviewed_whole: BTreeSet::new(),
                    reviewed_selectors: BTreeSet::new(),
                    reachable: roots,
                })
            }
            result => result,
        }
    }

    fn analyze_traversal_inner<'a>(
        &'a self,
        document: &'a ReviewDocument,
        sources: &SourceSet<'_>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<TraversalAnalysis<'a>, ReviewError> {
        let traversal = document.require(ReviewRecordKind::Traversal)?;
        let graph = self.document.value();
        same_review(graph, traversal)?;
        self.document.matches(&traversal["graph"])?;
        same_reference(&graph["inventory"], &traversal["graph_inventory"])?;
        let roots = root_ids(self, array(traversal, "roots")?)?;
        let paths = indexed_paths(self, traversal, &roots, budget)?;
        let stops = branch_stops(traversal, &paths, budget)?;
        unique_ids(array(traversal, "reviewed_units")?, "declaration_id")?;
        unique_ids(array(traversal, "frontier")?, "frontier_id")?;
        let reviewed = self.reviewed_units(traversal, sources, budget)?;
        let mut state = TraversalState {
            depths: Vec::with_capacity(roots.len()),
            unknown: text(&graph["closure"], "declaration")? != "declared_complete"
                || sources.bytes(&graph["inventory"])?.is_none(),
            stale: traversal["status"] != "current",
            ..TraversalState::default()
        };
        let dependency_consumers: BTreeSet<_> = self
            .dependencies
            .values()
            .map(|dependency| text(dependency, "consumer_id"))
            .collect::<Result<_, _>>()?;
        let unsupported_consumers: BTreeSet<_> = self
            .dependencies
            .values()
            .filter(|dependency| dependency["status"] == "unsupported_mapping")
            .map(|dependency| text(dependency, "consumer_id"))
            .collect::<Result<_, _>>()?;
        let dependencies = Consumers {
            dependency_consumers,
            unsupported_consumers,
        };
        for &root in &roots {
            budget.step()?;
            let distances = self.distances(root, budget)?;
            let closure = self.prerequisite_closure(root, budget)?;
            let mut traversed = BTreeSet::from([root]);
            for path in paths.values().filter(|path| path["root_id"] == root) {
                for occurrence in array(path, "occurrence_ids")? {
                    traversed.insert(text(self.node(item_text(occurrence)?)?, "occurrence_id")?);
                }
            }
            traversed.extend(
                reviewed
                    .opened
                    .iter()
                    .copied()
                    .filter(|id| closure.contains(id)),
            );
            let minimum_distances: BTreeMap<_, _> = traversed
                .into_iter()
                .filter_map(|id| distances.get(id).map(|&depth| (id, depth)))
                .collect();
            state.depth_entries += minimum_distances.len();
            if state.depth_entries > 50_000 {
                return Err(ReviewError::LimitExceeded("reported_depth_entries"));
            }
            let observed_maximum = minimum_distances.values().copied().max().unwrap_or(0);
            state.depths.push(Depth {
                root_id: root,
                observed_maximum,
                minimum_distances,
            });

            let branch = Branch {
                root,
                closure,
                distances,
            };
            self.node_frontier(&branch, &reviewed, &stops, sources, &mut state, budget)?;
            self.edge_frontier(&branch, &dependencies, &mut state, budget)?;
            self.mapping_frontier(&branch, &dependencies, sources, &mut state, budget)?;
        }
        self.finish_traversal(document, traversal, reviewed, state)
    }

    fn reviewed_units<'a>(
        &'a self,
        traversal: &Value,
        sources: &SourceSet<'_>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<UnitCoverage<'a>, ReviewError> {
        let mut reviewed_ranges: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
        let mut opened = BTreeSet::new();
        let mut declaration_selectors = BTreeMap::new();
        for declaration in array(traversal, "reviewed_units")? {
            budget.step()?;
            let selector = &declaration["selector"];
            let selector_id = text(selector, "selector_id")?;
            if declaration_selectors
                .insert(selector_id, selector)
                .is_some()
            {
                return Err(invalid("duplicate_selector_identity", selector_id));
            }
            if self
                .units
                .get(selector_id)
                .is_some_and(|prior| **prior != *selector)
            {
                return Err(invalid("selector_redefined", selector_id));
            }
            self.selector_shape(selector)?;
            let occurrence = text(
                self.node(text(selector, "occurrence_id")?)?,
                "occurrence_id",
            )?;
            let level = text(declaration, "level")?;
            if level != "not_examined" {
                opened.insert(occurrence);
            }
            let interval = self.selector_range(selector, sources)?;
            if level == "reviewed"
                && let Some(interval) = interval
            {
                reviewed_ranges
                    .entry(occurrence)
                    .or_default()
                    .push(interval);
            }
        }
        for ranges in reviewed_ranges.values_mut() {
            merge_ranges(ranges);
        }
        let mut reviewed_whole = BTreeSet::new();
        for (&occurrence, ranges) in &reviewed_ranges {
            let node = self.node(occurrence)?;
            if let Some(bytes) = sources.bytes(&node["artifact"])?
                && covers(ranges, (0, bytes.len() as u64))
            {
                reviewed_whole.insert(occurrence);
            }
        }
        let mut reviewed_selectors = BTreeSet::new();
        for (&id, selector) in &self.units {
            budget.step()?;
            if let Some(interval) = self.selector_range(selector, sources)?
                && reviewed_ranges
                    .get(text(selector, "occurrence_id")?)
                    .is_some_and(|ranges| covers(ranges, interval))
            {
                reviewed_selectors.insert(id);
            }
        }

        Ok(UnitCoverage {
            opened,
            reviewed_whole,
            reviewed_selectors,
        })
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: The closure and outgoing edge IDs come from the validated graph indexes."
    )]
    fn node_frontier<'a>(
        &'a self,
        branch: &Branch<'a>,
        reviewed: &UnitCoverage<'_>,
        stops: &BTreeSet<(&str, &str)>,
        sources: &SourceSet<'_>,
        state: &mut TraversalState<'a>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<(), ReviewError> {
        let root = branch.root;
        let closure = &branch.closure;
        for &id in closure {
            budget.step()?;
            state.reachable.insert(id);
            let node = self.node(id)?;
            if text(node, "node_kind")? == "transformation" {
                if transformation_missing(node, sources, budget)? {
                    state.unknown = true;
                    push_frontier(
                        &mut state.frontier,
                        Frontier {
                            root_id: root,
                            target_kind: "node",
                            target_id: id,
                            reason: "missing",
                        },
                        budget,
                    )?;
                }
                continue;
            }
            let reason = availability_reason(text(node, "availability")?);
            let reason = if reason.is_some() {
                reason
            } else if sources.bytes(&node["artifact"])?.is_none() {
                Some("missing")
            } else if state.stale {
                Some("stale")
            } else if stops.contains(&(root, id)) {
                Some("intentionally_stopped")
            } else if !reviewed.reviewed_whole.contains(id) {
                Some("unreviewed")
            } else {
                None
            };
            if let Some(reason) = reason {
                let mut typed = false;
                for edge in self
                    .prerequisites
                    .edges_directed(self.indices[id], Direction::Outgoing)
                {
                    budget.step()?;
                    let definition = self.edges[edge.weight()];
                    if closure.contains(text(definition, "to")?)
                        && definition["relation"] != "derived"
                    {
                        typed = true;
                        push_frontier(
                            &mut state.frontier,
                            Frontier {
                                root_id: root,
                                target_kind: "edge",
                                target_id: edge.weight(),
                                reason,
                            },
                            budget,
                        )?;
                    }
                }
                if !typed || branch.distances.contains_key(id) {
                    push_frontier(
                        &mut state.frontier,
                        Frontier {
                            root_id: root,
                            target_kind: "node",
                            target_id: id,
                            reason,
                        },
                        budget,
                    )?;
                }
            }
        }

        Ok(())
    }
    fn edge_frontier<'a>(
        &'a self,
        branch: &Branch<'a>,
        consumers: &Consumers<'_>,
        state: &mut TraversalState<'a>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<(), ReviewError> {
        let graph = self.document.value();
        let root = branch.root;
        let closure = &branch.closure;
        for (&id, edge) in &self.edges {
            budget.step()?;
            if edge["observation"] == "observed"
                && closure.contains(text(edge, "from")?)
                && closure.contains(text(edge, "to")?)
            {
                state.selected_edges.insert(id);
            }
        }
        for (&id, dependency) in &self.dependencies {
            budget.step()?;
            if closure.contains(text(dependency, "consumer_id")?) {
                state.unknown = true;
                let reason = availability_reason(text(dependency, "status")?)
                    .unwrap_or("unsupported_mapping");
                push_frontier(
                    &mut state.frontier,
                    Frontier {
                        root_id: root,
                        target_kind: "dependency",
                        target_id: id,
                        reason,
                    },
                    budget,
                )?;
            }
        }
        for limit in array(&graph["closure"], "extraction_limits")? {
            budget.step()?;
            if limit["status"] == "within_limit" {
                continue;
            }
            for affected in array(limit, "affected_ids")? {
                let id = item_text(affected)?;
                if closure.contains(id) {
                    state.unknown = true;
                    let covered_by_dependency = consumers.dependency_consumers.contains(id);
                    if limit["status"] == "limit_exceeded" || !covered_by_dependency {
                        let id = text(self.node(id)?, "occurrence_id")?;
                        push_frontier(
                            &mut state.frontier,
                            Frontier {
                                root_id: root,
                                target_kind: "node",
                                target_id: id,
                                reason: if limit["status"] == "limit_exceeded" {
                                    "limit_exceeded"
                                } else {
                                    "unsupported_mapping"
                                },
                            },
                            budget,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
    fn mapping_frontier<'a>(
        &'a self,
        branch: &Branch<'a>,
        consumers: &Consumers<'_>,
        sources: &SourceSet<'_>,
        state: &mut TraversalState<'a>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<(), ReviewError> {
        let root = branch.root;
        let closure = &branch.closure;
        for mapping in self.mappings.values() {
            budget.step()?;
            let transform = text(mapping, "transformation_id")?;
            if closure.contains(transform) {
                for reference in array(mapping, "evidence")? {
                    budget.step()?;
                    if sources.bytes(reference)?.is_none() {
                        state.unknown = true;
                        push_frontier(
                            &mut state.frontier,
                            Frontier {
                                root_id: root,
                                target_kind: "node",
                                target_id: transform,
                                reason: "missing",
                            },
                            budget,
                        )?;
                    }
                }
            }
            if mapping["kind"] == "unknown" && closure.contains(transform) {
                state.unknown = true;
                if !consumers.unsupported_consumers.contains(transform) {
                    push_frontier(
                        &mut state.frontier,
                        Frontier {
                            root_id: root,
                            target_kind: "node",
                            target_id: transform,
                            reason: "unsupported_mapping",
                        },
                        budget,
                    )?;
                }
            }
        }

        Ok(())
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: Reachable nodes, reviewed selectors and selected edges all use validated graph IDs."
    )]
    fn finish_traversal<'a>(
        &'a self,
        document: &'a ReviewDocument,
        traversal: &Value,
        reviewed: UnitCoverage<'a>,
        state: TraversalState<'a>,
    ) -> Result<TraversalAnalysis<'a>, ReviewError> {
        let UnitCoverage {
            opened,
            mut reviewed_whole,
            mut reviewed_selectors,
        } = reviewed;
        let TraversalState {
            depths,
            frontier,
            reachable,
            selected_edges,
            unknown,
            ..
        } = state;
        if opened.iter().any(|id| !reachable.contains(id)) {
            return Err(invalid("reviewed_selector_outside_roots", "reviewed_units"));
        }
        let artifact_count = reachable
            .iter()
            .filter(|&&id| self.nodes[id]["node_kind"] == "artifact")
            .count();
        let unit_count = self
            .units
            .values()
            .filter(|selector| {
                text(selector, "occurrence_id").is_ok_and(|id| reachable.contains(id))
            })
            .count();
        reviewed_whole.retain(|id| reachable.contains(id));
        reviewed_selectors.retain(|id| {
            text(self.units[id], "occurrence_id").is_ok_and(|node| reachable.contains(node))
        });
        let mut typed_counts = BTreeMap::new();
        for id in &selected_edges {
            let relation = text(self.edges[id], "relation")?;
            let kind = if relation == "derived" {
                "derivation"
            } else {
                relation
            };
            *typed_counts.entry(kind).or_insert(0usize) += 1;
        }
        let complete = !unknown;
        let coverage = Coverage {
            artifact_occurrences: Population::new(artifact_count, reviewed_whole.len(), complete),
            units: Population::new(unit_count, reviewed_selectors.len(), complete),
            // A path/open event is not a declaration that an edge was reviewed.
            edges: Population::new(selected_edges.len(), 0, complete),
            typed_obligations: typed_counts
                .into_iter()
                .map(|(kind, count)| (kind, Population::new(count, 0, complete)))
                .collect(),
        };
        let mut claim_mismatches = Vec::new();
        if !depth_claims_match(&depths, traversal)? {
            claim_mismatches.push("depth_claim_mismatch");
        }
        if !frontier_claims_match(&frontier, traversal)? {
            claim_mismatches.push("frontier_claim_mismatch");
        }
        if !coverage.matches(&traversal["coverage"])? {
            claim_mismatches.push("coverage_claim_mismatch");
        }
        Ok(TraversalAnalysis {
            document,
            graph_digest: self.document.raw_sha256(),
            depths,
            frontier,
            coverage,
            claim_mismatches,
            incomplete_reason: None,
            authentication: "not_established",
            authority: "not_established",
            reviewed_whole,
            reviewed_selectors,
            reachable,
        })
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: Graph construction assigns one contiguous index per node."
    )]
    fn prerequisite_closure<'a>(
        &'a self,
        root: &str,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<BTreeSet<&'a str>, ReviewError> {
        let mut seen = vec![false; self.nodes.len()];
        let mut pending = vec![self.indices[root]];
        seen[self.indices[root].index()] = true;
        while let Some(index) = pending.pop() {
            budget.step()?;
            for edge in self
                .prerequisites
                .edges_directed(index, Direction::Incoming)
            {
                budget.step()?;
                if !seen[edge.source().index()] {
                    seen[edge.source().index()] = true;
                    pending.push(edge.source());
                }
            }
        }
        Ok(self
            .indices
            .iter()
            .filter_map(|(&id, index)| seen[index.index()].then_some(id))
            .collect())
    }
}

fn root_ids<'a>(graph: &'a Graph<'_>, values: &[Value]) -> Result<BTreeSet<&'a str>, ReviewError> {
    let mut roots = BTreeSet::new();
    for value in values {
        let node = graph.node(item_text(value)?)?;
        let id = text(node, "occurrence_id")?;
        if node["node_kind"] != "artifact" || !roots.insert(id) {
            return Err(invalid("invalid_root", id));
        }
    }
    Ok(roots)
}

fn indexed_paths<'a>(
    graph: &Graph<'_>,
    traversal: &'a Value,
    roots: &BTreeSet<&str>,
    budget: &mut ReviewBudget<'_>,
) -> Result<BTreeMap<&'a str, &'a Value>, ReviewError> {
    let mut paths = BTreeMap::new();
    let desired = number(&traversal["selection"], "desired_depth")?;
    for path in array(traversal, "paths")? {
        budget.step()?;
        let id = text(path, "path_id")?;
        let root = text(path, "root_id")?;
        let nodes = array(path, "occurrence_ids")?;
        let edges = array(path, "edge_ids")?;
        if !roots.contains(root)
            || paths.insert(id, path).is_some()
            || nodes.len() != edges.len() + 1
            || nodes.first().and_then(Value::as_str) != Some(root)
        {
            return Err(invalid("invalid_traversal_path", id));
        }
        let mut visited = BTreeSet::new();
        for node in nodes {
            let node = item_text(node)?;
            graph.node(node)?;
            if !visited.insert(node) {
                return Err(invalid("repeated_path_occurrence", id));
            }
        }
        let mut depth = 0;
        for (edge_id, [to, from]) in edges.iter().zip(nodes.array_windows()) {
            budget.step()?;
            let edge_id = item_text(edge_id)?;
            let edge = graph
                .edges
                .get(edge_id)
                .ok_or_else(|| invalid("dangling_path_edge", edge_id))?;
            if &edge["from"] != from || &edge["to"] != to || edge["observation"] != "observed" {
                return Err(invalid("invalid_path_direction_or_observation", id));
            }
            if edge["relation"] == "derived" {
                depth += 1;
            }
            if depth > desired {
                return Err(invalid("path_exceeds_selected_depth", id));
            }
        }
    }
    Ok(paths)
}

fn branch_stops<'a>(
    traversal: &'a Value,
    paths: &BTreeMap<&str, &Value>,
    budget: &mut ReviewBudget<'_>,
) -> Result<BTreeSet<(&'a str, &'a str)>, ReviewError> {
    let mut stops = BTreeSet::new();
    for stop in array(&traversal["selection"], "branch_stops")? {
        budget.step()?;
        let root = text(stop, "root_id")?;
        let occurrence = text(stop, "at_occurrence_id")?;
        let path_id = text(stop, "path_id")?;
        let path = paths
            .get(path_id)
            .ok_or_else(|| invalid("dangling_branch_path", path_id))?;
        if path["root_id"] != root
            || array(path, "occurrence_ids")?
                .last()
                .and_then(Value::as_str)
                != Some(occurrence)
        {
            return Err(invalid("branch_stop_not_path_end", occurrence));
        }
        if !stops.insert((root, occurrence)) {
            return Err(invalid("duplicate_branch_stop", occurrence));
        }
    }
    Ok(stops)
}

fn merge_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, previous| {
        if previous.1 < next.0 {
            return false;
        }
        previous.1 = previous.1.max(next.1);
        true
    });
}

fn covers(ranges: &[(u64, u64)], target: (u64, u64)) -> bool {
    ranges
        .iter()
        .any(|&(start, end)| start <= target.0 && end >= target.1)
}

fn availability_reason(value: &str) -> Option<&'static str> {
    match value {
        "denied" => Some("inaccessible"),
        "missing" | "unavailable" => Some("missing"),
        "unknown" | "unsupported_mapping" => Some("unsupported_mapping"),
        _ => None,
    }
}

fn push_frontier<'a>(
    frontier: &mut BTreeSet<Frontier<'a>>,
    value: Frontier<'a>,
    budget: &mut ReviewBudget<'_>,
) -> Result<(), ReviewError> {
    budget.step()?;
    if frontier.len() >= budget.max_frontier && !frontier.contains(&value) {
        return Err(ReviewError::LimitExceeded("frontier"));
    }
    frontier.insert(value);
    Ok(())
}

fn depth_claims_match(depths: &[Depth<'_>], traversal: &Value) -> Result<bool, ReviewError> {
    let claimed = array(traversal, "depths")?;
    if claimed.len() != depths.len() {
        return Ok(false);
    }
    let mut roots = BTreeSet::new();
    for entry in claimed {
        let root = text(entry, "root_id")?;
        if !roots.insert(root) {
            return Ok(false);
        }
        let Some(actual) = depths.iter().find(|depth| depth.root_id == root) else {
            return Ok(false);
        };
        if number(entry, "observed_maximum")? != u64::from(actual.observed_maximum) {
            return Ok(false);
        }
        let mut occurrences = BTreeSet::new();
        for distance in array(entry, "minimum_distances")? {
            let id = text(distance, "occurrence_id")?;
            if !occurrences.insert(id)
                || actual.minimum_distances.get(id).map(|&n| u64::from(n))
                    != Some(number(distance, "depth")?)
            {
                return Ok(false);
            }
        }
        if occurrences.len() != actual.minimum_distances.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn frontier_claims_match(
    frontier: &BTreeSet<Frontier<'_>>,
    traversal: &Value,
) -> Result<bool, ReviewError> {
    let mut observed = BTreeSet::new();
    for entry in array(traversal, "frontier")? {
        let key = (
            text(entry, "root_id")?,
            text(&entry["target"], "kind")?,
            text(&entry["target"], "id")?,
            text(entry, "reason")?,
        );
        if !observed.insert(key) {
            return Ok(false);
        }
    }
    Ok(observed.len() == frontier.len()
        && frontier.iter().all(|entry| {
            observed.contains(&(
                entry.root_id,
                entry.target_kind,
                entry.target_id,
                entry.reason,
            ))
        }))
}

pub(super) fn same_reference(left: &Value, right: &Value) -> Result<(), ReviewError> {
    for key in ["kind", "record_id", "format", "digest"] {
        if text(left, key)? != text(right, key)? {
            return Err(invalid("reference_binding_mismatch", key));
        }
    }
    if let (Some(left), Some(right)) = (left["revision"].as_u64(), right["revision"].as_u64())
        && left != right
    {
        return Err(invalid("reference_revision_mismatch", "revision"));
    }
    Ok(())
}
