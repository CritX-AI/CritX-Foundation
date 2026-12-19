use std::collections::{BTreeMap, BTreeSet, VecDeque};

use critx_wire::{Digest, sha256_digest};
use petgraph::{
    Direction,
    algo::kosaraju_scc,
    graph::{DiGraph, NodeIndex},
    visit::Topo,
};
use serde_json::Value;

use super::ReviewRecordKind;
use super::identifier as validate_identifier;
use super::{
    ReviewBudget, ReviewDocument, ReviewError, array, invalid, item_text, number, text, unique_ids,
};

/// Exact caller-authorized bytes. No locator or fetch capability is accepted.
#[derive(Debug)]
pub struct SourceArtifact<'a> {
    pub record_id: &'a str,
    pub format: &'a str,
    pub bytes: &'a [u8],
    pub units: Option<&'a UnitInventory>,
    pub projection: Option<&'a ReviewDocument>,
}

#[derive(Debug)]
pub struct UnitInventory {
    source_digest: Digest,
    units: Vec<InventoryUnit>,
}

#[derive(Debug)]
pub struct InventoryUnit {
    pub id: String,
    pub syntax: UnitSyntax,
    pub expression: String,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnitSyntax {
    JsonPointer,
    UnitPath,
}

impl UnitInventory {
    /// # Errors
    /// Refuses invalid, duplicate, or over-limit unit declarations.
    pub fn new(source_digest: Digest, units: Vec<InventoryUnit>) -> Result<Self, ReviewError> {
        if units.len() > 10_000 {
            return Err(invalid("unit_inventory_profile", "units"));
        }
        let mut ids = BTreeSet::new();
        for unit in &units {
            validate_identifier(&unit.id)?;
            if !ids.insert(&unit.id)
                || unit.start >= unit.end
                || unit.end > 9_007_199_254_740_991
                || unit.expression.len() > 16_384
            {
                return Err(invalid("invalid_unit", &unit.id));
            }
            if unit.syntax == UnitSyntax::JsonPointer {
                validate_pointer(&unit.expression)?;
            }
        }
        Ok(Self {
            source_digest,
            units,
        })
    }
}

#[derive(Debug)]
struct IndexedUnits<'a> {
    document: &'a UnitInventory,
    by_id: Vec<usize>,
    by_expression: Vec<usize>,
}

#[derive(Debug)]
struct HeldSource<'a> {
    source: &'a SourceArtifact<'a>,
    digest: Digest,
    utf8: bool,
    units: Option<IndexedUnits<'a>>,
}

/// Sorted immutable index. Original bytes are borrowed and hashed only once.
#[derive(Debug)]
pub struct SourceSet<'a> {
    entries: Vec<HeldSource<'a>>,
}

impl<'a> SourceSet<'a> {
    /// # Errors
    /// Refuses duplicate source identities and source or inventory limit violations.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: Unit index vectors are permutations of the supplied unit positions."
    )]
    pub fn new(sources: &'a [SourceArtifact<'a>]) -> Result<Self, ReviewError> {
        if sources.len() > 256 {
            return Err(ReviewError::LimitExceeded("source_files"));
        }
        let mut total = 0usize;
        let mut entries = Vec::with_capacity(sources.len());
        for source in sources {
            validate_identifier(source.record_id)?;
            validate_identifier(source.format)?;
            total = total
                .checked_add(source.bytes.len())
                .ok_or(ReviewError::LimitExceeded("source_bytes"))?;
            if source.bytes.len() > 32 * 1024 * 1024 || total > 128 * 1024 * 1024 {
                return Err(ReviewError::LimitExceeded("source_bytes"));
            }
            let units = if let Some(inventory) = source.units {
                let mut by_id: Vec<_> = (0..inventory.units.len()).collect();
                by_id.sort_unstable_by(|&left, &right| {
                    inventory.units[left].id.cmp(&inventory.units[right].id)
                });
                let mut by_expression = by_id.clone();
                by_expression.sort_unstable_by(|&left, &right| {
                    let left = &inventory.units[left];
                    let right = &inventory.units[right];
                    (&left.syntax, &left.expression).cmp(&(&right.syntax, &right.expression))
                });
                Some(IndexedUnits {
                    document: inventory,
                    by_id,
                    by_expression,
                })
            } else {
                None
            };
            entries.push(HeldSource {
                source,
                digest: sha256_digest(source.bytes),
                utf8: std::str::from_utf8(source.bytes).is_ok(),
                units,
            });
        }
        entries.sort_unstable_by(|a, b| source_key(a).cmp(&source_key(b)));
        if entries
            .windows(2)
            .any(|pair| source_key(&pair[0]) == source_key(&pair[1]))
        {
            return Err(invalid("duplicate_source_identity", "source_inventory"));
        }
        Ok(Self { entries })
    }

    fn held(&self, reference: &Value) -> Result<Option<&HeldSource<'a>>, ReviewError> {
        let key = (
            text(reference, "digest")?,
            text(reference, "record_id")?,
            text(reference, "format")?,
        );
        Ok(self
            .entries
            .binary_search_by(|entry| source_key(entry).cmp(&key))
            .ok()
            .and_then(|index| self.entries.get(index)))
    }

    /// # Errors
    /// Refuses a malformed source reference.
    pub fn bytes(&self, reference: &Value) -> Result<Option<&'a [u8]>, ReviewError> {
        Ok(self.held(reference)?.map(|entry| entry.source.bytes))
    }
}

fn source_key<'a>(entry: &'a HeldSource<'_>) -> (&'a str, &'a str, &'a str) {
    (
        entry.digest.as_str(),
        entry.source.record_id,
        entry.source.format,
    )
}

fn validate_pointer(pointer: &str) -> Result<(), ReviewError> {
    if !pointer.is_empty() && !pointer.starts_with('/') {
        return Err(invalid("invalid_json_pointer", pointer));
    }
    let mut bytes = pointer.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
            return Err(invalid("invalid_json_pointer", pointer));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceComponent<'a> {
    pub occurrences: Vec<&'a str>,
}

/// Indexed occurrences remain distinct even when content hashes are identical.
#[derive(Debug)]
pub struct Graph<'a> {
    pub(super) document: &'a ReviewDocument,
    pub(super) nodes: BTreeMap<&'a str, &'a Value>,
    pub(super) edges: BTreeMap<&'a str, &'a Value>,
    pub(super) units: BTreeMap<&'a str, &'a Value>,
    pub(super) mappings: BTreeMap<&'a str, &'a Value>,
    pub(super) dependencies: BTreeMap<&'a str, &'a Value>,
    pub(super) directed: DiGraph<&'a str, &'a str>,
    pub(super) prerequisites: DiGraph<&'a str, &'a str>,
    role_occurrences: BTreeSet<(&'a str, &'a str, &'a str)>,
    pub(super) indices: BTreeMap<&'a str, NodeIndex>,
    reference_components: Vec<ReferenceComponent<'a>>,
}

type RoleCounts<'a> = BTreeMap<(&'a str, &'a str, &'a str, &'a str), u8>;
struct Roles<'a> {
    counts: RoleCounts<'a>,
    occurrences: BTreeSet<(&'a str, &'a str, &'a str)>,
}
impl<'a> Roles<'a> {
    fn collect(
        nodes: &BTreeMap<&'a str, &'a Value>,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<Self, ReviewError> {
        let mut role_counts = BTreeMap::new();
        let mut role_occurrences = BTreeSet::new();
        for (&id, node) in nodes {
            if text(node, "node_kind")? != "transformation" {
                continue;
            }
            for side in ["inputs", "outputs"] {
                for binding in array(node, side)? {
                    budget.step()?;
                    let occurrence = text(binding, "occurrence_id")?;
                    let role = text(binding, "role")?;
                    let artifact = nodes
                        .get(occurrence)
                        .ok_or_else(|| invalid("dangling_reference", occurrence))?;
                    if text(artifact, "node_kind")? != "artifact"
                        || role_counts
                            .insert((id, side, occurrence, role), 0u8)
                            .is_some()
                    {
                        return Err(invalid("invalid_transformation_role", occurrence));
                    }
                    role_occurrences.insert((id, side, occurrence));
                }
            }
        }

        Ok(Self {
            counts: role_counts,
            occurrences: role_occurrences,
        })
    }
}
fn check_derivation<'a>(
    id: &str,
    edge: &'a Value,
    from_node: &'a Value,
    to_node: &'a Value,
    role_counts: &mut RoleCounts<'a>,
) -> Result<(), ReviewError> {
    let from_kind = text(from_node, "node_kind")?;
    let to_kind = text(to_node, "node_kind")?;
    if from_kind == to_kind {
        return Err(invalid("invalid_derivation_incidence", id));
    }
    let transformation = if from_kind == "transformation" {
        from_node
    } else {
        to_node
    };
    let artifact = if from_kind == "artifact" {
        from_node
    } else {
        to_node
    };
    if text(edge, "observation")? != text(transformation, "observation")? {
        return Err(invalid("planned_observed_mismatch", id));
    }
    let side = if from_kind == "artifact" {
        "inputs"
    } else {
        "outputs"
    };
    let key = (
        text(transformation, "occurrence_id")?,
        side,
        text(artifact, "occurrence_id")?,
        text(edge, "role")?,
    );
    let count = role_counts
        .get_mut(&key)
        .ok_or_else(|| invalid("undeclared_derivation_role", id))?;
    if *count != 0 {
        return Err(invalid("duplicate_derivation_incidence", id));
    }
    *count = 1;
    Ok(())
}
fn components<'a>(
    references: &DiGraph<&'a str, &'a str>,
    budget: &mut ReviewBudget<'_>,
) -> Result<Vec<ReferenceComponent<'a>>, ReviewError> {
    let mut reference_components = Vec::new();
    for component in kosaraju_scc(references) {
        budget.step()?;
        if component.len() > 1
            || component
                .first()
                .is_some_and(|&index| references.contains_edge(index, index))
        {
            let mut occurrences: Vec<_> =
                component.iter().map(|&index| references[index]).collect();
            occurrences.sort_unstable();
            reference_components.push(ReferenceComponent { occurrences });
        }
    }
    reference_components.sort_unstable_by(|a, b| a.occurrences.cmp(&b.occurrences));
    Ok(reference_components)
}

impl<'a> Graph<'a> {
    /// # Errors
    /// Refuses invalid incidence, dangling references, derivation cycles, or exhausted work.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: All edge endpoints resolve in the node index before use; each graph shares that node order."
    )]
    pub fn new(
        document: &'a ReviewDocument,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<Self, ReviewError> {
        let value = document.require(ReviewRecordKind::Graph)?;
        let nodes = indexed(array(value, "nodes")?, "occurrence_id", budget)?;
        let edges = indexed(array(value, "edges")?, "edge_id", budget)?;
        let units = indexed(array(value, "units")?, "selector_id", budget)?;
        let mappings = indexed(array(value, "mappings")?, "mapping_id", budget)?;
        let dependencies = indexed(
            array(&value["closure"], "unknown_dependencies")?,
            "dependency_id",
            budget,
        )?;
        unique_ids(array(&value["closure"], "extraction_limits")?, "limit_id")?;
        let Roles {
            mut counts,
            occurrences: role_occurrences,
        } = Roles::collect(&nodes, budget)?;
        let derived_count = edges
            .values()
            .filter(|edge| edge["relation"] == "derived")
            .count();
        let reference_count = edges
            .values()
            .filter(|edge| edge["relation"] == "reference" || edge["relation"] == "support")
            .count();
        let mut directed = DiGraph::with_capacity(nodes.len(), derived_count);
        let mut prerequisites = DiGraph::with_capacity(nodes.len(), edges.len() - reference_count);
        let mut references = DiGraph::with_capacity(nodes.len(), reference_count);
        let mut indices = BTreeMap::new();
        for &id in nodes.keys() {
            let index = directed.add_node(id);
            references.add_node(id);
            prerequisites.add_node(id);
            indices.insert(id, index);
        }
        for (&id, edge) in &edges {
            budget.step()?;
            let from = text(edge, "from")?;
            let to = text(edge, "to")?;
            let from_index = *indices
                .get(from)
                .ok_or_else(|| invalid("dangling_reference", from))?;
            let to_index = *indices
                .get(to)
                .ok_or_else(|| invalid("dangling_reference", to))?;
            let relation = text(edge, "relation")?;
            if relation == "derived" {
                check_derivation(id, edge, nodes[from], nodes[to], &mut counts)?;
                directed.add_edge(from_index, to_index, id);
            } else if relation == "reference" || relation == "support" {
                references.add_edge(from_index, to_index, id);
            } else {
                if text(nodes[from], "node_kind")? != "artifact"
                    || text(nodes[to], "node_kind")? != "transformation"
                {
                    return Err(invalid("invalid_dependency_incidence", id));
                }
                if text(edge, "observation")? != text(nodes[to], "observation")? {
                    return Err(invalid("planned_observed_mismatch", id));
                }
            }
            if relation != "reference" && relation != "support" && edge["observation"] == "observed"
            {
                prerequisites.add_edge(from_index, to_index, id);
            }
            for mapping in array(edge, "mapping_ids")? {
                if !mappings.contains_key(item_text(mapping)?) {
                    return Err(invalid("dangling_mapping", item_text(mapping)?));
                }
            }
        }
        if let Some(((_, _, occurrence, _), _)) = counts.iter().find(|(_, count)| **count != 1) {
            return Err(invalid("missing_derivation_incidence", occurrence));
        }
        let mut topo = Topo::new(&directed);
        let mut visited = 0;
        while topo.next(&directed).is_some() {
            budget.step()?;
            visited += 1;
        }
        if visited != nodes.len() {
            return Err(invalid("derivation_cycle", text(value, "record_id")?));
        }
        let reference_components = components(&references, budget)?;
        let graph = Self {
            document,
            nodes,
            edges,
            units,
            mappings,
            dependencies,
            directed,
            prerequisites,
            role_occurrences,
            indices,
            reference_components,
        };
        graph.validate_bindings(budget)?;
        Ok(graph)
    }

    #[must_use]
    pub fn document(&self) -> &ReviewDocument {
        self.document
    }
    #[must_use]
    pub fn reference_components(&self) -> &[ReferenceComponent<'a>] {
        &self.reference_components
    }

    fn validate_bindings(&self, budget: &mut ReviewBudget<'_>) -> Result<(), ReviewError> {
        for (&id, selector) in &self.units {
            budget.step()?;
            self.selector_shape(selector)?;
            if text(selector, "selector_id")? != id {
                return Err(invalid("selector_identity", id));
            }
        }
        for (&id, mapping) in &self.mappings {
            budget.step()?;
            let transformation_id = text(mapping, "transformation_id")?;
            let transformation = self.node(transformation_id)?;
            if text(transformation, "node_kind")? != "transformation" {
                return Err(invalid("mapping_not_transformation", id));
            }
            for side in ["inputs", "outputs"] {
                for selector_id in array(mapping, side)? {
                    budget.step()?;
                    let selector_id = item_text(selector_id)?;
                    let selector = self
                        .units
                        .get(selector_id)
                        .ok_or_else(|| invalid("dangling_selector", selector_id))?;
                    let occurrence = text(selector, "occurrence_id")?;
                    if !self
                        .role_occurrences
                        .contains(&(transformation_id, side, occurrence))
                    {
                        return Err(invalid(
                            "mapping_endpoint_outside_transformation",
                            selector_id,
                        ));
                    }
                }
            }
            if text(mapping, "basis")? == "checked" && array(mapping, "evidence")?.is_empty() {
                return Err(invalid("checked_mapping_without_evidence", id));
            }
        }
        for (&id, edge) in &self.edges {
            for mapping_id in array(edge, "mapping_ids")? {
                budget.step()?;
                let key = item_text(mapping_id)?;
                let mapping = self
                    .mappings
                    .get(key)
                    .ok_or_else(|| invalid("dangling_mapping", key))?;
                let transform = text(mapping, "transformation_id")?;
                if text(edge, "from")? != transform && text(edge, "to")? != transform {
                    return Err(invalid("edge_mapping_outside_transformation", id));
                }
            }
        }
        for dependency in self.dependencies.values() {
            budget.step()?;
            self.node(text(dependency, "consumer_id")?)?;
            if let Some(target) = dependency["target_occurrence_id"].as_str() {
                self.node(target)?;
            }
        }
        for limit in array(&self.document.value()["closure"], "extraction_limits")? {
            for affected in array(limit, "affected_ids")? {
                budget.step()?;
                self.node(item_text(affected)?)?;
            }
        }
        Ok(())
    }

    pub(super) fn node(&self, id: &str) -> Result<&'a Value, ReviewError> {
        self.nodes
            .get(id)
            .copied()
            .ok_or_else(|| invalid("dangling_reference", id))
    }

    pub(super) fn selector_shape(&self, selector: &Value) -> Result<(), ReviewError> {
        let node = self.node(text(selector, "occurrence_id")?)?;
        if text(node, "node_kind")? != "artifact"
            || text(selector, "artifact_digest")? != text(&node["artifact"], "digest")?
        {
            return Err(invalid(
                "source_binding_mismatch",
                text(selector, "selector_id")?,
            ));
        }
        let selection = &selector["selection"];
        if !matches!(
            text(selection, "kind")?,
            "occurrence" | "unit" | "utf8_range" | "structured"
        ) {
            return Err(invalid(
                "unsupported_selector_kind",
                text(selector, "selector_id")?,
            ));
        }
        if text(selection, "kind")? == "utf8_range"
            && number(selection, "start")? >= number(selection, "end")?
        {
            return Err(invalid(
                "invalid_source_range",
                text(selector, "selector_id")?,
            ));
        }
        Ok(())
    }

    /// Return exact byte interval only when the source/universe are supplied.
    /// Missing or denied inputs remain unavailable, never synthesized spans.
    /// # Errors
    /// Refuses unbound selectors, invalid ranges, or source identity mismatches.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: The index vectors contain only positions in the borrowed inventory, and binary search bounds the result."
    )]
    pub fn selector_range(
        &self,
        selector: &Value,
        sources: &SourceSet<'_>,
    ) -> Result<Option<(u64, u64)>, ReviewError> {
        self.selector_shape(selector)?;
        let node = self.node(text(selector, "occurrence_id")?)?;
        if text(node, "availability")? != "available" {
            return Ok(None);
        }
        let Some(source) = sources.held(&node["artifact"])? else {
            return Ok(None);
        };
        let bytes = source.source.bytes;
        let selection = &selector["selection"];
        let kind = text(selection, "kind")?;
        if kind == "occurrence" {
            return Ok(Some((0, bytes.len() as u64)));
        }
        let (start, end) = if kind == "utf8_range" {
            (number(selection, "start")?, number(selection, "end")?)
        } else {
            let reference = if kind == "unit" {
                &selection["universe"]
            } else {
                &selection["source_binding"]
            };
            let Some(held) = sources.held(reference)? else {
                return Ok(None);
            };
            let inventory = held
                .units
                .as_ref()
                .ok_or_else(|| invalid("unsupported_unit_inventory", held.source.record_id))?;
            if inventory.document.source_digest.as_str() != text(selector, "artifact_digest")? {
                return Err(invalid(
                    "unit_inventory_source_mismatch",
                    held.source.record_id,
                ));
            }
            let unit = if kind == "unit" {
                let id = text(selection, "unit_id")?;
                let position = inventory
                    .by_id
                    .binary_search_by(|&index| inventory.document.units[index].id.as_str().cmp(id))
                    .map_err(|_invalid| invalid("unknown_source_unit", id))?;
                &inventory.document.units[inventory.by_id[position]]
            } else {
                let syntax = match text(selection, "syntax")? {
                    "json_pointer" => UnitSyntax::JsonPointer,
                    "unit_path" => UnitSyntax::UnitPath,
                    other => return Err(invalid("unsupported_selector_syntax", other)),
                };
                let expression = text(selection, "expression")?;
                let compare = |&index: &usize| {
                    let unit = &inventory.document.units[index];
                    (&unit.syntax, unit.expression.as_str()).cmp(&(&syntax, expression))
                };
                let position = inventory
                    .by_expression
                    .binary_search_by(compare)
                    .map_err(|_invalid| invalid("unknown_source_unit", expression))?;
                if position > 0 && compare(&inventory.by_expression[position - 1]).is_eq()
                    || position + 1 < inventory.by_expression.len()
                        && compare(&inventory.by_expression[position + 1]).is_eq()
                {
                    return Err(invalid(
                        "ambiguous_source_selector",
                        text(selector, "selector_id")?,
                    ));
                }
                &inventory.document.units[inventory.by_expression[position]]
            };
            (unit.start, unit.end)
        };
        if !source.utf8 {
            return Err(invalid("source_not_utf8", text(node, "occurrence_id")?));
        }
        let start_index =
            usize::try_from(start).map_err(|_invalid| invalid("source_range_overflow", "start"))?;
        let end_index =
            usize::try_from(end).map_err(|_invalid| invalid("source_range_overflow", "end"))?;
        let boundary = |index: usize| {
            index == bytes.len() || bytes.get(index).is_some_and(|byte| byte & 0xc0 != 0x80)
        };
        if start >= end || end_index > bytes.len() || !boundary(start_index) || !boundary(end_index)
        {
            return Err(invalid(
                "invalid_utf8_source_range",
                text(selector, "selector_id")?,
            ));
        }
        Ok(Some((start, end)))
    }

    /// Minimum observed derivation-hop distances. Configuration/reference edges
    /// never shorten depth; transformation occurrences each consume a hop.
    /// # Errors
    /// Refuses an unknown root or an exhausted traversal budget.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: Node indexes and edge weights come from the validated graph, with one distance per node."
    )]
    pub fn distances(
        &self,
        root: &str,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<BTreeMap<&'a str, u16>, ReviewError> {
        let node = self.node(root)?;
        if text(node, "node_kind")? != "artifact" {
            return Err(invalid("root_not_artifact", root));
        }
        let index = self.indices[root];
        let mut distance = vec![u16::MAX; self.nodes.len()];
        let mut queue = VecDeque::new();
        distance[index.index()] = 0;
        queue.push_back(index);
        while let Some(current) = queue.pop_front() {
            budget.step()?;
            for edge in self.directed.edges_directed(current, Direction::Incoming) {
                use petgraph::visit::EdgeRef;
                budget.step()?;
                if self.edges[edge.weight()]["observation"] != "observed" {
                    continue;
                }
                let source = edge.source();
                if distance[source.index()] != u16::MAX {
                    continue;
                }
                let next = distance[current.index()] + 1;
                if next > 64 {
                    return Err(ReviewError::LimitExceeded("derivation_depth"));
                }
                distance[source.index()] = next;
                queue.push_back(source);
            }
        }
        Ok(self
            .indices
            .iter()
            .filter_map(|(&id, index)| {
                let depth = distance[index.index()];
                (depth != u16::MAX).then_some((id, depth))
            })
            .collect())
    }
}

fn indexed<'a>(
    values: &'a [Value],
    key: &str,
    budget: &mut ReviewBudget<'_>,
) -> Result<BTreeMap<&'a str, &'a Value>, ReviewError> {
    let mut output = BTreeMap::new();
    for value in values {
        budget.step()?;
        let id = text(value, key)?;
        if output.insert(id, value).is_some() {
            return Err(invalid("duplicate_identity", id));
        }
    }
    Ok(output)
}
