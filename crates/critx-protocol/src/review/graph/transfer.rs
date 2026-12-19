use std::collections::{BTreeMap, BTreeSet, VecDeque};

use critx_wire::Digest;
use petgraph::{Direction, visit::EdgeRef};
use serde::Serialize;
use serde_json::Value;

use super::{Graph, ReviewBudget, ReviewError, same_review, text};

#[derive(Debug, Serialize)]
pub struct ChangeImpact<'a> {
    pub source_graph_digest: &'a Digest,
    pub target_graph_digest: &'a Digest,
    pub changed_occurrence_ids: BTreeSet<&'a str>,
    pub affected_occurrence_ids: BTreeSet<&'a str>,
    pub changed_edge_ids: BTreeSet<&'a str>,
    pub changed_mapping_ids: BTreeSet<&'a str>,
    pub changed_dependency_ids: BTreeSet<&'a str>,
    pub context_changed: bool,
}

impl Graph<'_> {
    /// Conservatively propagate all semantic changes through both revisions.
    /// Presentation state is not in a semantic graph. Equal output bytes never
    /// conceal a changed transformation, mapping, input, model or configuration.
    /// # Errors
    /// Refuses different review identities or a change analysis beyond the work budget.
    pub fn change_impact<'a>(
        &'a self,
        target: &'a Graph<'_>,
        context_changed: bool,
        budget: &mut ReviewBudget<'_>,
    ) -> Result<ChangeImpact<'a>, ReviewError> {
        same_review(self.document.value(), target.document.value())?;
        let mut changed_occurrence_ids = changed(&self.nodes, &target.nodes, budget)?;
        let changed_edge_ids = changed(&self.edges, &target.edges, budget)?;
        let changed_mapping_ids = changed(&self.mappings, &target.mappings, budget)?;
        let changed_dependency_ids = changed(&self.dependencies, &target.dependencies, budget)?;
        for id in changed(&self.units, &target.units, budget)? {
            for graph in [self, target] {
                if let Some(unit) = graph.units.get(id) {
                    changed_occurrence_ids.insert(text(unit, "occurrence_id")?);
                }
            }
        }
        for graph in [self, target] {
            for id in &changed_edge_ids {
                if let Some(edge) = graph.edges.get(id) {
                    changed_occurrence_ids.insert(text(edge, "from")?);
                    changed_occurrence_ids.insert(text(edge, "to")?);
                }
            }
            for id in &changed_mapping_ids {
                if let Some(mapping) = graph.mappings.get(id) {
                    changed_occurrence_ids.insert(text(mapping, "transformation_id")?);
                }
            }
            for id in &changed_dependency_ids {
                if let Some(dependency) = graph.dependencies.get(id) {
                    changed_occurrence_ids.insert(text(dependency, "consumer_id")?);
                }
            }
        }
        let before = self.document.value();
        let after = target.document.value();
        let context_changed = context_changed
            || before["scope"] != after["scope"]
            || before["closure"].get("declaration") != after["closure"].get("declaration")
            || before["closure"].get("extraction_limits")
                != after["closure"].get("extraction_limits");
        if context_changed {
            changed_occurrence_ids.extend(self.nodes.keys().copied());
            changed_occurrence_ids.extend(target.nodes.keys().copied());
        }
        let mut affected_occurrence_ids = changed_occurrence_ids.clone();
        let mut queue: VecDeque<_> = affected_occurrence_ids.iter().copied().collect();
        while let Some(id) = queue.pop_front() {
            budget.step()?;
            for graph in [self, target] {
                let Some(&index) = graph.indices.get(id) else {
                    continue;
                };
                for edge in graph
                    .prerequisites
                    .edges_directed(index, Direction::Outgoing)
                {
                    budget.step()?;
                    let dependent = graph.prerequisites[edge.target()];
                    if affected_occurrence_ids.insert(dependent) {
                        queue.push_back(dependent);
                    }
                }
            }
        }
        Ok(ChangeImpact {
            source_graph_digest: self.document.raw_sha256(),
            target_graph_digest: target.document.raw_sha256(),
            changed_occurrence_ids,
            affected_occurrence_ids,
            changed_edge_ids,
            changed_mapping_ids,
            changed_dependency_ids,
            context_changed,
        })
    }
}

fn changed<'a>(
    before: &BTreeMap<&'a str, &Value>,
    after: &BTreeMap<&'a str, &Value>,
    budget: &mut ReviewBudget<'_>,
) -> Result<BTreeSet<&'a str>, ReviewError> {
    let mut result = BTreeSet::new();
    for (&id, value) in before {
        budget.step()?;
        if after.get(id) != Some(value) {
            result.insert(id);
        }
    }
    for &id in after.keys() {
        budget.step()?;
        if !before.contains_key(id) {
            result.insert(id);
        }
    }
    Ok(result)
}
