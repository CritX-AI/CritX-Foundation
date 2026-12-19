//! The relation table of a packet as the kernels read it, the
//! reach of a change.
//!
//! The relation vocabulary is data here: the kernels take the signature,
//! the functional and the strict relations and the directions as functions.
//!
//! Capacities. The kernels are const-generic; this module instantiates them
//! with 4,351 items (255 occurrences and 4,096 elements), 4,096 relation
//! rows and 16,384 influence pairs (four per row). A table above a capacity
//! is refused with `limit_exceeded`; nothing is truncated.

use std::collections::BTreeMap;

use super::{
    manifest::{Kind, MAX_RELATIONS, Occurrence, Packet, RelationName},
    profile::Profile,
};
use crate::kernel::{relation, vocabulary};

/// Most items of one packet: its occurrences and its elements.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_ITEMS: usize = 4_351;
/// Most influence pairs of one relation table: four per row.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_INFLUENCE_PAIRS: usize = 16_384;

const ANY: &[Kind] = Kind::ALL;

/// The kinds a relation runs from and to. `supersedes` also
/// needs its target to be of the kind of its source.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn relation_ends(relation: RelationName) -> (&'static [Kind], &'static [Kind]) {
    use Kind as K;
    use RelationName as R;
    match relation {
        R::Supersedes | R::DerivesFrom | R::Binds | R::DependsOn => (ANY, ANY),
        R::Refines => (&[K::Requirement], &[K::Requirement]),
        R::Projects => (&[K::Report, K::Source, K::Record, K::Policy, K::Case], ANY),
        R::Satisfies => (
            &[K::Source, K::Evidence, K::Report, K::Case],
            &[K::Requirement, K::Contract],
        ),
        R::Verifies => (&[K::Evidence, K::Record, K::Review], ANY),
        R::SupportedBy => (&[K::Case], ANY),
        R::Reviews => (&[K::Review, K::Verdict, K::Attestation], ANY),
        R::Signs => (&[K::Attestation], ANY),
        R::Decides => (&[K::Decision, K::Attestation, K::Outcome], ANY),
        R::Explains => (&[K::Explanation, K::Report], ANY),
    }
}

/// The signature of the core: the relation is permitted from the one kind
/// to the other.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn relation_permits(relation: RelationName, source: Kind, target: Kind) -> bool {
    let (sources, targets) = relation_ends(relation);
    sources.contains(&source)
        && targets.contains(&target)
        && (relation != RelationName::Supersedes || source == target)
}

/// One target per source: `supersedes`.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn relation_is_functional(relation: RelationName) -> bool {
    relation == RelationName::Supersedes
}

/// No cycle: `supersedes`, `derives_from`, `refines`, `projects`.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn relation_is_strict(relation: RelationName) -> bool {
    matches!(
        relation,
        RelationName::Supersedes
            | RelationName::DerivesFrom
            | RelationName::Refines
            | RelationName::Projects
    )
}

/// A change of the target can affect the source, unless the relation is
/// `supersedes`. Nothing travels from a source to its target.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn relation_carries_influence(relation: RelationName) -> bool {
    relation != RelationName::Supersedes
}

fn number<T: PartialEq>(all: &[T], value: &T) -> u32 {
    all.iter()
        .position(|known| known == value)
        .and_then(|index| u32::try_from(index).ok())
        .unwrap_or(u32::MAX)
}

fn signature(relation: u32, source: u32, target: u32) -> bool {
    let get = |index: u32| usize::try_from(index).ok();
    match (
        get(relation).and_then(|index| RelationName::ALL.get(index)),
        get(source).and_then(|index| Kind::ALL.get(index)),
        get(target).and_then(|index| Kind::ALL.get(index)),
    ) {
        (Some(relation), Some(source), Some(target)) => {
            relation_permits(*relation, *source, *target)
        }
        _ => false,
    }
}

fn relation_of(number: u32) -> Option<RelationName> {
    usize::try_from(number)
        .ok()
        .and_then(|index| RelationName::ALL.get(index))
        .copied()
}

/// Why a relation table is not admitted, with the row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct NotAdmitted {
    pub code: &'static str,
    pub row: usize,
}

/// The numbers of the names a profile adds: after the core's.
fn added_kind(profile: Option<&Profile>, name: &str) -> Option<u32> {
    let position = profile?.kinds.iter().position(|kind| kind.name == name)?;
    u32::try_from(Kind::ALL.len() + position).ok()
}

fn added_relation(profile: Option<&Profile>, name: &str) -> Option<u32> {
    let position = profile?
        .relations
        .iter()
        .position(|relation| relation.name == name)?;
    u32::try_from(RelationName::ALL.len() + position).ok()
}

/// The core kind a kind number means: itself, or the base of an added kind.
fn base_kind(profile: Option<&Profile>, kind: u32) -> u32 {
    usize::try_from(kind)
        .ok()
        .and_then(|index| index.checked_sub(Kind::ALL.len()))
        .and_then(|added| profile?.kinds.get(added))
        .map_or(kind, |added| number(Kind::ALL, &added.base))
}

fn base_relation(profile: Option<&Profile>, relation: u32) -> u32 {
    usize::try_from(relation)
        .ok()
        .and_then(|index| index.checked_sub(RelationName::ALL.len()))
        .and_then(|added| profile?.relations.get(added))
        .map_or(relation, |added| number(RelationName::ALL, &added.base))
}

/// The signature of a tailored vocabulary: a core relation as the core has
/// it between the base kinds; an added relation between the kinds its
/// profile lists for it, a kind matching a listed name by itself or by its
/// base, and as its base where the profile lists none.
fn tailored_signature(profile: Option<&Profile>, relation: u32, source: u32, target: u32) -> bool {
    let added = usize::try_from(relation)
        .ok()
        .and_then(|index| index.checked_sub(RelationName::ALL.len()))
        .and_then(|added| profile?.relations.get(added));
    let Some(added) = added else {
        return signature(
            relation,
            base_kind(profile, source),
            base_kind(profile, target),
        );
    };
    let (sources, targets) = relation_ends(added.base);
    let listed = |names: &Option<Vec<String>>, kind: u32, core: &[Kind]| {
        let base = base_kind(profile, kind);
        match names {
            None => core.iter().any(|known| number(Kind::ALL, known) == base),
            Some(names) => names.iter().any(|name| {
                added_kind(profile, name) == Some(kind)
                    || Kind::parse(name).is_some_and(|known| number(Kind::ALL, &known) == base)
            }),
        }
    };
    listed(&added.sources, source, sources)
        && listed(&added.targets, target, targets)
        && (added.base != RelationName::Supersedes || source == target)
}

/// The items of a packet and its relation rows under kernel numbers:
/// occurrences first, in table order, then elements. `kinds` and `edges`
/// are the image in the core vocabulary, which the kernels examine.
#[derive(Clone, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Table<'a> {
    names: Vec<&'a str>,
    ids: BTreeMap<&'a str, u32>,
    profile: Option<&'a Profile>,
    /// The table as written: kinds and relations under the numbers of the
    /// tailored vocabulary.
    written_kinds: Vec<relation::Kind>,
    written_edges: Vec<relation::Edge>,
    kinds: Vec<relation::Kind>,
    edges: Vec<relation::Edge>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl<'a> Table<'a> {
    #[must_use]
    pub fn of(packet: &'a Packet, profile: Option<&'a Profile>) -> Self {
        let mut table = Self {
            names: Vec::new(),
            ids: BTreeMap::new(),
            profile,
            written_kinds: Vec::new(),
            written_edges: Vec::new(),
            kinds: Vec::new(),
            edges: Vec::new(),
        };
        let mut declare = |name: &'a str, written: Option<&str>, kind: Kind| {
            let id = u32::try_from(table.names.len() + 1).unwrap_or(u32::MAX);
            table.names.push(name);
            table.ids.entry(name).or_insert(id);
            table.written_kinds.push(relation::Kind {
                id,
                kind: written
                    .and_then(|name| added_kind(profile, name))
                    .unwrap_or_else(|| number(Kind::ALL, &kind)),
            });
        };
        for occurrence in &packet.occurrences {
            declare(
                &occurrence.id,
                occurrence.kind_name.as_deref(),
                occurrence.kind,
            );
        }
        for occurrence in &packet.occurrences {
            for element in &occurrence.elements {
                // An element has its own kind, or that of its occurrence.
                match (element.kind, &element.kind_name) {
                    (Some(kind), written) => declare(&element.id, written.as_deref(), kind),
                    (None, _) => declare(
                        &element.id,
                        occurrence.kind_name.as_deref(),
                        occurrence.kind,
                    ),
                }
            }
        }
        // An identifier that names nothing has the number no item has.
        let id = |name: &str| table.ids.get(name).copied().unwrap_or(0);
        table.written_edges = packet
            .relations
            .iter()
            .map(|row| relation::Edge {
                carrier: id(&row.carrier),
                src: id(&row.source),
                rel: row
                    .relation_name
                    .as_deref()
                    .and_then(|name| added_relation(profile, name))
                    .unwrap_or_else(|| number(RelationName::ALL, &row.relation)),
                dst: id(&row.target),
            })
            .collect();
        // The kernels examine the image in the core vocabulary, every
        // name replaced by its base. Above the capacity there is no image,
        // and admission refuses.
        let image = vocabulary::to_base::<MAX_RELATIONS, _>(
            &|relation: u32| base_relation(profile, relation),
            &table.written_edges,
        );
        let kinds = vocabulary::kinds_to_base::<MAX_ITEMS, _>(
            &|kind: u32| base_kind(profile, kind),
            &table.written_kinds,
        );
        if let (Some(image), Some(kinds)) = (image, kinds) {
            table.edges = image.as_slice().to_vec();
            table.kinds = kinds.as_slice().to_vec();
        }
        table
    }

    /// Read-only image in the core vocabulary, in original table order.
    #[must_use]
    pub fn kinds(&self) -> &[relation::Kind] {
        &self.kinds
    }
    #[must_use]
    pub fn edges(&self) -> &[relation::Edge] {
        &self.edges
    }

    #[must_use]
    pub fn id(&self, name: &str) -> Option<u32> {
        self.ids.get(name).copied()
    }

    #[must_use]
    pub fn name(&self, id: u32) -> Option<&'a str> {
        usize::try_from(id)
            .ok()
            .and_then(|index| index.checked_sub(1))
            .and_then(|index| self.names.get(index))
            .copied()
    }

    /// Number of occurrences and elements, excluding relation rows.
    #[expect(
        clippy::len_without_is_empty,
        reason = "J-FALSE-POSITIVE: len counts numbered items for admission, not whether the relation table is empty"
    )]
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Every relation joins declared items whose kinds the vocabulary
    /// permits; its carrier is an occurrence that is not opaque, and its
    /// source is not in an opaque occurrence.
    ///
    /// # Errors
    /// The packet fails a table admission rule.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: the returned row is an index into the same relations"
    )]
    pub fn admit(&self, packet: &Packet) -> Result<(), NotAdmitted> {
        if self.len() > MAX_ITEMS
            || self.kinds.len() != self.written_kinds.len()
            || self.edges.len() != self.written_edges.len()
        {
            return Err(NotAdmitted {
                code: "limit_exceeded",
                row: 0,
            });
        }
        let profile = self.profile;
        let tailored = |relation: u32, source: u32, target: u32| {
            tailored_signature(profile, relation, source, target)
        };
        if let Some(listed) = profile {
            // Over the names the profile lists, its signature permits
            // nothing the core does not permit between the bases.
            let count = |core: usize, added: usize| -> Vec<u32> {
                (0..core + added)
                    .filter_map(|index| u32::try_from(index).ok())
                    .collect()
            };
            if !vocabulary::narrower_check(
                &count(RelationName::ALL.len(), listed.relations.len()),
                &count(Kind::ALL.len(), listed.kinds.len()),
                &tailored,
                &signature,
                &|relation: u32| base_relation(profile, relation),
                &|kind: u32| base_kind(profile, kind),
            ) {
                return Err(NotAdmitted {
                    code: "profile_widens",
                    row: 0,
                });
            }
        }
        if relation::admit_edges(&self.written_kinds, &tailored, &self.written_edges)
            && relation::admit_edges(&self.kinds, &signature, &self.edges)
        {
            // The vocabulary says nothing about opaque files: an opaque
            // occurrence asserts no relation and is the source of none.
            let opaque = packet.relations.iter().position(|row| {
                packet
                    .occurrence(&row.carrier)
                    .is_none_or(Occurrence::is_opaque)
                    || packet.holder(&row.source).is_none_or(Occurrence::is_opaque)
            });
            return match opaque {
                Some(row) if packet.occurrence(&packet.relations[row].carrier).is_none() => {
                    Err(NotAdmitted {
                        code: "relation_undeclared_end",
                        row,
                    })
                }
                Some(row) => Err(NotAdmitted {
                    code: "relation_opaque_end",
                    row,
                }),
                None => Ok(()),
            };
        }
        // The first row the kernel does not admit, and why.
        let row = self
            .written_edges
            .iter()
            .zip(&self.edges)
            .position(|(written, image)| {
                !relation::admit_edge(&self.written_kinds, &tailored, written)
                    || !relation::admit_edge(&self.kinds, &signature, image)
            })
            .unwrap_or(0);
        let edge = self.edges.get(row);
        let declared = edge.is_some_and(|edge| {
            [edge.carrier, edge.src, edge.dst]
                .iter()
                .all(|id| relation::kind_of(&self.kinds, *id).is_some())
        });
        Err(NotAdmitted {
            code: if declared {
                "relation_kind_pair"
            } else {
                "relation_undeclared_end"
            },
            row,
        })
    }

    /// For a relation with one target per source, two rows with one source
    /// name one target.
    #[must_use]
    pub fn functional(&self) -> bool {
        relation::functional_edges(
            &|relation: u32| relation_of(relation).is_some_and(relation_is_functional),
            &self.edges,
        )
    }

    /// The rank of each item over the rows the predicate selects: one more
    /// than the greatest rank of what it rests on, by a traversal bounded by
    /// the number of items. In a cycle no rank falls along every row.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: rank vector indices come from the admitted occurrence table"
    )]
    pub fn ranks(&self, selected: impl Fn(RelationName) -> bool) -> Vec<u32> {
        let mut ranks = vec![0_u32; self.len() + 1];
        let rows: Vec<(usize, usize)> = self
            .edges
            .iter()
            .filter(|edge| relation_of(edge.rel).is_some_and(&selected))
            .filter_map(|edge| {
                Some((
                    usize::try_from(edge.src).ok()?,
                    usize::try_from(edge.dst).ok()?,
                ))
            })
            .filter(|(source, target)| *source < ranks.len() && *target < ranks.len())
            .collect();
        for _ in 0..=self.len() {
            let mut changed = false;
            for (source, target) in &rows {
                let needed = ranks[*target].saturating_add(1);
                if ranks[*source] < needed {
                    ranks[*source] = needed;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        ranks
    }

    /// A relation that may not cycle does not: the rank falls along every
    /// strict row.
    pub fn acyclic(&self) -> bool {
        let ranks = self.ranks(relation_is_strict);
        relation::ranked_edges(
            &|relation: u32| relation_of(relation).is_some_and(relation_is_strict),
            &|id: u32| {
                usize::try_from(id)
                    .ok()
                    .and_then(|index| ranks.get(index))
                    .copied()
                    .unwrap_or(0)
            },
            &self.edges,
        )
    }

    /// The impact set of the changed items: every item a changed one can
    /// affect, returned only when it is closed under influence. `Err` names
    /// what was exhausted.
    ///
    /// # Errors
    /// The influence calculation exceeds the table limits.
    #[expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: the public table API returns its fixed limit reason"
    )]
    pub fn impact(&self, changed: &[u32]) -> Result<Vec<u32>, &'static str> {
        let direction = |relation: u32| relation::Direction {
            forward: false,
            backward: relation_of(relation).is_some_and(relation_carries_influence),
        };
        let pairs = relation::influence::<MAX_INFLUENCE_PAIRS, _>(&direction, &self.edges)
            .map_err(|_| "limit_exceeded")?;
        let set = relation::impact::<MAX_ITEMS>(pairs.as_slice(), changed, self.len() + 1)
            .map_err(|refusal| match refusal {
                relation::Refusal::Budget => "budget_exhausted",
                relation::Refusal::Capacity => "limit_exceeded",
            })?;
        // The check a consumer can repeat: the set is closed.
        if !relation::closed_under(pairs.as_slice(), set.as_slice()) {
            return Err("budget_exhausted");
        }
        let mut members = set.as_slice().to_vec();
        members.sort_unstable();
        Ok(members)
    }
}
