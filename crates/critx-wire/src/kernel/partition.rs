//! Ownership of bytes and atoms, shared support and question carry.
//! Lean: `WireRevision/Partition.lean`. The caller supplies the bounded
//! population independently of the proposed assignments.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub lo: u64,
    pub hi: u64,
    pub unit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionDefect {
    EmptySegment,
    NonEmptyOnZeroLen,
    Gap {
        expected: u64,
        observed: u64,
    },
    Overlap {
        prev_hi: u64,
        next_lo: u64,
    },
    OutOfBounds {
        hi: u64,
        len: u64,
    },
    TailUncovered {
        covered_to: u64,
        len: u64,
    },
    UnknownUnit {
        unit: u32,
    },
    DuplicateAtomOwner {
        atom: u32,
        first_unit: u32,
        second_unit: u32,
    },
    UnownedAtom {
        atom: u32,
    },
    UnclaimedAtom {
        atom: u32,
    },
}

/// Check adjacent half-open intervals in the supplied order. No endpoint
/// arithmetic or allocation depends on the number of bytes covered.
///
/// # Errors
/// Returns the first invalid interval or the uncovered tail.
pub fn scan_exact_cover(byte_len: u64, segments: &[Segment]) -> Result<(), PartitionDefect> {
    use PartitionDefect::{
        EmptySegment, Gap, NonEmptyOnZeroLen, OutOfBounds, Overlap, TailUncovered,
    };
    if byte_len == 0 && !segments.is_empty() {
        return Err(NonEmptyOnZeroLen);
    }
    let mut end = 0;
    for &Segment { lo, hi, .. } in segments {
        if lo >= hi {
            return Err(EmptySegment);
        }
        if hi > byte_len {
            return Err(OutOfBounds { hi, len: byte_len });
        }
        if lo < end {
            return Err(Overlap {
                prev_hi: end,
                next_lo: lo,
            });
        }
        if lo > end {
            return Err(Gap {
                expected: end,
                observed: lo,
            });
        }
        end = hi;
    }
    if end != byte_len {
        return Err(TailUncovered {
            covered_to: end,
            len: byte_len,
        });
    }
    Ok(())
}

/// Each expected atom has exactly one assignment `(unit, atom)`.
///
/// # Errors
/// Refuses unknown units, foreign atoms, duplicate assignments (even to
/// the same unit), and missing owners.
pub fn admit_atom_partition(
    expected_atoms: &[u32],
    valid_units: &[u32],
    assignments: &[(u32, u32)],
) -> Result<(), PartitionDefect> {
    use PartitionDefect::{DuplicateAtomOwner, UnclaimedAtom, UnknownUnit, UnownedAtom};
    let mut units = valid_units.to_vec();
    units.sort_unstable();
    let mut owners: Vec<_> = expected_atoms.iter().map(|&a| (a, None)).collect();
    owners.sort_unstable_by_key(|row| row.0);
    owners.dedup_by_key(|row| row.0);
    for &(unit, atom) in assignments {
        if units.binary_search(&unit).is_err() {
            return Err(UnknownUnit { unit });
        }
        let Some((_, owner)) = owners
            .binary_search_by_key(&atom, |row| row.0)
            .ok()
            .and_then(|i| owners.get_mut(i))
        else {
            return Err(UnclaimedAtom { atom });
        };
        if let Some(first_unit) = owner.replace(unit) {
            return Err(DuplicateAtomOwner {
                atom,
                first_unit,
                second_unit: unit,
            });
        }
    }
    if let Some(&(atom, _)) = owners.iter().find(|row| row.1.is_none()) {
        return Err(UnownedAtom { atom });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportTouch {
    pub unit: u32,
    pub support: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInteraction {
    pub left_group: u32,
    pub right_group: u32,
    pub support: u32,
}

/// Each touched unit names one group. Every two groups touching the same
/// support require an interaction for that support, in either orientation.
/// After deduplication each successful pair lookup consumes a distinct
/// interaction, bounding the scan by the supplied rows even on failure.
#[must_use]
pub fn admit_grouped_units(
    unit_groups: &[(u32, u32)],
    touches: &[SupportTouch],
    covered_interactions: &[GroupInteraction],
) -> bool {
    let mut groups = unit_groups.to_vec();
    groups.sort_unstable();
    if groups
        .array_windows()
        .any(|[a, b]| a.0 == b.0 && a.1 != b.1)
    {
        return false;
    }
    let mut shared = Vec::with_capacity(touches.len());
    for touch in touches {
        let Some(&(_, group)) = groups
            .binary_search_by_key(&touch.unit, |row| row.0)
            .ok()
            .and_then(|i| groups.get(i))
        else {
            return false;
        };
        shared.push((touch.support, group));
    }
    shared.sort_unstable();
    shared.dedup();
    let mut covered: Vec<_> = covered_interactions
        .iter()
        .map(|i| {
            let (a, b) = (i.left_group, i.right_group);
            (i.support, a.min(b), a.max(b))
        })
        .collect();
    covered.sort_unstable();
    let mut rest = shared.as_slice();
    while let Some((&(support, left), tail)) = rest.split_first() {
        for &(other, right) in tail {
            if other != support {
                break;
            }
            if covered.binary_search(&(support, left, right)).is_err() {
                return false;
            }
        }
        rest = tail;
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectedSupport {
    pub supporter: u32,
    pub dependent: u32,
}

// The occupied prefix is the visited set in discovery order. Its suffix
// from the cursor is the pending work. No node is queued twice.
fn visit(slots: &mut [u32], used: &mut usize, node: u32) -> Result<(), ()> {
    if !slots.get(..*used).ok_or(())?.contains(&node) {
        *slots.get_mut(*used).ok_or(())? = node;
        *used = used.checked_add(1).ok_or(())?;
    }
    Ok(())
}

fn walk_union(
    base_edges: &[DirectedSupport],
    candidate_edges: &[DirectedSupport],
    seeds: &[u32],
    slots: &mut [u32],
) -> Result<usize, ()> {
    let mut used = 0;
    for &seed in seeds {
        visit(slots, &mut used, seed)?;
    }
    for edge in base_edges {
        if !candidate_edges.contains(edge) {
            visit(slots, &mut used, edge.dependent)?;
        }
    }
    let mut cursor = 0;
    while cursor < used {
        let node = *slots.get(cursor).ok_or(())?;
        let mut propagate = |edges: &[DirectedSupport]| {
            for edge in edges {
                if edge.supporter == node {
                    visit(slots, &mut used, edge.dependent)?;
                }
            }
            Ok::<_, ()>(())
        };
        propagate(base_edges)?;
        propagate(candidate_edges)?;
        cursor = cursor.checked_add(1).ok_or(())?;
    }
    Ok(used)
}

/// Propagate changes and removed dependencies over both revisions. The
/// worklist also records visited nodes, so cycles need no additional fuel.
///
/// # Errors
/// Returns no partial set if more than `max_nodes` distinct nodes are
/// reached or the worklist cannot grow.
#[expect(
    clippy::result_unit_err,
    reason = "J-INTERFACE: the kernel exposes only a capacity refusal"
)]
pub fn invalidate_union(
    base_edges: &[DirectedSupport],
    candidate_edges: &[DirectedSupport],
    seeds: &[u32],
    max_nodes: usize,
) -> Result<Vec<u32>, ()> {
    // Only seeds and edge targets can enter the queue. Never allocate
    // directly from an unrestricted caller ceiling.
    let capacity = seeds
        .len()
        .checked_add(base_edges.len())
        .and_then(|n| n.checked_add(candidate_edges.len()))
        .ok_or(())?
        .min(max_nodes);
    let mut work = Vec::new();
    work.try_reserve_exact(capacity).map_err(|_capacity| ())?;
    work.resize(capacity, 0);
    let used = walk_union(base_edges, candidate_edges, seeds, &mut work)?;
    work.truncate(used);
    // On success the worklist fits in `capacity` slots. With at most one
    // slot it is already ordered, independent of the traversal.
    if capacity > 1 {
        work.sort_unstable();
    }
    Ok(work)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuestionCarryInput {
    pub id: u32,
    pub prior_question_digest: [u8; 32],
    pub current_question_digest: [u8; 32],
    pub evidence_fresh: bool,
}

#[must_use]
pub fn may_carry_question(input: &QuestionCarryInput, invalidated: &[u32]) -> bool {
    input.evidence_fresh
        && input.prior_question_digest == input.current_question_digest
        && !invalidated.contains(&input.id)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Up to three intervals with arbitrary endpoints and byte probe.
    #[kani::proof]
    #[kani::unwind(5)]
    fn accepted_intervals_cover_exactly_once() {
        let rows = [(); 3].map(|_| Segment {
            lo: kani::any(),
            hi: kani::any(),
            unit: kani::any(),
        });
        let count: usize = kani::any();
        kani::assume(count <= rows.len());
        let segments = &rows[..count];
        let n = kani::any();
        let p: u64 = kani::any();
        if scan_exact_cover(n, segments).is_ok() {
            let mut hits = 0;
            for row in segments {
                assert!(row.lo < row.hi && row.hi <= n);
                if row.lo <= p && p < row.hi {
                    hits += 1;
                }
            }
            assert!(hits == u32::from(p < n));
            kani::cover!(count == 3 && p < n, "three adjacent intervals cover a byte");
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn range_overflow_and_empty_file_refuse_cleanly() {
        let lo = kani::any();
        let hi = kani::any();
        let n = kani::any();
        let rows = [Segment { lo, hi, unit: 0 }];
        assert!(scan_exact_cover(0, &[]).is_ok());
        assert_eq!(
            scan_exact_cover(0, &rows),
            Err(PartitionDefect::NonEmptyOnZeroLen)
        );
        let result = scan_exact_cover(n, &rows);
        assert!(result.is_ok() == (lo == 0 && hi == n && n > 0));
        kani::cover!(
            hi == u64::MAX && n < hi && result.is_err(),
            "endpoint outside file"
        );
        kani::cover!(lo == u64::MAX && hi == 0 && result.is_err(), "wrapped end");
    }

    /// Two distinct atoms, two possible owners and two assignments.
    #[kani::proof]
    #[kani::unwind(6)]
    fn atom_partition_bijective_on_population() {
        let atoms: [u32; 2] = kani::any();
        kani::assume(atoms[0] != atoms[1]);
        let units: [u32; 2] = kani::any();
        let rows: [(u32, u32); 2] = kani::any();
        let ok = admit_atom_partition(&atoms, &units, &rows).is_ok();
        assert!(
            ok == (units.contains(&rows[0].0)
                && units.contains(&rows[1].0)
                && ((rows[0].1 == atoms[0] && rows[1].1 == atoms[1])
                    || (rows[0].1 == atoms[1] && rows[1].1 == atoms[0])))
        );
        kani::cover!(ok && rows[0].0 == rows[1].0, "one unit owns both atoms");
        kani::cover!(!ok && rows[0].1 == rows[1].1, "duplicate atom refused");
    }

    /// Two declarations, two touches and zero or one interaction. The second
    /// declaration can conflict and the second touch can name an unknown unit.
    #[kani::proof]
    #[kani::unwind(6)]
    fn shared_support_requires_same_group_or_interaction() {
        let (u, v, w) = kani::any::<(u32, u32, u32)>();
        let (a, b, s, r) = kani::any::<(u32, u32, u32, u32)>();
        let groups = [(u, a), (v, b)];
        let touches = [
            SupportTouch {
                unit: u,
                support: s,
            },
            SupportTouch {
                unit: w,
                support: r,
            },
        ];
        let (x, y, t) = kani::any::<(u32, u32, u32)>();
        let rows = [GroupInteraction {
            left_group: x,
            right_group: y,
            support: t,
        }];
        let consistent = u != v || a == b;
        let known = w == u || w == v;
        let cross_group = u != w && a != b && s == r;
        let alone = admit_grouped_units(&groups, &touches, &[]);
        assert!(alone == (consistent && known && !cross_group));
        let ok = admit_grouped_units(&groups, &touches, &rows);
        let matches = s == t && ((a == x && b == y) || (a == y && b == x));
        assert!(ok == (consistent && known && (!cross_group || matches)));
        kani::cover!(ok && cross_group && x == b, "reversed interaction");
        kani::cover!(!alone && ok, "shared support across groups");
        kani::cover!(!ok && !consistent && known, "conflicting groups");
        kani::cover!(!ok && consistent && !known, "unknown touched unit");
    }

    /// A removed edge invalidates its dependent even without a seed. With
    /// its provider also changed, one slot suffices only for a self-loop.
    #[kani::proof]
    #[kani::unwind(2)]
    fn public_invalidation_enforces_capacity() {
        let (a, b): (u32, u32) = kani::any();
        let old = [DirectedSupport {
            supporter: a,
            dependent: b,
        }];
        let removed = invalidate_union(&old, &[], &[], usize::MAX).unwrap();
        assert!(matches!(removed.as_slice(), [id] if *id == b));
        let limited = invalidate_union(&old, &[], &[a], 1);
        assert!(limited.is_ok() == (a == b));
        kani::cover!(limited.is_err(), "distinct provider exhausts the budget");
        kani::cover!(limited.is_ok(), "a self-loop fits in one slot");
    }

    /// One removed edge, one candidate edge, a changed provider and
    /// zero to three slots. Check reachability before presentation sorting.
    #[kani::proof]
    #[kani::unwind(4)]
    fn removed_edge_and_changed_provider_invalidate() {
        let (a, b, c, d) = kani::any::<(u32, u32, u32, u32)>();
        let old = [DirectedSupport {
            supporter: a,
            dependent: b,
        }];
        let new = [DirectedSupport {
            supporter: c,
            dependent: d,
        }];
        kani::assume(old != new);
        let seed = if kani::any() { a } else { c };
        let limit: usize = kani::any();
        kani::assume(limit <= 3);
        let mut slots = [0; 3];
        let result = walk_union(&old, &new, &[seed], &mut slots[..limit]);
        let count =
            1 + usize::from(b != seed) + usize::from((c == seed || c == b) && d != seed && d != b);
        assert!(result.is_ok() == (count <= limit));
        if let Ok(used) = result {
            let nodes = &slots[..used];
            assert!(used == count && nodes.contains(&seed) && nodes.contains(&b));
            if nodes.contains(&c) {
                assert!(nodes.contains(&d));
            }
            kani::cover!(
                seed == a && c == b && count == 3,
                "removed dependency reaches new dependent"
            );
            kani::cover!(
                seed == c && count == 3,
                "changed provider reaches new dependent"
            );
        } else {
            kani::cover!(limit == 1, "node budget exhausted");
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn carried_question_preserves_digest_and_freshness() {
        let input = QuestionCarryInput {
            id: kani::any(),
            prior_question_digest: kani::any(),
            current_question_digest: kani::any(),
            evidence_fresh: kani::any(),
        };
        let invalidated: [u32; 2] = kani::any();
        let carry = may_carry_question(&input, &invalidated);
        if carry {
            assert!(input.evidence_fresh);
            assert!(invalidated[0] != input.id && invalidated[1] != input.id);
            for i in 0..32 {
                assert!(input.prior_question_digest[i] == input.current_question_digest[i]);
            }
        }
        kani::cover!(carry, "unchanged fresh question carried");
        kani::cover!(
            !carry && invalidated[0] == input.id,
            "invalidated question reopened"
        );
    }
}

#[cfg(test)]
mod conformance {
    use super::*;

    fn up_to_two<T: Copy>(domain: &[T]) -> Vec<Vec<T>> {
        let mut lists = vec![vec![]];
        for &a in domain {
            lists.push(vec![a]);
            lists.extend(domain.iter().map(|&b| vec![a, b]));
        }
        lists
    }

    #[test]
    fn scan_agrees_with_ordered_byte_ownership() {
        let mut domain = Vec::new();
        for lo in 0..=3 {
            for hi in 0..=3 {
                for unit in 0..=1 {
                    domain.push(Segment { lo, hi, unit });
                }
            }
        }
        for rows in up_to_two(&domain) {
            for len in 0..=3 {
                let expected = rows.iter().all(|s| s.lo < s.hi)
                    && rows.iter().flat_map(|s| s.lo..s.hi).eq(0..len);
                assert_eq!(
                    scan_exact_cover(len, &rows).is_ok(),
                    expected,
                    "{len} {rows:?}"
                );
            }
        }
    }

    // Pairwise quantifiers from Partition.admitGroupedUnits, independent
    // of the production sort, deduplication and binary searches.
    fn grouped(
        groups: &[(u32, u32)],
        touches: &[SupportTouch],
        covered: &[GroupInteraction],
    ) -> bool {
        touches.iter().all(|t| groups.iter().any(|g| g.0 == t.unit))
            && groups.iter().all(|&(u, a)| {
                groups.iter().all(|&(v, b)| {
                    a == b
                        || (u != v
                            && touches.iter().filter(|t| t.unit == u).all(|t| {
                                !touches.contains(&SupportTouch {
                                    unit: v,
                                    support: t.support,
                                }) || covered.iter().any(|i| {
                                    let pair = (i.left_group, i.right_group);
                                    i.support == t.support && (pair == (a, b) || pair == (b, a))
                                })
                            }))
                })
            })
    }

    #[test]
    fn groups_agree_with_pairwise_interaction_requirements() {
        let pairs = [(0, 0), (0, 1), (1, 0), (1, 1)];
        let touches = up_to_two(&pairs.map(|(unit, support)| SupportTouch { unit, support }));
        let mut interactions = vec![vec![]];
        for (left_group, right_group) in pairs {
            for support in 0..=1 {
                interactions.push(vec![GroupInteraction {
                    left_group,
                    right_group,
                    support,
                }]);
            }
        }
        for groups in up_to_two(&pairs) {
            for rows in &touches {
                for covered in &interactions {
                    assert_eq!(
                        admit_grouped_units(&groups, rows, covered),
                        grouped(&groups, rows, covered),
                        "{groups:?} {rows:?} {covered:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn segment_and_atom_ownership_are_exhaustive() {
    let a = Segment {
        lo: 0,
        hi: 2,
        unit: 1,
    };
    let b = Segment {
        lo: 2,
        hi: u64::MAX,
        unit: 2,
    };
    assert_eq!(scan_exact_cover(u64::MAX, &[a, b]), Ok(()));
    assert_eq!(
        scan_exact_cover(u64::MAX, &[a, Segment { lo: 1, ..b }]),
        Err(PartitionDefect::Overlap {
            prev_hi: 2,
            next_lo: 1
        })
    );
    assert_eq!(
        scan_exact_cover(u64::MAX, &[a, Segment { lo: 3, ..b }]),
        Err(PartitionDefect::Gap {
            expected: 2,
            observed: 3
        })
    );
    assert_eq!(scan_exact_cover(0, &[]), Ok(()));
    assert_eq!(
        admit_atom_partition(&[9, 7], &[1, 2], &[(2, 7), (1, 9)]),
        Ok(())
    );
    assert_eq!(
        admit_atom_partition(&[7], &[1, 2], &[(2, 7), (1, 7)]),
        Err(PartitionDefect::DuplicateAtomOwner {
            atom: 7,
            first_unit: 2,
            second_unit: 1
        })
    );
}

#[test]
fn interactions_cover_every_pair_on_the_shared_support() {
    let groups = [(1, 7), (2, 8), (3, 9)];
    let touches = groups.map(|(unit, _)| SupportTouch { unit, support: 5 });
    let interaction = |left_group, right_group| GroupInteraction {
        left_group,
        right_group,
        support: 5,
    };
    assert!(!admit_grouped_units(
        &groups,
        &touches,
        &[interaction(8, 7), interaction(9, 8)]
    ));
    assert!(admit_grouped_units(
        &groups,
        &touches,
        &[interaction(8, 7), interaction(9, 8), interaction(7, 9)]
    ));
    assert!(!admit_grouped_units(&[(1, 7), (1, 8)], &[], &[]));
    assert!(!admit_grouped_units(&[], &touches, &[]));
}

#[test]
fn removed_support_reopens_a_fresh_question_through_a_cycle() {
    let edge = |supporter, dependent| DirectedSupport {
        supporter,
        dependent,
    };
    let base = [edge(1, 4), edge(3, 2)];
    let candidate = [edge(4, 3), edge(3, 2), edge(2, 4)];
    assert!(invalidate_union(&base, &candidate, &[], 2).is_err());
    let result = invalidate_union(&base, &candidate, &[], 3);
    assert_eq!(result, Ok(vec![2, 3, 4]));
    let question = QuestionCarryInput {
        id: 2,
        prior_question_digest: [0; 32],
        current_question_digest: [0; 32],
        evidence_fresh: true,
    };
    assert!(may_carry_question(&question, &[]));
    assert!(!may_carry_question(&question, &result.unwrap_or_default()));
}
