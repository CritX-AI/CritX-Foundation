//! Occurrence tables, reference resolution and closed-graph admission.
//! Lean: `WireRevision/Closure.lean`.
//!
//! The traversal is the same algorithm as the Lean `close`: a queue of
//! references (breadth-first, so the depth test does not depend on the order
//! in which references are listed), one unit of the edge budget per processed
//! reference, each occurrence expanded once. The queue keeps every reference
//! it was given; see [`admit`] for what its capacity bounds.

use super::digest::Sha256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Occ {
    pub id: u32,
    pub role: u16,
    pub digest: Sha256,
    /// An admitted owning reader interprets it. `false`: byte custody only.
    pub interpreted: bool,
    /// Bytes were supplied and equal the declared length and SHA-256.
    pub verified: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Ref {
    pub id: u32,
    pub role: u16,
    pub digest: Sha256,
    /// The reference needs a target that a reader interprets.
    pub interpreted: bool,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Ref {
    const EMPTY: Self = Self {
        id: 0,
        role: 0,
        digest: Sha256::ZERO,
        interpreted: false,
    };

    #[must_use]
    pub fn accepts(&self, occurrence: &Occ) -> bool {
        occurrence.role == self.role
            && occurrence.digest == self.digest
            && (!self.interpreted || occurrence.interpreted)
    }
}

/// One reference an owning reader enumerates for the occurrence `from`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Edge {
    pub from: u32,
    pub to: Ref,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Limits {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum Refusal {
    Missing,
    Unverified,
    Depth,
    NodeBudget,
    EdgeBudget,
    /// The inputs exceed this kernel's fixed capacity. Not a budget of the
    /// examined closure.
    Capacity,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Refusal {
    /// A budget or capacity was exhausted: the examination could not be
    /// carried out. A missing or unverified member is instead a failed
    /// `relationship_closure` obligation of a completed examination.
    #[must_use]
    pub const fn prevents_examination(self) -> bool {
        matches!(
            self,
            Self::Depth | Self::NodeBudget | Self::EdgeBudget | Self::Capacity
        )
    }
}

/// The checked occurrences, by table index.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Checked<const N: usize> {
    pub member: [bool; N],
    pub count: usize,
}

/// Look the occurrence up by identity, then compare. Never falls back to
/// another occurrence with the same digest.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the index is bounded by the table length"
)]
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn resolve(table: &[Occ], reference: &Ref) -> Option<usize> {
    let mut index = 0;
    while index < table.len() {
        if table[index].id == reference.id {
            return if reference.accepts(&table[index]) {
                Some(index)
            } else {
                None
            };
        }
        index += 1;
    }
    None
}

/// Table admission: no two declared occurrences share an identity.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: both loop indices are bounded by the table length"
)]
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn distinct_ids(table: &[Occ]) -> bool {
    let mut left = 0;
    while left < table.len() {
        let mut right = left + 1;
        while right < table.len() {
            if table[left].id == table[right].id {
                return false;
            }
            right += 1;
        }
        left += 1;
    }
    true
}

/// Admit the closure of the selected roots over at most `N` occurrences.
///
/// `P` bounds the references queued in one traversal, roots included, not
/// the references pending at one time: a slot is not reused once its
/// reference has been taken. A traversal that would queue more than `P`
/// references returns `Capacity`, also where the model admits the closure;
/// the kernel agrees with the model's `close` when `P` holds every reference
/// the traversal queues.
///
/// # Errors
/// The roots or table are invalid, a reference cannot be resolved, or the traversal exceeds its bounds.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the queue checks capacity before writing and the admitted index comes from the table"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn admit<const N: usize, const P: usize>(
    table: &[Occ],
    edges: &[Edge],
    roots: &[Ref],
    limits: Limits,
) -> Result<Checked<N>, Refusal> {
    if table.len() > N || roots.len() > P {
        return Err(Refusal::Capacity);
    }
    let mut pending = [(Ref::EMPTY, 0_usize); P];
    let mut head = 0;
    let mut tail = 0;
    while tail < roots.len() {
        pending[tail] = (roots[tail], 0);
        tail += 1;
    }
    let mut member = [false; N];
    let mut count = 0;
    let mut fuel = limits.max_edges;
    while head < tail {
        if fuel == 0 {
            return Err(Refusal::EdgeBudget);
        }
        fuel -= 1;
        let (reference, depth) = pending[head];
        head += 1;
        let Some(target) = resolve(table, &reference) else {
            return Err(Refusal::Missing);
        };
        if member[target] {
            continue;
        }
        let occurrence = table[target];
        if !occurrence.verified {
            return Err(Refusal::Unverified);
        }
        if depth > limits.max_depth {
            return Err(Refusal::Depth);
        }
        if count >= limits.max_nodes {
            return Err(Refusal::NodeBudget);
        }
        member[target] = true;
        count += 1;
        if occurrence.interpreted {
            let mut edge = 0;
            while edge < edges.len() {
                if edges[edge].from == occurrence.id {
                    if tail >= P {
                        return Err(Refusal::Capacity);
                    }
                    let Some(next_depth) = depth.checked_add(1) else {
                        return Err(Refusal::Depth);
                    };
                    pending[tail] = (edges[edge].to, next_depth);
                    tail += 1;
                }
                edge += 1;
            }
        }
    }
    Ok(Checked { member, count })
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // A world of three occurrences, three enumerated references and one
    // selected root: enough for a chain, a diamond and a cycle. The queue then
    // holds at most four references, so every loop ends within five
    // unwindings. Budgets range over 0 to 255, which includes every budget
    // that can bind in a world of this size.
    const N: usize = 3;
    const E: usize = 3;
    const R: usize = 1;
    const P: usize = R + E;

    struct World {
        table: [Occ; N],
        table_length: usize,
        edges: [Edge; E],
        edge_length: usize,
        roots: [Ref; R],
        root_length: usize,
        limits: Limits,
    }

    fn any_world() -> World {
        let world = World {
            table: kani::any(),
            table_length: kani::any(),
            edges: kani::any(),
            edge_length: kani::any(),
            roots: kani::any(),
            root_length: kani::any(),
            limits: Limits {
                max_nodes: kani::any::<u8>() as usize,
                max_edges: kani::any::<u8>() as usize,
                max_depth: kani::any::<u8>() as usize,
            },
        };
        kani::assume(world.table_length <= N);
        kani::assume(world.edge_length <= E);
        kani::assume(world.root_length <= R);
        world
    }

    fn run(world: &World) -> Result<Checked<N>, Refusal> {
        admit::<N, P>(
            &world.table[..world.table_length],
            &world.edges[..world.edge_length],
            &world.roots[..world.root_length],
            world.limits,
        )
    }

    /// Resolution returns the first occurrence with the reference's identity
    /// and only when role, digest and interpretation agree.
    #[kani::proof]
    #[kani::unwind(5)]
    fn resolve_is_by_identity_then_exact_comparison() {
        let table: [Occ; N] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= N);
        let reference: Ref = kani::any();
        let table = &table[..length];
        match resolve(table, &reference) {
            Some(index) => {
                assert!(index < length);
                assert!(table[index].id == reference.id);
                assert!(table[index].role == reference.role);
                assert!(table[index].digest == reference.digest);
                assert!(!reference.interpreted || table[index].interpreted);
                let earlier: usize = kani::any();
                kani::assume(earlier < index);
                assert!(table[earlier].id != reference.id);
            }
            None => {
                // No fallback: an occurrence with another identity does not
                // satisfy the reference, whatever its digest.
                let probe: usize = kani::any();
                kani::assume(probe < length);
                if distinct_ids(table) && table[probe].id == reference.id {
                    assert!(!reference.accepts(&table[probe]));
                }
            }
        }
    }

    /// Soundness, first part. In an admitted closure the selected root
    /// resolves to a member, and every member is declared and verified.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn admitted_closure_holds_its_root_and_only_verified_members() {
        let world = any_world();
        let table = &world.table[..world.table_length];
        if let Ok(checked) = run(&world) {
            let root: usize = kani::any();
            kani::assume(root < world.root_length);
            match resolve(table, &world.roots[root]) {
                Some(target) => assert!(checked.member[target]),
                None => panic!("an admitted closure has an unresolved root"),
            }
            let member: usize = kani::any();
            kani::assume(member < N);
            if checked.member[member] {
                assert!(member < world.table_length);
                assert!(table[member].verified);
            }
        }
    }

    /// Soundness, second part. In an admitted closure every reference that
    /// an interpreted member's reader enumerates resolves to a member.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn admitted_closure_is_closed_under_enumerated_references() {
        let world = any_world();
        let table = &world.table[..world.table_length];
        if let Ok(checked) = run(&world) {
            let member: usize = kani::any();
            kani::assume(member < world.table_length);
            let edge: usize = kani::any();
            kani::assume(edge < world.edge_length);
            if checked.member[member]
                && table[member].interpreted
                && world.edges[edge].from == table[member].id
            {
                match resolve(table, &world.edges[edge].to) {
                    Some(target) => assert!(checked.member[target]),
                    None => panic!("an admitted closure has an unresolved dependency"),
                }
            }
        }
    }

    /// Soundness, third part. An admitted closure counts its members exactly
    /// and stays within the node budget.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn admitted_closure_counts_its_members_within_the_budget() {
        let world = any_world();
        if let Ok(checked) = run(&world) {
            let mut counted = 0;
            let mut index = 0;
            while index < N {
                if checked.member[index] {
                    counted += 1;
                }
                index += 1;
            }
            assert_eq!(counted, checked.count);
            assert!(checked.count <= world.limits.max_nodes);
        }
    }

    fn first_with_id(table: &[Occ], id: u32) -> Option<usize> {
        let mut index = 0;
        while index < table.len() {
            if table[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    /// Every checked occurrence is there for a reason: the root or a
    /// reference of a checked interpreted occurrence resolves to it.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn every_checked_occurrence_is_referenced() {
        let world = any_world();
        let table = &world.table[..world.table_length];
        if let Ok(checked) = run(&world) {
            let member: usize = kani::any();
            kani::assume(member < world.table_length);
            if checked.member[member] {
                let mut justified = false;
                let mut root = 0;
                while root < world.root_length {
                    if resolve(table, &world.roots[root]) == Some(member) {
                        justified = true;
                    }
                    root += 1;
                }
                let mut edge = 0;
                while edge < world.edge_length {
                    if let Some(from) = first_with_id(table, world.edges[edge].from) {
                        if checked.member[from]
                            && table[from].interpreted
                            && resolve(table, &world.edges[edge].to) == Some(member)
                        {
                            justified = true;
                        }
                    }
                    edge += 1;
                }
                assert!(justified);
            }
        }
    }

    /// Refusal direction: an unresolved root, or an unverified root target,
    /// never yields an admitted closure. Within its capacity the kernel never
    /// reports `Capacity`.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn unresolved_or_unverified_root_refuses() {
        let world = any_world();
        let table = &world.table[..world.table_length];
        let result = run(&world);
        assert!(result != Err(Refusal::Capacity));
        let root: usize = kani::any();
        kani::assume(root < world.root_length);
        match resolve(table, &world.roots[root]) {
            None => assert!(result.is_err()),
            Some(target) => {
                if !table[target].verified {
                    assert!(result.is_err());
                }
            }
        }
    }

    /// An opaque occurrence never satisfies a reference that needs
    /// interpretation: a root that needs one and names an opaque occurrence
    /// refuses the closure.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn opaque_occurrence_satisfies_no_interpreted_reference() {
        let world = any_world();
        let table = &world.table[..world.table_length];
        let root: usize = kani::any();
        kani::assume(root < world.root_length);
        kani::assume(world.roots[root].interpreted);
        if let Some(target) = resolve(table, &world.roots[root]) {
            assert!(table[target].interpreted);
        }
        let probe: usize = kani::any();
        kani::assume(probe < world.table_length);
        kani::assume(table[probe].id == world.roots[root].id);
        kani::assume(!table[probe].interpreted);
        kani::assume(distinct_ids(table));
        assert!(run(&world).is_err());
    }
}
