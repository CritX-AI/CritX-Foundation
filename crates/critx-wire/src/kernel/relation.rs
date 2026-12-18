//! Typed relations among the occurrences of a packet, and the reach of a
//! change.
//! Lean: `WireRevision/Relation.lean`.
//!
//! The vocabulary is a parameter, as in the model: the signature of permitted
//! kind pairs, the functional and the strict relations, the rank and the
//! direction table are functions the caller supplies. Nothing here reads a
//! carrier's bytes; that a carrier asserts the edges listed for it is its
//! reader's check.

/// One typed relation. `carrier` is the occurrence whose content asserts it.
/// Lean: `Edge`.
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
pub struct Edge {
    pub carrier: u32,
    pub src: u32,
    pub rel: u32,
    pub dst: u32,
}

/// The kind of one declared occurrence. Lean: one pair of the table `K`.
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
pub struct Kind {
    pub id: u32,
    pub kind: u32,
}

/// The kind of a declared occurrence, by identifier: the first declaration
/// with that identifier. Lean: `kindOf`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop is bounded by the kind list length"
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
pub fn kind_of(kinds: &[Kind], id: u32) -> Option<u32> {
    let mut index = 0;
    while index < kinds.len() {
        if kinds[index].id == id {
            return Some(kinds[index].kind);
        }
        index += 1;
    }
    None
}

/// An edge is admitted when its carrier and both ends are declared and the
/// signature permits the relation between the kinds of its ends.
/// Lean: `admitEdge`.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn admit_edge<S>(kinds: &[Kind], sig: &S, edge: &Edge) -> bool
where
    S: Fn(u32, u32, u32) -> bool,
{
    match (
        kind_of(kinds, edge.carrier),
        kind_of(kinds, edge.src),
        kind_of(kinds, edge.dst),
    ) {
        (Some(_), Some(source), Some(target)) => sig(edge.rel, source, target),
        _ => false,
    }
}

/// Every edge of the table is admitted. Lean: `admitEdges`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the input loop is bounded by the edge count"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn admit_edges<S>(kinds: &[Kind], sig: &S, edges: &[Edge]) -> bool
where
    S: Fn(u32, u32, u32) -> bool,
{
    let mut index = 0;
    while index < edges.len() {
        if !admit_edge(kinds, sig, &edges[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// For a functional relation, one source has one target.
/// Lean: `functionalEdges`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the nested loops use indices bounded by the edge count"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn functional_edges<F>(functional: &F, edges: &[Edge]) -> bool
where
    F: Fn(u32) -> bool,
{
    let mut left = 0;
    while left < edges.len() {
        let first = edges[left];
        let mut right = left + 1;
        while right < edges.len() {
            let other = edges[right];
            if functional(first.rel)
                && other.rel == first.rel
                && other.src == first.src
                && other.dst != first.dst
            {
                return false;
            }
            right += 1;
        }
        left += 1;
    }
    true
}

/// For a strict relation the rank falls along every edge.
/// Lean: `rankedEdges`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop is bounded by the edge count"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn ranked_edges<S, R>(strict: &S, rank: &R, edges: &[Edge]) -> bool
where
    S: Fn(u32) -> bool,
    R: Fn(u32) -> u32,
{
    let mut index = 0;
    while index < edges.len() {
        let edge = edges[index];
        if strict(edge.rel) && rank(edge.dst) >= rank(edge.src) {
            return false;
        }
        index += 1;
    }
    true
}

/// The way a change travels along a relation: from source to target, from
/// target to source, both, or neither. Lean: `Direction`.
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
pub struct Direction {
    pub forward: bool,
    pub backward: bool,
}

/// A change of `from` can change what holds for `to`. Lean: one pair of an
/// influence table.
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
pub struct Pair {
    pub from: u32,
    pub to: u32,
}

/// The reason a result is withheld. Neither is an answer.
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
    /// The budget ended before the set was closed. Lean: `impact` gives `none`.
    Budget,
    /// The inputs exceed this kernel's fixed capacity. The model has none.
    Capacity,
}

/// An influence table of at most `P` pairs, in the order the model lists them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Pairs<const P: usize> {
    pub pairs: [Pair; P],
    pub length: usize,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl<const P: usize> Pairs<P> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            pairs: [Pair { from: 0, to: 0 }; P],
            length: 0,
        }
    }

    /// The listed pairs. A length beyond the capacity lists the capacity.
    #[must_use]
    pub fn as_slice(&self) -> &[Pair] {
        let length = if self.length < P { self.length } else { P };
        &self.pairs[..length]
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: capacity is checked before appending"
    )]
    fn push(&mut self, pair: Pair) -> bool {
        if self.length >= P {
            return false;
        }
        self.pairs[self.length] = pair;
        self.length += 1;
        true
    }
}

/// The pairs of one edge. The carrier of a relation always affects its
/// source, and affects its target when the relation runs forward; the source
/// affects the target forward and the target the source backward.
/// Lean: `influenceOf`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: out.length is 1 or 3 before the backward pair is written, both within the four slots"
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
pub fn influence_of(direction: Direction, edge: &Edge) -> Pairs<4> {
    let mut out = Pairs::<4>::empty();
    out.pairs[0] = Pair {
        from: edge.carrier,
        to: edge.src,
    };
    out.length = 1;
    if direction.forward {
        out.pairs[1] = Pair {
            from: edge.src,
            to: edge.dst,
        };
        out.pairs[2] = Pair {
            from: edge.carrier,
            to: edge.dst,
        };
        out.length = 3;
    }
    if direction.backward {
        let last = out.length;
        out.pairs[last] = Pair {
            from: edge.dst,
            to: edge.src,
        };
        out.length = last + 1;
    }
    out
}

/// The influence table of an edge table, edge by edge. `dir` is the
/// direction table. Lean: `influence`.
///
/// # Errors
/// An edge fails the directory or capacity checks.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loops are bounded by the input and admitted pair counts"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn influence<const P: usize, D>(dir: &D, edges: &[Edge]) -> Result<Pairs<P>, Refusal>
where
    D: Fn(u32) -> Direction,
{
    let mut out = Pairs::<P>::empty();
    let mut index = 0;
    while index < edges.len() {
        let part = influence_of(dir(edges[index].rel), &edges[index]);
        let mut item = 0;
        while item < part.length && item < 4 {
            if !out.push(part.pairs[item]) {
                return Err(Refusal::Capacity);
            }
            item += 1;
        }
        index += 1;
    }
    Ok(out)
}

/// A set of at most `N` identifiers, each listed once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Set<const N: usize> {
    pub ids: [u32; N],
    pub length: usize,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl<const N: usize> Set<N> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ids: [0; N],
            length: 0,
        }
    }

    /// The members. A length beyond the capacity lists the capacity.
    #[must_use]
    pub fn as_slice(&self) -> &[u32] {
        let length = if self.length < N { self.length } else { N };
        &self.ids[..length]
    }

    #[must_use]
    pub fn contains(&self, id: u32) -> bool {
        contains(self.as_slice(), id)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: capacity is checked before appending"
    )]
    fn push(&mut self, id: u32) -> bool {
        if self.length >= N {
            return false;
        }
        self.ids[self.length] = id;
        self.length += 1;
        true
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop is bounded by the supplied slice length"
)]
fn contains(set: &[u32], id: u32) -> bool {
    let mut index = 0;
    while index < set.len() {
        if set[index] == id {
            return true;
        }
        index += 1;
    }
    false
}

/// Every pair of influence keeps a member of the set inside the set. This is
/// the check a consumer can repeat: it needs the set and the table, not the
/// computation. Lean: `closedUnder`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop is bounded by the pair slice length"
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
pub fn closed_under(pairs: &[Pair], set: &[u32]) -> bool {
    let mut index = 0;
    while index < pairs.len() {
        if contains(set, pairs[index].from) && !contains(set, pairs[index].to) {
            return false;
        }
        index += 1;
    }
    true
}

/// One round: add the target of every pair whose source is in the set, pair
/// by pair, so a target added by one pair is a source for the pairs after it.
/// Lean: `grow`.
///
/// # Errors
/// The affected set cannot be extended within its capacity.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop is bounded by the pair slice length"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn grow<const N: usize>(pairs: &[Pair], set: &Set<N>) -> Result<Set<N>, Refusal> {
    if set.length > N {
        return Err(Refusal::Capacity);
    }
    let mut grown = *set;
    let mut index = 0;
    while index < pairs.len() {
        let pair = pairs[index];
        if grown.contains(pair.from) && !grown.contains(pair.to) && !grown.push(pair.to) {
            return Err(Refusal::Capacity);
        }
        index += 1;
    }
    Ok(grown)
}

/// The occurrences a change of the listed ones can affect. The set is
/// returned only when it is closed; a budget of `fuel` rounds that ends first
/// refuses with `Budget`, and more than `N` members with `Capacity`.
/// Lean: `impact`.
///
/// # Errors
/// The affected set cannot be computed within its capacity.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop is bounded by the supplied changed slice length"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn impact<const N: usize>(
    pairs: &[Pair],
    changed: &[u32],
    fuel: usize,
) -> Result<Set<N>, Refusal> {
    let mut set = Set::<N>::empty();
    let mut index = 0;
    while index < changed.len() {
        if !set.contains(changed[index]) && !set.push(changed[index]) {
            return Err(Refusal::Capacity);
        }
        index += 1;
    }
    let mut fuel = fuel;
    loop {
        if closed_under(pairs, set.as_slice()) {
            return Ok(set);
        }
        if fuel == 0 {
            return Err(Refusal::Budget);
        }
        fuel -= 1;
        set = grow(pairs, &set)?;
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // Tables of three declared occurrences and three edges; influence tables
    // of three pairs with two changed identifiers, so an impact set has at
    // most five members and the kernel is never at its capacity. Identifiers,
    // kinds, relations and ranks are any 32-bit values. Budgets are 0 to 255.
    const K: usize = 3;
    const E: usize = 3;
    const P: usize = 3;
    const C: usize = 2;
    const N: usize = C + P;

    /// A function on 32-bit values given by `M` symbolic rows and a symbolic
    /// rest: any function, as far as `M` distinct arguments can tell.
    struct Function<T, const M: usize> {
        keys: [u32; M],
        values: [T; M],
        rest: T,
    }

    impl<T: Copy + kani::Arbitrary, const M: usize> Function<T, M> {
        fn any() -> Self {
            Self {
                keys: kani::any(),
                values: kani::any(),
                rest: kani::any(),
            }
        }

        fn at(&self, key: u32) -> T {
            let mut index = 0;
            while index < M {
                if self.keys[index] == key {
                    return self.values[index];
                }
                index += 1;
            }
            self.rest
        }
    }

    /// A signature given by one symbolic verdict per edge of the table: any
    /// signature, as far as the edges of the table can tell.
    struct Signature {
        keys: [(u32, u32, u32); E],
        values: [bool; E],
        rest: bool,
    }

    impl Signature {
        fn any() -> Self {
            Self {
                keys: kani::any(),
                values: kani::any(),
                rest: kani::any(),
            }
        }

        fn at(&self, rel: u32, source: u32, target: u32) -> bool {
            let mut index = 0;
            while index < E {
                if self.keys[index] == (rel, source, target) {
                    return self.values[index];
                }
                index += 1;
            }
            self.rest
        }
    }

    fn any_kinds() -> ([Kind; K], usize) {
        let kinds: [Kind; K] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= K);
        (kinds, length)
    }

    fn any_edges() -> ([Edge; E], usize) {
        let edges: [Edge; E] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= E);
        (edges, length)
    }

    fn any_pairs() -> ([Pair; P], usize) {
        let pairs: [Pair; P] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= P);
        (pairs, length)
    }

    fn any_changed() -> ([u32; C], usize) {
        let changed: [u32; C] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= C);
        (changed, length)
    }

    fn declared(kinds: &[Kind], id: u32) -> bool {
        let mut found = false;
        let mut index = 0;
        while index < kinds.len() {
            if kinds[index].id == id {
                found = true;
            }
            index += 1;
        }
        found
    }

    fn member<const M: usize>(set: &Set<M>, id: u32) -> bool {
        let mut found = false;
        let mut index = 0;
        while index < M {
            if index < set.length && set.ids[index] == id {
                found = true;
            }
            index += 1;
        }
        found
    }

    fn listed(list: &[u32], id: u32) -> bool {
        let mut found = false;
        let mut index = 0;
        while index < list.len() {
            if list[index] == id {
                found = true;
            }
            index += 1;
        }
        found
    }

    /// Lean: `admitted_edge_typed`. Every edge of an admitted table has a
    /// declared carrier and declared ends, and the signature permits its
    /// relation between the kinds of its ends. Bound: 3 declarations, 3 edges.
    #[kani::proof]
    #[kani::unwind(5)]
    fn an_admitted_table_joins_declared_occurrences_of_permitted_kinds() {
        let (kinds, kind_length) = any_kinds();
        let (edges, edge_length) = any_edges();
        let (kinds, edges) = (&kinds[..kind_length], &edges[..edge_length]);
        let signature = Signature::any();
        let sig = |rel: u32, source: u32, target: u32| signature.at(rel, source, target);
        if admit_edges(kinds, &sig, edges) {
            let probe: usize = kani::any();
            kani::assume(probe < edge_length);
            let edge = edges[probe];
            assert!(declared(kinds, edge.carrier));
            assert!(declared(kinds, edge.src));
            assert!(declared(kinds, edge.dst));
            match (kind_of(kinds, edge.src), kind_of(kinds, edge.dst)) {
                (Some(source), Some(target)) => {
                    assert!(signature.at(edge.rel, source, target));
                }
                _ => panic!("an admitted edge has an end without a kind"),
            }
        }
    }

    /// Lean: `dangling_edge_refuses`, `untyped_edge_refuses`. One edge with an
    /// undeclared carrier or end, or with a relation the signature does not
    /// permit between the kinds of its ends, refuses the whole table.
    /// Bound: 3 declarations, 3 edges.
    #[kani::proof]
    #[kani::unwind(5)]
    fn an_undeclared_end_or_an_unpermitted_kind_pair_refuses_the_table() {
        let (kinds, kind_length) = any_kinds();
        let (edges, edge_length) = any_edges();
        let (kinds, edges) = (&kinds[..kind_length], &edges[..edge_length]);
        let signature = Signature::any();
        let sig = |rel: u32, source: u32, target: u32| signature.at(rel, source, target);
        let admitted = admit_edges(kinds, &sig, edges);
        let probe: usize = kani::any();
        kani::assume(probe < edge_length);
        let edge = edges[probe];
        if !declared(kinds, edge.carrier)
            || !declared(kinds, edge.src)
            || !declared(kinds, edge.dst)
        {
            assert!(!admitted);
        }
        if let (Some(source), Some(target)) = (kind_of(kinds, edge.src), kind_of(kinds, edge.dst)) {
            if !signature.at(edge.rel, source, target) {
                assert!(!admitted);
            }
        }
    }

    /// Lean: `kindOf` (definition). An occurrence has a kind exactly when it
    /// is declared, and it is the kind of its first declaration.
    /// Bound: 3 declarations.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_kind_of_an_occurrence_is_that_of_its_first_declaration() {
        let (kinds, kind_length) = any_kinds();
        let kinds = &kinds[..kind_length];
        let id: u32 = kani::any();
        let found = kind_of(kinds, id);
        assert!(found.is_some() == declared(kinds, id));
        let position: usize = kani::any();
        kani::assume(position < kind_length);
        if kinds[position].id == id && !declared(&kinds[..position], id) {
            assert!(found == Some(kinds[position].kind));
        }
    }

    /// Lean: `functional_unique`. In a table that passes the functional
    /// check, two edges of one functional relation from one source name the
    /// same target. Bound: 3 edges.
    #[kani::proof]
    #[kani::unwind(5)]
    fn a_functional_relation_names_one_target_per_source() {
        let (edges, edge_length) = any_edges();
        let edges = &edges[..edge_length];
        let table = Function::<bool, E>::any();
        let functional = |rel: u32| table.at(rel);
        let passes = functional_edges(&functional, edges);
        let first: usize = kani::any();
        let second: usize = kani::any();
        kani::assume(first < edge_length && second < edge_length);
        let (e, f) = (edges[first], edges[second]);
        if table.at(e.rel) && f.rel == e.rel && f.src == e.src {
            if passes {
                assert!(f.dst == e.dst);
            }
            if f.dst != e.dst {
                assert!(!passes);
            }
        }
    }

    /// Lean: `strict_acyclic` (with `strict_path_rank`), for chains of up to
    /// three edges. In a table that passes the rank check no strict edge
    /// joins an occurrence to itself, and no two or three strict edges form a
    /// cycle. Bound: 3 edges, so every cycle the table can hold.
    #[kani::proof]
    #[kani::unwind(8)]
    fn strict_relations_form_no_cycle_in_a_ranked_table() {
        let (edges, edge_length) = any_edges();
        let edges = &edges[..edge_length];
        let strict_table = Function::<bool, E>::any();
        let rank_table = Function::<u32, 6>::any();
        let strict = |rel: u32| strict_table.at(rel);
        let rank = |id: u32| rank_table.at(id);
        kani::assume(ranked_edges(&strict, &rank, edges));
        let first: usize = kani::any();
        let second: usize = kani::any();
        let third: usize = kani::any();
        kani::assume(first < edge_length && second < edge_length && third < edge_length);
        let (e, f, g) = (edges[first], edges[second], edges[third]);
        if strict_table.at(e.rel) {
            assert!(rank_table.at(e.dst) < rank_table.at(e.src));
            assert!(e.dst != e.src);
            if strict_table.at(f.rel) && e.dst == f.src {
                assert!(f.dst != e.src);
                if strict_table.at(g.rel) && f.dst == g.src {
                    assert!(g.dst != e.src);
                }
            }
        }
    }

    /// Lean: `influenceOf`, `influence` (definitions). The pairs of an edge
    /// are carrier to source always, source to target and carrier to target
    /// forward, target to source backward, in that order and no other; the
    /// table of two edges is the two lists in order, and it is refused only
    /// when it does not fit. Bound: 2 edges.
    #[kani::proof]
    #[kani::unwind(6)]
    fn influence_lists_the_pairs_of_each_direction() {
        let edges: [Edge; 2] = kani::any();
        let table = Function::<Direction, 2>::any();
        let dir = |rel: u32| table.at(rel);
        let first = table.at(edges[0].rel);
        let one = influence_of(first, &edges[0]);
        let expected = 1 + if first.forward { 2 } else { 0 } + if first.backward { 1 } else { 0 };
        assert!(one.length == expected);
        assert!(
            one.pairs[0]
                == Pair {
                    from: edges[0].carrier,
                    to: edges[0].src
                }
        );
        if first.forward {
            assert!(
                one.pairs[1]
                    == Pair {
                        from: edges[0].src,
                        to: edges[0].dst
                    }
            );
            assert!(
                one.pairs[2]
                    == Pair {
                        from: edges[0].carrier,
                        to: edges[0].dst
                    }
            );
        }
        if first.backward {
            assert!(
                one.pairs[expected - 1]
                    == Pair {
                        from: edges[0].dst,
                        to: edges[0].src
                    }
            );
        }
        let second = table.at(edges[1].rel);
        let other = influence_of(second, &edges[1]);
        match influence::<8, _>(&dir, &edges) {
            Ok(both) => {
                assert!(both.length == one.length + other.length);
                let probe: usize = kani::any();
                kani::assume(probe < both.length);
                if probe < one.length {
                    assert!(both.pairs[probe] == one.pairs[probe]);
                } else {
                    assert!(both.pairs[probe] == other.pairs[probe - one.length]);
                }
            }
            Err(_) => panic!("two edges have at most eight pairs"),
        }
        assert!(influence::<5, _>(&dir, &edges).is_err() == (one.length + other.length > 5));
    }

    /// Lean: `impact_exact` (right to left), `changed_is_affected`,
    /// `closed_holds_affected`. The set `impact` returns holds every changed
    /// identifier and, with a member, the target of every pair from it; so it
    /// holds what a member reaches in two steps. Bound: 3 pairs, 2 changed.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(kissat)]
    fn the_impact_set_is_closed_and_holds_every_changed_identifier() {
        let (pairs, pair_length) = any_pairs();
        let (changed, changed_length) = any_changed();
        let (pairs, changed) = (&pairs[..pair_length], &changed[..changed_length]);
        let fuel = kani::any::<u8>() as usize;
        if let Ok(set) = impact::<N>(pairs, changed, fuel) {
            assert!(set.length <= N);
            let source: usize = kani::any();
            kani::assume(source < changed_length);
            assert!(member(&set, changed[source]));
            let first: usize = kani::any();
            let second: usize = kani::any();
            kani::assume(first < pair_length && second < pair_length);
            if member(&set, pairs[first].from) {
                assert!(member(&set, pairs[first].to));
                if pairs[second].from == pairs[first].to {
                    assert!(member(&set, pairs[second].to));
                }
            }
        }
    }

    /// Lean: `impact_exact` (left to right), one step of it. Every member of
    /// the returned set is a changed identifier or the target of a pair whose
    /// source is another member; and no member is listed twice.
    /// Bound: 3 pairs, 2 changed.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(kissat)]
    fn every_member_of_the_impact_set_has_a_reason() {
        let (pairs, pair_length) = any_pairs();
        let (changed, changed_length) = any_changed();
        let (pairs, changed) = (&pairs[..pair_length], &changed[..changed_length]);
        let fuel = kani::any::<u8>() as usize;
        if let Ok(set) = impact::<N>(pairs, changed, fuel) {
            let probe: usize = kani::any();
            kani::assume(probe < set.length);
            let id = set.ids[probe];
            let mut reason = listed(changed, id);
            let mut index = 0;
            while index < pair_length {
                if pairs[index].to == id
                    && pairs[index].from != id
                    && member(&set, pairs[index].from)
                {
                    reason = true;
                }
                index += 1;
            }
            assert!(reason);
            let other: usize = kani::any();
            kani::assume(other < set.length && other != probe);
            assert!(set.ids[other] != id);
        }
    }

    /// Whether the identifier holds a mark in one of the first `count` slots.
    fn reached(ids: &[u32; C + 2 * P], marks: &[bool; C + 2 * P], count: usize, id: u32) -> bool {
        let mut found = false;
        let mut slot = 0;
        while slot < count {
            if ids[slot] == id && marks[slot] {
                found = true;
            }
            slot += 1;
        }
        found
    }

    /// Lean: `impact_exact`. The set `impact` returns is exactly what a change
    /// reaches. Reachability is computed here without `impact` or `grow`:
    /// the changed identifiers are marked, and a pair whose source is marked
    /// marks its target, every pair once per round, for as many rounds as
    /// there are pairs. Every identifier the pairs or the change name is a
    /// member exactly when it is marked, and nothing else is a member. Three
    /// pairs can form a cycle, among them one that no change reaches.
    /// Bound: 3 pairs, 2 changed, budgets 0 to 255.
    #[kani::proof]
    #[kani::unwind(9)]
    #[kani::solver(kissat)]
    fn the_impact_set_is_exactly_what_a_change_reaches() {
        let (pairs, pair_length) = any_pairs();
        let (changed, changed_length) = any_changed();
        let (pairs, changed) = (&pairs[..pair_length], &changed[..changed_length]);
        let fuel = kani::any::<u8>() as usize;
        if let Ok(set) = impact::<N>(pairs, changed, fuel) {
            let mut ids = [0_u32; C + 2 * P];
            let mut marks = [false; C + 2 * P];
            let mut count = 0;
            let mut index = 0;
            while index < changed_length {
                ids[count] = changed[index];
                marks[count] = true;
                count += 1;
                index += 1;
            }
            let mut index = 0;
            while index < pair_length {
                ids[count] = pairs[index].from;
                ids[count + 1] = pairs[index].to;
                count += 2;
                index += 1;
            }
            let mut round = 0;
            while round < P {
                let mut index = 0;
                while index < pair_length {
                    if reached(&ids, &marks, count, pairs[index].from) {
                        let mut slot = 0;
                        while slot < count {
                            if ids[slot] == pairs[index].to {
                                marks[slot] = true;
                            }
                            slot += 1;
                        }
                    }
                    index += 1;
                }
                round += 1;
            }
            let mut slot = 0;
            while slot < count {
                assert!(member(&set, ids[slot]) == reached(&ids, &marks, count, ids[slot]));
                slot += 1;
            }
            let mut index = 0;
            while index < set.length {
                assert!(reached(&ids, &marks, count, set.ids[index]));
                index += 1;
            }
        }
    }

    /// Lean: `impact` (definition: "the answer is given only when it is
    /// closed"). A returned set passes `closed_under`; a refusal for the
    /// budget happens only with fewer rounds than pairs; a table that is
    /// closed from the start needs no round; within its capacity the kernel
    /// never reports `Capacity`. Bound: 3 pairs, 2 changed.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(kissat)]
    fn impact_never_returns_a_set_that_is_not_closed() {
        let (pairs, pair_length) = any_pairs();
        let (changed, changed_length) = any_changed();
        let (pairs, changed) = (&pairs[..pair_length], &changed[..changed_length]);
        let fuel = kani::any::<u8>() as usize;
        match impact::<N>(pairs, changed, fuel) {
            Ok(set) => {
                assert!(closed_under(pairs, set.as_slice()));
            }
            Err(Refusal::Budget) => {
                assert!(fuel < pair_length);
                assert!(!closed_under(pairs, changed));
            }
            Err(Refusal::Capacity) => panic!("five members fit a set of five"),
        }
        if closed_under(pairs, changed) {
            assert!(impact::<N>(pairs, changed, 0).is_ok());
        }
    }

    /// Lean: `grow_fold_superset`, `grow_affected`. One round keeps every
    /// member and adds only targets of pairs whose source is a member after
    /// the round. Bound: 3 pairs, a set of 2 in a capacity of 5.
    #[kani::proof]
    #[kani::unwind(6)]
    fn one_round_keeps_the_set_and_adds_only_targets_of_members() {
        let (pairs, pair_length) = any_pairs();
        let pairs = &pairs[..pair_length];
        let set = Set::<N> {
            ids: kani::any(),
            length: kani::any(),
        };
        kani::assume(set.length <= C);
        match grow(pairs, &set) {
            Ok(grown) => {
                assert!(grown.length >= set.length && grown.length <= set.length + pair_length);
                let kept: usize = kani::any();
                kani::assume(kept < set.length);
                assert!(grown.ids[kept] == set.ids[kept]);
                let added: usize = kani::any();
                kani::assume(added >= set.length && added < grown.length);
                let mut reason = false;
                let mut index = 0;
                while index < pair_length {
                    if pairs[index].to == grown.ids[added] && member(&grown, pairs[index].from) {
                        reason = true;
                    }
                    index += 1;
                }
                assert!(reason);
                assert!(!member(&set, grown.ids[added]));
            }
            Err(_) => panic!("five members fit a set of five"),
        }
    }
}
