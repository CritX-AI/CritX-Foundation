//! Disclosure classes and the public projection. Lean: `WireRevision/Disclosure.lean`.
//!
//! What the public manifest states for an occurrence of each class, when an
//! opening matches a commitment, the outcome a criterion has on the public
//! projection, and the examination of a public packet, which does not look
//! inside a withheld occurrence. The commitment function and the function
//! that says which occurrences are withheld are parameters. Nothing here
//! hashes or recognises personal data: the class is the producer's statement.
//! The projection of a document itself (`project` in the model) has no
//! counterpart here; it is a function on document content.

use super::closure::{Checked, Edge, Limits, Occ, Ref, Refusal, admit};
use super::digest::Sha256;
use super::extension::{ReadSpec, Token, admit_policy};
use super::outcome::CheckOutcome;

/// The disclosure class of an occurrence. Lean: `Class` (`pub` is `Public`).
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
pub enum Class {
    /// Its bytes are in the public packet.
    Public,
    /// Its bytes are withheld; its digest may be shown.
    Restricted,
    /// Its bytes and its digest are withheld.
    Internal,
}

/// Lean: `Entry`.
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
pub struct Entry {
    pub id: u32,
    pub digest: Sha256,
    pub class: Class,
}

/// What the public manifest states for an occurrence. Lean: `PublicEntry`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct PublicEntry {
    pub id: u32,
    pub present: bool,
    pub digest: Option<Sha256>,
    pub commitment: Option<Sha256>,
}

/// The public entry of an occurrence. `commit` gives the commitment of an
/// occurrence by its identifier. Lean: `publish`.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn publish<C>(commit: &C, entry: &Entry) -> PublicEntry
where
    C: Fn(u32) -> Sha256,
{
    match entry.class {
        Class::Public => PublicEntry {
            id: entry.id,
            present: true,
            digest: Some(entry.digest),
            commitment: None,
        },
        Class::Restricted => PublicEntry {
            id: entry.id,
            present: false,
            digest: Some(entry.digest),
            commitment: None,
        },
        Class::Internal => PublicEntry {
            id: entry.id,
            present: false,
            digest: None,
            commitment: Some(commit(entry.id)),
        },
    }
}

/// An opening matches a commitment. `h` is the commitment function; what a
/// salt is, is its choice. Lean: `opens`.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn opens<S, H>(h: &H, commitment: &Sha256, salt: S, digest: &Sha256) -> bool
where
    H: Fn(S, &Sha256) -> Sha256,
{
    h(salt, digest) == *commitment
}

/// The outcome a criterion has on the public projection. It is the evaluated
/// outcome only when no read of the criterion can meet a withheld region;
/// otherwise it is `Unknown`. Lean: `publicOutcome`.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn public_outcome(
    reads: &[ReadSpec<'_>],
    regions: &[&[Token]],
    evaluated: CheckOutcome,
) -> CheckOutcome {
    if admit_policy(reads, regions) {
        evaluated
    } else {
        CheckOutcome::Unknown
    }
}

/// The references the examination of a public packet enumerates, at most `E`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct PublicEdges<const E: usize> {
    pub edges: [Edge; E],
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
impl<const E: usize> PublicEdges<E> {
    /// The listed references. A length beyond the capacity lists the capacity.
    #[must_use]
    pub fn as_slice(&self) -> &[Edge] {
        let length = if self.length < E { self.length } else { E };
        &self.edges[..length]
    }
}

/// In the examination of a public packet a withheld occurrence is not looked
/// into: its references are not enumerated. The others keep their order.
/// `None` when more than `E` references are listed: that is this kernel's
/// capacity, which the model does not have. Lean: `publicDeps`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the scan and output length are checked before indexing"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn public_deps<const E: usize, W>(withheld: &W, edges: &[Edge]) -> Option<PublicEdges<E>>
where
    W: Fn(u32) -> bool,
{
    if edges.len() > E {
        return None;
    }
    let empty = Edge {
        from: 0,
        to: Ref {
            id: 0,
            role: 0,
            digest: Sha256::ZERO,
            interpreted: false,
        },
    };
    let mut kept = PublicEdges {
        edges: [empty; E],
        length: 0,
    };
    let mut index = 0;
    while index < edges.len() {
        if !withheld(edges[index].from) && kept.length < E {
            kept.edges[kept.length] = edges[index];
            kept.length += 1;
        }
        index += 1;
    }
    Some(kept)
}

/// The closure of the selected roots as the examination of a public packet
/// finds it: the traversal of `closure::admit` over the references of the
/// occurrences that are not withheld. Lean: `admit T (publicDeps withheld
/// deps) lim roots`.
///
/// # Errors
/// The public closure cannot be admitted within the supplied table and bounds.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn public_admit<const N: usize, const P: usize, const E: usize, W>(
    withheld: &W,
    table: &[Occ],
    edges: &[Edge],
    roots: &[Ref],
    limits: Limits,
) -> Result<Checked<N>, Refusal>
where
    W: Fn(u32) -> bool,
{
    match public_deps::<E, W>(withheld, edges) {
        Some(kept) => admit::<N, P>(table, kept.as_slice(), roots, limits),
        None => Err(Refusal::Capacity),
    }
}

/// The closure obligation of a public packet, or `None` when the operation
/// is refused. It passes only when the checked set holds no withheld
/// occurrence; with one it is `Unknown`. A missing or unverified member
/// fails it, as in the private examination. `table` is the table `result`
/// was computed over. Lean: `publicClosureOutcome`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: closure members use the table indices and its admitted capacity"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn public_closure_outcome<const N: usize, W>(
    withheld: &W,
    table: &[Occ],
    result: &Result<Checked<N>, Refusal>,
) -> Option<CheckOutcome>
where
    W: Fn(u32) -> bool,
{
    match result {
        Ok(checked) => {
            let mut index = 0;
            while index < table.len() && index < N {
                if checked.member[index] && withheld(table[index].id) {
                    return Some(CheckOutcome::Unknown);
                }
                index += 1;
            }
            Some(CheckOutcome::Pass)
        }
        Err(refusal) => {
            if refusal.prevents_examination() {
                None
            } else {
                Some(CheckOutcome::Fail)
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::super::extension::PTok;
    use super::*;

    // The closure world of the closure harnesses: three occurrences, three
    // enumerated references and one selected root, budgets of 0 to 255. The
    // withheld set is any function of the identifier, as far as three
    // identifiers can tell: one for each occurrence of the table.
    const N: usize = 3;
    const E: usize = 3;
    const R: usize = 1;
    const P: usize = R + E;
    const L: usize = 3;

    /// A function on identifiers given by `M` symbolic rows and a symbolic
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

    struct World {
        table: [Occ; N],
        table_length: usize,
        edges: [Edge; E],
        edge_length: usize,
        roots: [Ref; R],
        limits: Limits,
    }

    fn any_world() -> World {
        let world = World {
            table: kani::any(),
            table_length: kani::any(),
            edges: kani::any(),
            edge_length: kani::any(),
            roots: kani::any(),
            limits: Limits {
                max_nodes: kani::any::<u8>() as usize,
                max_edges: kani::any::<u8>() as usize,
                max_depth: kani::any::<u8>() as usize,
            },
        };
        kani::assume(world.table_length <= N);
        kani::assume(world.edge_length <= E);
        world
    }

    /// Lean: `present_iff_public`, `withheld_is_accounted`. Bytes are in the
    /// public packet exactly for a public occurrence; a withheld occurrence
    /// always carries a digest or a commitment, and never both.
    #[kani::proof]
    fn bytes_are_present_exactly_for_a_public_occurrence() {
        let entry: Entry = kani::any();
        let value: Sha256 = kani::any();
        let commit = |_id: u32| value;
        let public = publish(&commit, &entry);
        assert!(public.id == entry.id);
        assert!(public.present == (entry.class == Class::Public));
        assert!(public.digest.is_some() != public.commitment.is_some());
        if entry.class != Class::Internal {
            assert!(public.digest == Some(entry.digest));
        }
    }

    /// Lean: `internal_has_no_digest`. The public manifest states no digest
    /// of an internal occurrence: it states the commitment of its identifier.
    #[kani::proof]
    fn an_internal_entry_states_no_digest() {
        let entry: Entry = kani::any();
        let value: Sha256 = kani::any();
        let other: Sha256 = kani::any();
        let commit = |id: u32| if id == entry.id { value } else { other };
        kani::assume(entry.class == Class::Internal);
        let public = publish(&commit, &entry);
        assert!(public.digest.is_none());
        assert!(!public.present);
        assert!(public.commitment == Some(value));
    }

    /// Lean: `internal_hides_digest`. The public entry of an internal
    /// occurrence does not depend on its bytes: two internal occurrences
    /// under one identifier publish equal, whatever their digests.
    #[kani::proof]
    #[kani::unwind(4)]
    fn two_internal_entries_under_one_identifier_publish_equal() {
        let first: Entry = kani::any();
        let second: Entry = kani::any();
        let table = Function::<Sha256, 2>::any();
        let commit = |id: u32| table.at(id);
        kani::assume(first.id == second.id);
        kani::assume(first.class == Class::Internal && second.class == Class::Internal);
        assert!(publish(&commit, &first) == publish(&commit, &second));
    }

    /// Lean: `opens` (definition), `opening_identifies`. An opening matches
    /// exactly when the commitment function gives the commitment for it; two
    /// openings of one commitment name the same digest, provided the
    /// commitment function does not collide on them. The function is any
    /// function, as far as these two openings can tell.
    #[kani::proof]
    fn two_openings_of_one_commitment_name_the_same_digest() {
        let commitment: Sha256 = kani::any();
        let (salt, digest): (u64, Sha256) = kani::any();
        let (other_salt, other_digest): (u64, Sha256) = kani::any();
        let first: Sha256 = kani::any();
        let second: Sha256 = kani::any();
        let rest: Sha256 = kani::any();
        let h = |s: u64, d: &Sha256| {
            if s == salt && *d == digest {
                first
            } else if s == other_salt && *d == other_digest {
                second
            } else {
                rest
            }
        };
        assert!(opens(&h, &commitment, salt, &digest) == (first == commitment));
        // Binding on these two openings: equal commitments only for equal digests.
        kani::assume(h(salt, &digest) != h(other_salt, &other_digest) || digest == other_digest);
        if opens(&h, &commitment, salt, &digest)
            && opens(&h, &commitment, other_salt, &other_digest)
        {
            assert!(digest == other_digest);
        }
    }

    /// Lean: `withheld_read_never_passes`, `clear_read_keeps_outcome`. A
    /// criterion with a read that could meet a withheld region never passes
    /// on the projection, it is `unknown`; a criterion admitted against the
    /// withheld regions keeps its evaluated outcome.
    /// Bound: 2 reads (patterns of up to 3 tokens, or dynamic), 2 regions of
    /// up to 3 tokens.
    #[kani::proof]
    #[kani::unwind(5)]
    fn a_criterion_that_could_read_withheld_content_never_passes() {
        let first_pattern: [PTok; L] = kani::any();
        let second_pattern: [PTok; L] = kani::any();
        let first_length: usize = kani::any();
        let second_length: usize = kani::any();
        kani::assume(first_length <= L && second_length <= L);
        let first_read = if kani::any() {
            ReadSpec::Dynamic
        } else {
            ReadSpec::Pattern(&first_pattern[..first_length])
        };
        let second_read = if kani::any() {
            ReadSpec::Dynamic
        } else {
            ReadSpec::Pattern(&second_pattern[..second_length])
        };
        let reads = [first_read, second_read];
        let read_count: usize = kani::any();
        kani::assume(read_count <= 2);
        let first_region: [Token; L] = kani::any();
        let second_region: [Token; L] = kani::any();
        let first_region_length: usize = kani::any();
        let second_region_length: usize = kani::any();
        kani::assume(first_region_length <= L && second_region_length <= L);
        let regions: [&[Token]; 2] = [
            &first_region[..first_region_length],
            &second_region[..second_region_length],
        ];
        let region_count: usize = kani::any();
        kani::assume(region_count <= 2);
        let (reads, regions) = (&reads[..read_count], &regions[..region_count]);
        let evaluated: CheckOutcome = kani::any();
        let outcome = public_outcome(reads, regions, evaluated);
        if admit_policy(reads, regions) {
            assert!(outcome == evaluated);
        } else {
            assert!(outcome != CheckOutcome::Pass);
            assert!(outcome == CheckOutcome::Unknown);
        }
    }

    /// Lean: `publicDeps` (definition). The public examination enumerates
    /// exactly the references of the occurrences that are not withheld, in
    /// their order, and within its capacity it never refuses. Bound: 3
    /// references.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_public_examination_enumerates_no_reference_of_a_withheld_occurrence() {
        let edges: [Edge; 3] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= 3);
        let hidden = Function::<bool, 3>::any();
        let withheld = |id: u32| hidden.at(id);
        match public_deps::<3, _>(&withheld, &edges[..length]) {
            Some(kept) => {
                let mut expected = 0;
                let mut index = 0;
                while index < length {
                    if !hidden.at(edges[index].from) {
                        assert!(expected < kept.length);
                        assert!(kept.edges[expected] == edges[index]);
                        expected += 1;
                    }
                    index += 1;
                }
                assert!(kept.length == expected);
            }
            None => panic!("three references fit a capacity of three"),
        }
        assert!(public_deps::<2, _>(&withheld, &edges[..length]).is_none() == (length > 2));
    }

    /// Lean: `publicClosureOutcome` (definition), `withheld_member_not_pass`.
    /// Whatever the result of the traversal: with a withheld member the
    /// obligation is `unknown`, without one it passes, a missing or
    /// unverified member fails it, and an exhausted budget or capacity gives
    /// no outcome. Bound: 3 occurrences.
    #[kani::proof]
    #[kani::unwind(5)]
    fn a_checked_set_with_a_withheld_member_does_not_pass() {
        let table: [Occ; N] = kani::any();
        let table_length: usize = kani::any();
        kani::assume(table_length <= N);
        let table = &table[..table_length];
        let hidden = Function::<bool, N>::any();
        let withheld = |id: u32| hidden.at(id);
        let checked = Checked::<N> {
            member: kani::any(),
            count: kani::any(),
        };
        let outcome = public_closure_outcome(&withheld, table, &Ok(checked));
        let probe: usize = kani::any();
        kani::assume(probe < table_length);
        if checked.member[probe] && hidden.at(table[probe].id) {
            assert!(outcome == Some(CheckOutcome::Unknown));
        }
        let mut any_withheld = false;
        let mut index = 0;
        while index < table_length {
            if checked.member[index] && hidden.at(table[index].id) {
                any_withheld = true;
            }
            index += 1;
        }
        assert!(
            outcome
                == Some(if any_withheld {
                    CheckOutcome::Unknown
                } else {
                    CheckOutcome::Pass
                })
        );
        let failed =
            |refusal: Refusal| public_closure_outcome::<N, _>(&withheld, table, &Err(refusal));
        assert!(failed(Refusal::Missing) == Some(CheckOutcome::Fail));
        assert!(failed(Refusal::Unverified) == Some(CheckOutcome::Fail));
        assert!(failed(Refusal::Depth).is_none());
        assert!(failed(Refusal::NodeBudget).is_none());
        assert!(failed(Refusal::EdgeBudget).is_none());
        assert!(failed(Refusal::Capacity).is_none());
    }

    /// Lean: `public_pass_is_private_pass` (with
    /// `clear_public_closure_is_private`). A closure obligation that passes
    /// on the public packet has no withheld member in its checked set, and
    /// the private traversal over the same table, references, root and
    /// budgets is admitted with the same checked set.
    /// Bound: 3 occurrences, 3 references, 1 root, budgets 0 to 255.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn a_public_pass_is_a_private_pass_with_the_same_checked_set() {
        let world = any_world();
        let table = &world.table[..world.table_length];
        let edges = &world.edges[..world.edge_length];
        let hidden = Function::<bool, N>::any();
        let withheld = |id: u32| hidden.at(id);
        let public =
            public_admit::<N, P, E, _>(&withheld, table, edges, &world.roots, world.limits);
        if public_closure_outcome(&withheld, table, &public) == Some(CheckOutcome::Pass) {
            let private = admit::<N, P>(table, edges, &world.roots, world.limits);
            match (public, private) {
                (Ok(shown), Ok(owned)) => {
                    assert!(shown.count == owned.count);
                    let member: usize = kani::any();
                    kani::assume(member < N);
                    assert!(shown.member[member] == owned.member[member]);
                    if shown.member[member] {
                        assert!(member < world.table_length);
                        assert!(!hidden.at(table[member].id));
                    }
                }
                (Ok(_), Err(_)) => panic!("a public pass is refused privately"),
                (Err(_), _) => panic!("a refused public examination passes"),
            }
        }
    }

    /// Lean: `clear_private_closure_is_public`. The other way: a private
    /// closure without a withheld member is examined publicly with the same
    /// checked set, and its obligation passes there.
    /// Bound: 3 occurrences, 3 references, 1 root, budgets 0 to 255.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn a_private_closure_without_a_withheld_member_passes_publicly() {
        let world = any_world();
        let table = &world.table[..world.table_length];
        let edges = &world.edges[..world.edge_length];
        let hidden = Function::<bool, N>::any();
        let withheld = |id: u32| hidden.at(id);
        if let Ok(owned) = admit::<N, P>(table, edges, &world.roots, world.limits) {
            let mut clear = true;
            let mut index = 0;
            while index < world.table_length {
                if owned.member[index] && hidden.at(table[index].id) {
                    clear = false;
                }
                index += 1;
            }
            if clear {
                let public =
                    public_admit::<N, P, E, _>(&withheld, table, edges, &world.roots, world.limits);
                assert!(
                    public_closure_outcome(&withheld, table, &public) == Some(CheckOutcome::Pass)
                );
                match public {
                    Ok(shown) => {
                        assert!(shown.count == owned.count);
                        let member: usize = kani::any();
                        kani::assume(member < N);
                        assert!(shown.member[member] == owned.member[member]);
                    }
                    Err(_) => panic!("a clear private closure is refused publicly"),
                }
            }
        }
    }
}
