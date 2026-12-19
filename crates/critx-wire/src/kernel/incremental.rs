//! Incremental examination.
//! Lean: `WireRevision/Incremental.lean`.
//!
//! Which results of an earlier examination a tool may carry forward after a
//! change. A carried result has to equal what a new examination would return;
//! the harness below checks that for the closure, and the Lean theorem
//! `carried_closure` proves it for every size.

use super::closure::{Checked, Occ};

/// The first table entry an identifier names.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop is bounded by the table length"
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
pub fn named(table: &[Occ], id: u32) -> Option<usize> {
    let mut index = 0;
    while index < table.len() {
        if table[index].id == id {
            return Some(index);
        }
        index += 1;
    }
    None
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
pub enum Change {
    Unchanged,
    Added,
    Removed,
    Modified,
}

/// How the occurrence an identifier names differs between two tables.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the lookup indices address the original tables"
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
pub fn classify(base: &[Occ], new: &[Occ], id: u32) -> Change {
    match (named(base, id), named(new, id)) {
        (None, None) => Change::Unchanged,
        (None, Some(_)) => Change::Added,
        (Some(_), None) => Change::Removed,
        (Some(before), Some(after)) => {
            if base[before] == new[after] {
                Change::Unchanged
            } else {
                Change::Modified
            }
        }
    }
}

/// The identifier names different occurrences in the two tables.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn changed(base: &[Occ], new: &[Occ], id: u32) -> bool {
    classify(base, new, id) != Change::Unchanged
}

/// No member of an earlier checked set is changed, and the new table is one
/// this kernel can examine. Only then may the earlier closure result be
/// carried to the new table. The capacity test has no counterpart in the Lean
/// model, which has no capacity: beyond it the kernel does not carry.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: closure membership uses the admitted base table indices"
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
pub fn may_carry<const N: usize>(base: &[Occ], new: &[Occ], checked: &Checked<N>) -> bool {
    if base.len() > N || new.len() > N {
        return false;
    }
    let mut index = 0;
    while index < base.len() && index < N {
        if checked.member[index] && changed(base, new, base[index].id) {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(kani)]
mod proofs {
    use super::super::closure::{Edge, Limits, Ref, admit};
    use super::*;

    // Three occurrences in each table, two enumerated references and one
    // selected root: a root with a dependency and one occurrence outside the
    // closure that can be added, removed or modified. Budgets of 0 to 255.
    const N: usize = 3;
    const E: usize = 2;
    const R: usize = 1;
    const P: usize = R + E;

    fn any_table() -> ([Occ; N], usize) {
        let table: [Occ; N] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= N);
        (table, length)
    }

    /// The classification is consistent with `changed`, and an unchanged
    /// identifier names equal occurrences or none in both tables.
    #[kani::proof]
    #[kani::unwind(5)]
    fn classification_tells_what_changed() {
        let (base, base_length) = any_table();
        let (new, new_length) = any_table();
        let (base, new) = (&base[..base_length], &new[..new_length]);
        let id: u32 = kani::any();
        let class = classify(base, new, id);
        assert_eq!(changed(base, new, id), class != Change::Unchanged);
        match (named(base, id), named(new, id)) {
            (None, None) => assert!(class == Change::Unchanged),
            (None, Some(_)) => assert!(class == Change::Added),
            (Some(_), None) => assert!(class == Change::Removed),
            (Some(before), Some(after)) => {
                assert_eq!(class == Change::Unchanged, base[before] == new[after]);
                assert!(class == Change::Unchanged || class == Change::Modified);
            }
        }
    }

    /// Carrying is sound. If the earlier closure was admitted and no member
    /// of its checked set changed, a new examination of the changed table
    /// admits it with the same members, whatever else was added, removed or
    /// modified. The enumerated references are the same list in both runs:
    /// this harness does not vary what a reader enumerates, which the Lean
    /// theorem `carried_closure_declared` covers.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(kissat)]
    fn a_carried_closure_equals_its_re_examination() {
        let (base, base_length) = any_table();
        let (new, new_length) = any_table();
        let (base, new) = (&base[..base_length], &new[..new_length]);
        let edges: [Edge; E] = kani::any();
        let edge_length: usize = kani::any();
        kani::assume(edge_length <= E);
        let roots: [Ref; R] = kani::any();
        let limits = Limits {
            max_nodes: kani::any::<u8>() as usize,
            max_edges: kani::any::<u8>() as usize,
            max_depth: kani::any::<u8>() as usize,
        };
        let before = admit::<N, P>(base, &edges[..edge_length], &roots, limits);
        if let Ok(earlier) = before {
            if may_carry(base, new, &earlier) {
                match admit::<N, P>(new, &edges[..edge_length], &roots, limits) {
                    Ok(again) => {
                        assert_eq!(again.count, earlier.count);
                        let member: usize = kani::any();
                        kani::assume(member < base_length);
                        if earlier.member[member] {
                            match named(new, base[member].id) {
                                Some(position) => {
                                    assert!(new[position] == base[member]);
                                    assert!(again.member[position]);
                                }
                                None => panic!("an unchanged member is missing from the new table"),
                            }
                        }
                    }
                    Err(_) => panic!("a carried closure is refused when examined again"),
                }
            }
        }
    }

    /// Beyond the kernel's capacity nothing is carried: a table of more than
    /// `N` occurrences would be refused by a new examination with `Capacity`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn nothing_is_carried_beyond_the_kernel_capacity() {
        let base: [Occ; N] = kani::any();
        let larger: [Occ; N + 1] = kani::any();
        let checked = Checked::<N> {
            member: kani::any(),
            count: kani::any(),
        };
        assert!(!may_carry(&base, &larger, &checked));
        assert!(!may_carry(&larger, &base, &checked));
    }

    /// The carry test refuses as soon as one member of the checked set changed.
    #[kani::proof]
    #[kani::unwind(5)]
    fn a_changed_member_blocks_the_carry() {
        let (base, base_length) = any_table();
        let (new, new_length) = any_table();
        let (base, new) = (&base[..base_length], &new[..new_length]);
        let checked = Checked::<N> {
            member: kani::any(),
            count: kani::any(),
        };
        let member: usize = kani::any();
        kani::assume(member < base_length);
        if checked.member[member] && changed(base, new, base[member].id) {
            assert!(!may_carry(base, new, &checked));
        }
        if may_carry(base, new, &checked) && checked.member[member] {
            assert!(classify(base, new, base[member].id) == Change::Unchanged);
        }
    }
}
