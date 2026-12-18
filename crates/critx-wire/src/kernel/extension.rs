//! Extension regions and policy-read admission.
//! Lean: `WireRevision/Extension.lean`.
//!
//! A pointer is a list of interned tokens. Escaping and the difference
//! between member names and array indices belong to the format's reader.

pub type Token = u16;

/// `p` is at or above `q`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the shorter length bounds the comparison"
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
pub fn is_prefix(p: &[Token], q: &[Token]) -> bool {
    if p.len() > q.len() {
        return false;
    }
    let mut index = 0;
    while index < p.len() {
        if p[index] != q[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Two pointers meet when one is at, below or above the other.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn intersects(p: &[Token], q: &[Token]) -> bool {
    is_prefix(p, q) || is_prefix(q, p)
}

/// One token of a read pattern.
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
pub enum PTok {
    Key(Token),
    Any,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl PTok {
    #[must_use]
    pub const fn accepts(self, token: Token) -> bool {
        match self {
            Self::Key(key) => key == token,
            Self::Any => true,
        }
    }
}

/// `pointer` is one concrete pointer the pattern can read.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: equal lengths checked before the loop"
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
pub fn instance_of(pattern: &[PTok], pointer: &[Token]) -> bool {
    if pattern.len() != pointer.len() {
        return false;
    }
    let mut index = 0;
    while index < pattern.len() {
        if !pattern[index].accepts(pointer[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// Conservative test: some instance of the pattern could meet `region`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop stops at the end of the shorter path"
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
pub fn may_intersect(pattern: &[PTok], region: &[Token]) -> bool {
    let shared = if pattern.len() < region.len() {
        pattern.len()
    } else {
        region.len()
    };
    let mut index = 0;
    while index < shared {
        if !pattern[index].accepts(region[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// A policy read: a fixed-length pattern, or a path that cannot be resolved
/// before evaluation.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum ReadSpec<'a> {
    Pattern(&'a [PTok]),
    Dynamic,
}

/// Admission of one read against the regions whose reader is not admitted.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop stops at the end of the region list"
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
pub fn admit_read(unadmitted: &[&[Token]], spec: ReadSpec<'_>) -> bool {
    match spec {
        ReadSpec::Dynamic => unadmitted.is_empty(),
        ReadSpec::Pattern(pattern) => {
            let mut index = 0;
            while index < unadmitted.len() {
                if may_intersect(pattern, unadmitted[index]) {
                    return false;
                }
                index += 1;
            }
            true
        }
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop stops at the end of the read list"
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
pub fn admit_policy(reads: &[ReadSpec<'_>], unadmitted: &[&[Token]]) -> bool {
    let mut index = 0;
    while index < reads.len() {
        if !admit_read(unadmitted, reads[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// Declared regions own disjoint parts of the document. The same test admits
/// stored keys: no key equal to or inside another.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: both loop indices stay within the region list"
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
pub fn disjoint_regions(regions: &[&[Token]]) -> bool {
    let mut left = 0;
    while left < regions.len() {
        let mut right = left + 1;
        while right < regions.len() {
            if intersects(regions[left], regions[right]) {
                return false;
            }
            right += 1;
        }
        left += 1;
    }
    true
}

/// A declared region lies inside a location the core schema permits.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop stops at the end of the permitted list"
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
pub fn within_permitted(permitted: &[&[Token]], region: &[Token]) -> bool {
    let mut index = 0;
    while index < permitted.len() {
        if is_prefix(permitted[index], region) {
            return true;
        }
        index += 1;
    }
    false
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const L: usize = 4;

    fn any_pointer() -> ([Token; L], usize) {
        let tokens: [Token; L] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= L);
        (tokens, length)
    }

    fn any_pattern() -> ([PTok; L], usize) {
        let tokens: [PTok; L] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= L);
        (tokens, length)
    }

    /// `intersects` is symmetric and equals the independent statement "the
    /// two pointers agree on every position both have".
    #[kani::proof]
    #[kani::unwind(6)]
    fn intersects_is_agreement_on_the_shared_positions() {
        let (p, p_length) = any_pointer();
        let (q, q_length) = any_pointer();
        let (p, q) = (&p[..p_length], &q[..q_length]);
        let result = intersects(p, q);
        assert_eq!(result, intersects(q, p));
        let shared = if p_length < q_length {
            p_length
        } else {
            q_length
        };
        let mut agree = true;
        let mut index = 0;
        while index < shared {
            if p[index] != q[index] {
                agree = false;
            }
            index += 1;
        }
        assert_eq!(result, agree);
        assert!(intersects(p, p));
    }

    /// When the conservative test says no, no instance of the pattern meets
    /// the region.
    #[kani::proof]
    #[kani::unwind(6)]
    fn may_intersect_is_sound() {
        let (pattern, pattern_length) = any_pattern();
        let (region, region_length) = any_pointer();
        let instance: [Token; L] = kani::any();
        let pattern = &pattern[..pattern_length];
        let region = &region[..region_length];
        let instance = &instance[..pattern_length];
        kani::assume(instance_of(pattern, instance));
        if !may_intersect(pattern, region) {
            assert!(!intersects(instance, region));
        }
    }

    /// The conservative test is exact for a pattern without wildcards.
    #[kani::proof]
    #[kani::unwind(6)]
    fn may_intersect_is_exact_without_wildcards() {
        let (pointer, pointer_length) = any_pointer();
        let (region, region_length) = any_pointer();
        let mut pattern = [PTok::Any; L];
        let mut index = 0;
        while index < pointer_length {
            pattern[index] = PTok::Key(pointer[index]);
            index += 1;
        }
        let pattern = &pattern[..pointer_length];
        let pointer = &pointer[..pointer_length];
        let region = &region[..region_length];
        assert!(instance_of(pattern, pointer));
        assert_eq!(may_intersect(pattern, region), intersects(pointer, region));
    }

    /// An admitted read meets no unadmitted region; a dynamic read is
    /// admitted only when there is none.
    #[kani::proof]
    #[kani::unwind(6)]
    fn admitted_read_meets_no_unadmitted_region() {
        let (pattern, pattern_length) = any_pattern();
        let (first, first_length) = any_pointer();
        let (second, second_length) = any_pointer();
        let instance: [Token; L] = kani::any();
        let pattern = &pattern[..pattern_length];
        let instance = &instance[..pattern_length];
        let regions: [&[Token]; 2] = [&first[..first_length], &second[..second_length]];
        let count: usize = kani::any();
        kani::assume(count <= 2);
        let regions = &regions[..count];
        kani::assume(instance_of(pattern, instance));
        if admit_read(regions, ReadSpec::Pattern(pattern)) {
            let probe: usize = kani::any();
            kani::assume(probe < count);
            assert!(!intersects(instance, regions[probe]));
        }
        assert_eq!(admit_read(regions, ReadSpec::Dynamic), count == 0);
        let reads = [ReadSpec::Pattern(pattern), ReadSpec::Dynamic];
        if admit_policy(&reads, regions) {
            assert!(count == 0);
        }
    }

    /// Admitted regions are pairwise disjoint.
    #[kani::proof]
    #[kani::unwind(6)]
    fn disjoint_regions_are_pairwise_disjoint() {
        let (a, a_length) = any_pointer();
        let (b, b_length) = any_pointer();
        let (c, c_length) = any_pointer();
        let regions: [&[Token]; 3] = [&a[..a_length], &b[..b_length], &c[..c_length]];
        let result = disjoint_regions(&regions);
        let left: usize = kani::any();
        let right: usize = kani::any();
        kani::assume(left < 3 && right < 3 && left != right);
        if result {
            assert!(!intersects(regions[left], regions[right]));
        }
        if intersects(regions[left], regions[right]) {
            assert!(!result);
        }
    }

    /// A region inside a permitted location meets no core field the
    /// permitted location stays clear of.
    #[kani::proof]
    #[kani::unwind(6)]
    fn region_inside_permitted_location_is_clear_of_core() {
        let (permitted, permitted_length) = any_pointer();
        let (region, region_length) = any_pointer();
        let (core, core_length) = any_pointer();
        let permitted = &permitted[..permitted_length];
        let region = &region[..region_length];
        let core = &core[..core_length];
        kani::assume(!intersects(permitted, core));
        if within_permitted(&[permitted], region) {
            assert!(!intersects(region, core));
        }
    }
}
