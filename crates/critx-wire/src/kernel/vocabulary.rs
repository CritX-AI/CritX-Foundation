//! Tailoring without widening.
//! Lean: `WireRevision/Vocabulary.lean`.
//!
//! A profile adds names of its own, each a specialization of one name of the
//! core vocabulary. A tailored packet is examined in its image in the core:
//! every relation and every kind replaced by its base. These functions give
//! the image and check that a profile's signature permits nothing the core
//! does not. The signatures and the two mappings are functions the caller
//! supplies, as in `relation`. Annotations, elements and the frame of a
//! document are in the model only; they rest on the lens law of `extension`.

use super::relation::{Edge, Kind};

/// An edge table of at most `E` edges.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Edges<const E: usize> {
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
impl<const E: usize> Edges<E> {
    /// The listed edges. A length beyond the capacity lists the capacity.
    #[must_use]
    pub fn as_slice(&self) -> &[Edge] {
        let length = if self.length < E { self.length } else { E };
        &self.edges[..length]
    }
}

/// The declared kinds of at most `K` occurrences.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Kinds<const K: usize> {
    pub kinds: [Kind; K],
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
impl<const K: usize> Kinds<K> {
    /// The listed declarations. A length beyond the capacity lists the
    /// capacity.
    #[must_use]
    pub fn as_slice(&self) -> &[Kind] {
        let length = if self.length < K { self.length } else { K };
        &self.kinds[..length]
    }
}

/// The table with every relation replaced by the core relation it
/// specializes, edge by edge in the same order. `None` when the table has
/// more than `E` edges: that is this kernel's capacity, which the model does
/// not have. Lean: `toBase`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: admission checks capacity before indexing by the input edge position"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn to_base<const E: usize, B>(base: &B, edges: &[Edge]) -> Option<Edges<E>>
where
    B: Fn(u32) -> u32,
{
    if edges.len() > E {
        return None;
    }
    let mut image = Edges {
        edges: [Edge {
            carrier: 0,
            src: 0,
            rel: 0,
            dst: 0,
        }; E],
        length: edges.len(),
    };
    let mut index = 0;
    while index < edges.len() && index < E {
        let edge = edges[index];
        image.edges[index] = Edge {
            carrier: edge.carrier,
            src: edge.src,
            rel: base(edge.rel),
            dst: edge.dst,
        };
        index += 1;
    }
    Some(image)
}

/// The kinds with every kind replaced by the core kind it specializes,
/// declaration by declaration in the same order. `None` when there are more
/// than `K` declarations. Lean: `kindsToBase`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: admission checks capacity before indexing by the input kind position"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn kinds_to_base<const K: usize, B>(kbase: &B, kinds: &[Kind]) -> Option<Kinds<K>>
where
    B: Fn(u32) -> u32,
{
    if kinds.len() > K {
        return None;
    }
    let mut image = Kinds {
        kinds: [Kind { id: 0, kind: 0 }; K],
        length: kinds.len(),
    };
    let mut index = 0;
    while index < kinds.len() && index < K {
        image.kinds[index] = Kind {
            id: kinds[index].id,
            kind: kbase(kinds[index].kind),
        };
        index += 1;
    }
    Some(image)
}

/// The extended signature is narrower than the core's over the names a
/// profile lists: whatever it permits for a listed relation between two
/// listed kinds, the core permits for the base relation between their base
/// kinds. Lean: `narrowerCheck`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the three loops stay within their respective slices"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn narrower_check<X, S, B, C>(
    rels: &[u32],
    kinds: &[u32],
    sig_x: &X,
    sig: &S,
    base: &B,
    kbase: &C,
) -> bool
where
    X: Fn(u32, u32, u32) -> bool,
    S: Fn(u32, u32, u32) -> bool,
    B: Fn(u32) -> u32,
    C: Fn(u32) -> u32,
{
    let mut relation = 0;
    while relation < rels.len() {
        let mut source = 0;
        while source < kinds.len() {
            let mut target = 0;
            while target < kinds.len() {
                let (r, a, b) = (rels[relation], kinds[source], kinds[target]);
                if sig_x(r, a, b) && !sig(base(r), kbase(a), kbase(b)) {
                    return false;
                }
                target += 1;
            }
            source += 1;
        }
        relation += 1;
    }
    true
}

#[cfg(kani)]
mod proofs {
    use super::super::relation::{Direction, admit_edges, influence, kind_of};
    use super::*;

    // Tables of three declared occurrences and three edges, as in the
    // relation harnesses. For the two harnesses about signatures the
    // extended and the core vocabulary have three relations and three kinds
    // each, numbered 0 to 2; the two signatures and the two mappings are any
    // functions on them, and a profile lists up to three relations and up to
    // three kinds. For the others, names are any 32-bit values and a mapping
    // is any function, as far as three names can tell.
    const K: usize = 3;
    const E: usize = 3;
    const U: usize = 3;

    fn slot(value: u32) -> usize {
        if (value as usize) < U {
            value as usize
        } else {
            0
        }
    }

    struct Profile {
        sig_x: [[[bool; U]; U]; U],
        sig: [[[bool; U]; U]; U],
        base: [u32; U],
        kbase: [u32; U],
        rels: [u32; U],
        rel_length: usize,
        kinds: [u32; U],
        kind_length: usize,
    }

    fn any_profile() -> Profile {
        let profile = Profile {
            sig_x: kani::any(),
            sig: kani::any(),
            base: kani::any(),
            kbase: kani::any(),
            rels: kani::any(),
            rel_length: kani::any(),
            kinds: kani::any(),
            kind_length: kani::any(),
        };
        kani::assume(profile.rel_length <= U && profile.kind_length <= U);
        let mut index = 0;
        while index < U {
            kani::assume((profile.base[index] as usize) < U);
            kani::assume((profile.kbase[index] as usize) < U);
            kani::assume((profile.rels[index] as usize) < U);
            kani::assume((profile.kinds[index] as usize) < U);
            index += 1;
        }
        profile
    }

    fn listed(list: &[u32], name: u32) -> bool {
        let mut found = false;
        let mut index = 0;
        while index < list.len() {
            if list[index] == name {
                found = true;
            }
            index += 1;
        }
        found
    }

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

    /// Lean: `toBase`, `kindsToBase` (definitions), `kindOf_toBase`. The
    /// image keeps every edge and every declaration in its place and changes
    /// only the names; the kind of an occurrence in the image is the base of
    /// its kind; beyond the capacity there is no image.
    /// Bound: 3 declarations, 3 edges.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_image_changes_only_the_names() {
        let edges: [Edge; E] = kani::any();
        let edge_length: usize = kani::any();
        kani::assume(edge_length <= E);
        let kinds: [Kind; K] = kani::any();
        let kind_length: usize = kani::any();
        kani::assume(kind_length <= K);
        let (edges, kinds) = (&edges[..edge_length], &kinds[..kind_length]);
        let relations = Function::<u32, E>::any();
        let names = Function::<u32, K>::any();
        let base = |rel: u32| relations.at(rel);
        let kbase = |kind: u32| names.at(kind);
        match (
            to_base::<E, _>(&base, edges),
            kinds_to_base::<K, _>(&kbase, kinds),
        ) {
            (Some(image), Some(core)) => {
                assert!(image.length == edge_length && core.length == kind_length);
                let edge: usize = kani::any();
                kani::assume(edge < edge_length);
                assert!(image.edges[edge].carrier == edges[edge].carrier);
                assert!(image.edges[edge].src == edges[edge].src);
                assert!(image.edges[edge].dst == edges[edge].dst);
                assert!(image.edges[edge].rel == relations.at(edges[edge].rel));
                let declared: usize = kani::any();
                kani::assume(declared < kind_length);
                assert!(core.kinds[declared].id == kinds[declared].id);
                assert!(core.kinds[declared].kind == names.at(kinds[declared].kind));
                let id: u32 = kani::any();
                match kind_of(kinds, id) {
                    Some(kind) => {
                        assert!(kind_of(core.as_slice(), id) == Some(names.at(kind)));
                    }
                    None => {
                        assert!(kind_of(core.as_slice(), id).is_none());
                    }
                }
            }
            _ => panic!("three edges and three declarations fit a capacity of three"),
        }
        assert!(to_base::<2, _>(&base, edges).is_none() == (edge_length > 2));
        assert!(kinds_to_base::<2, _>(&kbase, kinds).is_none() == (kind_length > 2));
    }

    /// Lean: `extension_admits_only_what_the_core_admits` (with
    /// `narrowerCheck_sound`). A table admitted under an extended signature
    /// that passes the narrower check is admitted by the core signature once
    /// every relation and every kind is replaced by its base. The check runs
    /// over the names the profile lists, so the premise includes that the
    /// profile lists every relation of the table and every declared kind.
    /// Bound: 3 declarations, 3 edges, vocabularies of 3 relations and 3
    /// kinds.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn extension_admits_only_what_the_core_admits() {
        let profile = any_profile();
        let edges: [Edge; E] = kani::any();
        let edge_length: usize = kani::any();
        kani::assume(edge_length <= E);
        let kinds: [Kind; K] = kani::any();
        let kind_length: usize = kani::any();
        kani::assume(kind_length <= K);
        let (edges, kinds) = (&edges[..edge_length], &kinds[..kind_length]);
        let rels = &profile.rels[..profile.rel_length];
        let names = &profile.kinds[..profile.kind_length];
        let mut index = 0;
        while index < edge_length {
            kani::assume(listed(rels, edges[index].rel));
            index += 1;
        }
        let mut index = 0;
        while index < kind_length {
            kani::assume(listed(names, kinds[index].kind));
            index += 1;
        }
        let sig_x = |r: u32, a: u32, b: u32| profile.sig_x[slot(r)][slot(a)][slot(b)];
        let sig = |r: u32, a: u32, b: u32| profile.sig[slot(r)][slot(a)][slot(b)];
        let base = |r: u32| profile.base[slot(r)];
        let kbase = |k: u32| profile.kbase[slot(k)];
        if admit_edges(kinds, &sig_x, edges)
            && narrower_check(rels, names, &sig_x, &sig, &base, &kbase)
        {
            match (
                to_base::<E, _>(&base, edges),
                kinds_to_base::<K, _>(&kbase, kinds),
            ) {
                (Some(image), Some(core)) => {
                    assert!(admit_edges(core.as_slice(), &sig, image.as_slice()));
                }
                _ => panic!("three edges and three declarations fit a capacity of three"),
            }
        }
    }

    /// Lean: `widening_is_refused`, `narrowerCheck_sound`. A profile whose
    /// signature permits a listed relation between two listed kinds where
    /// the core does not permit the base relation between the base kinds is
    /// refused by the check; and a profile that passes it permits no such
    /// pair. Bound: vocabularies of 3 relations and 3 kinds, a profile that
    /// lists up to 3 of each.
    #[kani::proof]
    #[kani::unwind(5)]
    fn widening_is_refused() {
        let profile = any_profile();
        let rels = &profile.rels[..profile.rel_length];
        let names = &profile.kinds[..profile.kind_length];
        let sig_x = |r: u32, a: u32, b: u32| profile.sig_x[slot(r)][slot(a)][slot(b)];
        let sig = |r: u32, a: u32, b: u32| profile.sig[slot(r)][slot(a)][slot(b)];
        let base = |r: u32| profile.base[slot(r)];
        let kbase = |k: u32| profile.kbase[slot(k)];
        let narrow = narrower_check(rels, names, &sig_x, &sig, &base, &kbase);
        let relation: usize = kani::any();
        let source: usize = kani::any();
        let target: usize = kani::any();
        kani::assume(relation < profile.rel_length);
        kani::assume(source < profile.kind_length && target < profile.kind_length);
        let (r, a, b) = (rels[relation], names[source], names[target]);
        let widened = profile.sig_x[slot(r)][slot(a)][slot(b)]
            && !profile.sig[slot(profile.base[slot(r)])][slot(profile.kbase[slot(a)])]
                [slot(profile.kbase[slot(b)])];
        if widened {
            assert!(!narrow);
        }
        if narrow {
            assert!(!widened);
        }
    }

    /// Lean: `influence_toBase` (and with it `extension_has_the_core_impact`,
    /// which applies `impact` to the two equal tables). An extended relation
    /// travels as its base does: the influence pairs of the image are, pair
    /// by pair, the influence pairs of the table under the base's direction.
    /// Bound: 3 edges.
    #[kani::proof]
    #[kani::unwind(5)]
    fn influence_of_the_image_is_the_influence_under_the_base_direction() {
        let edges: [Edge; E] = kani::any();
        let edge_length: usize = kani::any();
        kani::assume(edge_length <= E);
        let edges = &edges[..edge_length];
        let relations = Function::<u32, E>::any();
        let directions = Function::<Direction, E>::any();
        let base = |rel: u32| relations.at(rel);
        let dir = |rel: u32| directions.at(rel);
        let through = |rel: u32| directions.at(relations.at(rel));
        let Some(image) = to_base::<E, _>(&base, edges) else {
            panic!("three edges fit a capacity of three");
        };
        match (
            influence::<12, _>(&dir, image.as_slice()),
            influence::<12, _>(&through, edges),
        ) {
            (Ok(of_image), Ok(of_table)) => {
                assert!(of_image.length == of_table.length);
                let probe: usize = kani::any();
                kani::assume(probe < of_image.length);
                assert!(of_image.pairs[probe] == of_table.pairs[probe]);
            }
            _ => panic!("three edges have at most twelve pairs"),
        }
    }
}
