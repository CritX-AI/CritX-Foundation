//! Custody ceilings.
//! Lean: `WireRevision/Custody.lean`.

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
pub struct Profile {
    pub max_manifest: u64,
    pub max_artifact: u64,
    pub max_total: u64,
    pub max_sources: u64,
}

/// Default Wire custody budgets. Packet shape separately bounds occurrences.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const BASELINE: Profile = Profile {
    max_manifest: 1024 * 1024,
    max_artifact: 256 * 1024 * 1024,
    max_total: 4 * 1024 * 1024 * 1024,
    max_sources: 65_536,
};

/// The manifest counts toward the total and toward the source count. Sizes
/// are raw octets. An arithmetic overflow refuses.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the index is bounded by the artifact list length"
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
pub fn admit(profile: &Profile, manifest: u64, artifacts: &[u64]) -> bool {
    if manifest > profile.max_manifest {
        return false;
    }
    let Ok(count) = u64::try_from(artifacts.len()) else {
        return false;
    };
    let Some(sources) = count.checked_add(1) else {
        return false;
    };
    if sources > profile.max_sources {
        return false;
    }
    let mut total = manifest;
    let mut index = 0;
    while index < artifacts.len() {
        if artifacts[index] > profile.max_artifact {
            return false;
        }
        let Some(next) = total.checked_add(artifacts[index]) else {
            return false;
        };
        total = next;
        index += 1;
    }
    total <= profile.max_total
}

const fn least(left: u64, right: u64) -> u64 {
    if left < right { left } else { right }
}

/// Takes the lower ceiling per field. Its proofs apply only to `narrow`: the
/// packet path does not call it, but admits against the caller's aggregate `Limits` budget.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const fn narrow(operator: &Profile, requested: &Profile) -> Profile {
    Profile {
        max_manifest: least(operator.max_manifest, requested.max_manifest),
        max_artifact: least(operator.max_artifact, requested.max_artifact),
        max_total: least(operator.max_total, requested.max_total),
        max_sources: least(operator.max_sources, requested.max_sources),
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 8;

    fn any_sizes() -> ([u64; N], usize) {
        let sizes: [u64; N] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= N);
        (sizes, length)
    }

    /// Over every 64-bit size: admission never overflows, and an admitted
    /// closure is inside all four ceilings, with the exact total computed in
    /// wider arithmetic.
    #[kani::proof]
    #[kani::unwind(10)]
    fn admitted_sizes_are_inside_every_ceiling() {
        let profile: Profile = kani::any();
        let manifest: u64 = kani::any();
        let (sizes, length) = any_sizes();
        let artifacts = &sizes[..length];
        let mut exact = manifest as u128;
        let mut largest = 0_u64;
        let mut index = 0;
        while index < length {
            exact += artifacts[index] as u128;
            if artifacts[index] > largest {
                largest = artifacts[index];
            }
            index += 1;
        }
        let inside = manifest <= profile.max_manifest
            && largest <= profile.max_artifact
            && exact <= profile.max_total as u128
            && (length as u128 + 1) <= profile.max_sources as u128;
        assert_eq!(admit(&profile, manifest, artifacts), inside);
    }

    /// A request can only lower a ceiling, and whatever is admitted under the
    /// narrowed profile is admitted under the operator's own.
    #[kani::proof]
    #[kani::unwind(10)]
    fn a_request_never_widens_custody() {
        let operator: Profile = kani::any();
        let requested: Profile = kani::any();
        let narrowed = narrow(&operator, &requested);
        assert!(narrowed.max_manifest <= operator.max_manifest);
        assert!(narrowed.max_artifact <= operator.max_artifact);
        assert!(narrowed.max_total <= operator.max_total);
        assert!(narrowed.max_sources <= operator.max_sources);
        let manifest: u64 = kani::any();
        let (sizes, length) = any_sizes();
        if admit(&narrowed, manifest, &sizes[..length]) {
            assert!(admit(&operator, manifest, &sizes[..length]));
        }
        if operator.max_manifest <= requested.max_manifest
            && operator.max_artifact <= requested.max_artifact
            && operator.max_total <= requested.max_total
            && operator.max_sources <= requested.max_sources
        {
            assert!(narrowed == operator);
        }
    }

    /// The default four ceilings, independent of the packet occurrence limit.
    #[kani::proof]
    #[kani::unwind(10)]
    fn baseline_profile_is_the_documented_one() {
        assert!(BASELINE.max_manifest == 1_048_576);
        assert!(BASELINE.max_artifact == 268_435_456);
        assert!(BASELINE.max_total == 4_294_967_296);
        assert!(BASELINE.max_sources == 65_536);
        let manifest: u64 = kani::any();
        let (sizes, length) = any_sizes();
        if admit(&BASELINE, manifest, &sizes[..length]) {
            assert!(manifest <= 1_048_576);
            assert!(length < 65_536);
        }
    }
}
