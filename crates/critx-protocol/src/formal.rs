//! Decisions over supplied observations. Implements: FND-06, FND-07, FND-08, FND-09, FND-10.
//!
//! Callers authenticate originals and choose the required observations independently.
//! No decision here grants authority or starts a process.

use crate::equivalence::TimingEquivalenceBudget;

/// The only admissible declaration has every authority flag clear.
/// Gate results, replay observations and sample outcomes are independent inputs
/// to their own checks and cannot relax this condition.
#[must_use]
pub fn admit_authority_flags<const N: usize>(flags: [bool; N]) -> bool {
    flags == [false; N]
}

/// Structural closure needs equality of the distinct requirement sets.
#[must_use]
pub const fn graph_impact(
    complete: bool,
    omitted: usize,
    requirements: usize,
    implemented_equal: bool,
    verified_equal: bool,
    stale: usize,
) -> bool {
    complete
        && omitted == 0
        && requirements > 0
        && implemented_equal
        && verified_equal
        && stale == 0
}

crate::evidence::string_enum! {
    "snake_case",
    /// Declaration order defines the minimum environment check for both readers.
    #[derive(PartialOrd, Ord)]
    #[cfg_attr(kani, derive(kani::Arbitrary))]
    pub enum MeasurementEnvironment {
        SilSimulation,
        HilBench,
        EmbeddedTarget,
    }
}

impl MeasurementEnvironment {
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        self as u8 >= required as u8
    }

    #[must_use]
    pub const fn meets(self, required: Option<Self>) -> bool {
        match required {
            Some(floor) => self.satisfies(floor),
            None => true,
        }
    }
}

/// A failure takes precedence over missing evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum OutcomeClass {
    Pass,
    Unknown,
    Fail,
}

impl OutcomeClass {
    /// Combine independently required observations, including environment credit.
    #[must_use]
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Fail, _) | (_, Self::Fail) => Self::Fail,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Pass,
        }
    }

    #[must_use]
    pub const fn in_environment(
        self,
        observed: MeasurementEnvironment,
        required: Option<MeasurementEnvironment>,
    ) -> Self {
        if observed.meets(required) {
            self
        } else {
            self.combine(Self::Unknown)
        }
    }
}

/// Decimal scales for zero through nine fractional digits.
#[must_use]
pub const fn is_valid_decimal_scale(scale: u64) -> bool {
    matches!(
        scale,
        1 | 10
            | 100
            | 1_000
            | 10_000
            | 100_000
            | 1_000_000
            | 10_000_000
            | 100_000_000
            | 1_000_000_000
    )
}

/// Convert a whole number to fixed point, refusing invalid scales and overflow.
#[must_use]
pub fn scale_integer(mut value: i64, scale: u64) -> Option<i64> {
    if !is_valid_decimal_scale(scale) {
        return None;
    }
    // A validated 10^n has exactly n trailing zero bits.
    for _ in 0..scale.trailing_zeros() {
        value = value.checked_mul(10)?;
    }
    Some(value)
}

/// Evaluate one scaled sample against the inclusive limits of a channel.
/// An empty or inverted budget cannot admit a sample.
#[must_use]
pub fn channel_outcome(
    value: i64,
    min: Option<i64>,
    max: Option<i64>,
    observed: MeasurementEnvironment,
    required: Option<MeasurementEnvironment>,
) -> OutcomeClass {
    if (min.is_none() && max.is_none())
        || min.is_some_and(|lo| value < lo)
        || max.is_some_and(|hi| value > hi)
    {
        OutcomeClass::Fail
    } else {
        OutcomeClass::Pass.in_environment(observed, required)
    }
}

/// Check the baseline deadline, any required instrumented deadline, and positive
/// overhead. An observed violation remains decisive when the other time is absent.
fn timing_outcome(
    base: Option<u64>,
    instrumented: Option<u64>,
    budget: &TimingEquivalenceBudget,
) -> OutcomeClass {
    let deadline = budget.deadline_us.get();
    if base.is_some_and(|t| t > deadline)
        || (budget.require_instrumented_within_deadline
            && instrumented.is_some_and(|t| t > deadline))
    {
        return OutcomeClass::Fail;
    }
    match (base, instrumented) {
        (Some(a), Some(b)) if b.saturating_sub(a) > budget.max_overhead_us => OutcomeClass::Fail,
        (Some(_), Some(_)) => OutcomeClass::Pass,
        _ => OutcomeClass::Unknown,
    }
}

/// Compare one stimulus. Equal binary digests refuse the comparison (`None`).
/// Supply the digest and functional comparisons of the same two bound runs.
/// Omit a timing budget only when timing is outside the selected obligations.
#[must_use]
pub fn equivalence_outcome(
    same_digest: bool,
    functional_match: bool,
    base_us: Option<u64>,
    instrumented_us: Option<u64>,
    budget: Option<&TimingEquivalenceBudget>,
    observed: MeasurementEnvironment,
    required: Option<MeasurementEnvironment>,
) -> Option<OutcomeClass> {
    if same_digest {
        return None;
    }
    if !functional_match {
        return Some(OutcomeClass::Fail);
    }
    let timing = budget.map_or(OutcomeClass::Pass, |b| {
        timing_outcome(base_us, instrumented_us, b)
    });
    Some(timing.in_environment(observed, required))
}

// These harnesses quantify observations, not the provenance of those observations.
// No assumption, stub or disabled unwind assertion is needed.
#[cfg(kani)]
mod proofs {
    use super::*;
    use MeasurementEnvironment::{EmbeddedTarget, HilBench, SilSimulation};
    use OutcomeClass::{Fail, Pass, Unknown};
    use std::num::NonZeroU64;

    /// Two- and three-flag declarations pass exactly when every authority flag is false.
    /// Verifies: FND-06-5, FND-07-4, FND-08-01, FND-09-02, FND-10-08.
    #[kani::proof]
    #[kani::unwind(4)]
    fn no_self_authorization() {
        let (a, b, c): (bool, bool, bool) = (kani::any(), kani::any(), kani::any());
        let bundle = admit_authority_flags([a, b]);
        let declaration = admit_authority_flags([a, b, c]);
        assert_eq!(bundle, !a && !b);
        assert_eq!(declaration, !a && !b && !c);
        kani::cover!(bundle && declaration);
        kani::cover!(!bundle && !declaration);
        kani::cover!(bundle && !declaration);
    }

    /// The environment order is total. A failure dominates missing evidence and insufficient environment credit.
    /// Verifies: FND-08-03, FND-09-04.
    #[kani::proof]
    #[kani::unwind(1)]
    fn environment_order_and_failure_priority() {
        let a: MeasurementEnvironment = kani::any();
        let b: MeasurementEnvironment = kani::any();
        let c: MeasurementEnvironment = kani::any();
        let enough = match b {
            SilSimulation => true,
            HilBench => matches!(a, HilBench | EmbeddedTarget),
            EmbeddedTarget => a == EmbeddedTarget,
        };
        assert_eq!(a.satisfies(b), enough);
        assert!(a.satisfies(a));
        assert!(a.satisfies(b) || b.satisfies(a));
        if a.satisfies(b) && b.satisfies(a) {
            assert_eq!(a, b);
        }
        if a.satisfies(b) && b.satisfies(c) {
            assert!(a.satisfies(c));
        }
        let x: OutcomeClass = kani::any();
        let y: OutcomeClass = kani::any();
        let actual = x.combine(y).in_environment(a, Some(b));
        let expected = if x == Fail || y == Fail {
            Fail
        } else if x == Unknown || y == Unknown || !enough {
            Unknown
        } else {
            Pass
        };
        assert_eq!(actual, expected);
        kani::cover!(a == EmbeddedTarget && b == HilBench && c == SilSimulation && actual == Pass);
        kani::cover!(!enough && x == Pass && y == Pass && actual == Unknown);
        kani::cover!(!enough && x == Unknown && actual == Fail);
    }

    /// Valid scales are exactly the powers of ten from `10^0` through `10^9`.
    /// Verifies: FND-08-03.
    #[kani::proof]
    #[kani::unwind(11)]
    fn decimal_scales() {
        let scale: u64 = kani::any();
        let mut power = 1_u64;
        let mut allowed = false;
        for _ in 0..10 {
            allowed |= scale == power;
            power *= 10;
        }
        assert_eq!(is_valid_decimal_scale(scale), allowed);
        if !allowed {
            assert!(scale_integer(kani::any(), scale).is_none());
        }
        kani::cover!(scale == 1_000_000_000 && allowed);
        kani::cover!(scale == 1_000_000_001 && !allowed);
    }

    /// One decimal shift rejects signed overflow and preserves strict order when both products fit.
    /// Verifies: FND-08-03.
    #[kani::proof]
    #[kani::unwind(2)]
    fn integer_scaling_step() {
        let x: i64 = kani::any();
        let y: i64 = kani::any();
        let left = scale_integer(x, 10);
        let right = scale_integer(y, 10);
        assert_eq!(left, i64::try_from(i128::from(x) * 10).ok());
        if let (Some(a), Some(b)) = (left, right) {
            assert_eq!(x < y, a < b);
        }
        kani::cover!(x > 0 && left.is_none());
        kani::cover!(x < 0 && left.is_none());
        kani::cover!(left.is_some() && right.is_some() && x < y);
    }

    /// Every scale selects the expected shift count and gives the exact product for `i8` inputs.
    /// Both `i64` endpoints overflow on any positive shift.
    /// Verifies: FND-08-03.
    #[kani::proof]
    #[kani::unwind(11)]
    fn integer_scaling_composition() {
        let x = i64::from(kani::any::<i8>());
        let mut scale = 1_u64;
        for places in 0..10 {
            assert_eq!(scale.trailing_zeros(), places);
            let product = i128::from(x) * i128::from(scale);
            assert_eq!(scale_integer(x, scale), i64::try_from(product).ok());
            for edge in [i64::MIN, i64::MAX] {
                assert_eq!(scale_integer(edge, scale), (places == 0).then_some(edge));
            }
            scale *= 10;
        }
        kani::cover!(scale_integer(x, 1_000_000_000) == Some(-128_000_000_000));
        kani::cover!(scale_integer(x, 1_000_000_000) == Some(127_000_000_000));
    }

    /// A sample passes exactly when it meets a nonempty inclusive budget and the environment floor.
    /// Verifies: FND-08-03.
    #[kani::proof]
    #[kani::unwind(1)]
    fn inclusive_channel_limits() {
        let x: i64 = kani::any();
        let lo: Option<i64> = kani::any();
        let hi: Option<i64> = kani::any();
        let observed: MeasurementEnvironment = kani::any();
        let required: Option<MeasurementEnvironment> = kani::any();
        let outcome = channel_outcome(x, lo, hi, observed, required);
        let inside = (lo.is_some() || hi.is_some())
            && lo.unwrap_or(i64::MIN) <= x
            && x <= hi.unwrap_or(i64::MAX);
        assert_eq!(outcome == Fail, !inside);
        assert_eq!(outcome == Pass, inside && observed.meets(required));
        kani::cover!(lo == Some(x) && hi == Some(x) && outcome == Pass);
        kani::cover!(lo.is_none() && outcome == Unknown);
        kani::cover!(hi.is_none() && !observed.meets(required) && outcome == Fail);
    }

    /// The paired verdict checks both deadline policies and agrees with a widened sum for overhead.
    /// Equal digests prevent comparison, and a known violation overrides missing observations.
    /// Verifies: FND-09-04.
    #[kani::proof]
    #[kani::unwind(1)]
    fn parity_and_timing() {
        let same: bool = kani::any();
        let parity: bool = kani::any();
        let a: Option<u64> = kani::any();
        let b: Option<u64> = kani::any();
        let observed: MeasurementEnvironment = kani::any();
        let required: Option<MeasurementEnvironment> = kani::any();
        let budget = TimingEquivalenceBudget {
            deadline_us: NonZeroU64::new(kani::any()).unwrap_or(NonZeroU64::MIN),
            max_overhead_us: kani::any(),
            require_instrumented_within_deadline: kani::any(),
        };
        let timed: bool = kani::any();
        let outcome = equivalence_outcome(
            same,
            parity,
            a,
            b,
            timed.then_some(&budget),
            observed,
            required,
        );
        let deadline = budget.deadline_us.get();
        let late = a.unwrap_or(0) > deadline
            || (budget.require_instrumented_within_deadline && b.unwrap_or(0) > deadline);
        let excess = matches!((a,b), (Some(x), Some(y)) if u128::from(y) > u128::from(x) + u128::from(budget.max_overhead_us));
        let expected = if same {
            None
        } else if !parity || timed && (late || excess) {
            Some(Fail)
        } else if !observed.meets(required) || timed && (a.is_none() || b.is_none()) {
            Some(Unknown)
        } else {
            Some(Pass)
        };
        assert_eq!(outcome, expected);
        kani::cover!(same && parity && outcome.is_none());
        kani::cover!(timed && a == Some(deadline) && b == a && outcome == Some(Pass));
        kani::cover!(!parity && !observed.meets(required) && outcome == Some(Fail));
        kani::cover!(timed && parity && late && b.is_none() && outcome == Some(Fail));
        kani::cover!(timed && parity && !late && excess && outcome == Some(Fail));
        kani::cover!(timed && parity && observed.meets(required) && outcome == Some(Unknown));
        kani::cover!(!timed && !observed.meets(required) && outcome == Some(Unknown));
    }
}

/// A nonempty span fits exactly when its length is at most 16,384 bytes
/// and its widened end fits both `u64` and the supplied source.
/// Verifies: FND-10-06.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(1)]
fn span_admission() {
    let offset: u64 = kani::any();
    let len: std::num::NonZeroU64 = kani::any();
    let source_len: usize = kani::any();
    let end = u128::from(offset) + u128::from(len.get());
    let range = crate::span::checked_range(offset, len, source_len);
    assert_eq!(
        range.is_some(),
        len.get() <= 16_384 && end <= u128::from(u64::MAX) && end <= source_len as u128
    );
    if let Some(ref r) = range {
        assert_eq!(r.start as u128, u128::from(offset));
        assert_eq!(r.end as u128, end);
        assert!(r.end <= source_len);
        assert_eq!(r.start.checked_add(len.get() as usize), Some(r.end));
    }
    kani::cover!(range.is_some() && end == source_len as u128 && len.get() == 16_384);
    kani::cover!(range.is_none() && end > u128::from(u64::MAX));
    kani::cover!(range.is_none() && len.get() == 1 && offset == source_len as u64);
    kani::cover!(range.is_none() && len.get() == 16_385 && end <= source_len as u128);
}

/// Missing targets take precedence over absent bindings. Only missing and stale notes increment the count.
/// Verifies: FND-10-07.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(1)]
fn annotation_precedence_and_count() {
    use crate::repo_graph::AnnotationStatus::{self, Fresh, Stale, TargetMissing, Unbound};
    let (present, bound, equal): (bool, bool, bool) = kani::any();
    let state = AnnotationStatus::from_observations(present, bound, equal);
    assert_eq!(state == TargetMissing, !present);
    assert_eq!(state == Unbound, present && !bound);
    assert_eq!(state == Fresh, present && bound && equal);
    assert_eq!(state == Stale, present && bound && !equal);
    let prior: u16 = kani::any();
    let after = u32::from(prior) + u32::from(state.counts_as_stale());
    assert!(after >= u32::from(prior));
    assert_eq!(after > u32::from(prior), !present || (bound && !equal));
    kani::cover!(state == TargetMissing && !bound);
    kani::cover!(state == Unbound && equal);
    kani::cover!(state == Fresh);
    kani::cover!(state == Stale);
}

/// Closure requires complete, nonempty coverage with no omissions or stale notes.
/// Both authority flags must remain false even when coverage is complete.
/// Verifies: FND-10-08.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(1)]
fn graph_closure_and_authority() {
    let (complete, implements, verifies): (bool, bool, bool) = kani::any();
    let (omitted, total, stale): (usize, usize, usize) = kani::any();
    let passes = graph_impact(complete, omitted, total, implements, verifies, stale);
    assert_eq!(
        !passes,
        !complete || omitted > 0 || total == 0 || !implements || !verifies || stale > 0
    );
    let (domain, release): (bool, bool) = kani::any();
    let admitted = crate::add::AddAuthorityBoundary {
        domain_acceptance: domain,
        release_authorized: release,
    }
    .admitted();
    assert_eq!(admitted, !domain && !release);
    kani::cover!(passes && admitted);
    kani::cover!(passes && domain && !release && !admitted);
    kani::cover!(passes && !domain && release && !admitted);
    kani::cover!(!passes && stale > 0 && admitted);
}
