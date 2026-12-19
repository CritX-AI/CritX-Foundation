//! Check outcomes, obligations and the typed validation receipt.
//! Lean: `WireRevision/Outcome.lean`.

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
pub enum CheckOutcome {
    Pass,
    Fail,
    Unknown,
    NotChecked,
    Unsupported,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl CheckOutcome {
    /// The obligation was evaluated to a verdict.
    #[must_use]
    pub const fn decided(self) -> bool {
        matches!(self, Self::Pass | Self::Fail)
    }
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
pub struct Obligation {
    pub required: bool,
    pub outcome: CheckOutcome,
}

/// Every required obligation passed.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop index is bounded by the obligations length"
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
pub fn satisfied(obligations: &[Obligation]) -> bool {
    let mut index = 0;
    while index < obligations.len() {
        let obligation = obligations[index];
        if obligation.required && obligation.outcome != CheckOutcome::Pass {
            return false;
        }
        index += 1;
    }
    true
}

/// Every required obligation reached a verdict, pass or fail.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop index is bounded by the obligations length"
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
pub fn covered(obligations: &[Obligation]) -> bool {
    let mut index = 0;
    while index < obligations.len() {
        let obligation = obligations[index];
        if obligation.required && !obligation.outcome.decided() {
            return false;
        }
        index += 1;
    }
    true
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
pub enum Disposition {
    Completed,
    Refused,
}

/// A completed receipt lists at least one required obligation and no required
/// obligation is `unsupported`. A refused receipt lists no obligation: a
/// refusal reports no verdict, and its record states no result.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop index is bounded by the obligations length"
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
pub fn receipt_well_formed(disposition: Disposition, obligations: &[Obligation]) -> bool {
    match disposition {
        Disposition::Completed => {
            let mut required = false;
            let mut index = 0;
            while index < obligations.len() {
                if obligations[index].required {
                    if obligations[index].outcome == CheckOutcome::Unsupported {
                        return false;
                    }
                    required = true;
                }
                index += 1;
            }
            required
        }
        Disposition::Refused => obligations.is_empty(),
    }
}

/// The transport mapping: only a refusal is an error.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const fn is_error(disposition: Disposition) -> bool {
    matches!(disposition, Disposition::Refused)
}

/// 0 completed and satisfied, 1 completed otherwise, 2 refused.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn exit_code(disposition: Disposition, obligations: &[Obligation]) -> u8 {
    match disposition {
        Disposition::Refused => 2,
        Disposition::Completed => u8::from(!satisfied(obligations)),
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 6;

    fn any_list() -> ([Obligation; N], usize) {
        let list: [Obligation; N] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= N);
        (list, length)
    }

    /// `satisfied` holds exactly when no required obligation is nonpassing,
    /// by an independent count over every list up to the bound, the empty
    /// list included: no assumption narrows the lists before the comparison.
    #[kani::proof]
    #[kani::unwind(8)]
    fn satisfied_is_exactly_every_required_pass() {
        let (list, length) = any_list();
        let result = satisfied(&list[..length]);
        let mut blocking = 0;
        let mut index = 0;
        while index < length {
            if list[index].required && list[index].outcome != CheckOutcome::Pass {
                blocking += 1;
            }
            index += 1;
        }
        assert_eq!(result, blocking == 0);
        let probe: usize = kani::any();
        kani::assume(probe < length);
        if result {
            assert!(!list[probe].required || list[probe].outcome == CheckOutcome::Pass);
        }
        if list[probe].required && list[probe].outcome != CheckOutcome::Pass {
            assert!(!result);
        }
    }

    /// `covered` holds exactly when no required obligation is undecided, by
    /// an independent count over every list up to the bound: the empty list
    /// and lists with a required `fail` are among them, and no assumption
    /// narrows the lists before the comparison. A required `fail` is covered
    /// and not satisfied, so the two readings differ.
    #[kani::proof]
    #[kani::unwind(8)]
    fn covered_is_exactly_no_undecided_required_obligation() {
        let (list, length) = any_list();
        let obligations = &list[..length];
        let mut undecided = 0;
        let mut index = 0;
        while index < length {
            let outcome = list[index].outcome;
            if list[index].required
                && outcome != CheckOutcome::Pass
                && outcome != CheckOutcome::Fail
            {
                undecided += 1;
            }
            index += 1;
        }
        assert_eq!(covered(obligations), undecided == 0);
        let failing = [Obligation {
            required: true,
            outcome: CheckOutcome::Fail,
        }];
        assert!(covered(&failing) && !satisfied(&failing));
    }

    /// A satisfied list is covered; an undecided required obligation leaves
    /// the list uncovered and unsatisfied.
    #[kani::proof]
    #[kani::unwind(8)]
    fn satisfied_implies_covered_and_undecided_blocks_both() {
        let (list, length) = any_list();
        let obligations = &list[..length];
        if satisfied(obligations) {
            assert!(covered(obligations));
        }
        let probe: usize = kani::any();
        kani::assume(probe < length);
        if list[probe].required && !list[probe].outcome.decided() {
            assert!(!covered(obligations));
            assert!(!satisfied(obligations));
        }
    }

    /// An obligation that is not required changes neither reading.
    #[kani::proof]
    #[kani::unwind(8)]
    fn optional_obligation_is_inert() {
        let (mut list, length) = any_list();
        kani::assume(length > 0);
        let before = (satisfied(&list[..length]), covered(&list[..length]));
        let probe: usize = kani::any();
        kani::assume(probe < length);
        kani::assume(!list[probe].required);
        list[probe].outcome = kani::any();
        assert_eq!(
            before,
            (satisfied(&list[..length]), covered(&list[..length]))
        );
    }

    /// A refused receipt is well-formed exactly when it lists no obligation;
    /// it exits 2 and is an error. Both readings of the empty list are true,
    /// which is why the record of a refusal states no result.
    #[kani::proof]
    #[kani::unwind(8)]
    fn refused_receipt_reports_no_verdict() {
        let (list, length) = any_list();
        let obligations = &list[..length];
        assert_eq!(
            receipt_well_formed(Disposition::Refused, obligations),
            length == 0
        );
        assert_eq!(exit_code(Disposition::Refused, obligations), 2);
        assert!(is_error(Disposition::Refused));
        assert!(satisfied(&list[..0]) && covered(&list[..0]));
    }

    /// A satisfied, well-formed completed receipt is never satisfied
    /// vacuously, and none of its required obligations is `unsupported`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn completed_receipt_is_not_vacuously_satisfied() {
        let (list, length) = any_list();
        let obligations = &list[..length];
        kani::assume(receipt_well_formed(Disposition::Completed, obligations));
        let mut passed = 0;
        let mut index = 0;
        while index < length {
            if list[index].required {
                assert!(list[index].outcome != CheckOutcome::Unsupported);
                if list[index].outcome == CheckOutcome::Pass {
                    passed += 1;
                }
            }
            index += 1;
        }
        if satisfied(obligations) {
            assert!(passed >= 1);
            assert_eq!(exit_code(Disposition::Completed, obligations), 0);
        }
    }

    /// Exit 0 exactly for completed and satisfied; an unsatisfied completed
    /// examination is a result, not an error.
    #[kani::proof]
    #[kani::unwind(8)]
    fn exit_code_keeps_result_and_refusal_apart() {
        let (list, length) = any_list();
        let obligations = &list[..length];
        let disposition: Disposition = kani::any();
        let code = exit_code(disposition, obligations);
        assert!(code <= 2);
        assert_eq!(
            code == 0,
            disposition == Disposition::Completed && satisfied(obligations)
        );
        assert_eq!(code == 2, is_error(disposition));
        if disposition == Disposition::Completed {
            assert!(!is_error(disposition));
        }
    }
}
