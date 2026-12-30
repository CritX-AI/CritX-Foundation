//! Finite decision tables for the production evidence predicates.
use critx_protocol::{
    MeasurementEnvironment::{self, EmbeddedTarget, HilBench, SilSimulation},
    OutcomeClass::{self, Fail, Pass, Unknown},
    add::{AddBundle, AddGateStatus},
    equivalence::{EquivalenceTraceRow, InstrumentationEquivalence, TimingEquivalenceBudget},
    formal::{admit_authority_flags, channel_outcome, is_valid_decimal_scale, scale_integer},
    measurement::{TargetMeasurement, parse_scaled_i64},
    verification::{ReplayVerdict, admit_replay_step},
};
use std::num::NonZeroU64;

type Result = std::result::Result<(), Box<dyn std::error::Error>>;
const ENVIRONMENTS: [MeasurementEnvironment; 3] = [SilSimulation, HilBench, EmbeddedTarget];
const OUTCOMES: [OutcomeClass; 3] = [Pass, Unknown, Fail];

fn sufficient(actual: MeasurementEnvironment, required: Option<MeasurementEnvironment>) -> bool {
    match required {
        None | Some(SilSimulation) => true,
        Some(HilBench) => matches!(actual, HilBench | EmbeddedTarget),
        Some(EmbeddedTarget) => actual == EmbeddedTarget,
    }
}

/// No combination of gates, replay observations or outcomes permits a set authority flag.
/// Verifies: FND-06-5, FND-07-4, FND-08-01, FND-09-02.
#[test]
fn evidence_never_confers_authority() -> Result {
    use AddGateStatus::{Deferred, Pass as GatePass, Unmet};
    let mut bundle = AddBundle::decode(
        include_bytes!("golden/add-bundle.json"),
        &critx_wire::Limits::default(),
    )?;
    for status in [GatePass, Unmet, Deferred] {
        let gate = bundle.gates.first_mut().ok_or("missing gate")?;
        gate.status = status;
        gate.note = (status == Deferred).then(|| "J-DEFERRED: pending review".into());
        for bits in 0..8 {
            let [a, b, c] = [1, 2, 4].map(|mask| bits & mask != 0);
            bundle.authority_boundary.domain_acceptance = a;
            bundle.authority_boundary.release_authorized = b;
            assert_eq!(bundle.validate().is_ok(), matches!(bits, 0 | 4));
            assert_eq!(admit_authority_flags([a, b]), matches!(bits, 0 | 4));
            for replay in 0..32 {
                let [inputs, tool, complete, formal, parity] =
                    [1, 2, 4, 8, 16].map(|mask| replay & mask != 0);
                let verdict = admit_replay_step(inputs, tool, complete, formal, parity);
                for channel in OUTCOMES {
                    for trace in OUTCOMES {
                        let ready = status == GatePass
                            && verdict == ReplayVerdict::Pass
                            && channel.combine(trace) == Pass;
                        assert_eq!(
                            ready && admit_authority_flags([a, b, c]),
                            bits == 0
                                && status == GatePass
                                && replay == 31
                                && channel == Pass
                                && trace == Pass
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Every environment triple and outcome pair follows the declared order and failure priority.
/// Verifies: FND-08-03, FND-09-04.
#[test]
fn environment_and_outcome_tables() {
    for a in ENVIRONMENTS {
        for b in ENVIRONMENTS {
            assert_eq!(a.satisfies(b), sufficient(a, Some(b)));
            assert_eq!(a.satisfies(b) && b.satisfies(a), a == b);
            for c in ENVIRONMENTS {
                if a.satisfies(b) && b.satisfies(c) {
                    assert!(a.satisfies(c));
                }
            }
            for x in OUTCOMES {
                for y in OUTCOMES {
                    let expected = if [x, y].contains(&Fail) {
                        Fail
                    } else if !sufficient(a, Some(b)) || [x, y].contains(&Unknown) {
                        Unknown
                    } else {
                        Pass
                    };
                    assert_eq!(x.combine(y).in_environment(a, Some(b)), expected);
                }
            }
        }
    }
}

/// Decimal boundary products agree with widened arithmetic, and channel limits include both endpoints.
/// Verifies: FND-08-03.
#[test]
fn decimal_products_and_inclusive_intervals() -> Result {
    let campaign = TargetMeasurement::decode(include_bytes!("golden/target-measurement.json"))?;
    let mut channel = campaign
        .channels
        .into_iter()
        .next()
        .ok_or("missing channel")?;
    let values = [i64::MIN, -2, -1, 0, 1, 2, i64::MAX];
    let limits = values.map(Some).into_iter().chain([None]);
    for power in (0..=9).map(|p| 10_u64.pow(p)) {
        for scale in [power - 1, power, power + 1, u64::MAX] {
            let valid = scale == power;
            assert_eq!(is_valid_decimal_scale(scale), valid);
            let factor = i64::try_from(power)?;
            let min = i64::MIN / factor;
            let max = i64::MAX / factor;
            let mut last = None;
            for x in [
                min.saturating_sub(1),
                min,
                -1,
                0,
                1,
                max,
                max.saturating_add(1),
            ] {
                let expected = valid
                    .then(|| i64::try_from(i128::from(x) * i128::from(power)).ok())
                    .flatten();
                let actual = scale_integer(x, scale);
                assert_eq!(actual, expected);
                if let Some(scale) = NonZeroU64::new(scale) {
                    assert_eq!(parse_scaled_i64(&x.to_string(), scale), expected);
                }
                if let Some(y) = actual {
                    if let Some((prior, scaled)) = last {
                        assert_eq!(prior < x, scaled < y);
                    }
                    last = Some((x, y));
                }
            }
        }
    }
    for lo in limits.clone() {
        for hi in limits.clone() {
            channel.min_value = lo;
            channel.max_value = hi;
            for x in values {
                let inside = (lo.is_some() || hi.is_some())
                    && (lo.unwrap_or(i64::MIN)..=hi.unwrap_or(i64::MAX)).contains(&x);
                for actual in ENVIRONMENTS {
                    for required in ENVIRONMENTS.map(Some).into_iter().chain([None]) {
                        let expected = if !inside {
                            Fail
                        } else if sufficient(actual, required) {
                            Pass
                        } else {
                            Unknown
                        };
                        assert_eq!(channel_outcome(x, lo, hi, actual, required), expected);
                        assert_eq!(channel.sample_outcome(x, actual, required), expected);
                    }
                }
            }
        }
    }
    Ok(())
}

fn timing_table(
    a: Option<u64>,
    b: Option<u64>,
    budget: Option<&TimingEquivalenceBudget>,
) -> OutcomeClass {
    let Some(budget) = budget else { return Pass };
    let deadline = budget.deadline_us.get();
    match (a, b) {
        (Some(t), _) if t > deadline => Fail,
        (_, Some(t)) if budget.require_instrumented_within_deadline && t > deadline => Fail,
        (Some(x), Some(y))
            if u128::from(x) + u128::from(budget.max_overhead_us) < u128::from(y) =>
        {
            Fail
        }
        (Some(_), Some(_)) => Pass,
        _ => Unknown,
    }
}

/// Paired trace decisions agree with the timing table across both deadline policies and missing readings.
/// Verifies: FND-09-04.
#[test]
fn distinct_builds_parity_deadlines_and_overhead() -> Result {
    let mut pair = InstrumentationEquivalence::decode(include_bytes!(
        "golden/instrumentation-equivalence.json"
    ))?;
    let distinct = pair.instrumented_artifact.sha256.clone();
    let mut base = EquivalenceTraceRow {
        stimulus_id: "step".into(),
        decision: "hold".into(),
        outputs: std::collections::BTreeMap::new(),
        final_state: "safe".into(),
        fault_latched: false,
        exit_code: 0,
        elapsed_us: None,
        probe_events: None,
    };
    let mut traced = base.clone();
    let times = [0, 1, 2, 3, u64::MAX];
    let mut budgets = vec![None];
    for deadline_us in times.into_iter().filter_map(NonZeroU64::new) {
        for max_overhead_us in times {
            for require_instrumented_within_deadline in [false, true] {
                budgets.push(Some(TimingEquivalenceBudget {
                    deadline_us,
                    max_overhead_us,
                    require_instrumented_within_deadline,
                }));
            }
        }
    }
    let readings = times.map(Some).into_iter().chain([None]);
    for budget in budgets {
        pair.timing_budget = budget;
        for a in readings.clone() {
            base.elapsed_us = a;
            for b in readings.clone() {
                traced.elapsed_us = b;
                let timing = timing_table(a, b, pair.timing_budget.as_ref());
                for same in [false, true] {
                    pair.instrumented_artifact.sha256 = if same {
                        pair.uninstrumented_artifact.sha256.clone()
                    } else {
                        distinct.clone()
                    };
                    for diverged in [false, true] {
                        traced.fault_latched = diverged;
                        for actual in ENVIRONMENTS {
                            pair.environment = actual;
                            for required in ENVIRONMENTS.map(Some).into_iter().chain([None]) {
                                pair.required_environment = required;
                                let expected = if same {
                                    None
                                } else if diverged || timing == Fail {
                                    Some(Fail)
                                } else if timing == Unknown || !sufficient(actual, required) {
                                    Some(Unknown)
                                } else {
                                    Some(Pass)
                                };
                                assert_eq!(pair.compare_rows(&base, &traced), expected);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
