//! Directional compatibility of an imported contract with its provider.
//! Lean: `WireRevision/Morphism.lean`. Age gates compare two converted
//! timestamps, with capture no later than current, in the consumer domain.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "snake_case")]
pub enum Quantization {
    Floor,
    Nearest,
    Ceil,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContractKernelSpec {
    Range {
        min_input: i64,
        max_input: i64,
        min_output: i64,
        max_output: i64,
        refusal_mask: u32,
        latches_fault: bool,
    },
    QuantizedAgeGate {
        max_timestamp_ns: u64,
        scale_ns_per_unit: u64,
        #[serde(deserialize_with = "rounding_token")]
        quantization: Quantization,
        max_age_units: u64,
        refusal_mask: u32,
        latches_fault: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "violation", rename_all = "snake_case", deny_unknown_fields)]
pub enum MorphismViolation {
    KindMismatch,
    InvalidParameters,
    InputDomainNarrowed {
        witness_input: i64,
    },
    TimestampHorizonNarrowed {
        witness_timestamp_ns: u64,
    },
    OutputGuaranteeWeakened {
        witness_output: i64,
    },
    UnexpectedRefusalCodes {
        extra_mask: u32,
    },
    MissingFaultLatch,
    ScaleMismatch {
        expected_ns_per_unit: u64,
        supplied_ns_per_unit: u64,
    },
    AgeCeilingWeakened {
        expected_max_age: u64,
        supplied_max_age: u64,
    },
    QuantizationAcceptsExcessAge {
        capture_ns: u64,
        current_ns: u64,
        supplied_age_units: u64,
        required_age_units: u64,
    },
}

// Serde also accepts singleton objects for bare variants. The contract
// vocabulary admits only string tokens at this field.
fn rounding_token<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Quantization, D::Error> {
    use serde::de::IntoDeserializer;
    Quantization::deserialize(String::deserialize(d)?.into_deserializer())
}

fn bias(scale: u64, q: Quantization) -> Option<u64> {
    match q {
        Quantization::Floor => Some(0),
        Quantization::Nearest => Some(scale / 2),
        Quantization::Ceil => scale.checked_sub(1),
    }
}

/// Convert one endpoint, rounding ties up for nearest. A zero scale or
/// overflow of the rounding addition leaves the conversion undefined.
#[must_use]
pub fn convert_timestamp(ns: u64, scale: u64, q: Quantization) -> Option<u64> {
    ns.checked_add(bias(scale, q)?)?.checked_div(scale)
}

impl ContractKernelSpec {
    fn guarantees(self) -> Result<(u32, bool), MorphismViolation> {
        match self {
            Self::Range {
                min_input,
                max_input,
                min_output,
                max_output,
                refusal_mask,
                latches_fault,
            } if min_input <= max_input && min_output <= max_output => {
                Ok((refusal_mask, latches_fault))
            }
            Self::QuantizedAgeGate {
                max_timestamp_ns,
                scale_ns_per_unit,
                quantization,
                refusal_mask,
                latches_fault,
                ..
            } if convert_timestamp(max_timestamp_ns, scale_ns_per_unit, quantization).is_some() => {
                Ok((refusal_mask, latches_fault))
            }
            _ => Err(MorphismViolation::InvalidParameters),
        }
    }
}

// At a common scale the two conversions differ by zero or one in a fixed
// direction. Only equal ceilings can therefore admit an excess age. Use
// the first rejected current tick and the last capture in tick zero when
// the provider rounds up earlier. If it rounds up later, use capture zero.
fn excess_age(
    max_ns: u64,
    scale: u64,
    age: u64,
    required: Quantization,
    supplied: Quantization,
) -> Option<MorphismViolation> {
    let a = bias(scale, required)?;
    let b = bias(scale, supplied)?;
    if a == b || convert_timestamp(max_ns, scale, required)? <= age {
        return None;
    }
    let first_tick = scale.checked_sub(a)?;
    let current = age.checked_mul(scale)?.checked_add(first_tick)?;
    let capture = if b > a { first_tick.checked_sub(1)? } else { 0 };

    // Prefer the same witness one millisecond into a microsecond clock
    // when the consumer's timestamp horizon includes both endpoints.
    let base: u64 = if scale == 1_000 && max_ns.checked_sub(current)? >= 1_000_000 {
        1_000_000
    } else {
        0
    };
    let capture_ns = base.checked_add(capture)?;
    let current_ns = base.checked_add(current)?;
    let elapsed = |q| {
        convert_timestamp(current_ns, scale, q)?
            .checked_sub(convert_timestamp(capture_ns, scale, q)?)
    };
    let supplied_age_units = elapsed(supplied)?;
    let required_age_units = elapsed(required)?;
    (supplied_age_units <= age && required_age_units > age).then_some(
        MorphismViolation::QuantizationAcceptsExcessAge {
            capture_ns,
            current_ns,
            supplied_age_units,
            required_age_units,
        },
    )
}

/// Check an away goal in consumer-to-provider order. The provider accepts
/// all consumer calls and preserves output, refusal and latch guarantees.
///
/// # Errors
/// Returns an invalid declaration or a concrete failed inclusion.
pub fn check_morphism(
    expected_by_consumer: &ContractKernelSpec,
    supplied_by_provider: &ContractKernelSpec,
) -> Result<(), MorphismViolation> {
    use ContractKernelSpec::{QuantizedAgeGate, Range};
    use MorphismViolation::{
        AgeCeilingWeakened, InputDomainNarrowed, KindMismatch, MissingFaultLatch,
        OutputGuaranteeWeakened, ScaleMismatch, TimestampHorizonNarrowed, UnexpectedRefusalCodes,
    };
    let (allowed, latch) = expected_by_consumer.guarantees()?;
    let (refusals, latches) = supplied_by_provider.guarantees()?;
    match (*expected_by_consumer, *supplied_by_provider) {
        (
            Range {
                min_input,
                max_input,
                min_output,
                max_output,
                ..
            },
            Range {
                min_input: lo,
                max_input: hi,
                min_output: low,
                max_output: high,
                ..
            },
        ) => {
            if lo > min_input || hi < max_input {
                return Err(InputDomainNarrowed {
                    witness_input: if lo > min_input { min_input } else { max_input },
                });
            }
            if low < min_output || high > max_output {
                return Err(OutputGuaranteeWeakened {
                    witness_output: if low < min_output { low } else { high },
                });
            }
        }
        (
            QuantizedAgeGate {
                max_timestamp_ns,
                scale_ns_per_unit: scale,
                quantization,
                max_age_units: age,
                ..
            },
            QuantizedAgeGate {
                max_timestamp_ns: horizon,
                scale_ns_per_unit: unit,
                quantization: q,
                max_age_units: limit,
                ..
            },
        ) => {
            if horizon < max_timestamp_ns {
                let first = horizon
                    .checked_add(1)
                    .ok_or(MorphismViolation::InvalidParameters)?;
                return Err(TimestampHorizonNarrowed {
                    witness_timestamp_ns: first,
                });
            }
            if unit != scale {
                return Err(ScaleMismatch {
                    expected_ns_per_unit: scale,
                    supplied_ns_per_unit: unit,
                });
            }
            if limit > age {
                return Err(AgeCeilingWeakened {
                    expected_max_age: age,
                    supplied_max_age: limit,
                });
            }
            if limit == age
                && let Some(witness) = excess_age(max_timestamp_ns, scale, age, quantization, q)
            {
                return Err(witness);
            }
        }
        _ => return Err(KindMismatch),
    }
    let extra_mask = refusals & !allowed;
    if extra_mask != 0 {
        return Err(UnexpectedRefusalCodes { extra_mask });
    }
    if latch && !latches {
        return Err(MissingFaultLatch);
    }
    Ok(())
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(3)]
    fn timestamp_conversion_checks_rounding() {
        use Quantization::{Ceil, Floor, Nearest};

        // Check the refusal boundary at full width for every scale.
        let (ns, scale): (u64, u64) = kani::any();
        let floor = convert_timestamp(ns, scale, Floor);
        let nearest = convert_timestamp(ns, scale, Nearest);
        let ceil = convert_timestamp(ns, scale, Ceil);
        assert!(floor.is_some() == (scale != 0));
        assert!(nearest.is_some() == (scale != 0 && ns <= u64::MAX - scale / 2));
        assert!(ceil.is_some() == (scale != 0 && ns <= u64::MAX - (scale - 1)));
        // Compare all defined endpoints at the scales in the gate proof.
        if scale <= 4 {
            if let (Some(a), Some(b)) = (floor, nearest) {
                assert!(a <= b);
            }
            if let (Some(b), Some(c)) = (nearest, ceil) {
                assert!(b <= c);
            }
        }
        kani::cover!(scale == 0 && floor.is_none(), "zero scale refused");
        kani::cover!(nearest.is_some() && ceil.is_none(), "only ceil overflows");
    }

    /// Symbolic timestamp pair and both contracts, including separate scales,
    /// horizons, ceiling limits, rounding, refusal masks and fault latches.
    #[kani::proof]
    #[kani::unwind(3)]
    fn quantized_age_morphism_is_sound() {
        let (max_ns, horizon, cap, cur) = kani::any::<(u8, u8, u8, u8)>();
        kani::assume(cap <= cur && cur <= max_ns && max_ns <= 16 && horizon <= 16);
        let (scale, unit, age, limit) = kani::any::<(u8, u8, u8, u8)>();
        kani::assume(scale >= 1 && scale <= 4 && unit >= 1 && unit <= 4);
        kani::assume(age <= 3 && limit <= 3);
        let (allowed, refused, latch, latches) = kani::any::<(u32, u32, bool, bool)>();
        let (required, supplied) = kani::any::<(Quantization, Quantization)>();
        let gate = |h: u8, s: u8, q, a: u8, mask, fault| ContractKernelSpec::QuantizedAgeGate {
            max_timestamp_ns: h.into(),
            scale_ns_per_unit: s.into(),
            quantization: q,
            max_age_units: a.into(),
            refusal_mask: mask,
            latches_fault: fault,
        };
        let consumer = gate(max_ns, scale, required, age, allowed, latch);
        let provider = gate(horizon, unit, supplied, limit, refused, latches);
        if check_morphism(&consumer, &provider).is_ok() {
            assert!(max_ns <= horizon && scale == unit && limit <= age);
            assert!(refused & !allowed == 0 && (!latch || latches));
            let elapsed = |s: u8, q| {
                let tick = |t: u8| convert_timestamp(t.into(), s.into(), q).unwrap();
                tick(cur) - tick(cap)
            };
            if elapsed(unit, supplied) <= u64::from(limit) {
                assert!(elapsed(scale, required) <= u64::from(age));
                kani::cover!(
                    limit < age && required != supplied && cap < cur,
                    "stricter provider"
                );
                kani::cover!(
                    limit == age && required != supplied && cap < cur,
                    "equal ceilings"
                );
            }
        }
    }

    /// Arbitrary signed intervals, refusal bits and latch obligations.
    #[kani::proof]
    #[kani::unwind(3)]
    fn contract_compatibility_is_directional() {
        let (a, b, c, d): (i64, i64, i64, i64) = kani::any();
        let (x, y, z, w): (i64, i64, i64, i64) = kani::any();
        let (m, n, p, q): (u32, u32, bool, bool) = kani::any();
        let consumer = ContractKernelSpec::Range {
            min_input: a,
            max_input: b,
            min_output: c,
            max_output: d,
            refusal_mask: m,
            latches_fault: p,
        };
        let provider = ContractKernelSpec::Range {
            min_input: x,
            max_input: y,
            min_output: z,
            max_output: w,
            refusal_mask: n,
            latches_fault: q,
        };
        let ok = check_morphism(&consumer, &provider).is_ok();
        assert!(
            ok == (x <= a
                && a <= b
                && b <= y
                && c <= z
                && z <= w
                && w <= d
                && n & m == n
                && (!p || q))
        );
        kani::cover!(ok && x < a && c < z, "strict input and output refinement");
        kani::cover!(
            !ok && a < x && x <= b && b <= y && c <= z && z <= w && w <= d,
            "narrowed input"
        );
        let gate = |quantization| ContractKernelSpec::QuantizedAgeGate {
            max_timestamp_ns: 3_001_000,
            scale_ns_per_unit: 1_000,
            quantization,
            max_age_units: 2_000,
            refusal_mask: 0,
            latches_fault: true,
        };
        let mismatch = check_morphism(&gate(Quantization::Floor), &gate(Quantization::Nearest));
        assert!(matches!(
            mismatch,
            Err(MorphismViolation::QuantizationAcceptsExcessAge {
                capture_ns: 1_000_999,
                current_ns: 3_001_000,
                supplied_age_units: 2_000,
                required_age_units: 2_001,
            })
        ));
        kani::cover!(mismatch.is_err(), "nearest admits an excessive floor age");
    }
}

#[cfg(test)]
mod conformance {
    use super::*;
    use Quantization::{Ceil, Floor, Nearest};

    // Enumerate accepted pairs using quotient and remainder. This avoids
    // both the bias formula and the kernel's constructed counterexample.
    fn gate(horizon: u64, scale: u64, mode: Quantization, limit: u64) -> ContractKernelSpec {
        ContractKernelSpec::QuantizedAgeGate {
            max_timestamp_ns: horizon,
            scale_ns_per_unit: scale,
            quantization: mode,
            max_age_units: limit,
            refusal_mask: 0,
            latches_fault: false,
        }
    }

    fn accepts(gate: ContractKernelSpec, cap: u64, cur: u64) -> bool {
        let ContractKernelSpec::QuantizedAgeGate {
            scale_ns_per_unit: scale,
            quantization,
            max_age_units,
            ..
        } = gate
        else {
            return false;
        };
        let tick = |n: u64| {
            let remainder = n % scale;
            n / scale
                + u64::from(match quantization {
                    Floor => false,
                    Nearest => remainder * 2 >= scale,
                    Ceil => remainder != 0,
                })
        };
        tick(cur) - tick(cap) <= max_age_units
    }

    #[test]
    fn age_gates_agree_with_exhaustive_timestamp_pairs() {
        let mut gates = Vec::new();
        for horizon in 0..=6 {
            for scale in 0..=4 {
                for mode in [Floor, Nearest, Ceil] {
                    for limit in 0..=3 {
                        gates.push((horizon, scale, limit, gate(horizon, scale, mode, limit)));
                    }
                }
            }
        }
        for &(max_ns, scale, age, consumer) in &gates {
            for &(horizon, unit, limit, provider) in &gates {
                let expected = scale != 0
                    && scale == unit
                    && max_ns <= horizon
                    && limit <= age
                    && (0..=max_ns).all(|cur| {
                        (0..=cur)
                            .all(|cap| !accepts(provider, cap, cur) || accepts(consumer, cap, cur))
                    });
                assert_eq!(
                    check_morphism(&consumer, &provider).is_ok(),
                    expected,
                    "{consumer:?} {provider:?}"
                );
            }
        }
    }

    #[test]
    fn ranges_agree_with_finite_input_and_output_sets() {
        let mut ranges = Vec::new();
        for lo in -1..=1 {
            for hi in -1..=1 {
                ranges.push((lo, hi));
            }
        }
        let mut contracts = Vec::new();
        for &(min_input, max_input) in &ranges {
            for &(min_output, max_output) in &ranges {
                for refusal_mask in 0..=1 {
                    for latches_fault in [false, true] {
                        let spec = ContractKernelSpec::Range {
                            min_input,
                            max_input,
                            min_output,
                            max_output,
                            refusal_mask,
                            latches_fault,
                        };
                        contracts.push((
                            spec,
                            min_input..=max_input,
                            min_output..=max_output,
                            refusal_mask,
                            latches_fault,
                        ));
                    }
                }
            }
        }
        for (consumer, calls, required, mask, latch) in &contracts {
            for (provider, domain, outputs, refused, latches) in &contracts {
                let expected = !calls.is_empty()
                    && !outputs.is_empty()
                    && calls.clone().all(|n| domain.contains(&n))
                    && outputs.clone().all(|n| required.contains(&n))
                    && refused & mask == *refused
                    && (!latch || *latches);
                assert_eq!(
                    check_morphism(consumer, provider).is_ok(),
                    expected,
                    "{consumer:?} {provider:?}"
                );
            }
        }
    }
}

#[test]
fn rounding_checks_the_consumer_horizon_and_both_age_limits() {
    use Quantization::{Ceil, Floor, Nearest};
    let gate =
        |max_timestamp_ns, quantization, max_age_units| ContractKernelSpec::QuantizedAgeGate {
            max_timestamp_ns,
            scale_ns_per_unit: 1_000,
            quantization,
            max_age_units,
            refusal_mask: 1,
            latches_fault: true,
        };
    assert_eq!(convert_timestamp(1, 0, Floor), None);
    assert_eq!(convert_timestamp(u64::MAX, 2, Nearest), None);
    let consumer = gate(3_001_000, Floor, 2_000);
    for mode in [Nearest, Ceil] {
        let provider = gate(3_001_000, mode, 2_000);
        assert_eq!(
            check_morphism(&consumer, &provider),
            Err(MorphismViolation::QuantizationAcceptsExcessAge {
                capture_ns: 1_000_999,
                current_ns: 3_001_000,
                supplied_age_units: 2_000,
                required_age_units: 2_001,
            })
        );
        assert_eq!(
            check_morphism(&gate(2_000_999, Floor, 2_000), &provider),
            Ok(())
        );
        assert_eq!(
            check_morphism(&consumer, &gate(3_001_000, mode, 1_999)),
            Ok(())
        );
        assert!(matches!(
            check_morphism(&gate(2_001_000, Floor, 2_000), &provider),
            Err(MorphismViolation::QuantizationAcceptsExcessAge {
                capture_ns: 999,
                current_ns: 2_001_000,
                ..
            })
        ));
    }
}
