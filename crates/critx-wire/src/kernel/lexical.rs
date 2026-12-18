//! The spelling of sizes, counts and offsets.
//! Lean: `WireRevision/Keys.lean` (`parseDecimal`).
//!
//! A size is `0`, or a non-zero digit followed by digits, and at most a
//! stated maximum. `7.0`, `1e0` and `07` are not sizes. The reader applies
//! this to the number's text before any conversion to a float can happen.

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the initial check and loop guard bound both byte reads"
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
pub fn parse_decimal(maximum: u64, text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    if text.len() > 1 && text[0] == b'0' {
        return None;
    }
    let mut value: u64 = 0;
    let mut index = 0;
    while index < text.len() {
        let byte = text[index];
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
        index += 1;
    }
    if value > maximum { None } else { Some(value) }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Over every text of up to 20 bytes and every maximum: no overflow, the
    /// value is within the maximum, and the text is the canonical spelling.
    #[kani::proof]
    #[kani::unwind(22)]
    fn an_accepted_size_is_canonical_and_within_the_maximum() {
        const L: usize = 20;
        let bytes: [u8; L] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= L);
        let maximum: u64 = kani::any();
        if let Some(value) = parse_decimal(maximum, &bytes[..length]) {
            assert!(value <= maximum);
            assert!(length >= 1);
            assert!(length == 1 || bytes[0] != b'0');
            let probe: usize = kani::any();
            kani::assume(probe < length);
            assert!(bytes[probe] >= b'0' && bytes[probe] <= b'9');
        }
    }

    /// Each value has one spelling: two accepted texts of up to five bytes
    /// with the same value are the same bytes.
    #[kani::proof]
    #[kani::unwind(7)]
    fn each_size_has_one_spelling() {
        const L: usize = 5;
        let first: [u8; L] = kani::any();
        let second: [u8; L] = kani::any();
        let first_length: usize = kani::any();
        let second_length: usize = kani::any();
        kani::assume(first_length <= L && second_length <= L);
        let a = parse_decimal(u64::MAX, &first[..first_length]);
        let b = parse_decimal(u64::MAX, &second[..second_length]);
        if a.is_some() && a == b {
            assert!(first_length == second_length);
            let probe: usize = kani::any();
            kani::assume(probe < first_length);
            assert!(first[probe] == second[probe]);
        }
    }

    /// Decimal boundary values and refusals for noncanonical or oversized spellings.
    #[kani::proof]
    #[kani::unwind(25)]
    fn float_exponent_padded_and_oversized_spellings_refuse() {
        assert!(parse_decimal(u64::MAX, b"7") == Some(7));
        assert!(parse_decimal(u64::MAX, b"0") == Some(0));
        assert!(parse_decimal(u64::MAX, b"7.0").is_none());
        assert!(parse_decimal(u64::MAX, b"1.0").is_none());
        assert!(parse_decimal(u64::MAX, b"1e0").is_none());
        assert!(parse_decimal(u64::MAX, b"07").is_none());
        assert!(parse_decimal(u64::MAX, b"").is_none());
        assert!(parse_decimal(u64::MAX, b"-1").is_none());
        assert!(parse_decimal(u64::MAX, b"18446744073709551615") == Some(u64::MAX));
        assert!(parse_decimal(u64::MAX, b"18446744073709551616").is_none());
        assert!(parse_decimal(u64::MAX, b"18446744073709551617").is_none());
        assert!(parse_decimal(8_388_608, b"8388609").is_none());
    }
}
