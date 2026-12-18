//! The digest value the kernels compare.
//! Lean: a digest is a natural number in every module.

/// A SHA-256 value as the caller computed it, held as two 128-bit halves.
/// Never computed here. The halves make equality two integer comparisons, so
/// a proof bound follows the loops of a kernel and not the width of a digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Sha256 {
    pub high: u128,
    pub low: u128,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Sha256 {
    pub const ZERO: Self = Self { high: 0, low: 0 };

    /// The value of 32 digest bytes, most significant first.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: each index addresses one of the two fixed 16-byte halves"
    )]
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        let mut high = 0_u128;
        let mut low = 0_u128;
        let mut index = 0;
        while index < 16 {
            high = (high << 8) | bytes[index] as u128;
            low = (low << 8) | bytes[index + 16] as u128;
            index += 1;
        }
        Self { high, low }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Two digests are the same value exactly when all 32 bytes are equal.
    #[kani::proof]
    #[kani::unwind(34)]
    fn digest_equality_is_equality_of_all_bytes() {
        let left: [u8; 32] = kani::any();
        let right: [u8; 32] = kani::any();
        let mut same = true;
        let mut index = 0;
        while index < 32 {
            if left[index] != right[index] {
                same = false;
            }
            index += 1;
        }
        assert_eq!(Sha256::from_bytes(left) == Sha256::from_bytes(right), same);
    }
}
