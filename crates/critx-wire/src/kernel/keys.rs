//! Stored keys. Lean: `WireRevision/Keys.lean`.
//!
//! The Lean model states the conflict rule over segment lists. This kernel
//! states it over bytes: after ASCII case folding the keys are equal, or the
//! shorter one followed by `/` is a prefix of the longer. The agreement run
//! compares the two formulations.

/// Largest key and largest segment the baseline grammar admits, in bytes.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_KEY_BYTES: usize = 1024;
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_SEGMENT_BYTES: usize = 128;

const fn fold(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        byte + 32
    } else {
        byte
    }
}

const fn segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')
}

/// Non-empty segments of `A-Z a-z 0-9 . _ -` separated by one `/`; no
/// segment is `.` or `..`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: separator and dot checks guard every path byte index"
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
pub fn valid_key(max_key: usize, max_segment: usize, key: &[u8]) -> bool {
    if key.is_empty() || key.len() > max_key {
        return false;
    }
    let mut start = 0;
    let mut index = 0;
    while index <= key.len() {
        if index == key.len() || key[index] == b'/' {
            let length = index - start;
            if length == 0 || length > max_segment {
                return false;
            }
            if length == 1 && key[start] == b'.' {
                return false;
            }
            if length == 2 && key[start] == b'.' && key[start + 1] == b'.' {
                return false;
            }
            start = index + 1;
        } else if !segment_byte(key[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// After ASCII case folding the keys are equal, or one names a directory
/// that contains the other.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the shorter key bounds the scan and the separator is read only if more bytes remain"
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
pub fn conflicts(left: &[u8], right: &[u8]) -> bool {
    let (short, long) = if left.len() <= right.len() {
        (left, right)
    } else {
        (right, left)
    };
    let mut index = 0;
    while index < short.len() {
        if fold(short[index]) != fold(long[index]) {
            return false;
        }
        index += 1;
    }
    short.len() == long.len() || long[short.len()] == b'/'
}

/// Admission of the key set of a closure. Every pair is compared; the
/// manifest's own key is a member of the set.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: both loop indices are bounded by the key list"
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
pub fn admit_keys(max_key: usize, max_segment: usize, keys: &[&[u8]]) -> bool {
    let mut index = 0;
    while index < keys.len() {
        if !valid_key(max_key, max_segment, keys[index]) {
            return false;
        }
        index += 1;
    }
    let mut left = 0;
    while left < keys.len() {
        let mut right = left + 1;
        while right < keys.len() {
            if conflicts(keys[left], keys[right]) {
                return false;
            }
            right += 1;
        }
        left += 1;
    }
    true
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const L: usize = 6;

    fn any_key() -> ([u8; L], usize) {
        let bytes: [u8; L] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= L);
        (bytes, length)
    }

    /// A valid key has no leading, trailing or doubled slash, only grammar
    /// bytes, and no `.` or `..` segment.
    #[kani::proof]
    #[kani::unwind(9)]
    fn a_valid_key_has_only_well_formed_segments() {
        let (bytes, length) = any_key();
        let key = &bytes[..length];
        let max_key: usize = kani::any();
        let max_segment: usize = kani::any();
        if valid_key(max_key, max_segment, key) {
            assert!(length >= 1 && length <= max_key);
            assert!(key[0] != b'/' && key[length - 1] != b'/');
            let probe: usize = kani::any();
            kani::assume(probe < length);
            assert!(segment_byte(key[probe]) || key[probe] == b'/');
            let starts = probe == 0 || key[probe - 1] == b'/';
            if key[probe] == b'/' {
                assert!(!starts);
            }
            if starts && key[probe] == b'.' {
                let ends_after_one = probe + 1 == length || key[probe + 1] == b'/';
                assert!(!ends_after_one);
                if probe + 1 < length && key[probe + 1] == b'.' {
                    let ends_after_two = probe + 2 == length || key[probe + 2] == b'/';
                    assert!(!ends_after_two);
                }
            }
        }
    }

    /// The conflict test is symmetric and reflexive, and it holds exactly
    /// when the folded shorter key is a prefix of the longer that ends at the
    /// end or at a slash.
    #[kani::proof]
    #[kani::unwind(9)]
    fn a_conflict_is_equality_or_directory_containment() {
        let (a, a_length) = any_key();
        let (b, b_length) = any_key();
        let (a, b) = (&a[..a_length], &b[..b_length]);
        let result = conflicts(a, b);
        assert_eq!(result, conflicts(b, a));
        assert!(conflicts(a, a));
        kani::assume(a_length <= b_length);
        let mut agree = true;
        let mut index = 0;
        while index < a_length {
            let (x, y) = (a[index], b[index]);
            let same =
                x == y || (x.is_ascii_alphabetic() && y.is_ascii_alphabetic() && (x ^ y) == 0x20);
            if !same {
                agree = false;
            }
            index += 1;
        }
        let boundary = a_length == b_length || b[a_length] == b'/';
        assert_eq!(result, agree && boundary);
    }

    /// No two admitted keys conflict, whatever their order.
    #[kani::proof]
    #[kani::unwind(9)]
    fn admitted_keys_do_not_conflict() {
        let (a, a_length) = any_key();
        let (b, b_length) = any_key();
        let (c, c_length) = any_key();
        let keys: [&[u8]; 3] = [&a[..a_length], &b[..b_length], &c[..c_length]];
        let result = admit_keys(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, &keys);
        let left: usize = kani::any();
        let right: usize = kani::any();
        kani::assume(left < 3 && right < 3 && left != right);
        if result {
            assert!(!conflicts(keys[left], keys[right]));
            assert!(valid_key(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, keys[left]));
        }
        if conflicts(keys[left], keys[right]) {
            assert!(!result);
        }
    }

    /// The set that a neighbours-only comparison in byte order admits:
    /// `report` is both a file and a directory.
    #[kani::proof]
    #[kani::unwind(20)]
    fn file_and_directory_under_one_name_is_refused() {
        let keys: [&[u8]; 3] = [b"report", b"report.json", b"report/units.json"];
        assert!(valid_key(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, keys[0]));
        assert!(valid_key(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, keys[1]));
        assert!(valid_key(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, keys[2]));
        assert!(!conflicts(keys[0], keys[1]));
        assert!(!conflicts(keys[1], keys[2]));
        assert!(conflicts(keys[0], keys[2]));
        assert!(!admit_keys(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, &keys));
        assert!(conflicts(b"Plan.json", b"plan.json"));
        assert!(!valid_key(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, b"a/../b"));
        assert!(!valid_key(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, b"a//b"));
        assert!(!valid_key(MAX_KEY_BYTES, MAX_SEGMENT_BYTES, b"/a"));
    }
}
