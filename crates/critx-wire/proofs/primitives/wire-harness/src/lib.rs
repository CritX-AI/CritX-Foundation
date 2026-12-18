//! Kani harnesses over the unmodified production `critx-wire` source.
//!
//! Two routes reach production code, and neither copies a function body:
//!
//! * `critx_wire` is the production `lib.rs` built as its own package
//!   (`../wire-root`). Harnesses call its public digest parsers and alphabet
//!   validators.
//! * `digest_production` includes the same production `digest.rs` to reach
//!   the private codec and to construct a formatter input from the entire
//!   accepted parser image without running either parser inside that check.
//!
//! The oracles use numeric byte ranges. Substitutions assert their preconditions:
//! one-byte character width, one ASCII iterator step, or sufficient spare
//! capacity. Separate harnesses check the real operations on those domains.
//! A call to the multibyte decoder on an ASCII-only path fails the proof.
#![cfg_attr(kani, feature(allocator_api))]

/// The included production `digest.rs` names `crate::WireError`. This is the
/// production type.
pub use critx_wire::WireError;

#[cfg(kani)]
#[path = "../../ascii.rs"]
mod ascii;

#[cfg(kani)]
mod spec {
    //! The alphabets of the stated properties.

    /// `0-9a-f`.
    pub(crate) fn lower_hex(byte: u8) -> bool {
        (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
    }

    /// The value of one lowercase hexadecimal character.
    pub(crate) fn hex_value(byte: u8) -> Option<u8> {
        if byte >= 0x30 && byte <= 0x39 {
            Some(byte - 0x30)
        } else if byte >= 0x61 && byte <= 0x66 {
            Some(byte - 0x61 + 10)
        } else {
            None
        }
    }

    /// Whether `bytes` begins with the seven bytes of `sha256:`.
    pub(crate) fn has_sha256_prefix(bytes: &[u8]) -> bool {
        bytes.len() >= 7
            && bytes[0] == 0x73
            && bytes[1] == 0x68
            && bytes[2] == 0x61
            && bytes[3] == 0x32
            && bytes[4] == 0x35
            && bytes[5] == 0x36
            && bytes[6] == 0x3a
    }
}

#[cfg(kani)]
mod input {
    /// `bytes` as a `&str`, or `None` when they are not UTF-8.
    ///
    /// `core::str::from_utf8` gives the same answer, but its word-at-a-time
    /// ASCII path nests two loops, and unwinding them grows with the square
    /// of the length. `utf8_chunks` validates with one loop: the first chunk
    /// is the longest valid prefix, so the bytes are UTF-8 exactly when that
    /// prefix is all of them.
    pub(crate) fn text(bytes: &[u8]) -> Option<&str> {
        match bytes.utf8_chunks().next() {
            Some(chunk) if chunk.valid().len() == bytes.len() => Some(chunk.valid()),
            Some(_) => None,
            None => {
                assert!(bytes.is_empty());
                Some("")
            }
        }
    }

    /// `Utf8Chunks::next` consults this width only after a non-ASCII byte.
    /// A reachable call fails; no property of this branch is assumed.
    pub(crate) fn multibyte_is_unreachable(_: u8) -> usize {
        panic!("ASCII input reached the multibyte decoder");
    }

    /// Unwind 258 covers the byte mask and the checked UTF-8 scan. Returning
    /// the same slice lets the alphabet checks use this conversion separately.
    #[kani::proof]
    #[kani::unwind(258)]
    #[kani::stub(core::str::utf8_char_width, multibyte_is_unreachable)]
    fn checked_ascii_prefix_is_exact_up_to_257_bytes() {
        let mut bytes: [u8; 257] = kani::any();
        for byte in &mut bytes {
            *byte &= 0x7f;
        }
        let length = crate::ascii::prefix_length::<257>();
        let checked = text(&bytes[..length]).expect("ASCII bytes are UTF-8");
        assert_eq!(checked.len(), length);
        if length != 0 {
            assert_eq!(checked.as_ptr(), bytes.as_ptr());
        }
        kani::cover!(length == 0, "empty input");
        kani::cover!(length == 257, "full input");
    }
}

#[allow(dead_code, unused_imports)]
mod digest_production {
    include!("../../../../src/digest.rs");

    #[cfg(kani)]
    mod proofs {
        use super::{PREFIX, encode_hex, valid_hex};
        use crate::spec;

        fn one_byte_width(ch: char) -> usize {
            assert!(ch.is_ascii());
            1
        }

        #[kani::proof]
        #[kani::unwind(2)]
        fn ascii_width_matches_char_len_utf8() {
            let ch = char::from(kani::any::<u8>() & 0x7f);
            assert_eq!(ch.len_utf8(), one_byte_width(ch));
        }

        /// Only for the bounded encoder: `reserve_preserves_a_buffer_with_spare_capacity`
        /// checks the real operation on this entire domain.
        fn reserve_within_capacity(text: &mut String, additional: usize) {
            assert!(text.capacity() <= 71);
            assert!(
                text.capacity() - text.len() >= additional,
                "String::reserve would have to grow the buffer"
            );
        }

        /// A String with arbitrary valid contents, length and capacity up to
        /// 71 (the prefixed encoder's allocation), and any request that fits.
        /// Unwind 72 covers UTF-8 validation of the longest possible input.
        #[kani::proof]
        #[kani::unwind(72)]
        fn reserve_preserves_a_buffer_with_spare_capacity() {
            let bytes: [u8; 71] = kani::any();
            let capacity: usize = kani::any();
            let length: usize = kani::any();
            let extra: usize = kani::any();
            kani::assume(capacity <= bytes.len() && length <= capacity);
            kani::assume(extra <= capacity - length);
            let Some(source) = crate::input::text(&bytes[..length]) else {
                return;
            };
            let mut text = String::with_capacity(capacity);
            text.push_str(source);
            assert_eq!(text.capacity(), capacity);
            assert_eq!(text.as_bytes(), &bytes[..length]);
            let ptr = text.as_ptr();
            text.reserve(extra);
            assert_eq!(text.as_ptr(), ptr);
            assert_eq!(text.capacity(), capacity);
            assert_eq!(text.as_bytes(), &bytes[..length]);
            kani::cover!(capacity == 71 && extra > 0, "a nonzero request fits");
        }

        /// A formatter appends byte slices through Vec::reserve. Verify its
        /// no-growth case for all byte contents, including non-UTF-8 buffers.
        #[kani::proof]
        #[kani::unwind(72)]
        fn byte_reserve_preserves_a_buffer_with_spare_capacity() {
            let bytes: [u8; 71] = kani::any();
            let capacity = crate::ascii::prefix_length::<71>();
            let length = crate::ascii::prefix_length::<71>();
            let extra = crate::ascii::prefix_length::<71>();
            kani::assume(length <= capacity && extra <= capacity - length);
            let mut buffer = Vec::with_capacity(capacity);
            buffer.extend_from_slice(&bytes[..length]);
            assert_eq!(buffer.capacity(), capacity);
            assert_eq!(buffer.as_slice(), &bytes[..length]);
            let ptr = buffer.as_ptr();
            buffer.reserve(extra);
            assert_eq!(buffer.as_ptr(), ptr);
            assert_eq!(buffer.capacity(), capacity);
            assert_eq!(buffer.as_slice(), &bytes[..length]);
            kani::cover!(capacity == 71 && extra > 0, "a nonzero request fits");
        }

        /// Each of the 64 nibbles is independent and covers all 16 digits.
        fn hex_digits() -> [u8; 64] {
            let mut bytes: [u8; 64] = kani::any();
            for byte in &mut bytes {
                let nibble = *byte & 15;
                *byte = if nibble < 10 {
                    b'0' + nibble
                } else {
                    b'a' + (nibble - 10)
                };
            }
            bytes
        }

        fn reserve_bytes<T: 'static, A: std::alloc::Allocator + 'static>(
            buffer: &mut Vec<T, A>,
            additional: usize,
        ) {
            use std::any::TypeId;
            assert!(TypeId::of::<(T, A)>() == TypeId::of::<(u8, std::alloc::Global)>());
            assert!(buffer.capacity() <= 71);
            assert!(additional <= buffer.capacity() - buffer.len());
        }

        /// Both bare-parser domains have this same image; the public digest
        /// parser's exactness check covers all 71-byte outputs described here.
        #[kani::proof]
        #[kani::unwind(65)]
        #[kani::stub(std::vec::Vec::reserve, reserve_bytes)]
        #[kani::stub(core::str::utf8_char_width, crate::input::multibyte_is_unreachable)]
        fn formatter_preserves_every_accepted_digit() {
            let bytes = hex_digits();
            let text = crate::input::text(&bytes).expect("hex digits are UTF-8");
            let value = super::Sha256Hex(text.to_owned());
            let digest = value.to_artifact_digest();
            let rendered = digest.as_str().as_bytes();
            assert_eq!(rendered.len(), 71);
            assert!(spec::has_sha256_prefix(rendered));
            let i = usize::from(kani::any::<u8>() & 63);
            assert_eq!(rendered[7 + i], bytes[i]);
            kani::cover!(i == 63, "last digit");
        }

        /// The statement for one array of `N` bytes: `encode_hex(bytes, "")`
        /// is `2 * N` bytes and, at every position, the two characters it
        /// wrote are in `0-9a-f` and decode to the input byte. Two arrays with
        /// the same encoding are therefore the same array.
        fn positions_decode<const N: usize>() {
            let bytes: [u8; N] = kani::any();
            let text = encode_hex(&bytes, "");
            let output = text.as_bytes();
            assert_eq!(output.len(), 2 * N);
            let mut index = 0;
            while index < N {
                let high = spec::hex_value(output[2 * index]);
                let low = spec::hex_value(output[2 * index + 1]);
                match (high, low) {
                    (Some(high), Some(low)) => assert_eq!((high << 4) | low, bytes[index]),
                    _ => panic!("encode_hex wrote a byte outside 0-9a-f"),
                }
                index += 1;
            }
        }

        /// The statement for one 32-byte array: `encode_hex(bytes, "")` is 64
        /// bytes of `0-9a-f`, the private `valid_hex` accepts it and so does
        /// the public `Sha256Hex::parse`.
        fn unprefixed_is_64_lower_hex_and_parses() {
            let bytes: [u8; 32] = kani::any();
            let text = encode_hex(&bytes, "");
            assert_eq!(text.len(), 64);
            let output = text.as_bytes();
            let mut index = 0;
            while index < 64 {
                assert!(spec::lower_hex(output[index]));
                index += 1;
            }
            assert!(valid_hex(&text));
            assert!(critx_wire::Sha256Hex::parse(&text).is_ok());
        }

        /// With the library reserve: all 32-byte inputs, 64 digit checks.
        #[kani::proof]
        #[kani::unwind(65)]
        #[kani::stub(char::len_utf8, one_byte_width)]
        fn encode_hex_unprefixed_is_64_lower_hex_and_parses() {
            unprefixed_is_64_lower_hex_and_parses();
        }

        // Each bound below is N + 1: the N-step production encoding loop and
        // the N-step decoding loop in `positions_decode`.

        #[kani::proof]
        #[kani::unwind(5)]
        #[kani::stub(std::string::String::reserve, reserve_within_capacity)]
        fn encode_hex_positions_decode_for_4_bytes() {
            positions_decode::<4>();
        }

        #[kani::proof]
        #[kani::unwind(3)]
        fn encode_hex_positions_decode_for_2_bytes() {
            positions_decode::<2>();
        }

        #[kani::proof]
        #[kani::unwind(2)]
        fn encode_hex_positions_decode_for_1_byte() {
            positions_decode::<1>();
        }

        // With `reserve_within_capacity` in place of `String::reserve`
        // (`cargo kani -Z stubbing`).

        /// Every 32-byte array: 64 bytes of `0-9a-f`, accepted by `valid_hex`
        /// and by `Sha256Hex::parse`, and no growth of the buffer.
        ///
        /// Unwind 65: the 64-character scans in this harness and in
        /// `valid_hex`; the production encoding loop has 32 steps.
        #[kani::proof]
        #[kani::unwind(65)]
        #[kani::stub(std::string::String::reserve, reserve_within_capacity)]
        fn no_growth_hex_of_32_bytes_is_64_lower_hex_and_parses() {
            unprefixed_is_64_lower_hex_and_parses();
        }

        /// Every 32-byte array: the production call shape
        /// `encode_hex(bytes, PREFIX)` is 71 bytes that begin with `sha256:`
        /// and that the public `Digest::parse` accepts, and no growth of the
        /// buffer.
        ///
        /// Unwind 65: the 64-character scan in `valid_hex`; the production
        /// encoding loop has 32 steps and the prefix comparison 7.
        #[kani::proof]
        #[kani::unwind(65)]
        #[kani::stub(std::string::String::reserve, reserve_within_capacity)]
        fn no_growth_prefixed_hex_of_32_bytes_is_accepted_by_digest_parse() {
            let bytes: [u8; 32] = kani::any();
            let text = encode_hex(&bytes, PREFIX);
            assert_eq!(text.len(), 71);
            assert!(spec::has_sha256_prefix(text.as_bytes()));
            assert!(critx_wire::Digest::parse(&text).is_ok());
        }

        /// Every 32-byte array: each pair of characters decodes to the input
        /// byte, and no growth of the buffer.
        ///
        /// Unwind 33: the 32-step production encoding loop and the 32-step
        /// decoding loop in `positions_decode`.
        #[kani::proof]
        #[kani::unwind(33)]
        #[kani::stub(std::string::String::reserve, reserve_within_capacity)]
        fn no_growth_hex_of_32_bytes_decodes_to_the_input() {
            positions_decode::<32>();
        }
    }
}

#[cfg(kani)]
mod digest_api_proofs {
    use crate::{input, spec};
    use critx_wire::{Digest, Sha256Hex};

    /// For every `&str` of at most 66 bytes, `Sha256Hex::parse` succeeds
    /// exactly when the text is 64 bytes of `0-9a-f`, and an accepted value
    /// is the input text. Byte arrays that are not UTF-8 are not a `&str`;
    /// nothing else is left out.
    ///
    /// Unwind 67: the UTF-8 validation and the scan of a 66-byte input in
    /// this harness. The production scan in `valid_hex` has 64 steps.
    #[kani::proof]
    #[kani::unwind(67)]
    fn sha256hex_parse_exact_over_utf8_up_to_66_bytes() {
        let bytes: [u8; 66] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= 66);
        let Some(text) = input::text(&bytes[..length]) else {
            return;
        };
        let mut all_hex = true;
        let mut index = 0;
        while index < length {
            if !spec::lower_hex(bytes[index]) {
                all_hex = false;
            }
            index += 1;
        }
        let expected = length == 64 && all_hex;
        let parsed = Sha256Hex::parse(text);
        assert_eq!(parsed.is_ok(), expected);
        if let Ok(value) = &parsed {
            assert!(value.as_str() == text);
        }
        kani::cover!(expected, "an accepted text exists");
        kani::cover!(length == 64 && !all_hex, "a 64-byte text is refused");
        kani::cover!(length == 63 && all_hex, "63 hexadecimal bytes are refused");
        kani::cover!(length == 65 && all_hex, "65 hexadecimal bytes are refused");
        kani::cover!(length == 64 && bytes[0] >= 0x80, "a 64-byte non-ASCII text is reached");
    }

    fn ascii_hex_case<const N: usize>() -> bool {
        let mut bytes: [u8; N] = kani::any();
        let mut all_hex = true;
        for byte in &mut bytes {
            // Masking is onto ASCII: each target byte is its own preimage.
            *byte &= 0x7f;
            all_hex &= spec::lower_hex(*byte);
        }
        let Some(text) = input::text(&bytes) else {
            panic!("ASCII bytes are UTF-8");
        };
        assert_eq!(Sha256Hex::parse(text).is_ok(), N == 64 && all_hex);
        all_hex
    }

    /// For every ASCII text of 63, 64 or 65 bytes, `Sha256Hex::parse`
    /// succeeds exactly when the text is 64 bytes of `0-9a-f`.
    ///
    /// Unwind 66: the UTF-8 validation and the scan of a 65-byte input in
    /// this harness. The production scan in `valid_hex` has 64 steps.
    #[kani::proof]
    #[kani::unwind(66)]
    fn sha256hex_parse_exact_over_ascii_of_63_64_65_bytes() {
        let short_hex = ascii_hex_case::<63>();
        let exact_hex = ascii_hex_case::<64>();
        let long_hex = ascii_hex_case::<65>();
        kani::cover!(exact_hex, "an accepted text exists");
        kani::cover!(!exact_hex, "a 64-byte text is refused");
        kani::cover!(short_hex, "63 hexadecimal bytes are refused");
        kani::cover!(long_hex, "65 hexadecimal bytes are refused");
    }

    /// For every `&str` of at most 73 bytes, `Digest::parse` succeeds exactly
    /// when the text is `sha256:` followed by a text `Sha256Hex::parse`
    /// accepts; stated a second time without `Sha256Hex::parse`, exactly when
    /// it is `sha256:` followed by 64 bytes of `0-9a-f`. An accepted value is
    /// the input text.
    ///
    /// Unwind 74: the UTF-8 validation of a 73-byte input in this harness.
    /// The production scan in `valid_hex` has 64 steps and the prefix
    /// comparison 7.
    #[kani::proof]
    #[kani::unwind(74)]
    fn digest_parse_exact_over_utf8_up_to_73_bytes() {
        let bytes: [u8; 73] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= 73);
        let Some(text) = input::text(&bytes[..length]) else {
            return;
        };
        let has_prefix = spec::has_sha256_prefix(&bytes[..length]);
        let remainder_accepted = if has_prefix {
            // Seven ASCII bytes end on a character boundary of any `&str`.
            let Some(remainder) = text.get(7..) else {
                panic!("the text after an ASCII prefix is a &str");
            };
            Sha256Hex::parse(remainder).is_ok()
        } else {
            false
        };
        let mut remainder_is_hex = true;
        let mut index = 7;
        while index < length {
            if !spec::lower_hex(bytes[index]) {
                remainder_is_hex = false;
            }
            index += 1;
        }
        let parsed = Digest::parse(text);
        assert_eq!(parsed.is_ok(), remainder_accepted);
        assert_eq!(parsed.is_ok(), has_prefix && length == 71 && remainder_is_hex);
        if let Ok(value) = &parsed {
            assert!(value.as_str() == text);
        }
        kani::cover!(parsed.is_ok(), "an accepted text exists");
        kani::cover!(length == 71 && !has_prefix && remainder_is_hex, "a wrong prefix is refused");
        kani::cover!(length == 64 && !has_prefix, "an unprefixed 64-byte text is refused");
        kani::cover!(has_prefix && length == 72 && remainder_is_hex, "65 hexadecimal bytes are refused");
        kani::cover!(has_prefix && length == 71 && !remainder_is_hex, "a non-hexadecimal remainder is refused");
    }
}

#[cfg(kani)]
mod alphabet_proofs {
    use crate::{ascii, input};
    use critx_wire::{validate_identifier, validate_reference};

    /// For every ASCII text of at most `N` bytes, `validate_identifier`
    /// succeeds exactly when the text is non-empty, at most 128 bytes and
    /// over `A-Za-z0-9-_.`. On acceptance the returned length equals the
    /// input length.
    fn identifier_is_exact<const N: usize>() {
        let mut bytes: [u8; N] = kani::any();
        let length = ascii::prefix_length::<N>();
        let mut in_alphabet = true;
        let mut index = 0;
        while index < N {
            bytes[index] &= 0x7f;
            in_alphabet &= (index >= length) | ascii::identifier_byte(bytes[index]);
            index += 1;
        }
        let Some(text) = input::text(&bytes[..length]) else {
            panic!("ASCII bytes are UTF-8");
        };
        let expected = length >= 1 && length <= 128 && in_alphabet;
        let result = validate_identifier(text, "field");
        assert_eq!(result.is_ok(), expected);
        if let Ok(returned) = result {
            assert!(returned.len() == length);
        }
        kani::cover!(expected && length == if N < 128 { N } else { 128 }, "the longest accepted length is accepted");
        kani::cover!(!expected && length == N, "a text of the full length is refused");
        kani::cover!(length == 0, "the empty text is reached");
    }

    /// The same statement for `validate_reference`: non-empty, at most 256
    /// bytes, over `A-Za-z0-9-_.` and `: / @ + =`.
    fn reference_is_exact<const N: usize>() {
        let mut bytes: [u8; N] = kani::any();
        let length = ascii::prefix_length::<N>();
        let mut in_alphabet = true;
        let mut index = 0;
        while index < N {
            bytes[index] &= 0x7f;
            in_alphabet &= (index >= length) | ascii::reference_byte(bytes[index]);
            index += 1;
        }
        // The direct prefix-conversion proof checks the same bytes and length.
        // A fixed decoder input keeps its scan independent of the validator's.
        let text = if N == 257 {
            input::text(&bytes)
                .expect("ASCII bytes are UTF-8")
                .get(..length)
                .expect("an ASCII prefix ends at a character boundary")
        } else {
            input::text(&bytes[..length]).expect("ASCII bytes are UTF-8")
        };
        let expected = length >= 1 && length <= 256 && in_alphabet;
        let result = validate_reference(text, "field");
        assert_eq!(result.is_ok(), expected);
        if let Ok(returned) = result {
            assert!(returned.len() == length);
        }
        kani::cover!(expected && length == if N < 256 { N } else { 256 }, "the longest accepted length is accepted");
        kani::cover!(!expected && length == N, "a text of the full length is refused");
        kani::cover!(length == 0, "the empty text is reached");
    }

    // Each bound is N + 1: the harness scan, the UTF-8 validation and the two
    // production scans (`chars().find` in `validate_bounded_text`, then
    // `bytes().all`) each take at most N steps. The production scans stop at
    // 128 (identifier) and 256 (reference) steps, because a longer text is
    // refused before either scan; N = 129 and N = 257 are the first sizes
    // that include a refused length.

    #[kani::proof]
    #[kani::unwind(9)]
    fn validate_identifier_exact_over_ascii_up_to_8_bytes() {
        identifier_is_exact::<8>();
    }

    #[kani::proof]
    #[kani::unwind(33)]
    fn validate_identifier_exact_over_ascii_up_to_32_bytes() {
        identifier_is_exact::<32>();
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn validate_identifier_exact_over_ascii_up_to_64_bytes() {
        identifier_is_exact::<64>();
    }

    #[kani::proof]
    #[kani::unwind(130)]
    #[kani::stub(core::str::utf8_char_width, crate::input::multibyte_is_unreachable)]
    #[kani::stub(core::str::Chars::next, crate::ascii::next_ascii)]
    fn validate_identifier_exact_over_ascii_up_to_129_bytes() {
        identifier_is_exact::<129>();
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn validate_reference_exact_over_ascii_up_to_8_bytes() {
        reference_is_exact::<8>();
    }

    #[kani::proof]
    #[kani::unwind(33)]
    fn validate_reference_exact_over_ascii_up_to_32_bytes() {
        reference_is_exact::<32>();
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn validate_reference_exact_over_ascii_up_to_64_bytes() {
        reference_is_exact::<64>();
    }

    #[kani::proof]
    #[kani::unwind(130)]
    #[kani::stub(core::str::utf8_char_width, crate::input::multibyte_is_unreachable)]
    #[kani::stub(core::str::Chars::next, crate::ascii::next_ascii)]
    fn validate_reference_exact_over_ascii_up_to_129_bytes() {
        reference_is_exact::<129>();
    }

    #[kani::proof]
    #[kani::unwind(258)]
    #[kani::stub(core::str::utf8_char_width, crate::input::multibyte_is_unreachable)]
    #[kani::stub(critx_wire::validate_bounded_text, crate::ascii::bounded_reference)]
    fn validate_reference_exact_over_ascii_up_to_257_bytes() {
        reference_is_exact::<257>();
    }
}
