//! Kani harnesses over the unmodified production `critx-wire` source, for
//! ASCII text.
//!
//! `critx_wire` is the production `lib.rs` built as its own package
//! (`../wire-root`); only its public API is called. Every input is a byte
//! array constrained to ASCII before constructing a `&str`. The oracle uses
//! the numeric byte ranges of the wire alphabets.
#![cfg(kani)]

#[path = "../../ascii.rs"]
mod ascii;

use ascii::{identifier_byte, next_ascii, prefix_length, reference_byte};
use critx_wire::{Digest, Sha256Hex, validate_identifier, validate_reference};

/// `0-9a-f`.
fn lower_hex(byte: u8) -> bool {
    (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
}

/// Whether `bytes` begins with the seven bytes of `sha256:`.
fn has_sha256_prefix(bytes: &[u8]) -> bool {
    bytes.len() >= 7
        && bytes[0] == 0x73
        && bytes[1] == 0x68
        && bytes[2] == 0x61
        && bytes[3] == 0x32
        && bytes[4] == 0x35
        && bytes[5] == 0x36
        && bytes[6] == 0x3a
}

/// The `&str` whose bytes are `bytes`. Callers constrain or mask each byte
/// to the ASCII range before taking the slice.
#[allow(unsafe_code)]
fn ascii_text(bytes: &[u8]) -> &str {
    // SAFETY: a byte below 0x80 is one complete UTF-8 code point, so a
    // sequence of such bytes is UTF-8.
    unsafe { core::str::from_utf8_unchecked(bytes) }
}

/// Keep the byte iterator in `Chars::next` and specialize only its decoder.
/// The caller checks the text length before the scan.
fn next_ascii_code_point<'a, I: Iterator<Item = &'a u8>>(bytes: &mut I) -> Option<u32> {
    let &byte = bytes.next()?;
    assert!(byte < 128);
    Some(u32::from(byte))
}

/// Both ASCII substitutions must agree with the library on the result and
/// the complete iterator state needed for the next step.
#[kani::proof]
#[kani::unwind(258)]
fn next_ascii_matches_chars_on_every_subslice() {
    let mut bytes: [u8; 257] = kani::any();
    for byte in &mut bytes {
        *byte &= 0x7f;
    }
    let start: usize = kani::any();
    let end: usize = kani::any();
    kani::assume(start <= end && end <= bytes.len());
    let mut actual = ascii_text(&bytes[start..end]).chars();
    let mut model = actual.clone();
    let mut raw = bytes[start..end].iter();
    let step = actual.next();
    assert_eq!(step, next_ascii(&mut model));
    assert_eq!(actual.as_str().as_ptr(), model.as_str().as_ptr());
    assert_eq!(actual.as_str().len(), model.as_str().len());
    assert_eq!(step.map(u32::from), next_ascii_code_point(&mut raw));
    assert_eq!(actual.as_str().as_ptr(), raw.as_slice().as_ptr());
    assert_eq!(actual.as_str().len(), raw.len());
    kani::cover!(start < end, "nonempty remainder");
    kani::cover!(start == end, "empty remainder");
}

/// The bounded-text scan calls this only on ASCII characters.
fn ascii_is_control(ch: char) -> bool {
    assert!(ch.is_ascii());
    (ch as u32) < 0x20 || ch == '\x7f'
}

/// Check the scan's substitution against the library on all 128 ASCII values.
#[kani::proof]
#[kani::unwind(2)]
fn ascii_control_matches_char_is_control() {
    let ch = char::from(kani::any::<u8>() & 0x7f);
    assert_eq!(ascii_is_control(ch), ch.is_control());
    kani::cover!(ch == '\x1f', "last C0 control");
    kani::cover!(ch == ' ', "first printable character");
    kani::cover!(ch == '\x7f', "DEL");
}

/// A control refusal needs a nonprintable input. The printable branch
/// admits every printable prefix, and the other admits every ASCII prefix.
/// Either prefix can be extended to the full array with spaces.
#[kani::proof]
#[kani::unwind(258)]
#[kani::stub(core::str::next_code_point, next_ascii_code_point)]
#[kani::stub(char::is_control, ascii_is_control)]
fn bounded_text_result_is_in_the_control_probe_model() {
    use critx_wire::WireError::{ControlCharacter, TextTooLong};
    let bytes: [u8; 257] = kani::any();
    let length = prefix_length::<257>();
    let printable: bool = kani::any();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        kani::assume(byte < 128);
        kani::assume(!printable | ((byte >= 32) & (byte < 127)));
        index += 1;
    }
    let text = ascii_text(&bytes[..length]);
    match critx_wire::validate_bounded_text(text, 256, "field") {
        Ok(returned) => {
            assert!(length <= 256);
            assert_eq!(returned.as_ptr(), text.as_ptr());
            assert_eq!(returned.len(), length);
            kani::cover!(printable && length == 256, "full printable prefix");
        }
        Err(TextTooLong { field, max_bytes, actual_bytes }) => {
            assert!(length > 256 && max_bytes == 256 && actual_bytes == length);
            assert!(field == "field");
            kani::cover!(length == 257, "length refusal");
        }
        Err(ControlCharacter { field, .. }) => {
            assert!(!printable && length <= 256 && field == "field");
            kani::cover!(length == 256, "control refusal");
        }
        _ => panic!("a result outside the control-probe model"),
    }
}

/// For every ASCII text of exactly `N` bytes, `Sha256Hex::parse` succeeds
/// exactly when `N` is 64 and every byte is in `0-9a-f`; an accepted value is
/// the input text. Returns whether the text was accepted.
fn sha256hex_parse_is_exact<const N: usize>() -> bool {
    let bytes: [u8; N] = kani::any();
    let mut all_hex = true;
    let mut index = 0;
    while index < N {
        kani::assume(bytes[index] < 0x80);
        if !lower_hex(bytes[index]) {
            all_hex = false;
        }
        index += 1;
    }
    let text = ascii_text(&bytes);
    let parsed = Sha256Hex::parse(text);
    assert_eq!(parsed.is_ok(), N == 64 && all_hex);
    if let Ok(value) = &parsed {
        assert!(value.as_str() == text);
    }
    parsed.is_ok()
}

/// Lengths 63, 64, 65 and 71 (the length of a prefixed digest).
///
/// Unwind 72: the scan of a 71-byte input in this harness. The production
/// scan in `valid_hex` has 64 steps.
#[kani::proof]
#[kani::unwind(72)]
fn ascii_sha256hex_parse_exact_at_63_64_65_71_bytes() {
    let short = sha256hex_parse_is_exact::<63>();
    let exact = sha256hex_parse_is_exact::<64>();
    let long = sha256hex_parse_is_exact::<65>();
    let prefixed = sha256hex_parse_is_exact::<71>();
    assert!(!short && !long && !prefixed);
    kani::cover!(exact, "an accepted 64-byte text exists");
    kani::cover!(!exact, "a refused 64-byte text exists");
}

/// For every ASCII text of exactly `N` bytes (`N` at least 7),
/// `Digest::parse` succeeds exactly when the text is `sha256:` followed by a
/// text `Sha256Hex::parse` accepts, and (stated without `Sha256Hex::parse`)
/// exactly when `N` is 71 and it is `sha256:` followed by 64 bytes in
/// `0-9a-f`; an accepted value is the input text. Returns whether the text
/// was accepted.
fn digest_parse_is_exact<const N: usize>() -> bool {
    let bytes: [u8; N] = kani::any();
    let mut remainder_is_hex = true;
    let mut index = 0;
    while index < N {
        kani::assume(bytes[index] < 0x80);
        if index >= 7 && !lower_hex(bytes[index]) {
            remainder_is_hex = false;
        }
        index += 1;
    }
    let has_prefix = has_sha256_prefix(&bytes);
    let remainder_accepted = has_prefix && Sha256Hex::parse(ascii_text(&bytes[7..])).is_ok();
    let text = ascii_text(&bytes);
    let parsed = Digest::parse(text);
    assert_eq!(parsed.is_ok(), remainder_accepted);
    assert_eq!(parsed.is_ok(), has_prefix && N == 71 && remainder_is_hex);
    if let Ok(value) = &parsed {
        assert!(value.as_str() == text);
    }
    parsed.is_ok()
}

/// Lengths 64 (an unprefixed value), 70, 71 and 72.
///
/// Unwind 73: the scan of a 72-byte input in this harness. The production
/// scan in `valid_hex` has 64 steps and the prefix comparison 7.
#[kani::proof]
#[kani::unwind(73)]
fn ascii_digest_parse_exact_at_64_70_71_72_bytes() {
    let unprefixed = digest_parse_is_exact::<64>();
    let short = digest_parse_is_exact::<70>();
    let exact = digest_parse_is_exact::<71>();
    let long = digest_parse_is_exact::<72>();
    assert!(!unprefixed && !short && !long);
    kani::cover!(exact, "an accepted 71-byte text exists");
    kani::cover!(!exact, "a refused 71-byte text exists");
}

/// For every ASCII text of at most `N` bytes, `validate_identifier` succeeds
/// exactly when the text is non-empty, at most 128 bytes and over
/// `A-Za-z0-9-_.`; it returns a text of the same length. A panic on any such
/// text fails the harness.
fn identifier_is_exact<const N: usize>() {
    let mut bytes: [u8; N] = kani::any();
    let length = prefix_length::<N>();
    let mut in_alphabet = true;
    let mut index = 0;
    while index < N {
        bytes[index] &= 0x7f;
        in_alphabet &= (index >= length) | identifier_byte(bytes[index]);
        index += 1;
    }
    let expected = length >= 1 && length <= 128 && in_alphabet;
    let result = validate_identifier(ascii_text(&bytes[..length]), "field");
    assert_eq!(result.is_ok(), expected);
    if let Ok(returned) = result {
        assert!(returned.len() == length);
    }
    kani::cover!(expected && length == if N < 128 { N } else { 128 }, "the longest accepted length is accepted");
    kani::cover!(!expected && length == N, "a text of the full length is refused");
    kani::cover!(length == 0, "the empty text is reached");
}

/// The same statement for `validate_reference`: non-empty, at most 256 bytes,
/// over `A-Za-z0-9-_.` and `: / @ + =`.
fn reference_is_exact<const N: usize>() {
    let mut bytes: [u8; N] = kani::any();
    let length = prefix_length::<N>();
    let mut in_alphabet = true;
    let mut index = 0;
    while index < N {
        bytes[index] &= 0x7f;
        in_alphabet &= (index >= length) | reference_byte(bytes[index]);
        index += 1;
    }
    let expected = length >= 1 && length <= 256 && in_alphabet;
    let result = validate_reference(ascii_text(&bytes[..length]), "field");
    assert_eq!(result.is_ok(), expected);
    if let Ok(returned) = result {
        assert!(returned.len() == length);
    }
    kani::cover!(expected && length == if N < 256 { N } else { 256 }, "the longest accepted length is accepted");
    kani::cover!(!expected && length == N, "a text of the full length is refused");
    kani::cover!(length == 0, "the empty text is reached");
    if N >= 129 {
        kani::cover!(length == 129 && expected, "129 bytes can be accepted");
        kani::cover!(length == 129 && !expected, "129 bytes can be refused");
    }
}

// Each bound is N + 1: the harness scan and the two production scans
// (`chars().find` in `validate_bounded_text`, then `bytes().all`) each take at
// most N steps. The production scans stop at 128 (identifier) and 256
// (reference) steps, because a longer text is refused before either scan;
// 129 and 257 are the first sizes that include a refused length.

#[kani::proof]
#[kani::unwind(17)]
fn ascii_validate_identifier_exact_up_to_16_bytes() {
    identifier_is_exact::<16>();
}

#[kani::proof]
#[kani::unwind(130)]
fn ascii_validate_identifier_exact_up_to_129_bytes() {
    identifier_is_exact::<129>();
}

#[kani::proof]
#[kani::unwind(17)]
fn ascii_validate_reference_exact_up_to_16_bytes() {
    reference_is_exact::<16>();
}

#[kani::proof]
#[kani::unwind(258)]
#[kani::stub(critx_wire::validate_bounded_text, ascii::bounded_reference)]
fn ascii_validate_reference_exact_up_to_257_bytes() {
    reference_is_exact::<257>();
}
