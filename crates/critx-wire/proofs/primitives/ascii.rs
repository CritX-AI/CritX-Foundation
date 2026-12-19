/// Nine symbolic bits span every length these harnesses admit, including 257.
pub(crate) fn prefix_length<const N: usize>() -> usize {
    assert!(N <= 511);
    let length = usize::from(kani::any::<u16>() & 511);
    kani::assume(length <= N);
    length
}

/// Numeric byte ranges for `A-Za-z0-9-_.`, independent of the Wire validator.
pub(crate) fn identifier_byte(byte: u8) -> bool {
    (byte.wrapping_sub(0x30) <= 9)
        | (byte.wrapping_sub(0x41) < 26)
        | (byte.wrapping_sub(0x61) < 26)
        | (byte == 0x2d)
        | (byte == 0x5f)
        | (byte == 0x2e)
}

pub(crate) fn reference_byte(byte: u8) -> bool {
    identifier_byte(byte)
        | (byte == 0x3a)
        | (byte == 0x2f)
        | (byte == 0x40)
        | (byte == 0x2b)
        | (byte == 0x3d)
}

/// The real bounded-text step can refuse a control only on a nonprintable
/// input. A probe at such a byte and an arbitrary code include that refusal.
pub(crate) fn bounded_reference<'a>(
    text: &'a str,
    max: usize,
    field: &str,
) -> Result<&'a str, critx_wire::WireError> {
    use critx_wire::WireError;
    assert!(text.len() <= 257 && max == 256 && field == "field");
    let probe = usize::from(kani::any::<u16>() & 511);
    let byte = text.as_bytes().get(probe).copied();
    assert!(byte.is_none_or(|b| b.is_ascii()));
    if text.len() > max {
        return Err(WireError::TextTooLong {
            field: field.to_owned(),
            max_bytes: max,
            actual_bytes: text.len(),
        });
    }
    if byte.is_some_and(|b| b < 32 || b == 127) {
        return Err(WireError::ControlCharacter {
            field: field.to_owned(),
            codepoint: kani::any(),
        });
    }
    Ok(text)
}

/// `next_ascii_matches_chars_on_every_subslice` checks the value and remaining slice.
// Kani matches the iterator impl's early-bound lifetime, not a late-bound argument.
pub(crate) fn next_ascii<'a: 'a>(chars: &mut core::str::Chars<'a>) -> Option<char> {
    let text = chars.as_str();
    assert!(text.len() <= 257);
    let &byte = text.as_bytes().first()?;
    assert!(byte < 128);
    *chars = text[1..].chars();
    Some(char::from(byte))
}
