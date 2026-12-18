use crate::WireError;

/// Parse an RFC-3339 UTC timestamp with no timezone offsets.
///
/// Accepted forms are `YYYY-MM-DDTHH:MM:SSZ` and the same form with one to
/// six decimal fractional digits.  The parser deliberately does not accept
/// offsets, leap seconds, whitespace, or alternate separators.
///
/// # Errors
/// The value is not a supported UTC timestamp.
#[expect(
    clippy::cast_possible_truncation,
    reason = "J-FALSE-POSITIVE: the fraction exponent is at most five and the month index at most eleven"
)]
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the fixed timestamp shape and one-based month are validated before indexing"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn parse_utc_micros(value: &str, field: &str) -> Result<i128, WireError> {
    let bytes = value.as_bytes();
    if !(bytes.len() == 20 || (22..=27).contains(&bytes.len()))
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
        || *bytes.last().unwrap_or(&0) != b'Z'
    {
        return Err(WireError::InvalidTimestamp {
            field: field.to_owned(),
            value: value.to_owned(),
        });
    }
    let year = digits(bytes, 0, 4).ok_or_else(|| invalid(field, value))?;
    let month = digits(bytes, 5, 7).ok_or_else(|| invalid(field, value))?;
    let day = digits(bytes, 8, 10).ok_or_else(|| invalid(field, value))?;
    let hour = digits(bytes, 11, 13).ok_or_else(|| invalid(field, value))?;
    let minute = digits(bytes, 14, 16).ok_or_else(|| invalid(field, value))?;
    let second = digits(bytes, 17, 19).ok_or_else(|| invalid(field, value))?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err(invalid(field, value));
    }
    let days_in_month = [
        31,
        if leap_year(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > days_in_month[(month - 1) as usize] {
        return Err(invalid(field, value));
    }
    let fraction_micros = if bytes.len() == 20 {
        0
    } else {
        if bytes[19] != b'.' {
            return Err(invalid(field, value));
        }
        let end = bytes.len() - 1;
        let length = end - 20;
        if !(1..=6).contains(&length) {
            return Err(invalid(field, value));
        }
        let value = digits(bytes, 20, end).ok_or_else(|| invalid(field, value))?;
        i128::from(value) * 10_i128.pow((6 - length) as u32)
    };
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let seconds = ((days * 24 + i64::from(hour)) * 60 + i64::from(minute)) * 60 + i64::from(second);
    Ok(i128::from(seconds) * 1_000_000 + fraction_micros)
}

/// Validate one strict UTC timestamp without retaining a parsed representation.
///
/// # Errors
/// The value is not a supported UTC timestamp.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn validate_utc_timestamp(value: &str, field: &str) -> Result<(), WireError> {
    parse_utc_micros(value, field).map(|_| ())
}

/// Format a non-negative Unix timestamp in the canonical millisecond form.
///
/// Returns `None` before the Unix epoch or after `9999-12-31T23:59:59.999Z`.
#[must_use]
pub fn format_utc_millis(millis: i128) -> Option<String> {
    const LAST_MILLIS: i64 = 253_402_300_799_999; // 9999-12-31T23:59:59.999Z
    let millis = i64::try_from(millis).ok()?;
    if !(0..=LAST_MILLIS).contains(&millis) {
        return None;
    }
    let seconds = millis / 1_000;
    let remainder = millis % 1_000;
    let second_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(seconds / 86_400);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{remainder:03}Z",
        second_of_day / 3_600,
        (second_of_day % 3_600) / 60,
        second_of_day % 60
    ))
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: internal callers supply spans within the checked timestamp shape"
)]
fn digits(bytes: &[u8], start: usize, end: usize) -> Option<u32> {
    if end > bytes.len() || start >= end {
        return None;
    }
    let mut value = 0_u32;
    for byte in &bytes[start..end] {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(*byte - b'0');
    }
    Some(value)
}

fn invalid(field: &str, value: &str) -> WireError {
    WireError::InvalidTimestamp {
        field: field.to_owned(),
        value: value.to_owned(),
    }
}

fn leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

// Howard Hinnant's civil calendar conversion, with the Unix epoch as day 0.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let year_of_era = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = (if days >= 0 { days } else { days - 146_096 }) / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    (year, month, day)
}
