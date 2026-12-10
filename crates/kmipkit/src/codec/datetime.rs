//! Date-times in the text form used by the XML and JSON encodings.
//!
//! KMIP Profiles §5.4.1.6 and §5.5.1.6 (*Date-Time*): an XML Schema
//! `dateTime`, `'-'? yyyy '-' mm '-' dd 'T' hh ':' mm ':' ss ('.' s+)?
//! (('+' | '-') hh ':' mm | 'Z')`, always with a time zone. Fractional seconds
//! are ignored (truncated).
//!
//! As XML Schema 1.0 says (Part 2, §3.2.7): there is no year `0000`, the
//! year before `0001` is `-0001` (1 BCE), and a time zone is at most 14
//! hours from UTC (`+14:00`, `-14:00`).
//!
//! Conversion between days and civil dates uses the algorithms of Howard
//! Hinnant, "chrono-Compatible Low-Level Date Algorithms"
//! (<https://howardhinnant.github.io/date_algorithms.html>), valid for every
//! date this crate can represent.

const SECONDS_PER_DAY: i64 = 86_400;

/// Formats seconds since the Unix epoch as `yyyy-mm-ddThh:mm:ss+00:00`.
pub(crate) fn format(seconds: i64) -> String {
    let days = seconds.div_euclid(SECONDS_PER_DAY);
    let secs = seconds.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    // The calendar counts year 0 (1 BCE); XML Schema 1.0 has none.
    let (sign, year) = if year <= 0 {
        ("-", 1 - year)
    } else {
        ("", year)
    };
    format!(
        "{sign}{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Parses a time-zoned date-time into seconds since the Unix epoch.
pub(crate) fn parse(text: &str) -> Option<i64> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (date, rest) = rest.split_once('T')?;
    let mut date_parts = date.splitn(3, '-');
    let year_digits = date_parts.next()?;
    if year_digits.len() < 4 {
        return None;
    }
    // No year 0000; `-0001` is the year before `0001`, which the calendar
    // below counts as year 0.
    let year: i64 = number(year_digits).filter(|year| *year > 0)?;
    let year = if negative { 1 - year } else { year };
    let month_text = date_parts.next()?;
    let day_text = date_parts.next()?;
    if month_text.len() != 2 || day_text.len() != 2 {
        return None;
    }
    let month = number(month_text).filter(|m| (1..=12).contains(m))?;
    let day = number(day_text).filter(|d| *d >= 1 && *d <= days_in_month(year, month))?;

    // hh:mm:ss, then optional fraction, then the mandatory zone.
    let time = rest.get(..8)?;
    if time.as_bytes()[2] != b':' || time.as_bytes()[5] != b':' {
        return None;
    }
    let mut zone = &rest[8..];
    let mut t = time.split(':');
    let hour: i64 = number(t.next()?).filter(|h| *h <= 23)?;
    let minute: i64 = number(t.next()?).filter(|m| *m <= 59)?;
    let second: i64 = number(t.next()?).filter(|s| *s <= 59)?;
    if let Some(fraction) = zone.strip_prefix('.') {
        let digits = fraction.chars().take_while(char::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        zone = &fraction[digits..];
    }
    let offset = match zone {
        "Z" => 0,
        _ => {
            let sign = match zone.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let (h, m) = zone[1..].split_once(':')?;
            if h.len() != 2 || m.len() != 2 {
                return None;
            }
            let h: i64 = number(h).filter(|h| *h <= 14)?;
            let m: i64 = number(m).filter(|m| *m <= 59 && (h < 14 || *m == 0))?;
            sign * (h * 3600 + m * 60)
        }
    };

    // In a wider integer: the first day an i64 of seconds reaches starts
    // before the i64 does, so the day alone does not fit though the instant
    // does.
    let days = i128::from(days_from_civil(year, month, day));
    let seconds = days * i128::from(SECONDS_PER_DAY)
        + i128::from(hour * 3600 + minute * 60 + second)
        - i128::from(offset);
    i64::try_from(seconds).ok()
}

/// Parses an unsigned decimal of ASCII digits only.
fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian date for days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_in_utc() {
        assert_eq!(format(0), "1970-01-01T00:00:00+00:00");
        // The example of KMIP Profiles §5.5.1.6, Date-Time: 0x3a505520 is
        // 2001-01-01T10:00:00+10:00, i.e. midnight in UTC+10.
        assert_eq!(format(0x3a50_5520), "2001-01-01T10:00:00+00:00");
        assert_eq!(format(978_307_200), "2001-01-01T00:00:00+00:00");
        assert_eq!(format(-1), "1969-12-31T23:59:59+00:00");
        assert_eq!(format(951_782_400), "2000-02-29T00:00:00+00:00");
    }

    #[test]
    fn parses_zones_and_fractions() {
        // The Profiles example, then the same instant in other zones.
        assert_eq!(parse("2001-01-01T10:00:00+10:00"), Some(978_307_200));
        assert_eq!(parse("2001-01-01T00:00:00Z"), Some(978_307_200));
        assert_eq!(parse("2000-12-31T19:00:00-05:00"), Some(978_307_200));
        assert_eq!(parse("2001-01-01T00:00:00.999+00:00"), Some(978_307_200));
        assert_eq!(parse("2001-01-01T10:00:00Z"), Some(0x3a50_5520));
    }

    #[test]
    fn rejects_invalid_text() {
        for bad in [
            "2001-01-01T00:00:00",      // no zone
            "2001-02-29T00:00:00Z",     // not a leap year
            "2001-13-01T00:00:00Z",     // month
            "2001-01-01T24:00:00Z",     // hour
            "01-01-01T00:00:00Z",       // short year
            "2001-01-01 00:00:00Z",     // separator
            "2001-01-01T00:00:00+1000", // zone format
            "2001-01-01T00:00:00.Z",    // empty fraction
            "$NOW",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn round_trips_at_the_ends_of_what_a_date_time_holds() {
        for s in [i64::MIN, i64::MIN + 1, i64::MAX - 1, i64::MAX] {
            assert_eq!(parse(&format(s)), Some(s), "{}", format(s));
        }
        // One second past either end is not a Date-Time.
        assert_eq!(parse("292277026596-12-04T15:30:08+00:00"), None);
        assert_eq!(parse("-292277022658-01-27T08:29:51+00:00"), None);
    }

    #[test]
    fn has_no_year_zero_and_zones_end_at_14_hours() {
        // The day before 0001-01-01 is in 1 BCE: -0001.
        let first = parse("0001-01-01T00:00:00Z").unwrap();
        assert_eq!(format(first - 1), "-0001-12-31T23:59:59+00:00");
        assert_eq!(parse("-0001-12-31T23:59:59Z"), Some(first - 1));
        assert_eq!(format(first - 366 * 86_400), "-0001-01-01T00:00:00+00:00");
        assert_eq!(format(first - 367 * 86_400), "-0002-12-31T00:00:00+00:00");
        for bad in [
            "0000-01-01T00:00:00Z",
            "-0000-01-01T00:00:00Z",
            "2001-01-01T00:00:00+14:01",
            "2001-01-01T00:00:00-14:59",
            "2001-01-01T00:00:00+15:00",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        let midnight = parse("2001-01-01T00:00:00Z").unwrap();
        assert_eq!(parse("2001-01-01T14:00:00+14:00"), Some(midnight));
        assert_eq!(parse("2000-12-31T10:00:00-14:00"), Some(midnight));
    }

    #[test]
    fn round_trips_across_a_wide_range() {
        let mut s = -62_135_596_800; // 0001-01-01
        while s < 253_402_300_799 {
            // 9999-12-31
            assert_eq!(parse(&format(s)), Some(s));
            s += 7_777_777;
        }
    }
}
