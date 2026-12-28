//! Civil (calendar) time conversion for unix millisecond timestamps.
//!
//! Limnium persists and signs unix milliseconds everywhere; the few
//! places that print a human date — the compliance report, the air-gap
//! export set name and README — share this one conversion so a timestamp
//! renders identically in JSON, Markdown, PDF, and on disk.

/// Civil date-time parts for a unix millisecond timestamp (UTC).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CivilTime {
    pub year: i64,
    /// 1-12.
    pub month: u8,
    /// 1-31.
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Convert unix milliseconds to UTC civil time (proleptic Gregorian).
#[must_use]
pub fn civil_from_ms(ms: u64) -> CivilTime {
    let secs = i64::try_from(ms / 1_000).unwrap_or(i64::MAX);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    // Days-from-civil inverse (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    CivilTime {
        year,
        month: u8::try_from(month).unwrap_or(1),
        day: u8::try_from(day).unwrap_or(1),
        hour: u8::try_from(secs_of_day / 3_600).unwrap_or(0),
        minute: u8::try_from((secs_of_day % 3_600) / 60).unwrap_or(0),
        second: u8::try_from(secs_of_day % 60).unwrap_or(0),
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a unix millisecond timestamp.
#[must_use]
pub fn iso8601_utc(ms: u64) -> String {
    let t = civil_from_ms(ms);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

/// `YYYYMMDD-HHMMSS` for a unix millisecond timestamp (file-system safe).
#[must_use]
pub fn compact_utc(ms: u64) -> String {
    let t = civil_from_ms(ms);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_time_matches_known_instants() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z", "unix epoch");
        assert_eq!(iso8601_utc(1_700_000_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(
            iso8601_utc(951_782_400_000),
            "2000-02-29T00:00:00Z",
            "leap day"
        );
        assert_eq!(iso8601_utc(86_399_999), "1970-01-01T23:59:59Z");
        assert_eq!(compact_utc(1_700_000_000_000), "20231114-221320");
    }
}
