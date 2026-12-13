//! Human-facing output helpers shared by the CLI and the daemon's
//! log lines.

/// Human byte size, one decimal below 10, integral above.
#[must_use]
pub fn fmt_bytes(bytes: u64) -> String {
    const UNIT: f64 = 1024.0;
    let b = bytes as f64;
    if b >= UNIT.powi(4) {
        format!("{:.1} TB", b / UNIT.powi(4))
    } else if b >= UNIT.powi(3) {
        format!("{:.1} GB", b / UNIT.powi(3))
    } else if b >= UNIT.powi(2) {
        format!("{:.0} MB", b / UNIT.powi(2))
    } else if b >= UNIT {
        format!("{:.0} KB", b / UNIT)
    } else {
        format!("{bytes} B")
    }
}

/// Unix-ms timestamp as an ISO-8601-ish local-agnostic string
/// (`YYYY-MM-DD HH:MM:SS` UTC), no calendar dependency.
#[must_use]
pub fn fmt_time(unix_ms: u64) -> String {
    let secs = (unix_ms / 1_000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Days-since-epoch to (year, month, day) — Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u64, u64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u64, d as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(4_096), "4 KB");
        assert_eq!(fmt_bytes(41_200_000), "39 MB");
        assert_eq!(fmt_bytes(5_200_000_000_000), "4.7 TB");
    }

    #[test]
    fn time_is_stable() {
        // 2026-12-13 00:00:00 UTC.
        assert_eq!(fmt_time(1_797_120_000_000), "2026-12-13 00:00:00");
        assert_eq!(fmt_time(0), "1970-01-01 00:00:00");
    }
}
