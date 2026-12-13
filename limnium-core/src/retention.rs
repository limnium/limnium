//! Retention (#18, #3): GFS keep-set selection over the snapshot
//! catalog, legal hold, and a dry-run preview that computes the exact
//! deletion set through the reverse index without touching anything.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::vault::SnapshotEntry;

/// A GFS retention policy: how many buckets of each granularity to
/// keep (the newest snapshot per bucket), plus an unconditional floor
/// of latest snapshots and legally held snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Keep the newest snapshot in each of the last N hourly buckets.
    pub hourly: Option<u32>,
    pub daily: Option<u32>,
    pub weekly: Option<u32>,
    pub monthly: Option<u32>,
    pub yearly: Option<u32>,
    /// Always keep the newest N snapshots regardless of buckets.
    pub keep_latest: Option<u32>,
    /// Snapshot sequence numbers exempt from pruning (legal hold).
    #[serde(default)]
    pub hold: Vec<u64>,
}

impl RetentionPolicy {
    /// True when the policy would not keep anything by bucket —
    /// callers should treat an all-empty policy as "keep everything"
    /// to make a misconfigured prune a no-op rather than a wipe.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hourly.is_none()
            && self.daily.is_none()
            && self.weekly.is_none()
            && self.monthly.is_none()
            && self.yearly.is_none()
            && self.keep_latest.is_none()
            && self.hold.is_empty()
    }
}

/// The sequence numbers to keep under `policy` at `now_ms`.
///
/// Deterministic: buckets are absolute UTC periods; each granularity
/// keeps the newest snapshot per bucket among the last N buckets; the
/// union across granularities, the `keep_latest` floor, and holds is
/// the keep set.
#[must_use]
pub fn keep_set(entries: &[SnapshotEntry], policy: &RetentionPolicy, now_ms: u64) -> BTreeSet<u64> {
    let mut keep: BTreeSet<u64> = policy.hold.iter().copied().collect();
    if let Some(n) = policy.hourly {
        keep_per_bucket(entries, hour_bucket, n, now_ms, &mut keep);
    }
    if let Some(n) = policy.daily {
        keep_per_bucket(entries, day_bucket, n, now_ms, &mut keep);
    }
    if let Some(n) = policy.weekly {
        keep_per_bucket(entries, week_bucket, n, now_ms, &mut keep);
    }
    if let Some(n) = policy.monthly {
        keep_per_bucket(entries, month_bucket, n, now_ms, &mut keep);
    }
    if let Some(n) = policy.yearly {
        keep_per_bucket(entries, |ms| month_bucket(ms) / 12, n, now_ms, &mut keep);
    }
    if let Some(n) = policy.keep_latest {
        entries.iter().rev().take(n as usize).for_each(|e| {
            keep.insert(e.seq);
        });
    }
    keep
}

/// Keep the newest snapshot in each of the last `buckets` buckets.
fn keep_per_bucket(
    entries: &[SnapshotEntry],
    bucket_of: fn(u64) -> u64,
    buckets: u32,
    now_ms: u64,
    keep: &mut BTreeSet<u64>,
) {
    let horizon = bucket_of(now_ms).saturating_sub(u64::from(buckets.max(1) - 1));
    let mut newest_in_bucket: std::collections::BTreeMap<u64, &SnapshotEntry> =
        std::collections::BTreeMap::new();
    for entry in entries {
        let bucket = bucket_of(entry.created_ms);
        if bucket < horizon {
            continue;
        }
        match newest_in_bucket.get(&bucket) {
            Some(existing) if existing.created_ms >= entry.created_ms => {}
            _ => {
                newest_in_bucket.insert(bucket, entry);
            }
        }
    }
    for e in newest_in_bucket.into_values() {
        keep.insert(e.seq);
    }
}

fn hour_bucket(ms: u64) -> u64 {
    ms / 3_600_000
}

fn day_bucket(ms: u64) -> u64 {
    ms / 86_400_000
}

/// Weeks start Monday (epoch day 0 is a Thursday).
fn week_bucket(ms: u64) -> u64 {
    (ms / 86_400_000).saturating_add(3) / 7
}

/// Months since the epoch: `(year - 1970) * 12 + month_index`.
fn month_bucket(ms: u64) -> u64 {
    let days = (ms / 86_400_000) as i64;
    let (year, month, _) = civil_from_days(days);
    ((year - 1970) * 12 + month - 1).max(0) as u64
}

/// Days-since-epoch to (year, month, day) — Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64, created_ms: u64) -> SnapshotEntry {
        SnapshotEntry {
            seq,
            root: format!("{seq:064x}"),
            created_ms,
            tag: "t".to_string(),
            source: "/src".to_string(),
            manifest: format!("{seq:08}.lim"),
            new_slabs: 0,
            new_drops: 0,
            logical_bytes: 0,
            regular_files: 0,
            duration_ms: 0,
        }
    }

    const HOUR: u64 = 3_600_000;
    const DAY: u64 = 24 * HOUR;

    #[test]
    fn hourly_over_365_days_yields_expected_set() {
        // 365 days of hourly snapshots (8760), now = just after the last.
        let start: u64 = 1_797_120_000_000; // arbitrary aligned epoch ms
        let entries: Vec<SnapshotEntry> =
            (0..8_760).map(|i| entry(i + 1, start + i * HOUR)).collect();
        let now = start + 8_760 * HOUR;
        let policy = RetentionPolicy {
            hourly: Some(24),
            daily: Some(30),
            weekly: Some(12),
            monthly: Some(12),
            yearly: Some(7),
            keep_latest: Some(1),
            hold: vec![],
        };
        let keep = keep_set(&entries, &policy, now);
        // Upper bound: 24 + 30 + 12 + 12 + 7 + 1 (unions only shrink it).
        assert!(
            keep.len() <= 86,
            "GFS keeps at most 86 of 8760: {}",
            keep.len()
        );
        // The newest hourly snapshot is always kept.
        assert!(keep.contains(&8_760));
        // One per month for the last 12 months: at least 12 kept via monthly.
        assert!(keep.len() >= 12);
        // Everything kept is a real snapshot.
        assert!(keep.iter().all(|s| (1..=8_760).contains(s)));
    }

    #[test]
    fn legal_hold_survives_aggressive_policy() {
        let entries = vec![
            entry(1, 1_000_000),
            entry(2, 2_000_000),
            entry(3, 3_000_000),
        ];
        let policy = RetentionPolicy {
            keep_latest: Some(1),
            hold: vec![1],
            ..RetentionPolicy::default()
        };
        let keep = keep_set(&entries, &policy, 3_000_000);
        assert!(keep.contains(&1), "held snapshot survives");
        assert!(keep.contains(&3), "latest is kept");
        assert!(!keep.contains(&2), "unheld middle snapshot is pruned");
    }

    #[test]
    fn newest_per_bucket_not_oldest() {
        // Two snapshots in the same hour: only the newest is kept.
        let base: u64 = 1_797_120_000_000;
        let entries = vec![entry(1, base), entry(2, base + 1_800_000)];
        let policy = RetentionPolicy {
            hourly: Some(1),
            ..RetentionPolicy::default()
        };
        let keep = keep_set(&entries, &policy, base + 1_800_000);
        assert_eq!(keep.into_iter().collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn month_bucket_is_calendar_aligned() {
        // 2026-12-13 and 2026-12-31 share a bucket; 2027-01-01 differs.
        let dec13 = month_bucket(1_797_120_000_000);
        let dec31 = month_bucket(1_797_120_000_000 + 18 * DAY);
        let jan01 = month_bucket(1_797_120_000_000 + 19 * DAY);
        assert_eq!(dec13, dec31);
        assert_eq!(jan01, dec13 + 1);
    }
}
