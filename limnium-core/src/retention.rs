//! Retention (#18, #3): GFS keep-set selection over the snapshot
//! catalog, legal hold, per-path rules, and a dry-run preview that
//! computes the exact deletion set through the reverse index without
//! touching anything.
//!
//! ## Per-path rule semantics
//!
//! A rule's `path` is matched against each snapshot's **source path**
//! (the canonical tree root recorded on the catalog entry) — the unit
//! prune can actually keep or delete, since a snapshot is one tree.
//!
//! * A pattern without glob metacharacters is a path prefix on
//!   component boundaries. An absolute prefix (`/data/db`) matches from
//!   the root; a relative prefix (`db`) matches at any component
//!   boundary (so `db` matches `/data/db` and `/data/db/prod` but not
//!   `/data/db2`).
//! * A pattern containing `*` (any sequence, including `/`) or `?`
//!   (one character) is matched as a glob against the whole source
//!   path; a relative glob is also tried at every component boundary.
//!
//! A snapshot's **effective policy** is the first rule (in declaration
//! order) whose pattern matches its source path; snapshots matching no
//! rule use the global GFS fields. Buckets and `keep_latest` are
//! evaluated **within each rule's group** using the same absolute UTC
//! bucket math as the global policy, so a rule never steals buckets
//! from another rule. A rule with no GFS field of its own falls back
//! to the global policy (safe default); an empty policy anywhere keeps
//! everything rather than wiping. Legal holds (`hold` on the global
//! policy or on any rule) are unconditional: a held snapshot is never
//! pruned regardless of which rule matches it.
//!
//! When `paths` is empty the behavior is exactly the pre-#18 global
//! GFS policy.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::vault::SnapshotEntry;

/// A GFS retention policy: how many buckets of each granularity to
/// keep (the newest snapshot per bucket), plus an unconditional floor
/// of latest snapshots, legally held snapshots, and per-path rules.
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
    /// Per-path rules: snapshots whose source path matches a rule use
    /// that rule's policy instead of the global GFS fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PathRule>,
}

/// One per-path retention rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathRule {
    /// Path prefix or glob matched against snapshot source paths.
    pub path: String,
    /// The policy for snapshots matching `path`; an empty policy
    /// falls back to the global policy.
    pub policy: RetentionPolicy,
}

impl RetentionPolicy {
    /// True when the policy would not keep anything by bucket — a
    /// globally empty policy means "keep everything" to make a
    /// misconfigured prune a no-op rather than a wipe.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.global_is_empty() && self.paths.is_empty()
    }

    /// True when none of the global GFS/hold fields is set (path rules
    /// ignored).
    #[must_use]
    pub fn global_is_empty(&self) -> bool {
        self.hourly.is_none()
            && self.daily.is_none()
            && self.weekly.is_none()
            && self.monthly.is_none()
            && self.yearly.is_none()
            && self.keep_latest.is_none()
            && self.hold.is_empty()
    }

    /// The global fields only (path rules stripped).
    #[must_use]
    pub fn without_paths(&self) -> Self {
        Self {
            hourly: self.hourly,
            daily: self.daily,
            weekly: self.weekly,
            monthly: self.monthly,
            yearly: self.yearly,
            keep_latest: self.keep_latest,
            hold: self.hold.clone(),
            paths: Vec::new(),
        }
    }

    /// Validate the policy shape: rules need a non-empty path and may
    /// not nest further path rules.
    pub fn validate(&self) -> Result<()> {
        for (index, rule) in self.paths.iter().enumerate() {
            if rule.path.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "retention: paths[{index}] has an empty path pattern"
                )));
            }
            if !rule.policy.paths.is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "retention: paths[{index}] ({}) may not contain nested path rules",
                    rule.path
                )));
            }
        }
        Ok(())
    }
}

/// The sequence numbers to keep under `policy` at `now_ms`.
///
/// Deterministic: buckets are absolute UTC periods; each granularity
/// keeps the newest snapshot per bucket among the last N buckets; the
/// union across granularities, the `keep_latest` floor, holds, and
/// per-path rule groups is the keep set.
#[must_use]
pub fn keep_set(entries: &[SnapshotEntry], policy: &RetentionPolicy, now_ms: u64) -> BTreeSet<u64> {
    let mut keep: BTreeSet<u64> = policy.hold.iter().copied().collect();
    // Legal holds from every rule are unconditional.
    for rule in &policy.paths {
        keep.extend(rule.policy.hold.iter().copied());
    }
    if policy.paths.is_empty() {
        apply_gfs(
            &entries.iter().collect::<Vec<_>>(),
            policy,
            now_ms,
            &mut keep,
        );
        return keep;
    }

    // Partition entries by the first matching rule (declaration order).
    let mut groups: Vec<Vec<&SnapshotEntry>> = vec![Vec::new(); policy.paths.len()];
    let mut unmatched: Vec<&SnapshotEntry> = Vec::new();
    for entry in entries {
        match policy
            .paths
            .iter()
            .position(|rule| path_matches(&rule.path, &entry.source))
        {
            Some(index) => groups[index].push(entry),
            None => unmatched.push(entry),
        }
    }
    let global = policy.without_paths();
    apply_effective(&unmatched, &global, now_ms, &mut keep);
    for (rule, group) in policy.paths.iter().zip(groups) {
        let effective = if rule.policy.is_empty() {
            global.clone()
        } else {
            rule.policy.without_paths()
        };
        apply_effective(&group, &effective, now_ms, &mut keep);
    }
    keep
}

/// Apply an effective policy to one group. An empty effective policy
/// keeps the whole group (safe default, never a wipe).
fn apply_effective(
    entries: &[&SnapshotEntry],
    effective: &RetentionPolicy,
    now_ms: u64,
    keep: &mut BTreeSet<u64>,
) {
    if effective.global_is_empty() {
        keep.extend(entries.iter().map(|entry| entry.seq));
        return;
    }
    apply_gfs(entries, effective, now_ms, keep);
}

/// Apply the global GFS buckets and `keep_latest` floor to `entries`.
fn apply_gfs(
    entries: &[&SnapshotEntry],
    policy: &RetentionPolicy,
    now_ms: u64,
    keep: &mut BTreeSet<u64>,
) {
    if let Some(n) = policy.hourly {
        keep_per_bucket(entries, hour_bucket, n, now_ms, keep);
    }
    if let Some(n) = policy.daily {
        keep_per_bucket(entries, day_bucket, n, now_ms, keep);
    }
    if let Some(n) = policy.weekly {
        keep_per_bucket(entries, week_bucket, n, now_ms, keep);
    }
    if let Some(n) = policy.monthly {
        keep_per_bucket(entries, month_bucket, n, now_ms, keep);
    }
    if let Some(n) = policy.yearly {
        keep_per_bucket(entries, |ms| month_bucket(ms) / 12, n, now_ms, keep);
    }
    if let Some(n) = policy.keep_latest {
        entries.iter().rev().take(n as usize).for_each(|e| {
            keep.insert(e.seq);
        });
    }
}

/// Keep the newest snapshot in each of the last `buckets` buckets.
fn keep_per_bucket(
    entries: &[&SnapshotEntry],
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

/// True when `pattern` matches a snapshot source `path`.
///
/// See the module docs for the exact prefix/glob semantics.
#[must_use]
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let pattern = normalize_slashes(pattern.trim())
        .trim_end_matches('/')
        .to_string();
    if pattern.is_empty() {
        return false;
    }
    let path = normalize_slashes(path.trim())
        .trim_end_matches('/')
        .to_string();
    let has_glob = pattern.contains('*') || pattern.contains('?');
    if has_glob {
        if glob_match(&pattern, &path) {
            return true;
        }
        if !pattern.starts_with('/') {
            for (index, ch) in path.char_indices() {
                if ch == '/' && glob_match(&pattern, &path[index + 1..]) {
                    return true;
                }
            }
        }
        return false;
    }
    if pattern.starts_with('/') {
        return path == pattern
            || path
                .strip_prefix(&pattern)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    // Relative prefix: match at any path-component boundary.
    path == pattern
        || path
            .strip_prefix(&pattern)
            .is_some_and(|rest| rest.starts_with('/'))
        || path.contains(&format!("/{pattern}/"))
        || path.ends_with(&format!("/{pattern}"))
}

fn normalize_slashes(text: &str) -> String {
    text.replace('\\', "/")
}

/// Glob match with `*` (any sequence, crossing `/`) and `?` (one
/// character). Iterative DP over chars — deterministic and linear in
/// `pattern_len * text_len`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let mut prev = vec![false; text.len() + 1];
    prev[0] = true;
    for p in &pattern {
        let mut cur = vec![false; text.len() + 1];
        if *p == '*' {
            cur[0] = prev[0];
        }
        for (j, t) in text.iter().enumerate() {
            cur[j + 1] = match p {
                '*' => prev[j + 1] || cur[j],
                '?' => prev[j],
                c => prev[j] && c == t,
            };
        }
        prev = cur;
    }
    prev[text.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64, created_ms: u64) -> SnapshotEntry {
        entry_at(seq, created_ms, "/src")
    }

    fn entry_at(seq: u64, created_ms: u64, source: &str) -> SnapshotEntry {
        SnapshotEntry {
            seq,
            root: format!("{seq:064x}"),
            created_ms,
            tag: "t".to_string(),
            source: source.to_string(),
            manifest: format!("{seq:08}.lim"),
            new_slabs: 0,
            new_drops: 0,
            logical_bytes: 0,
            regular_files: 0,
            duration_ms: 0,
            signature: None,
            excluded_files: 0,
            excluded_bytes: 0,
            snapshot_session: None,
            device: None,
            recovered: false,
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
            paths: vec![],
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
    fn gfs_over_365_day_hourly_history_yields_exact_set() {
        // 2025-01-01T00:00:00Z .. 2025-12-31T23:00:00Z hourly (8760),
        // evaluated at 2026-01-01T00:00:00Z. Expected set computed from
        // the calendar rules: last 24 hourly buckets, last 30 daily
        // buckets, last 12 Monday-aligned weeks, last 12 calendar
        // months, last 7 calendar years, plus keep_latest 1.
        let start: u64 = 1_735_689_600_000;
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
            paths: vec![],
        };
        let keep: Vec<u64> = keep_set(&entries, &policy, now).into_iter().collect();
        let expected: Vec<u64> = vec![
            1416, 2160, 2880, 3624, 4344, 5088, 5832, 6552, 7008, 7176, 7296, 7344, 7512, 7680,
            7848, 8016, 8088, 8112, 8136, 8160, 8184, 8208, 8232, 8256, 8280, 8304, 8328, 8352,
            8376, 8400, 8424, 8448, 8472, 8496, 8520, 8544, 8568, 8592, 8616, 8640, 8664, 8688,
            8712, 8736, 8738, 8739, 8740, 8741, 8742, 8743, 8744, 8745, 8746, 8747, 8748, 8749,
            8750, 8751, 8752, 8753, 8754, 8755, 8756, 8757, 8758, 8759, 8760,
        ];
        assert_eq!(keep, expected, "GFS keep set over 365 days");
        assert_eq!(keep.len(), 67);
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

    #[test]
    fn path_prefix_and_glob_matching() {
        // Absolute prefix: component boundary required.
        assert!(path_matches("/data/databases", "/data/databases"));
        assert!(path_matches("/data/databases", "/data/databases/prod"));
        assert!(path_matches("/data/databases/", "/data/databases/prod"));
        assert!(!path_matches("/data/databases", "/data/databases2"));
        // Relative prefix: any component boundary.
        assert!(path_matches("databases", "/data/databases"));
        assert!(path_matches("databases", "/data/databases/prod"));
        assert!(!path_matches("databases", "/data/databases2"));
        // Glob: * crosses '/', ? one char; relative globs match suffixes.
        assert!(path_matches("/data/*/prod", "/data/databases/prod"));
        assert!(!path_matches("/data/*/prod", "/data/databases/staging"));
        assert!(path_matches("*/media/*", "/Users/me/media/photos"));
        assert!(path_matches("media/20?5", "/Users/me/media/2025"));
        // Windows separators normalize.
        assert!(path_matches("/data/databases", "\\data\\databases\\prod"));
        assert!(!path_matches("", "/data/databases"));
    }

    #[test]
    fn path_rule_overrides_global_policy() {
        // Day 1..=5 at noon; seq 1..=3 are databases, 4..=5 media.
        let base = 1_735_689_600_000;
        let entries = vec![
            entry_at(1, base, "/data/databases/prod"),
            entry_at(2, base + DAY, "/data/databases/prod"),
            entry_at(3, base + 2 * DAY, "/data/databases/prod"),
            entry_at(4, base + 3 * DAY, "/data/media"),
            entry_at(5, base + 4 * DAY, "/data/media"),
        ];
        let now = base + 4 * DAY + HOUR;
        let policy = RetentionPolicy {
            daily: Some(1),
            keep_latest: Some(1),
            paths: vec![PathRule {
                path: "databases".to_string(),
                policy: RetentionPolicy {
                    daily: Some(1),
                    keep_latest: Some(2),
                    ..RetentionPolicy::default()
                },
            }],
            ..RetentionPolicy::default()
        };
        policy.validate().expect("valid policy");
        let keep: Vec<u64> = keep_set(&entries, &policy, now).into_iter().collect();
        // Global (media): keep_latest 1 within its group → seq 5.
        // Databases rule: keep_latest 2 within its group → seq 2, 3.
        assert_eq!(keep, vec![2, 3, 5]);
    }

    #[test]
    fn empty_path_rule_falls_back_to_global_policy() {
        let base = 1_735_689_600_000;
        let entries = vec![
            entry_at(1, base, "/data/databases"),
            entry_at(2, base + DAY, "/data/databases"),
            entry_at(3, base + 2 * DAY, "/data/databases"),
        ];
        let policy = RetentionPolicy {
            keep_latest: Some(1),
            paths: vec![PathRule {
                path: "databases".to_string(),
                policy: RetentionPolicy::default(),
            }],
            ..RetentionPolicy::default()
        };
        let keep: Vec<u64> = keep_set(&entries, &policy, base + 2 * DAY + HOUR)
            .into_iter()
            .collect();
        assert_eq!(
            keep,
            vec![3],
            "empty rule policy inherits global keep_latest"
        );
    }

    #[test]
    fn holds_are_unconditional_across_rules() {
        let base = 1_735_689_600_000;
        let entries = vec![
            entry_at(1, base, "/data/media"),
            entry_at(2, base + DAY, "/data/media"),
            entry_at(3, base + 2 * DAY, "/data/databases"),
            entry_at(4, base + 3 * DAY, "/data/databases"),
        ];
        let policy = RetentionPolicy {
            keep_latest: Some(1),
            hold: vec![1],
            paths: vec![PathRule {
                path: "databases".to_string(),
                policy: RetentionPolicy {
                    keep_latest: Some(1),
                    hold: vec![3],
                    ..RetentionPolicy::default()
                },
            }],
            ..RetentionPolicy::default()
        };
        let keep: Vec<u64> = keep_set(&entries, &policy, base + 3 * DAY + HOUR)
            .into_iter()
            .collect();
        // Global hold 1 survives even though it is in the media group;
        // rule hold 3 survives; group floors keep 2 (media latest) and 4
        // (databases latest).
        assert_eq!(keep, vec![1, 2, 3, 4]);
    }

    #[test]
    fn per_path_rule_keeps_older_history_than_global_would() {
        // Global keeps only the latest snapshot in each group; the
        // databases rule keeps the newest snapshot per day for 30 days,
        // so the three day-spaced db snapshots survive while the older
        // media snapshot is pruned.
        let base = 1_735_689_600_000;
        let entries = vec![
            entry_at(1, base, "/data/media"),
            entry_at(2, base + HOUR, "/data/media"),
            entry_at(3, base, "/data/databases"),
            entry_at(4, base + DAY, "/data/databases"),
            entry_at(5, base + 2 * DAY, "/data/databases"),
        ];
        let policy = RetentionPolicy {
            keep_latest: Some(1),
            paths: vec![PathRule {
                path: "/data/databases".to_string(),
                policy: RetentionPolicy {
                    daily: Some(30),
                    ..RetentionPolicy::default()
                },
            }],
            ..RetentionPolicy::default()
        };
        let keep = keep_set(&entries, &policy, base + 2 * DAY + HOUR);
        assert_eq!(
            keep.into_iter().collect::<Vec<_>>(),
            vec![2, 3, 4, 5],
            "db rule keeps one per day; media keeps only global latest"
        );
    }

    #[test]
    fn policy_validation_rejects_bad_rules() {
        let empty_path = RetentionPolicy {
            paths: vec![PathRule {
                path: "  ".to_string(),
                policy: RetentionPolicy::default(),
            }],
            ..RetentionPolicy::default()
        };
        assert!(empty_path.validate().is_err());
        let nested = RetentionPolicy {
            paths: vec![PathRule {
                path: "databases".to_string(),
                policy: RetentionPolicy {
                    keep_latest: Some(1),
                    paths: vec![PathRule {
                        path: "nested".to_string(),
                        policy: RetentionPolicy::default(),
                    }],
                    ..RetentionPolicy::default()
                },
            }],
            ..RetentionPolicy::default()
        };
        assert!(nested.validate().is_err());
        assert!(RetentionPolicy::default().validate().is_ok());
    }
}
