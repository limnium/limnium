//! Pure live-volume / time-travel / reclaim form and formatting helpers
//! (#95, #110) — no GPUI types, so everything here is unit-testable
//! without a window.
//!
//! The GUI never implements vault logic: `SpaceForm` only assembles the
//! same requests the CLI builds (`Request::SpaceScan` /
//! `SpaceHistory` / `SpaceDiff` / `SpaceSnapshot` / `SpaceReclaim`) and
//! formats the core reports they return. Reclaim simulation is
//! read-only. Safe cleanup is a two-step, explicitly confirmed flow:
//! build a plan (optionally snapshotting the source into the vault
//! first) → confirm the exact plan id → execute (move to Trash) → undo
//! from the pre-cleanup vault snapshot. The daemon revalidates the plan
//! digest and every file before moving anything.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnium_core::space::{
    CleanupCandidate, CleanupExecuteReport, CleanupPlan, CleanupProjection, FileSizeRow, FileUsage,
    FolderDelta, HistoryReport, ReclaimReport, SnapshotHistoryRow, SourceHistorySummary, SpaceKind,
    SpaceScanReport, TimeTravelReport, UsageNode,
};
use limnium_core::{RetentionPolicy, TierPolicy};

use crate::geometry::fmt_bytes;
use crate::model::{
    CleanupUndoReport, NodeKind, ReclaimRequest, SpaceCleanupExecuteRequest,
    SpaceCleanupPlanRequest, SpaceCleanupUndoRequest, SpaceScanRequest, TreeNode,
};

/// Raw text inputs of the live disk / space view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceForm {
    /// Live directory or volume root to scan.
    pub path: String,
    /// Snapshot history source substring filter.
    pub history_source: String,
    /// Snapshot history newest-N limit.
    pub history_limit: String,
    /// Time-travel diff snapshot bounds and optional subtree.
    pub diff_from: String,
    pub diff_to: String,
    pub diff_path: String,
    /// Reclaim simulation: cleanup source root + candidates.
    pub cleanup_source: String,
    pub candidates: String,
    pub free_bytes: String,
    pub capacity_bytes: String,
    pub growth_window: String,
    /// GFS retention preview fields.
    pub keep_latest: String,
    pub hourly: String,
    pub daily: String,
    pub weekly: String,
    pub monthly: String,
    pub yearly: String,
    /// Optional tier policy horizons (both or neither).
    pub hot_days: String,
    pub warm_days: String,
}

/// One filter/input in the live disk / space view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceField {
    Path,
    HistorySource,
    HistoryLimit,
    DiffFrom,
    DiffTo,
    DiffPath,
    CleanupSource,
    Candidates,
    FreeBytes,
    CapacityBytes,
    GrowthWindow,
    KeepLatest,
    Hourly,
    Daily,
    Weekly,
    Monthly,
    Yearly,
    HotDays,
    WarmDays,
}

impl SpaceField {
    /// Every field in display order (matches the focus-handle array).
    pub const ALL: [SpaceField; 19] = [
        SpaceField::Path,
        SpaceField::HistorySource,
        SpaceField::HistoryLimit,
        SpaceField::DiffFrom,
        SpaceField::DiffTo,
        SpaceField::DiffPath,
        SpaceField::CleanupSource,
        SpaceField::Candidates,
        SpaceField::FreeBytes,
        SpaceField::CapacityBytes,
        SpaceField::GrowthWindow,
        SpaceField::KeepLatest,
        SpaceField::Hourly,
        SpaceField::Daily,
        SpaceField::Weekly,
        SpaceField::Monthly,
        SpaceField::Yearly,
        SpaceField::HotDays,
        SpaceField::WarmDays,
    ];

    /// Index into the app's per-field focus handles.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            SpaceField::Path => 0,
            SpaceField::HistorySource => 1,
            SpaceField::HistoryLimit => 2,
            SpaceField::DiffFrom => 3,
            SpaceField::DiffTo => 4,
            SpaceField::DiffPath => 5,
            SpaceField::CleanupSource => 6,
            SpaceField::Candidates => 7,
            SpaceField::FreeBytes => 8,
            SpaceField::CapacityBytes => 9,
            SpaceField::GrowthWindow => 10,
            SpaceField::KeepLatest => 11,
            SpaceField::Hourly => 12,
            SpaceField::Daily => 13,
            SpaceField::Weekly => 14,
            SpaceField::Monthly => 15,
            SpaceField::Yearly => 16,
            SpaceField::HotDays => 17,
            SpaceField::WarmDays => 18,
        }
    }

    /// Short uppercase label above the input.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            SpaceField::Path => "FOLDER OR VOLUME",
            SpaceField::HistorySource => "SOURCE FILTER",
            SpaceField::HistoryLimit => "NEWEST LIMIT",
            SpaceField::DiffFrom => "FROM SNAPSHOT",
            SpaceField::DiffTo => "TO SNAPSHOT",
            SpaceField::DiffPath => "SUBTREE PATH",
            SpaceField::CleanupSource => "CLEANUP SOURCE",
            SpaceField::Candidates => "CANDIDATES",
            SpaceField::FreeBytes => "FREE BYTES",
            SpaceField::CapacityBytes => "CAPACITY",
            SpaceField::GrowthWindow => "GROWTH WINDOW",
            SpaceField::KeepLatest => "KEEP LATEST",
            SpaceField::Hourly => "HOURLY",
            SpaceField::Daily => "DAILY",
            SpaceField::Weekly => "WEEKLY",
            SpaceField::Monthly => "MONTHLY",
            SpaceField::Yearly => "YEARLY",
            SpaceField::HotDays => "HOT DAYS",
            SpaceField::WarmDays => "WARM DAYS",
        }
    }

    /// Placeholder shown while the field is empty.
    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            SpaceField::Path => "e.g. ~/Downloads or /Volumes/External",
            SpaceField::HistorySource => "path substring (optional)",
            SpaceField::HistoryLimit => "e.g. 20 (optional)",
            SpaceField::DiffFrom => "older snapshot number",
            SpaceField::DiffTo => "newer snapshot number",
            SpaceField::DiffPath => "subtree prefix (optional)",
            SpaceField::CleanupSource => "root candidates must stay inside",
            SpaceField::Candidates => "paths, comma or newline separated",
            SpaceField::FreeBytes => "e.g. 50GB",
            SpaceField::CapacityBytes => "e.g. 1TB",
            SpaceField::GrowthWindow => "snapshots (default 2)",
            SpaceField::KeepLatest => "snapshots to always keep",
            SpaceField::Hourly
            | SpaceField::Daily
            | SpaceField::Weekly
            | SpaceField::Monthly
            | SpaceField::Yearly => "buckets",
            SpaceField::HotDays => "hot horizon days",
            SpaceField::WarmDays => "warm horizon days",
        }
    }

    /// Borrow this field's raw text.
    #[must_use]
    pub fn get(self, form: &SpaceForm) -> &str {
        match self {
            SpaceField::Path => &form.path,
            SpaceField::HistorySource => &form.history_source,
            SpaceField::HistoryLimit => &form.history_limit,
            SpaceField::DiffFrom => &form.diff_from,
            SpaceField::DiffTo => &form.diff_to,
            SpaceField::DiffPath => &form.diff_path,
            SpaceField::CleanupSource => &form.cleanup_source,
            SpaceField::Candidates => &form.candidates,
            SpaceField::FreeBytes => &form.free_bytes,
            SpaceField::CapacityBytes => &form.capacity_bytes,
            SpaceField::GrowthWindow => &form.growth_window,
            SpaceField::KeepLatest => &form.keep_latest,
            SpaceField::Hourly => &form.hourly,
            SpaceField::Daily => &form.daily,
            SpaceField::Weekly => &form.weekly,
            SpaceField::Monthly => &form.monthly,
            SpaceField::Yearly => &form.yearly,
            SpaceField::HotDays => &form.hot_days,
            SpaceField::WarmDays => &form.warm_days,
        }
    }

    /// Mutably borrow this field's raw text.
    pub fn get_mut(self, form: &mut SpaceForm) -> &mut String {
        match self {
            SpaceField::Path => &mut form.path,
            SpaceField::HistorySource => &mut form.history_source,
            SpaceField::HistoryLimit => &mut form.history_limit,
            SpaceField::DiffFrom => &mut form.diff_from,
            SpaceField::DiffTo => &mut form.diff_to,
            SpaceField::DiffPath => &mut form.diff_path,
            SpaceField::CleanupSource => &mut form.cleanup_source,
            SpaceField::Candidates => &mut form.candidates,
            SpaceField::FreeBytes => &mut form.free_bytes,
            SpaceField::CapacityBytes => &mut form.capacity_bytes,
            SpaceField::GrowthWindow => &mut form.growth_window,
            SpaceField::KeepLatest => &mut form.keep_latest,
            SpaceField::Hourly => &mut form.hourly,
            SpaceField::Daily => &mut form.daily,
            SpaceField::Weekly => &mut form.weekly,
            SpaceField::Monthly => &mut form.monthly,
            SpaceField::Yearly => &mut form.yearly,
            SpaceField::HotDays => &mut form.hot_days,
            SpaceField::WarmDays => &mut form.warm_days,
        }
    }
}

/// Which action Enter in a field triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceSubmit {
    Scan,
    History,
    Diff,
    Reclaim,
}

/// Enter in a field runs the action that owns the field.
#[must_use]
pub const fn submit_target(field: SpaceField) -> SpaceSubmit {
    match field {
        SpaceField::Path => SpaceSubmit::Scan,
        SpaceField::HistorySource | SpaceField::HistoryLimit => SpaceSubmit::History,
        SpaceField::DiffFrom | SpaceField::DiffTo | SpaceField::DiffPath => SpaceSubmit::Diff,
        _ => SpaceSubmit::Reclaim,
    }
}

fn optional_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn parse_optional_u32(label: &str, text: &str) -> Result<Option<u32>, String> {
    let Some(trimmed) = optional_text(text) else {
        return Ok(None);
    };
    trimmed
        .parse::<u32>()
        .map(Some)
        .map_err(|_| format!("{label} must be a whole number"))
}

fn parse_optional_size(label: &str, text: &str) -> Result<Option<u64>, String> {
    let Some(trimmed) = optional_text(text) else {
        return Ok(None);
    };
    limnium_core::parse_size(&trimmed)
        .map(Some)
        .map_err(|error| format!("{label}: {error}"))
}

/// Parse cleanup candidate paths separated by newlines or commas.
/// Blank lines and `#` comment lines are ignored.
#[must_use]
pub fn parse_candidates(text: &str) -> Vec<CleanupCandidate> {
    text.split(['\n', ','])
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|path| CleanupCandidate::new(path, ""))
        .collect()
}

impl SpaceForm {
    /// Build a live-scan request (`Request::SpaceScan`) with the CLI
    /// default summary depth and rollup size.
    pub fn build_scan(&self, home: Option<&Path>) -> Result<SpaceScanRequest, String> {
        let raw = self.path.trim();
        if raw.is_empty() {
            return Err("enter a folder or volume path first".to_string());
        }
        Ok(SpaceScanRequest {
            path: crate::model::expand_home(raw, home),
            ..SpaceScanRequest::default()
        })
    }

    /// Build a snapshot history request (`Request::SpaceHistory`).
    pub fn build_history(&self) -> Result<(Option<String>, Option<usize>), String> {
        let source = optional_text(&self.history_source);
        let limit = match optional_text(&self.history_limit) {
            None => None,
            Some(text) => {
                let limit = text
                    .parse::<usize>()
                    .map_err(|_| "newest limit must be a whole number".to_string())?;
                if limit == 0 {
                    return Err("newest limit must be at least 1".to_string());
                }
                Some(limit)
            }
        };
        Ok((source, limit))
    }

    /// Build a time-travel diff request (`Request::SpaceDiff`).
    pub fn build_diff(&self) -> Result<(u64, u64, Option<String>), String> {
        let parse_seq = |label: &str, text: &str| -> Result<u64, String> {
            let trimmed = text.trim().trim_start_matches('#');
            if trimmed.is_empty() {
                return Err(format!("enter the {label} snapshot number first"));
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| format!("{label} snapshot must be a whole number"))
        };
        let from = parse_seq("from", &self.diff_from)?;
        let to = parse_seq("to", &self.diff_to)?;
        Ok((from, to, optional_text(&self.diff_path)))
    }

    /// Build a read-only reclaim simulation request
    /// (`Request::SpaceReclaim`). Empty retention fields mean "keep
    /// everything"; the simulation never mutates the vault or live files.
    pub fn build_reclaim(&self, home: Option<&Path>) -> Result<ReclaimRequest, String> {
        let retention = RetentionPolicy {
            hourly: parse_optional_u32("hourly buckets", &self.hourly)?,
            daily: parse_optional_u32("daily buckets", &self.daily)?,
            weekly: parse_optional_u32("weekly buckets", &self.weekly)?,
            monthly: parse_optional_u32("monthly buckets", &self.monthly)?,
            yearly: parse_optional_u32("yearly buckets", &self.yearly)?,
            keep_latest: parse_optional_u32("keep-latest", &self.keep_latest)?,
            hold: Vec::new(),
            paths: Vec::new(),
        };
        let source =
            optional_text(&self.cleanup_source).map(|path| crate::model::expand_home(&path, home));
        let candidates = parse_candidates(&self.candidates);
        let free_bytes = parse_optional_size("free bytes", &self.free_bytes)?;
        let capacity_bytes = parse_optional_size("capacity", &self.capacity_bytes)?;
        let growth_window = match optional_text(&self.growth_window) {
            None => None,
            Some(text) => {
                let window = text
                    .parse::<usize>()
                    .map_err(|_| "growth window must be a whole number".to_string())?;
                if window < 2 {
                    return Err("growth window must be at least 2 snapshots".to_string());
                }
                Some(window)
            }
        };
        let tier_policy = match (
            optional_text(&self.hot_days),
            optional_text(&self.warm_days),
        ) {
            (None, None) => None,
            (Some(hot), Some(warm)) => {
                let parse_days = |label: &str, text: &str| -> Result<u32, String> {
                    text.parse::<u32>()
                        .map_err(|_| format!("{label} must be a whole number of days"))
                };
                let policy = TierPolicy {
                    hot_days: parse_days("hot days", &hot)?,
                    warm_days: parse_days("warm days", &warm)?,
                };
                policy.validate().map_err(|error| error.to_string())?;
                Some(policy)
            }
            _ => {
                return Err(
                    "enter both hot and warm days, or leave both empty to use the vault tier policy"
                        .to_string(),
                );
            }
        };
        Ok(ReclaimRequest {
            retention,
            source,
            candidates,
            tier_policy,
            free_bytes,
            capacity_bytes,
            growth_window,
        })
    }

    /// Build a vault-backed safe cleanup plan request
    /// (`Request::SpaceCleanupPlan`) from the cleanup source and candidate
    /// text. Requires an explicit source and at least one candidate;
    /// `~/` expansion matches the scan request. Building the plan never
    /// moves files.
    pub fn build_cleanup_plan(
        &self,
        backup: bool,
        tag: Option<&str>,
        home: Option<&Path>,
    ) -> Result<SpaceCleanupPlanRequest, String> {
        let source = optional_text(&self.cleanup_source)
            .map(|path| crate::model::expand_home(&path, home))
            .ok_or_else(|| "enter a cleanup source folder first".to_string())?;
        let candidates: Vec<CleanupCandidate> = parse_candidates(&self.candidates)
            .into_iter()
            .map(|mut candidate| {
                candidate.path = crate::model::expand_home(&candidate.path, home);
                candidate
            })
            .collect();
        if candidates.is_empty() {
            return Err("enter at least one cleanup candidate path first".to_string());
        }
        let tag = tag
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        Ok(SpaceCleanupPlanRequest {
            source,
            candidates,
            reason: None,
            selector: None,
            backup,
            tag,
            dry_run: false,
        })
    }
}

// ---------------------------------------------------------------------------
// Live-disk reveal / open path resolution
// ---------------------------------------------------------------------------

/// Normalize a report-format path into `(drive, absolute, components)`.
/// Both `/` and `\` are accepted as separators; empty and `.` components
/// are skipped; any parent (`..`) component rejects the path outright.
fn split_report_path(path: &str) -> Option<(Option<String>, bool, Vec<String>)> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    let bytes = normalized.as_bytes();
    let (drive, rest) = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        (Some(normalized[..2].to_ascii_lowercase()), &normalized[2..])
    } else {
        (None, normalized.as_str())
    };
    let absolute = drive.is_some() || rest.starts_with('/');
    let mut parts = Vec::new();
    for part in rest.split('/') {
        if part == ".." {
            return None;
        }
        if !part.is_empty() && part != "." {
            parts.push(part.to_string());
        }
    }
    Some((drive, absolute, parts))
}

/// Resolve a live scan report entry against its scan `root`: report
/// entries are normally relative (`/`-joined) paths, and an absolute
/// entry is accepted only when it lies inside `root`. Returns `None`
/// for empty entries, `..` components, absolute paths outside the root,
/// symlinks that resolve outside the root, and paths that no longer
/// exist on disk. Backslash separators are accepted so a report moved
/// across platforms still resolves.
#[must_use]
pub fn resolve_live_path(root: &str, entry: &str) -> Option<PathBuf> {
    let (root_drive, root_absolute, root_parts) = split_report_path(root)?;
    let (entry_drive, entry_absolute, entry_parts) = split_report_path(entry)?;
    if entry_parts.is_empty() {
        return None;
    }
    let root_path = Path::new(root.trim());
    let candidate = if entry_absolute {
        if entry_drive != root_drive {
            return None;
        }
        if !root_absolute || root_parts.len() > entry_parts.len() {
            return None;
        }
        if root_parts
            .iter()
            .zip(entry_parts.iter())
            .any(|(root_part, entry_part)| root_part != entry_part)
        {
            return None;
        }
        let mut path = root_path.to_path_buf();
        for part in &entry_parts[root_parts.len()..] {
            path.push(part);
        }
        path
    } else {
        let mut path = root_path.to_path_buf();
        for part in &entry_parts {
            path.push(part);
        }
        path
    };
    let canonical_root = root_path.canonicalize().ok()?;
    let canonical_candidate = candidate.canonicalize().ok()?;
    if !canonical_candidate.starts_with(&canonical_root) {
        return None;
    }
    Some(candidate)
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// Headline for a live or snapshot scan report.
#[must_use]
pub fn scan_headline(report: &SpaceScanReport) -> String {
    let scope = match report.snapshot_seq {
        Some(seq) => format!("snapshot #{seq} · {}", report.root),
        None => report.root.clone(),
    };
    format!(
        "{scope} · {} logical · {} unique · {} allocated",
        fmt_bytes(report.logical_bytes),
        fmt_bytes(report.unique_bytes),
        fmt_bytes(report.allocated_bytes)
    )
}

/// Counts line: files, directories, symlinks, hardlinks, other.
#[must_use]
pub fn scan_counts_line(report: &SpaceScanReport) -> String {
    format!(
        "{} files · {} folders · {} symlinks · {} other · {} hardlink duplicate(s) saving {}",
        report.files,
        report.dirs,
        report.symlinks,
        report.other,
        report.hardlink_duplicates,
        fmt_bytes(report.hardlink_saved_bytes)
    )
}

/// Honest warning flags for bounded/partial scans.
#[must_use]
pub fn scan_flags(report: &SpaceScanReport) -> Vec<String> {
    let mut flags = Vec::new();
    if report.depth_limited {
        flags.push("depth limited".to_string());
    }
    if report.truncated {
        flags.push("truncated — entry cap reached".to_string());
    }
    if !report.errors.is_empty() {
        flags.push(format!("{} unreadable path(s)", report.errors.len()));
    }
    flags
}

/// One line for a scan issue (`path: error`).
#[must_use]
pub fn scan_issue_line(issue: &limnium_core::space::ScanIssue) -> String {
    format!("{}: {}", issue.path, issue.error)
}

/// True when a live scan report carries permission-denied evidence that an
/// opt-in elevated re-scan could address (#160). Snapshot reports are never
/// eligible — they are manifest-only and never touch live permissions.
#[must_use]
pub fn elevation_eligible(report: &SpaceScanReport) -> bool {
    if report.snapshot_seq.is_some() {
        return false;
    }
    report.privilege_hint.is_some()
        || limnium_core::space::privilege_hint_for_errors(
            report.errors.iter().map(|issue| issue.error.as_str()),
        )
        .is_some()
}

/// Whether the "Scan as administrator…" action is offered: an
/// elevation-eligible live report on a build with the privilege shim active.
#[must_use]
pub fn elevation_action_visible(report: &SpaceScanReport, shim_active: bool) -> bool {
    shim_active && elevation_eligible(report)
}

/// Visible badge/banner marking a report produced by an elevated (read-only)
/// scan; `None` when the report came from a normal unprivileged scan.
#[must_use]
pub const fn elevated_scan_badge(elevated: bool) -> Option<&'static str> {
    if elevated {
        Some("ELEVATED SCAN — read-only, run with administrator privileges")
    } else {
        None
    }
}

/// Directory row: name, logical/unique bytes, file count, hardlink note.
#[must_use]
pub fn directory_row_line(node: &UsageNode) -> String {
    let mut line = format!(
        "{} · {} logical · {} unique · {} file(s)",
        node.name,
        fmt_bytes(node.logical_bytes),
        fmt_bytes(node.unique_bytes),
        node.files
    );
    if node.hardlink_duplicates > 0 {
        let _ = write!(
            line,
            " · {} hardlink(s) saved {}",
            node.hardlink_duplicates,
            fmt_bytes(node.hardlink_saved_bytes)
        );
    }
    line
}

/// Largest-file row: path, logical size, allocated bytes, hardlink note.
#[must_use]
pub fn file_row_line(file: &FileUsage) -> String {
    let mut line = format!(
        "{} · {} logical · {} allocated",
        file.path,
        fmt_bytes(file.size),
        fmt_bytes(file.allocated_bytes)
    );
    if file.hardlink_duplicate {
        line.push_str(" · hardlink duplicate");
    }
    line
}

/// Headline for a snapshot history report.
#[must_use]
pub fn history_headline(report: &HistoryReport) -> String {
    format!(
        "{} snapshot(s) across {} source(s)",
        report.snapshots.len(),
        report.sources.len()
    )
}

/// One history row: snapshot id/tag/source, bytes, delta, files, time.
#[must_use]
pub fn history_row_line(row: &SnapshotHistoryRow) -> String {
    let tag = if row.tag.is_empty() {
        "—".to_string()
    } else {
        row.tag.clone()
    };
    format!(
        "#{} {} · {} · {} · Δ {} · {} file(s) · {}",
        row.seq,
        tag,
        row.source,
        fmt_bytes(row.logical_bytes),
        signed_bytes(row.delta_logical_bytes),
        row.regular_files,
        limnium_cli::fmtutil::fmt_time(row.created_ms)
    )
}

/// One source rollup row: first → latest size, growth, snapshot count.
#[must_use]
pub fn source_history_line(summary: &SourceHistorySummary) -> String {
    format!(
        "{} · {} snapshot(s) · #{} → #{} · {} → {} · growth {}",
        summary.source,
        summary.snapshots,
        summary.first_seq,
        summary.latest_seq,
        fmt_bytes(summary.first_logical_bytes),
        fmt_bytes(summary.latest_logical_bytes),
        signed_bytes(summary.growth_bytes)
    )
}

/// Signed byte delta (`+1 MB`, `-2 MB`, `0 B`).
#[must_use]
pub fn signed_bytes(delta: i64) -> String {
    match delta.cmp(&0) {
        std::cmp::Ordering::Equal => fmt_bytes(0),
        std::cmp::Ordering::Greater => format!("+{}", fmt_bytes(delta.unsigned_abs())),
        std::cmp::Ordering::Less => format!("-{}", fmt_bytes(delta.unsigned_abs())),
    }
}

/// Headline for a time-travel diff report.
#[must_use]
pub fn diff_headline(report: &TimeTravelReport) -> String {
    let mut line = format!(
        "snapshot #{} → #{} · Δ {} · {} added · {} changed · {} removed",
        report.from,
        report.to,
        signed_bytes(report.delta_bytes),
        report.added,
        report.changed,
        report.removed
    );
    if let Some(path) = &report.path {
        let _ = write!(line, " · path {path}");
    }
    line
}

/// Byte breakdown for a diff: added/removed/grown/shrunk.
#[must_use]
pub fn diff_bytes_line(report: &TimeTravelReport) -> String {
    format!(
        "added {} · removed {} · grown {} · shrunk {}",
        fmt_bytes(report.added_bytes),
        fmt_bytes(report.removed_bytes),
        fmt_bytes(report.grown_bytes),
        fmt_bytes(report.shrunk_bytes)
    )
}

/// Folder delta row: path, signed delta, added/removed bytes, entries.
#[must_use]
pub fn folder_delta_line(delta: &FolderDelta) -> String {
    format!(
        "{} · Δ {} · +{} / -{} · {} changed entr{}",
        delta.path,
        signed_bytes(delta.delta_bytes),
        fmt_bytes(delta.added_bytes),
        fmt_bytes(delta.removed_bytes),
        delta.changed_entries,
        if delta.changed_entries == 1 {
            "y"
        } else {
            "ies"
        }
    )
}

/// Largest-file row in a snapshot diff.
#[must_use]
pub fn file_size_row_line(row: &FileSizeRow) -> String {
    format!("{} · {}", row.path, fmt_bytes(row.size))
}

/// One diff entry line (`path · change · Δ ...`).
#[must_use]
pub fn diff_entry_line(entry: &limnium_core::DiffEntry) -> String {
    let change = match entry.change {
        limnium_core::DiffChange::Added => "added",
        limnium_core::DiffChange::Removed => "removed",
        limnium_core::DiffChange::Changed => "changed",
    };
    format!(
        "{} · {} · Δ {}",
        entry.path,
        change,
        signed_bytes(entry.delta_bytes)
    )
}

/// Headline for a reclaim simulation report (always a simulation).
#[must_use]
pub fn reclaim_headline(report: &ReclaimReport) -> String {
    format!(
        "simulation only · {} reclaimable now ({} live + {} vault) · {} deferred · restore epochs {} affected / {} remaining",
        fmt_bytes(report.total_bytes_reclaimable_now),
        fmt_bytes(report.live_bytes_reclaimable_now),
        fmt_bytes(report.vault_bytes_reclaimable_now),
        fmt_bytes(report.vault_bytes_reclaimable_deferred),
        report.restore_epochs_affected,
        report.restore_epochs_remaining
    )
}

/// Retention projection lines.
#[must_use]
pub fn retention_lines(report: &ReclaimReport) -> Vec<String> {
    let retention = &report.retention;
    let mut lines = vec![if retention.policy_applied {
        format!(
            "retention policy: {} snapshot(s) total · {} kept · {} deleted",
            retention.snapshots_total, retention.snapshots_kept, retention.snapshots_deleted
        )
    } else {
        format!(
            "retention policy: none applied (empty policy keeps all {} snapshot(s))",
            retention.snapshots_total
        )
    }];
    if retention.policy_applied {
        let join = |values: &[u64]| -> String {
            if values.is_empty() {
                "—".to_string()
            } else {
                values
                    .iter()
                    .map(|seq| format!("#{seq}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        };
        lines.push(format!(
            "kept snapshots: {} · deleted: {}",
            join(&retention.kept_seqs),
            join(&retention.deleted_seqs)
        ));
        lines.push(format!(
            "{} dead drop(s) · {} dead slab(s) · {} reclaimable now · {} behind cold tombstones",
            retention.dead_drops,
            retention.dead_slabs,
            fmt_bytes(retention.reclaimed_bytes_now),
            fmt_bytes(retention.pending_reclaim_bytes)
        ));
    }
    lines.push(format!(
        "restore epochs: {} affected · {} remaining",
        report.restore_epochs_affected, report.restore_epochs_remaining
    ));
    lines
}

/// Cleanup candidate projection lines (read-only preview).
#[must_use]
pub fn cleanup_lines(cleanup: &CleanupProjection) -> Vec<String> {
    let mut lines = vec![format!(
        "cleanup preview: {} eligible of {} candidate(s) · {} reclaimable · {} rejected · {} missing",
        cleanup.eligible_count,
        cleanup.total_candidates,
        fmt_bytes(cleanup.eligible_bytes),
        cleanup.rejected_count,
        cleanup.missing_count
    )];
    if let Some(source) = &cleanup.source {
        lines.push(format!("cleanup source: {source}"));
    }
    for candidate in &cleanup.candidates {
        let mut line = format!(
            "{} · {} · {} · {}",
            candidate.path,
            candidate.status,
            fmt_bytes(candidate.reclaimable_bytes),
            if candidate.size == candidate.reclaimable_bytes {
                format!("size {}", fmt_bytes(candidate.size))
            } else {
                format!("size {} · hardlink duplicate", fmt_bytes(candidate.size))
            }
        );
        if !candidate.reason.is_empty() {
            let _ = write!(line, " · {}", candidate.reason);
        }
        if let Some(detail) = &candidate.detail {
            let _ = write!(line, " · {detail}");
        }
        lines.push(line);
    }
    lines
}

/// Tier projection lines.
#[must_use]
pub fn tier_lines(report: &ReclaimReport) -> Vec<String> {
    match &report.tier {
        Some(tier) => vec![
            format!(
                "tier policy: hot ≤ {} d · warm ≤ {} d · {} transition(s) moving {}",
                tier.policy.hot_days,
                tier.policy.warm_days,
                tier.transitions,
                fmt_bytes(tier.moved_bytes)
            ),
            format!(
                "tier cost: ${:.2} → ${:.2} / month (Δ ${:+.2})",
                tier.before_monthly_usd, tier.after_monthly_usd, tier.monthly_delta_usd
            ),
        ],
        None => vec!["tier projection: omitted".to_string()],
    }
}

/// Cost projection lines.
#[must_use]
pub fn cost_lines(report: &ReclaimReport) -> Vec<String> {
    let costs = &report.costs;
    vec![
        format!(
            "monthly cost: ${:.2} → ${:.2} · saving ${:.2} ({} vault bytes reclaimed)",
            costs.current_monthly_usd,
            costs.projected_monthly_usd,
            costs.monthly_savings_usd,
            fmt_bytes(costs.vault_bytes_reclaimed)
        ),
        format!("cost basis: {}", costs.basis),
    ]
}

/// Disk-fill forecast and per-source growth lines.
#[must_use]
pub fn fill_lines(report: &ReclaimReport) -> Vec<String> {
    let fill = &report.fill;
    let mut lines = Vec::new();
    let mut forecast = format!(
        "growth: {}/day",
        fmt_bytes(fill.observed_bytes_per_day.max(0.0) as u64)
    );
    if let Some(free) = fill.free_bytes {
        let _ = write!(forecast, " · free {}", fmt_bytes(free));
    }
    if let Some(capacity) = fill.capacity_bytes {
        let _ = write!(forecast, " · capacity {}", fmt_bytes(capacity));
    }
    match fill.days_to_full {
        Some(days) => {
            let _ = write!(forecast, " · fills in {days:.1} day(s)");
        }
        None => forecast.push_str(" · no fill projection"),
    }
    lines.push(forecast);
    for growth in &report.growth {
        lines.push(format!(
            "{} · #{} → #{} · {} snapshot(s) · Δ {} · {}/day",
            growth.source,
            growth.first_seq,
            growth.last_seq,
            growth.snapshots,
            signed_bytes(growth.bytes_grown),
            fmt_bytes(growth.bytes_per_day.max(0.0) as u64)
        ));
    }
    lines
}

/// All reclaim simulation notes (including the "simulation only" guard).
#[must_use]
pub fn reclaim_notes(report: &ReclaimReport) -> Vec<String> {
    report.notes.clone()
}

// ---------------------------------------------------------------------------
// Live volume sunburst conversion
// ---------------------------------------------------------------------------

fn usage_node_label(node: &UsageNode) -> String {
    if !node.name.is_empty() {
        node.name.clone()
    } else if !node.path.is_empty() {
        node.path.clone()
    } else {
        "(root)".to_string()
    }
}

/// Convert one core `UsageNode` subtree into the sunburst `TreeNode`
/// shape (`FileNode`). Sizes are `logical_bytes` — the same measure as
/// the snapshot explorer and the scan headline — and children keep the
/// report's deterministic order (bytes desc, path asc). Live scans have
/// no snapshot carry-forward information, so `carried_ratio` is 0.0;
/// symlinks and other specials become leaf `File` nodes because
/// `FileNode` has no kind for them.
#[must_use]
pub fn usage_tree_to_tree_node(node: &UsageNode) -> TreeNode {
    let kind = match node.kind {
        SpaceKind::Dir => NodeKind::Dir,
        SpaceKind::File | SpaceKind::Symlink | SpaceKind::Other => NodeKind::File,
    };
    TreeNode {
        label: usage_node_label(node),
        size: node.logical_bytes,
        kind,
        carried_ratio: 0.0,
        children: node.children.iter().map(usage_tree_to_tree_node).collect(),
    }
}

/// Plain-language accessible label for the live sunburst map (its
/// text-labelled twin — state is never carried by color alone).
#[must_use]
pub fn sunburst_label(root: &UsageNode) -> String {
    let name = usage_node_label(root);
    if root.children.is_empty() {
        return format!(
            "Sunburst of {name}: no child items to map (empty folder, summary depth 0, or entry cap reached)"
        );
    }
    let largest = root
        .children
        .iter()
        .max_by(|a, b| {
            a.logical_bytes
                .cmp(&b.logical_bytes)
                .then_with(|| b.path.cmp(&a.path))
        })
        .unwrap_or(root);
    format!(
        "Sunburst of {name}: {} top-level item(s), largest {} ({}) · {} folder(s), {} file(s), {}",
        root.children.len(),
        usage_node_label(largest),
        fmt_bytes(largest.logical_bytes),
        root.dirs,
        root.files,
        fmt_bytes(root.logical_bytes)
    )
}

// ---------------------------------------------------------------------------
// Safe cleanup: plan summary, confirmation gate, execute/undo formatting
// ---------------------------------------------------------------------------

/// Short plan id for display/confirmation (first 12 characters).
#[must_use]
pub fn short_plan_id(plan: &CleanupPlan) -> String {
    plan.plan_id.chars().take(12).collect()
}

fn short_fingerprint(fingerprint: &str) -> String {
    fingerprint.chars().take(12).collect()
}

/// Headline for a cleanup plan: id, file count, bytes, source, and
/// whether a pre-cleanup vault snapshot is attached.
#[must_use]
pub fn cleanup_plan_headline(plan: &CleanupPlan) -> String {
    let snapshot = match (plan.backup_seq, plan.backup_tag.as_deref()) {
        (Some(seq), Some(tag)) if !tag.is_empty() => {
            format!("pre-cleanup vault snapshot #{seq} ({tag})")
        }
        (Some(seq), _) => format!("pre-cleanup vault snapshot #{seq}"),
        (None, _) => "no pre-cleanup vault snapshot — vault undo unavailable".to_string(),
    };
    format!(
        "cleanup plan {} · {} file(s) · {} · {snapshot} · source {}",
        plan.plan_id,
        plan.files.len(),
        fmt_bytes(plan.total_bytes),
        plan.source
    )
}

/// Plan summary lines: headline, one row per file, and core notes.
#[must_use]
pub fn cleanup_plan_summary_lines(plan: &CleanupPlan) -> Vec<String> {
    let mut lines = vec![cleanup_plan_headline(plan)];
    for file in &plan.files {
        let reason = if file.reason.trim().is_empty() {
            "selected cleanup candidate"
        } else {
            file.reason.as_str()
        };
        lines.push(format!(
            "{} · {} · {reason} · fingerprint {}",
            file.path,
            fmt_bytes(file.size),
            short_fingerprint(&file.fingerprint)
        ));
    }
    lines.extend(plan.notes.iter().cloned());
    lines
}

/// True when `confirmed_plan_id` equals this plan's exact id.
#[must_use]
pub fn cleanup_confirmed(plan: &CleanupPlan, confirmed_plan_id: Option<&str>) -> bool {
    confirmed_plan_id.is_some_and(|id| id == plan.plan_id)
}

/// Confirmation gate: execution requires the exact plan id to have been
/// confirmed. Returns the confirmation token for
/// `SpaceCleanupExecuteRequest::confirm`.
pub fn confirmed_plan_token(
    plan: &CleanupPlan,
    confirmed_plan_id: Option<&str>,
) -> Result<String, String> {
    match confirmed_plan_id {
        Some(id) if id == plan.plan_id => Ok(plan.plan_id.clone()),
        Some(_) => Err(
            "confirmation is for a different plan — review and confirm this plan again".to_string(),
        ),
        None => Err("confirm the cleanup plan before moving files to Trash".to_string()),
    }
}

/// Build an execute request from a confirmed plan. One click is never
/// enough: the caller must first record the exact plan id as confirmed.
pub fn cleanup_execute_request(
    plan: &CleanupPlan,
    confirmed_plan_id: Option<&str>,
) -> Result<SpaceCleanupExecuteRequest, String> {
    let confirm = confirmed_plan_token(plan, confirmed_plan_id)?;
    Ok(SpaceCleanupExecuteRequest {
        plan: plan.clone(),
        confirm: Some(confirm),
        trash_dir: None,
        dry_run: false,
    })
}

/// Vault-backed undo is available only when the plan carries a
/// pre-cleanup backup snapshot.
#[must_use]
pub fn cleanup_undo_available(plan: &CleanupPlan) -> bool {
    plan.backup_seq.is_some()
}

/// Deterministic non-destructive restore destination for a plan's
/// pre-cleanup vault snapshot: `<home>/Limnium Restore/cleanup-<short id>`.
#[must_use]
pub fn cleanup_restore_dir(plan: &CleanupPlan, home: Option<&Path>) -> Option<String> {
    home.map(|home| {
        home.join("Limnium Restore")
            .join(format!("cleanup-{}", short_plan_id(plan)))
            .display()
            .to_string()
    })
}

/// Build a vault-backed undo request (restore the pre-cleanup snapshot).
pub fn cleanup_undo_request(
    plan: &CleanupPlan,
    to: &str,
    path: Option<&str>,
    overwrite: bool,
) -> Result<SpaceCleanupUndoRequest, String> {
    if !cleanup_undo_available(plan) {
        return Err("this cleanup plan has no pre-cleanup vault snapshot to restore".to_string());
    }
    let destination = to.trim();
    if destination.is_empty() {
        return Err("enter a restore destination first".to_string());
    }
    Ok(SpaceCleanupUndoRequest {
        plan: plan.clone(),
        to: destination.to_string(),
        path: path.map(str::to_string),
        overwrite,
    })
}

/// Headline for an execute (or dry-run) report.
#[must_use]
pub fn cleanup_execute_headline(report: &CleanupExecuteReport) -> String {
    let state = if report.executed {
        "moved to Trash"
    } else if report.dry_run {
        "dry run — nothing moved"
    } else {
        "not executed"
    };
    let mut line = format!(
        "cleanup execute ({state}) · plan {} · {} file(s) · {}",
        report.plan_id,
        report.moved.len(),
        fmt_bytes(report.total_bytes)
    );
    if let Some(seq) = report.backup_seq {
        let _ = write!(line, " · pre-cleanup snapshot #{seq}");
    }
    line
}

/// Execute report lines: headline, each move (`from → to (size)`), notes.
#[must_use]
pub fn cleanup_execute_lines(report: &CleanupExecuteReport) -> Vec<String> {
    let mut lines = vec![cleanup_execute_headline(report)];
    for item in &report.moved {
        lines.push(format!(
            "{} → {} ({})",
            item.from,
            item.to,
            fmt_bytes(item.size)
        ));
    }
    lines.extend(report.notes.iter().cloned());
    lines
}

/// Undo report lines: restored snapshot, destination, counts, skipped.
#[must_use]
pub fn cleanup_undo_lines(report: &CleanupUndoReport, destination: &str) -> Vec<String> {
    let mut lines = vec![format!(
        "cleanup undo · plan {} · restored pre-cleanup snapshot #{} to {destination} · {} file(s), {} dir(s), {} · {} skipped",
        report.plan_id,
        report.backup_seq,
        report.files,
        report.directories,
        fmt_bytes(report.bytes),
        report.skipped.len()
    )];
    for skipped in report.skipped.iter().take(5) {
        lines.push(format!("skipped (already exists): {skipped}"));
    }
    if report.skipped.len() > 5 {
        lines.push(format!("… {} more skipped", report.skipped.len() - 5));
    }
    lines
}

/// Honest offline/unavailable sentence.
#[must_use]
pub fn unavailable_message(offline: bool, what: &str) -> String {
    crate::search_ui::unavailable_message(offline, what)
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnium_core::space::{
        CleanupCandidateProjection, CostProjection, FillProjection, GrowthProjection,
        RetentionProjection, TierProjection,
    };
    use limnium_core::TierPolicy;

    fn sample_scan() -> SpaceScanReport {
        let json = serde_json::json!({
            "root": "/Volumes/Lake",
            "logical_bytes": 4_000_000,
            "unique_bytes": 3_000_000,
            "allocated_bytes": 3_200_000,
            "files": 12,
            "dirs": 3,
            "symlinks": 2,
            "other": 1,
            "hardlink_duplicates": 1,
            "hardlink_saved_bytes": 1_000_000,
            "depth_limited": true,
            "truncated": true,
            "errors": [{"path": "secret", "error": "permission denied"}],
            "tree": {
                "path": "", "name": "Lake", "kind": "dir",
                "logical_bytes": 4_000_000, "unique_bytes": 3_000_000,
                "allocated_bytes": 3_200_000, "files": 12, "dirs": 3,
                "symlinks": 2, "other": 1, "hardlink_duplicates": 1,
                "hardlink_saved_bytes": 1_000_000, "children": []
            },
            "largest_files": [{
                "path": "big.iso", "size": 2_000_000,
                "allocated_bytes": 2_000_000, "hardlink_duplicate": false
            }],
            "top_directories": [{
                "path": "Docs", "name": "Docs", "kind": "dir",
                "logical_bytes": 2_500_000, "unique_bytes": 2_500_000,
                "allocated_bytes": 2_500_000, "files": 5, "dirs": 1,
                "symlinks": 0, "other": 0, "hardlink_duplicates": 0,
                "hardlink_saved_bytes": 0, "children": []
            }]
        });
        serde_json::from_value(json).expect("parse scan report")
    }

    fn sample_history() -> HistoryReport {
        let json = serde_json::json!({
            "snapshots": [{
                "seq": 2, "tag": "nightly", "source": "/Users/lake/Docs",
                "created_ms": 1_765_600_000_000u64,
                "logical_bytes": 2_000_000, "regular_files": 10,
                "new_slabs": 2, "new_drops": 4,
                "delta_logical_bytes": 500_000, "delta_files": 2
            }],
            "sources": [{
                "source": "/Users/lake/Docs", "snapshots": 2,
                "first_seq": 1, "latest_seq": 2,
                "first_created_ms": 1_765_500_000_000u64,
                "latest_created_ms": 1_765_600_000_000u64,
                "first_logical_bytes": 1_500_000,
                "latest_logical_bytes": 2_000_000,
                "growth_bytes": 500_000
            }]
        });
        serde_json::from_value(json).expect("parse history")
    }

    fn sample_diff() -> TimeTravelReport {
        let json = serde_json::json!({
            "from": 1, "to": 2, "path": null,
            "added": 1, "removed": 1, "changed": 1,
            "delta_bytes": 400_000,
            "added_bytes": 600_000, "removed_bytes": 100_000,
            "grown_bytes": 500_000, "shrunk_bytes": 600_000,
            "top_growth": [{
                "path": "Docs/thesis.pdf", "change": "changed", "kind": "File",
                "old_size": 1_000_000, "new_size": 1_500_000,
                "delta_bytes": 500_000, "content_changed": true,
                "metadata_changed": false
            }],
            "top_removed": [], "top_folders": [{
                "path": "Docs", "delta_bytes": 500_000,
                "added_bytes": 500_000, "removed_bytes": 0,
                "changed_entries": 1
            }],
            "largest_files": [{"path": "Docs/thesis.pdf", "size": 1_500_000}],
            "entries": [{
                "path": "Docs/thesis.pdf", "change": "changed", "kind": "File",
                "old_size": 1_000_000, "new_size": 1_500_000,
                "delta_bytes": 500_000, "content_changed": true,
                "metadata_changed": false
            }]
        });
        serde_json::from_value(json).expect("parse diff")
    }

    fn sample_reclaim() -> ReclaimReport {
        ReclaimReport {
            now_ms: 42,
            retention: RetentionProjection {
                policy_applied: true,
                snapshots_total: 4,
                snapshots_kept: 2,
                snapshots_deleted: 2,
                kept_seqs: vec![3, 4],
                deleted_seqs: vec![1, 2],
                dead_drops: 3,
                dead_slabs: 1,
                reclaimed_bytes_now: 2_000_000,
                tombstoned_slabs: 1,
                pending_reclaim_bytes: 500_000,
            },
            cleanup: CleanupProjection {
                source: Some("/tmp/src".to_string()),
                total_candidates: 2,
                eligible_count: 1,
                eligible_bytes: 1_000_000,
                rejected_count: 1,
                missing_count: 0,
                candidates: vec![
                    CleanupCandidateProjection {
                        path: "big.log".to_string(),
                        status: "eligible".to_string(),
                        size: 1_000_000,
                        reclaimable_bytes: 1_000_000,
                        hardlink_duplicate: false,
                        reason: "scratch".to_string(),
                        detail: None,
                    },
                    CleanupCandidateProjection {
                        path: "link".to_string(),
                        status: "symlink".to_string(),
                        size: 0,
                        reclaimable_bytes: 0,
                        hardlink_duplicate: false,
                        reason: String::new(),
                        detail: Some("symlinks are never cleanup candidates".to_string()),
                    },
                ],
            },
            tier: Some(TierProjection {
                policy: TierPolicy {
                    hot_days: 7,
                    warm_days: 30,
                },
                transitions: 2,
                moved_bytes: 500_000,
                before_monthly_usd: 10.0,
                after_monthly_usd: 8.0,
                monthly_delta_usd: -2.0,
            }),
            costs: CostProjection {
                snapshot: Some(4),
                stored_bytes: 4_000_000,
                current_monthly_usd: 10.0,
                projected_monthly_usd: 5.0,
                monthly_savings_usd: 5.0,
                vault_bytes_reclaimed: 2_000_000,
                basis: "linear projection".to_string(),
            },
            live_bytes_reclaimable_now: 1_000_000,
            vault_bytes_reclaimable_now: 2_000_000,
            vault_bytes_reclaimable_deferred: 500_000,
            total_bytes_reclaimable_now: 3_000_000,
            restore_epochs_affected: 2,
            restore_epochs_remaining: 2,
            growth: vec![GrowthProjection {
                source: "/tmp/src".to_string(),
                first_seq: 3,
                last_seq: 4,
                snapshots: 2,
                bytes_grown: 100_000,
                elapsed_ms: 86_400_000,
                bytes_per_day: 100_000.0,
            }],
            fill: FillProjection {
                free_bytes: Some(10_000_000),
                capacity_bytes: Some(100_000_000),
                observed_bytes_per_day: 100_000.0,
                days_to_full: Some(100.0),
            },
            notes: vec!["simulation only: no snapshots are pruned".to_string()],
        }
    }

    #[test]
    fn form_builds_scan_request_with_expanded_home() {
        let home = Path::new("/Users/lake");
        let form = SpaceForm {
            path: " ~/Downloads ".to_string(),
            ..SpaceForm::default()
        };
        let request = form.build_scan(Some(home)).expect("scan request");
        assert_eq!(request.path, home.join("Downloads").display().to_string());
        assert_eq!(request.top, limnium_core::space::DEFAULT_TOP);
        assert_eq!(request.summary_depth, None);
        assert_eq!(
            SpaceForm::default().build_scan(Some(home)),
            Err("enter a folder or volume path first".to_string())
        );
        let absolute = SpaceForm {
            path: "/Volumes/External".to_string(),
            ..SpaceForm::default()
        }
        .build_scan(None)
        .expect("absolute path");
        assert_eq!(absolute.path, "/Volumes/External");
    }

    #[test]
    fn form_builds_history_and_diff_requests() {
        let history = SpaceForm {
            history_source: " /Users/lake/Docs ".to_string(),
            history_limit: "20".to_string(),
            ..SpaceForm::default()
        };
        assert_eq!(
            history.build_history(),
            Ok((Some("/Users/lake/Docs".to_string()), Some(20)))
        );
        assert_eq!(SpaceForm::default().build_history(), Ok((None, None)));
        let bad_limit = SpaceForm {
            history_limit: "0".to_string(),
            ..SpaceForm::default()
        };
        assert_eq!(
            bad_limit.build_history(),
            Err("newest limit must be at least 1".to_string())
        );
        let bad_text = SpaceForm {
            history_limit: "many".to_string(),
            ..SpaceForm::default()
        };
        assert_eq!(
            bad_text.build_history(),
            Err("newest limit must be a whole number".to_string())
        );

        let diff = SpaceForm {
            diff_from: " #1 ".to_string(),
            diff_to: "3".to_string(),
            diff_path: " Docs ".to_string(),
            ..SpaceForm::default()
        };
        assert_eq!(diff.build_diff(), Ok((1, 3, Some("Docs".to_string()))));
        let missing = SpaceForm {
            diff_from: "1".to_string(),
            ..SpaceForm::default()
        };
        assert_eq!(
            missing.build_diff(),
            Err("enter the to snapshot number first".to_string())
        );
        let invalid = SpaceForm {
            diff_from: "one".to_string(),
            diff_to: "2".to_string(),
            ..SpaceForm::default()
        };
        assert_eq!(
            invalid.build_diff(),
            Err("from snapshot must be a whole number".to_string())
        );
    }

    #[test]
    fn form_builds_read_only_reclaim_request() {
        let home = Path::new("/Users/lake");
        let request = SpaceForm::default()
            .build_reclaim(Some(home))
            .expect("default reclaim request");
        assert!(request.retention.is_empty(), "empty policy keeps all");
        assert!(request.source.is_none());
        assert!(request.candidates.is_empty(), "no candidates");
        assert!(request.tier_policy.is_none());
        assert_eq!(request.free_bytes, None);
        assert_eq!(request.capacity_bytes, None);
        assert_eq!(request.growth_window, None);

        let form = SpaceForm {
            cleanup_source: " ~/scratch ".to_string(),
            candidates: " big.iso, old.log\n# comment\n\nnested/tmp.bin ".to_string(),
            free_bytes: "50GB".to_string(),
            capacity_bytes: "1TiB".to_string(),
            growth_window: "3".to_string(),
            keep_latest: "1".to_string(),
            hourly: "24".to_string(),
            daily: "7".to_string(),
            weekly: "4".to_string(),
            monthly: "12".to_string(),
            yearly: "2".to_string(),
            hot_days: "7".to_string(),
            warm_days: "30".to_string(),
            ..SpaceForm::default()
        };
        let request = form.build_reclaim(Some(home)).expect("reclaim request");
        assert_eq!(request.retention.hourly, Some(24));
        assert_eq!(request.retention.daily, Some(7));
        assert_eq!(request.retention.weekly, Some(4));
        assert_eq!(request.retention.monthly, Some(12));
        assert_eq!(request.retention.yearly, Some(2));
        assert_eq!(request.retention.keep_latest, Some(1));
        let scratch = home.join("scratch").display().to_string();
        assert_eq!(request.source.as_deref(), Some(scratch.as_str()));
        let paths: Vec<&str> = request
            .candidates
            .iter()
            .map(|candidate| candidate.path.as_str())
            .collect();
        assert_eq!(paths, vec!["big.iso", "old.log", "nested/tmp.bin"]);
        assert_eq!(request.free_bytes, Some(50_000_000_000));
        assert_eq!(request.capacity_bytes, Some(1024_u64.pow(4)));
        assert_eq!(request.growth_window, Some(3));
        assert_eq!(
            request.tier_policy,
            Some(TierPolicy {
                hot_days: 7,
                warm_days: 30
            })
        );
    }

    #[test]
    fn reclaim_form_reports_honest_validation_errors() {
        let err = |form: SpaceForm| form.build_reclaim(None).expect_err("invalid form");
        assert_eq!(
            err(SpaceForm {
                keep_latest: "many".to_string(),
                ..SpaceForm::default()
            }),
            "keep-latest must be a whole number"
        );
        assert_eq!(
            err(SpaceForm {
                free_bytes: "50XB".to_string(),
                ..SpaceForm::default()
            }),
            "free bytes: unknown size unit `xb` in `50XB`"
        );
        assert_eq!(
            err(SpaceForm {
                growth_window: "1".to_string(),
                ..SpaceForm::default()
            }),
            "growth window must be at least 2 snapshots"
        );
        assert_eq!(
            err(SpaceForm {
                hot_days: "7".to_string(),
                ..SpaceForm::default()
            }),
            "enter both hot and warm days, or leave both empty to use the vault tier policy"
        );
        assert!(err(SpaceForm {
            hot_days: "30".to_string(),
            warm_days: "7".to_string(),
            ..SpaceForm::default()
        })
        .contains("tier policy: warm_days (7) must be >= hot_days (30)"));
    }

    #[test]
    fn field_roundtrip_and_submit_targets() {
        let mut form = SpaceForm::default();
        for (field, value) in SpaceField::ALL.into_iter().zip(1..=19) {
            let _ = write!(field.get_mut(&mut form), "v{value}");
        }
        for (index, field) in SpaceField::ALL.iter().enumerate() {
            assert_eq!(field.index(), index, "focus-handle index matches order");
            assert_eq!(field.get(&form), format!("v{}", index + 1));
            assert!(!field.label().is_empty(), "field label must render");
            assert!(!field.placeholder().is_empty(), "placeholder must render");
        }
        assert_eq!(submit_target(SpaceField::Path), SpaceSubmit::Scan);
        assert_eq!(
            submit_target(SpaceField::HistoryLimit),
            SpaceSubmit::History
        );
        assert_eq!(submit_target(SpaceField::DiffPath), SpaceSubmit::Diff);
        for field in [
            SpaceField::CleanupSource,
            SpaceField::Candidates,
            SpaceField::KeepLatest,
            SpaceField::WarmDays,
        ] {
            assert_eq!(submit_target(field), SpaceSubmit::Reclaim);
        }
    }

    #[test]
    fn scan_formatting_surfaces_counts_flags_and_rows() {
        let report = sample_scan();
        let headline = scan_headline(&report);
        assert!(headline.contains("/Volumes/Lake"), "{headline}");
        assert!(
            headline.contains(&format!("{} logical", fmt_bytes(4_000_000))),
            "{headline}"
        );
        assert!(
            headline.contains(&format!("{} unique", fmt_bytes(3_000_000))),
            "{headline}"
        );
        assert!(
            headline.contains(&format!("{} allocated", fmt_bytes(3_200_000))),
            "{headline}"
        );
        let counts = scan_counts_line(&report);
        assert!(counts.contains("12 files"), "{counts}");
        assert!(counts.contains("3 folders"), "{counts}");
        assert!(counts.contains("2 symlinks"), "{counts}");
        assert!(counts.contains("1 other"), "{counts}");
        assert!(
            counts.contains(&format!("saving {}", fmt_bytes(1_000_000))),
            "{counts}"
        );
        let flags = scan_flags(&report);
        assert!(flags.iter().any(|flag| flag.contains("depth limited")));
        assert!(flags.iter().any(|flag| flag.contains("truncated")));
        assert!(flags.iter().any(|flag| flag.contains("1 unreadable")));
        assert_eq!(
            scan_issue_line(&report.errors[0]),
            "secret: permission denied"
        );
        let dir = directory_row_line(&report.top_directories[0]);
        assert!(dir.contains("Docs"), "{dir}");
        assert!(
            dir.contains(&format!("{} logical", fmt_bytes(2_500_000))),
            "{dir}"
        );
        assert!(dir.contains("5 file(s)"), "{dir}");
        let file = file_row_line(&report.largest_files[0]);
        assert_eq!(
            file,
            format!(
                "big.iso · {} logical · {} allocated",
                fmt_bytes(2_000_000),
                fmt_bytes(2_000_000)
            )
        );
        let mut linked = report.largest_files[0].clone();
        linked.hardlink_duplicate = true;
        assert!(file_row_line(&linked).contains("hardlink duplicate"));
        // Clean report has no flags.
        let mut clean = report;
        clean.depth_limited = false;
        clean.truncated = false;
        clean.errors.clear();
        assert!(scan_flags(&clean).is_empty(), "clean form has no flags");
    }

    #[test]
    fn elevation_helpers_gate_on_permission_errors_and_mark_elevated_scans() {
        let report = sample_scan();
        assert!(
            elevation_eligible(&report),
            "permission-denied error is elevation-eligible"
        );
        assert!(!elevation_action_visible(&report, false));
        assert!(elevation_action_visible(&report, true));

        // A report with only non-permission errors is not eligible, even if
        // an explicit privilege hint is absent.
        let mut other = report.clone();
        other.privilege_hint = None;
        other.errors = vec![limnium_core::space::ScanIssue {
            path: "gone".to_string(),
            error: "No such file or directory (os error 2)".to_string(),
        }];
        assert!(!elevation_eligible(&other));

        // A privilege_hint alone is enough, and snapshots are never eligible.
        other.privilege_hint = Some("re-run with elevated permissions".to_string());
        assert!(elevation_eligible(&other));
        let mut snapshot = report.clone();
        snapshot.snapshot_seq = Some(3);
        assert!(!elevation_eligible(&snapshot));
        assert!(!elevation_action_visible(&snapshot, true));

        assert_eq!(
            elevated_scan_badge(true),
            Some("ELEVATED SCAN — read-only, run with administrator privileges")
        );
        assert_eq!(elevated_scan_badge(false), None);
    }

    #[test]
    fn history_and_diff_formatting_lines() {
        let history = sample_history();
        assert_eq!(
            history_headline(&history),
            "1 snapshot(s) across 1 source(s)"
        );
        let row = history_row_line(&history.snapshots[0]);
        assert!(row.starts_with("#2 nightly · /Users/lake/Docs"), "{row}");
        assert!(row.contains(&format!("Δ +{}", fmt_bytes(500_000))), "{row}");
        assert!(row.contains("10 file(s)"), "{row}");
        let source = source_history_line(&history.sources[0]);
        assert!(source.contains("#1 → #2"), "{source}");
        assert!(
            source.contains(&format!("growth +{}", fmt_bytes(500_000))),
            "{source}"
        );
        assert_eq!(signed_bytes(0), "0 B");
        assert_eq!(signed_bytes(-1_048_576), "-1 MB");

        let diff = sample_diff();
        let headline = diff_headline(&diff);
        assert!(headline.contains("snapshot #1 → #2"), "{headline}");
        assert!(
            headline.contains(&format!("Δ +{}", fmt_bytes(400_000))),
            "{headline}"
        );
        assert!(headline.contains("1 added"), "{headline}");
        assert!(
            diff_bytes_line(&diff).contains(&format!("added {}", fmt_bytes(600_000))),
            "{}",
            diff_bytes_line(&diff)
        );
        let folder = folder_delta_line(&diff.top_folders[0]);
        assert!(folder.contains("Docs"), "{folder}");
        assert!(folder.contains("1 changed entry"), "{folder}");
        assert_eq!(
            file_size_row_line(&diff.largest_files[0]),
            format!("Docs/thesis.pdf · {}", fmt_bytes(1_500_000))
        );
        let entry = diff_entry_line(&diff.entries[0]);
        assert!(entry.contains("changed"), "{entry}");
        assert!(
            entry.contains(&format!("Δ +{}", fmt_bytes(500_000))),
            "{entry}"
        );
    }

    #[test]
    fn reclaim_formatting_shows_read_only_guardrails() {
        let report = sample_reclaim();
        let headline = reclaim_headline(&report);
        assert!(headline.starts_with("simulation only"), "{headline}");
        assert!(
            headline.contains(&format!("{} reclaimable now", fmt_bytes(3_000_000))),
            "{headline}"
        );
        assert!(
            headline.contains(&format!("{} deferred", fmt_bytes(500_000))),
            "{headline}"
        );
        assert!(headline.contains("2 affected / 2 remaining"), "{headline}");
        let retention = retention_lines(&report);
        assert!(
            retention[0].contains("4 snapshot(s) total"),
            "{retention:?}"
        );
        assert!(retention.iter().any(|line| line.contains("#3 #4")));
        assert!(retention.iter().any(|line| line.contains("#1 #2")));
        assert!(retention
            .iter()
            .any(|line| line.contains("behind cold tombstones")));
        let cleanup = cleanup_lines(&report.cleanup);
        assert!(cleanup[0].contains("1 eligible of 2 candidate(s)"));
        assert!(cleanup.iter().any(|line| line.contains("big.log")));
        assert!(cleanup
            .iter()
            .any(|line| line.contains("symlink") && line.contains("never cleanup candidates")));
        let tier = tier_lines(&report);
        assert!(tier[0].contains("hot ≤ 7 d"), "{tier:?}");
        assert!(tier[1].contains("$10.00 → $8.00"), "{tier:?}");
        let costs = cost_lines(&report);
        assert!(costs[0].contains("saving $5.00"), "{costs:?}");
        let fill = fill_lines(&report);
        assert!(fill[0].contains("fills in 100.0 day(s)"), "{fill:?}");
        assert!(fill.iter().any(|line| line.contains("/tmp/src")));
        assert_eq!(
            reclaim_notes(&report),
            vec!["simulation only: no snapshots are pruned".to_string()]
        );
    }

    #[test]
    fn reclaim_empty_policy_reports_no_retention_applied() {
        let mut report = sample_reclaim();
        report.retention = RetentionProjection {
            policy_applied: false,
            snapshots_total: 4,
            snapshots_kept: 4,
            snapshots_deleted: 0,
            kept_seqs: vec![1, 2, 3, 4],
            deleted_seqs: Vec::new(),
            dead_drops: 0,
            dead_slabs: 0,
            reclaimed_bytes_now: 0,
            tombstoned_slabs: 0,
            pending_reclaim_bytes: 0,
        };
        report.tier = None;
        let lines = retention_lines(&report);
        assert!(lines[0].contains("empty policy keeps all 4"), "{lines:?}");
        assert_eq!(
            tier_lines(&report),
            vec!["tier projection: omitted".to_string()]
        );
        assert!(cleanup_lines(&CleanupProjection::default())[0].contains("0 eligible"));
        assert_eq!(
            unavailable_message(true, "scan a live directory"),
            "Sample data — connect limniumd to scan a live directory"
        );
    }

    fn usage_node(
        path: &str,
        name: &str,
        kind: SpaceKind,
        logical: u64,
        children: Vec<UsageNode>,
    ) -> UsageNode {
        UsageNode {
            path: path.to_string(),
            name: name.to_string(),
            kind,
            logical_bytes: logical,
            unique_bytes: logical.saturating_sub(1),
            allocated_bytes: logical.saturating_add(1),
            files: children
                .iter()
                .filter(|child| child.kind == SpaceKind::File)
                .count() as u64,
            dirs: children
                .iter()
                .filter(|child| child.kind == SpaceKind::Dir)
                .count() as u64,
            symlinks: 0,
            other: 0,
            hardlink_duplicates: 0,
            hardlink_saved_bytes: 0,
            children,
        }
    }

    #[test]
    fn usage_tree_conversion_preserves_labels_sizes_kinds_and_order() {
        use crate::model::NodeKind;
        let tree = usage_node(
            "",
            "Lake",
            SpaceKind::Dir,
            300,
            vec![
                usage_node("z.bin", "z.bin", SpaceKind::File, 120, vec![]),
                usage_node(
                    "docs",
                    "docs",
                    SpaceKind::Dir,
                    100,
                    vec![
                        usage_node("docs/readme.md", "readme.md", SpaceKind::File, 40, vec![]),
                        usage_node(
                            "docs/deep",
                            "deep",
                            SpaceKind::Dir,
                            60,
                            vec![usage_node(
                                "docs/deep/raw.dat",
                                "raw.dat",
                                SpaceKind::File,
                                60,
                                vec![],
                            )],
                        ),
                    ],
                ),
                usage_node("link", "link", SpaceKind::Symlink, 0, vec![]),
                usage_node("fifo", "fifo", SpaceKind::Other, 0, vec![]),
            ],
        );
        let converted = usage_tree_to_tree_node(&tree);
        assert_eq!(converted.label, "Lake");
        assert_eq!(
            converted.size, 300,
            "size uses logical bytes, not unique/allocated"
        );
        assert_eq!(converted.kind, NodeKind::Dir);
        assert!(
            converted.carried_ratio.abs() < 1e-12,
            "live scans carry no snapshot carry-forward ratio"
        );
        let labels: Vec<&str> = converted
            .children
            .iter()
            .map(|child| child.label.as_str())
            .collect();
        assert_eq!(
            labels,
            vec!["z.bin", "docs", "link", "fifo"],
            "report order preserved (no re-sort)"
        );
        assert_eq!(converted.children[0].kind, NodeKind::File);
        assert_eq!(converted.children[0].size, 120);
        assert_eq!(converted.children[1].kind, NodeKind::Dir);
        assert_eq!(converted.children[1].size, 100);
        assert_eq!(converted.children[1].children.len(), 2);
        assert_eq!(converted.children[1].children[0].label, "readme.md");
        assert_eq!(converted.children[1].children[1].label, "deep");
        assert_eq!(
            converted.children[1].children[1].children[0].label,
            "raw.dat"
        );
        assert_eq!(
            converted.children[2].kind,
            NodeKind::File,
            "symlinks map to leaf files"
        );
        assert!(
            converted.children[2].children.is_empty(),
            "symlink leaf has no children"
        );
        assert_eq!(
            converted.children[3].kind,
            NodeKind::File,
            "other specials map to leaf files"
        );
        let segments = crate::geometry::partition(&converted, 0.0, 4);
        let top: Vec<&str> = segments
            .iter()
            .filter(|segment| segment.depth == 0)
            .map(|segment| segment.label.as_str())
            .collect();
        assert_eq!(top.len(), 4, "every reported child becomes a segment");
        assert_eq!(
            &top[..2],
            &["z.bin", "docs"],
            "partition orders the largest reported children first"
        );
        assert_eq!(
            segments,
            crate::geometry::partition(&converted, 0.0, 4),
            "partition is deterministic"
        );
    }

    #[test]
    fn usage_tree_conversion_handles_empty_tree_and_label_fallbacks() {
        use crate::model::NodeKind;
        let empty = usage_node("", "Lake", SpaceKind::Dir, 0, vec![]);
        let converted = usage_tree_to_tree_node(&empty);
        assert_eq!(converted.label, "Lake");
        assert_eq!(converted.kind, NodeKind::Dir);
        assert!(converted.children.is_empty(), "empty tree has no children");
        assert!(
            crate::geometry::partition(&converted, 0.05, 4).is_empty(),
            "empty tree has no sunburst segments"
        );
        let label = sunburst_label(&empty);
        assert!(label.contains("Sunburst of Lake"), "{label}");
        assert!(label.contains("no child items"), "{label}");

        let unnamed = usage_node("sub/file.bin", "", SpaceKind::File, 7, vec![]);
        assert_eq!(usage_tree_to_tree_node(&unnamed).label, "sub/file.bin");
        let root_only = usage_node("", "", SpaceKind::Dir, 9, vec![]);
        assert_eq!(usage_tree_to_tree_node(&root_only).label, "(root)");

        let report = sample_scan();
        let converted = usage_tree_to_tree_node(&report.tree);
        assert_eq!(converted.label, "Lake");
        assert_eq!(converted.size, report.logical_bytes);
        assert!(
            converted.children.is_empty(),
            "sample scan tree has no children"
        );
    }

    #[test]
    fn sunburst_label_names_the_largest_top_level_item() {
        let mut root = usage_node(
            "",
            "Lake",
            SpaceKind::Dir,
            300,
            vec![
                usage_node("small.txt", "small.txt", SpaceKind::File, 50, vec![]),
                usage_node("docs", "docs", SpaceKind::Dir, 250, vec![]),
            ],
        );
        root.files = 1;
        root.dirs = 1;
        let label = sunburst_label(&root);
        assert!(label.contains("Sunburst of Lake"), "{label}");
        assert!(label.contains("2 top-level item(s)"), "{label}");
        assert!(label.contains("docs"), "{label}");
        assert!(label.contains(&fmt_bytes(250)), "{label}");
        assert!(label.contains("1 folder(s), 1 file(s)"), "{label}");
    }

    fn sample_cleanup_plan(plan_id: &str, backup_seq: Option<u64>) -> CleanupPlan {
        CleanupPlan {
            plan_id: plan_id.to_string(),
            source: "/tmp/src".to_string(),
            selector: "manual".to_string(),
            backup_seq,
            backup_tag: backup_seq.map(|_| "pre-cleanup".to_string()),
            files: vec![limnium_core::space::CleanupPlanFile {
                path: "sub/nested.txt".to_string(),
                size: 31,
                mtime_ms: 1,
                fingerprint: "abcdef0123456789".to_string(),
                reason: "scratch".to_string(),
            }],
            total_bytes: 31,
            notes: vec!["review first".to_string()],
        }
    }

    #[test]
    fn cleanup_plan_request_validates_source_candidates_and_expands_home() {
        let home = Path::new("/Users/lake");
        let empty = SpaceForm::default();
        assert_eq!(
            empty.build_cleanup_plan(true, None, Some(home)),
            Err("enter a cleanup source folder first".to_string())
        );
        let no_candidates = SpaceForm {
            cleanup_source: " ~/scratch ".to_string(),
            ..SpaceForm::default()
        };
        assert_eq!(
            no_candidates.build_cleanup_plan(true, None, Some(home)),
            Err("enter at least one cleanup candidate path first".to_string())
        );
        let form = SpaceForm {
            cleanup_source: " ~/scratch ".to_string(),
            candidates: " a.bin, ~/scratch/b.bin\n# note ".to_string(),
            ..SpaceForm::default()
        };
        let request = form
            .build_cleanup_plan(true, Some(" pre-cleanup "), Some(home))
            .expect("plan request");
        assert_eq!(request.source, home.join("scratch").display().to_string());
        let paths: Vec<&str> = request
            .candidates
            .iter()
            .map(|candidate| candidate.path.as_str())
            .collect();
        let scratch_candidate = home.join("scratch/b.bin").display().to_string();
        assert_eq!(paths, vec!["a.bin", scratch_candidate.as_str()]);
        assert!(request.backup);
        assert_eq!(request.tag.as_deref(), Some("pre-cleanup"));
        assert!(request.selector.is_none());
        assert!(!request.dry_run);
        let no_backup = form
            .build_cleanup_plan(false, Some("  "), Some(home))
            .expect("no backup request");
        assert!(!no_backup.backup);
        assert_eq!(no_backup.tag, None);
    }

    #[test]
    fn cleanup_plan_summary_shows_snapshot_and_files() {
        let with_backup = sample_cleanup_plan("abcdef0123456789ffff", Some(3));
        let lines = cleanup_plan_summary_lines(&with_backup);
        assert!(
            lines[0].contains("cleanup plan abcdef0123456789ffff"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("1 file(s)"), "{}", lines[0]);
        assert!(
            lines[0].contains("pre-cleanup vault snapshot #3 (pre-cleanup)"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("source /tmp/src"), "{}", lines[0]);
        assert!(
            lines
                .iter()
                .any(|line| line.contains("sub/nested.txt")
                    && line.contains("fingerprint abcdef012345")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|line| line == "review first"));
        assert_eq!(short_plan_id(&with_backup), "abcdef012345");
        let no_backup = sample_cleanup_plan("plan-2", None);
        let lines = cleanup_plan_summary_lines(&no_backup);
        assert!(
            lines[0].contains("no pre-cleanup vault snapshot"),
            "{}",
            lines[0]
        );
        assert!(!cleanup_undo_available(&no_backup));
        assert!(cleanup_undo_available(&with_backup));
    }

    #[test]
    fn cleanup_confirmation_requires_the_exact_plan_id() {
        let plan = sample_cleanup_plan("plan-abc", Some(2));
        assert!(!cleanup_confirmed(&plan, None));
        assert!(!cleanup_confirmed(&plan, Some("other")));
        assert!(cleanup_confirmed(&plan, Some("plan-abc")));
        assert_eq!(
            confirmed_plan_token(&plan, None),
            Err("confirm the cleanup plan before moving files to Trash".to_string())
        );
        assert!(confirmed_plan_token(&plan, Some("other"))
            .expect_err("wrong id")
            .contains("different plan"));
        assert_eq!(
            confirmed_plan_token(&plan, Some("plan-abc")),
            Ok("plan-abc".to_string())
        );
        let request = cleanup_execute_request(&plan, Some("plan-abc")).expect("execute request");
        assert_eq!(request.plan, plan);
        assert_eq!(request.confirm.as_deref(), Some("plan-abc"));
        assert!(request.trash_dir.is_none());
        assert!(!request.dry_run);
        assert!(cleanup_execute_request(&plan, None).is_err());
        assert!(cleanup_execute_request(&plan, Some("plan-other")).is_err());
    }

    #[test]
    fn cleanup_undo_request_and_report_lines() {
        let plan = sample_cleanup_plan("abcdef0123456789", Some(3));
        let home = Path::new("/Users/lake");
        let restore = home
            .join("Limnium Restore")
            .join("cleanup-abcdef012345")
            .display()
            .to_string();
        assert_eq!(
            cleanup_restore_dir(&plan, Some(home)).as_deref(),
            Some(restore.as_str())
        );
        assert_eq!(cleanup_restore_dir(&plan, None), None);
        let request = cleanup_undo_request(
            &plan,
            " /Users/lake/Limnium Restore/cleanup-abcdef012345 ",
            None,
            false,
        )
        .expect("undo request");
        assert_eq!(request.plan, plan);
        assert_eq!(
            request.to,
            "/Users/lake/Limnium Restore/cleanup-abcdef012345"
        );
        assert!(request.path.is_none());
        assert!(!request.overwrite);
        assert_eq!(
            cleanup_undo_request(&plan, "  ", None, false),
            Err("enter a restore destination first".to_string())
        );
        let no_backup = sample_cleanup_plan("plan-2", None);
        assert_eq!(
            cleanup_undo_request(&no_backup, "/tmp/r", None, false),
            Err("this cleanup plan has no pre-cleanup vault snapshot to restore".to_string())
        );
        let report = CleanupUndoReport {
            plan_id: "abcdef0123456789".to_string(),
            backup_seq: 3,
            files: 4,
            directories: 2,
            symlinks: 0,
            hardlinks: 0,
            bytes: 4096,
            skipped: vec!["existing.txt".to_string()],
        };
        let lines = cleanup_undo_lines(&report, "/Users/lake/Limnium Restore/cleanup-abcdef012345");
        assert!(
            lines[0].contains("restored pre-cleanup snapshot #3"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("4 file(s)"), "{}", lines[0]);
        assert!(lines[0].contains("1 skipped"), "{}", lines[0]);
        assert!(
            lines.iter().any(|line| line.contains("existing.txt")),
            "{lines:?}"
        );
    }

    #[test]
    fn cleanup_execute_report_lines_describe_trash_moves() {
        let report = CleanupExecuteReport {
            plan_id: "plan-abc".to_string(),
            source: "/tmp/src".to_string(),
            executed: true,
            dry_run: false,
            moved: vec![limnium_core::space::CleanupMove {
                path: "victim.txt".to_string(),
                from: "/tmp/src/victim.txt".to_string(),
                to: "/tmp/trash/victim.txt".to_string(),
                size: 11,
            }],
            total_bytes: 11,
            backup_seq: Some(3),
            notes: vec!["files were moved (not deleted) to Trash".to_string()],
        };
        let lines = cleanup_execute_lines(&report);
        assert!(
            lines[0].contains("cleanup execute (moved to Trash)"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("pre-cleanup snapshot #3"), "{}", lines[0]);
        assert!(
            lines
                .iter()
                .any(|line| line.contains("/tmp/src/victim.txt → /tmp/trash/victim.txt (11 B)")),
            "{lines:?}"
        );
        assert!(lines
            .iter()
            .any(|line| line.contains("moved (not deleted)")));
        let mut dry = report.clone();
        dry.executed = false;
        dry.dry_run = true;
        assert!(cleanup_execute_headline(&dry).contains("dry run — nothing moved"));
        dry.dry_run = false;
        assert!(cleanup_execute_headline(&dry).contains("not executed"));
    }

    struct ResolveWork(std::path::PathBuf);

    impl ResolveWork {
        fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "limnium-app-spaceui-{}-{name}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("workdir");
            Self(dir)
        }
    }

    impl Drop for ResolveWork {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolve_live_path_guards_root_existence_and_separators() {
        let work = ResolveWork::new("resolve");
        let root = work.0.join("live");
        std::fs::create_dir_all(root.join("Docs")).expect("dirs");
        std::fs::write(root.join("Docs/big.bin"), b"data").expect("nested file");
        std::fs::write(root.join("top.txt"), b"top").expect("top file");
        let outside = work.0.join("outside.txt");
        std::fs::write(&outside, b"secret").expect("outside file");
        let root_s = root.display().to_string();

        assert_eq!(
            resolve_live_path(&root_s, "Docs/big.bin"),
            Some(root.join("Docs/big.bin"))
        );
        assert_eq!(
            resolve_live_path(&root_s, "Docs\\big.bin"),
            Some(root.join("Docs/big.bin")),
            "backslash report separators resolve cross-platform"
        );
        assert_eq!(
            resolve_live_path(&root_s, &root.join("top.txt").display().to_string()),
            Some(root.join("top.txt")),
            "absolute paths inside the root resolve"
        );

        assert_eq!(resolve_live_path(&root_s, ""), None);
        assert_eq!(resolve_live_path(&root_s, "."), None);
        assert_eq!(resolve_live_path(&root_s, "missing.bin"), None);
        assert_eq!(resolve_live_path(&root_s, "../outside.txt"), None);
        assert_eq!(resolve_live_path(&root_s, "Docs/../../outside.txt"), None);
        assert_eq!(
            resolve_live_path(&root_s, &outside.display().to_string()),
            None,
            "absolute paths outside the root are refused"
        );
        assert_eq!(resolve_live_path(&root_s, "/etc/passwd"), None);
        assert_eq!(
            resolve_live_path(&work.0.join("missing-root").display().to_string(), "a"),
            None
        );
        assert_eq!(
            resolve_live_path(&root_s, "C:\\Users\\lake\\top.txt"),
            None,
            "foreign drive-prefixed absolute paths are refused"
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("escape.txt")).expect("escape symlink");
            assert_eq!(
                resolve_live_path(&root_s, "escape.txt"),
                None,
                "symlinks resolving outside the root are refused"
            );
            std::os::unix::fs::symlink(root.join("top.txt"), root.join("inside-link.txt"))
                .expect("inside symlink");
            assert_eq!(
                resolve_live_path(&root_s, "inside-link.txt"),
                Some(root.join("inside-link.txt"))
            );
        }
    }
}
