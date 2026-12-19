//! Smart junk / old / large-file discovery (#132).
//!
//! Deterministic, read-only walker over explicit roots. Symlinks are
//! skipped and reported (never followed), unreadable entries land in
//! `issues`, and traversal is bounded by `max_entries` / `max_depth`.
//! Nothing here deletes or moves anything: report entries feed the
//! existing safe cleanup plan (`space::build_cleanup_plan` /
//! `space::plan_cleanup_with_backup`) so cleanup stays plan -> explicit
//! confirmation -> Trash move -> vault-backed undo.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::space::{privilege_hint_for_errors, CleanupCandidate};
use crate::tier::DAY_MS;

/// Default minimum age (in days) for the age-gated categories
/// (`installer`, `old_large`).
pub const DEFAULT_MIN_AGE_DAYS: u64 = 30;

/// Default large-file threshold: 100 MiB.
pub const DEFAULT_LARGE_FILE_BYTES: u64 = 100 * 1024 * 1024;

/// Selector recorded in cleanup plans built by the junk scanner.
pub const JUNK_PLAN_SELECTOR: &str = "junk";

/// Deterministic junk category; wire names are `snake_case`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JunkCategory {
    /// Directory named like a cache (`.cache`, `Cache`, `caches`, ...).
    Cache,
    /// Temporary directory (`tmp`, `temp`) or `.tmp` / `.temp` file.
    Temp,
    /// Log directory or `.log` / `.log.N` file.
    Logs,
    /// Stale installer archive (`.dmg`, `.pkg`, `.iso`, `.zip`, ...).
    Installer,
    /// Regular file at least `large_file_bytes` old enough per `min_age_days`.
    OldLarge,
    /// Zero-byte file or empty directory.
    Empty,
}

impl JunkCategory {
    /// All categories in deterministic report order.
    pub const ALL: [Self; 6] = [
        Self::Cache,
        Self::Temp,
        Self::Logs,
        Self::Installer,
        Self::OldLarge,
        Self::Empty,
    ];

    /// Wire name (`cache`, `temp`, `logs`, `installer`, `old_large`, `empty`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Temp => "temp",
            Self::Logs => "logs",
            Self::Installer => "installer",
            Self::OldLarge => "old_large",
            Self::Empty => "empty",
        }
    }

    /// Parse a wire name (case-insensitive, surrounding whitespace ignored).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "cache" => Some(Self::Cache),
            "temp" => Some(Self::Temp),
            "logs" => Some(Self::Logs),
            "installer" => Some(Self::Installer),
            "old_large" => Some(Self::OldLarge),
            "empty" => Some(Self::Empty),
            _ => None,
        }
    }
}

/// Kind of a junk-scan issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JunkIssueKind {
    /// A directory or entry could not be read.
    Unreadable,
    /// A symlink was skipped (never followed).
    SymlinkSkipped,
}

/// One unreadable or skipped path encountered during a junk scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkIssue {
    /// Path relative to its scan root (`/`-separated).
    pub path: String,
    pub kind: JunkIssueKind,
    pub error: String,
}

/// One discovered junk candidate. `size_bytes` is the reclaimable
/// aggregate for directory entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkEntry {
    /// Path relative to `root` (`/`-separated).
    pub path: String,
    /// Canonical scan root (display string) this entry belongs to.
    pub root: String,
    pub category: JunkCategory,
    pub size_bytes: u64,
    /// Modification time in unix milliseconds when metadata carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_ms: Option<u64>,
    /// Deterministic explanation of the classification.
    pub reason: String,
    /// True for directory entries (cache/temp/log directories and empty
    /// directories).
    #[serde(default)]
    pub is_dir: bool,
}

/// Per-category aggregate row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkCategorySummary {
    pub category: JunkCategory,
    pub count: usize,
    pub bytes: u64,
}

/// Smart junk scan report. Read-only: no filesystem state is changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkReport {
    /// Canonical roots scanned (sorted, unique).
    pub roots: Vec<String>,
    pub now_ms: u64,
    pub min_age_days: u64,
    pub large_file_bytes: u64,
    /// Entries sorted by `(category order, path, root)`.
    pub entries: Vec<JunkEntry>,
    /// Per-category aggregates in [`JunkCategory::ALL`] order (zero rows
    /// included so the shape is deterministic).
    pub categories: Vec<JunkCategorySummary>,
    pub total_entries: usize,
    pub total_reclaimable_bytes: u64,
    /// True when `max_entries` stopped the walk early.
    pub truncated: bool,
    /// True when `max_depth` skipped at least one subdirectory.
    pub depth_limited: bool,
    pub skipped_symlinks: u64,
    pub issues: Vec<JunkIssue>,
    /// Deterministic hint when `issues` include permission-denied paths;
    /// never triggers privilege escalation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege_hint: Option<String>,
}

/// Options for [`scan_junk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JunkOptions {
    /// Clock in unix milliseconds used for age thresholds.
    pub now_ms: u64,
    /// Minimum age in days for age-gated categories (`installer`,
    /// `old_large`); `0` disables the age gate.
    pub min_age_days: u64,
    /// Regular files at least this large are `old_large` when old enough.
    pub large_file_bytes: u64,
    /// Maximum filesystem entries visited before stopping (`truncated`).
    pub max_entries: Option<usize>,
    /// Maximum directory depth to descend (root = 0).
    pub max_depth: Option<usize>,
    /// Restrict output to these categories (empty = all categories).
    pub categories: Vec<JunkCategory>,
    /// Include hidden files and directories (names starting with `.`).
    pub include_hidden: bool,
}

impl Default for JunkOptions {
    fn default() -> Self {
        Self {
            now_ms: 0,
            min_age_days: DEFAULT_MIN_AGE_DAYS,
            large_file_bytes: DEFAULT_LARGE_FILE_BYTES,
            max_entries: None,
            max_depth: None,
            categories: Vec::new(),
            include_hidden: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Classification heuristics (deterministic path-segment / extension rules)
// ---------------------------------------------------------------------------

fn modified_ms(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn is_old_enough(now_ms: u64, modified_ms: Option<u64>, min_age_days: u64) -> bool {
    let Some(modified_ms) = modified_ms else {
        return false;
    };
    let threshold = min_age_days.saturating_mul(DAY_MS);
    now_ms.saturating_sub(modified_ms) >= threshold
}

fn classify_dir_name(name: &str) -> Option<(JunkCategory, String)> {
    let lower = name.to_ascii_lowercase();
    let (category, label) = match lower.as_str() {
        "cache" | "caches" | ".cache" | ".caches" => (JunkCategory::Cache, "cache directory"),
        "tmp" | "temp" | ".tmp" | ".temp" => (JunkCategory::Temp, "temporary directory"),
        "log" | "logs" | ".log" | ".logs" => (JunkCategory::Logs, "log directory"),
        _ => return None,
    };
    Some((category, format!("{label} name `{name}`")))
}

fn installer_suffix(name: &str) -> Option<&'static str> {
    const SUFFIXES: [&str; 16] = [
        ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz2", ".txz", ".dmg", ".pkg", ".mpkg", ".iso",
        ".msi", ".zip", ".xz", ".7z", ".deb", ".rpm",
    ];
    let lower = name.to_ascii_lowercase();
    SUFFIXES
        .iter()
        .copied()
        .find(|suffix| lower.len() > suffix.len() && lower.ends_with(suffix))
}

fn is_log_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".log"
        || Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("log"))
    {
        return true;
    }
    if let Some(index) = lower.rfind(".log.") {
        let rest = &lower[index + ".log.".len()..];
        return !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit());
    }
    false
}

fn is_temp_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".tmp"
        || lower == ".temp"
        || Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp") || ext.eq_ignore_ascii_case("temp"))
}

fn classify_file(
    name: &str,
    size: u64,
    modified: Option<u64>,
    opts: &JunkOptions,
) -> Option<(JunkCategory, String)> {
    if is_temp_file_name(name) {
        return Some((JunkCategory::Temp, "temporary file extension".to_string()));
    }
    if is_log_file(name) {
        return Some((JunkCategory::Logs, "log file".to_string()));
    }
    if let Some(suffix) = installer_suffix(name) {
        if is_old_enough(opts.now_ms, modified, opts.min_age_days) {
            return Some((
                JunkCategory::Installer,
                format!("stale installer file ({suffix})"),
            ));
        }
    }
    if size >= opts.large_file_bytes && is_old_enough(opts.now_ms, modified, opts.min_age_days) {
        return Some((
            JunkCategory::OldLarge,
            format!(
                "large file ({size} bytes) not modified for at least {} day(s)",
                opts.min_age_days
            ),
        ));
    }
    if size == 0 {
        return Some((JunkCategory::Empty, "zero-byte file".to_string()));
    }
    None
}

// ---------------------------------------------------------------------------
// Bounded, symlink-safe walker
// ---------------------------------------------------------------------------

#[derive(Default)]
struct WalkState {
    entries_seen: usize,
    truncated: bool,
    stopped: bool,
    depth_limited: bool,
    skipped_symlinks: u64,
    issues: Vec<JunkIssue>,
}

struct Frame {
    rel: String,
    depth: usize,
    entries: Vec<(String, PathBuf)>,
    cursor: usize,
}

fn list_directory(
    dir: &Path,
    rel: &str,
    issues: &mut Vec<JunkIssue>,
) -> Option<(Vec<(String, PathBuf)>, bool)> {
    let iter = match fs::read_dir(dir) {
        Ok(iter) => iter,
        Err(error) => {
            issues.push(JunkIssue {
                path: rel.to_string(),
                kind: JunkIssueKind::Unreadable,
                error: error.to_string(),
            });
            return None;
        }
    };
    let mut entries = Vec::new();
    let mut had_error = false;
    for entry in iter {
        match entry {
            Ok(entry) => entries.push((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            )),
            Err(error) => {
                had_error = true;
                issues.push(JunkIssue {
                    path: rel.to_string(),
                    kind: JunkIssueKind::Unreadable,
                    error: error.to_string(),
                });
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Some((entries, had_error))
}

fn push_entry(entries: &mut Vec<JunkEntry>, opts: &JunkOptions, entry: JunkEntry) {
    if !opts.categories.is_empty() && !opts.categories.contains(&entry.category) {
        return;
    }
    entries.push(entry);
}

/// Sum regular-file bytes under a matched junk directory without
/// emitting inner entries (they are covered by the directory aggregate).
/// Symlinks are skipped and reported; `max_entries` still bounds work.
fn measure_tree(
    root_rel: &str,
    root_path: &Path,
    opts: &JunkOptions,
    state: &mut WalkState,
) -> u64 {
    let mut total = 0u64;
    let mut stack: Vec<(String, PathBuf)> = vec![(root_rel.to_string(), root_path.to_path_buf())];
    while let Some((rel, path)) = stack.pop() {
        if state.stopped {
            break;
        }
        let Some((entries, _had_error)) = list_directory(&path, &rel, &mut state.issues) else {
            continue;
        };
        let mut subdirs: Vec<(String, PathBuf)> = Vec::new();
        for (name, child) in entries {
            if let Some(limit) = opts.max_entries {
                if state.entries_seen >= limit {
                    state.truncated = true;
                    state.stopped = true;
                    break;
                }
            }
            state.entries_seen += 1;
            if !opts.include_hidden && name.starts_with('.') {
                continue;
            }
            let child_rel = join_rel(&rel, &name);
            let meta = match fs::symlink_metadata(&child) {
                Ok(meta) => meta,
                Err(error) => {
                    state.issues.push(JunkIssue {
                        path: child_rel,
                        kind: JunkIssueKind::Unreadable,
                        error: error.to_string(),
                    });
                    continue;
                }
            };
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                state.skipped_symlinks += 1;
                state.issues.push(JunkIssue {
                    path: child_rel,
                    kind: JunkIssueKind::SymlinkSkipped,
                    error: "symlink skipped (not followed)".to_string(),
                });
                continue;
            }
            if file_type.is_dir() {
                subdirs.push((child_rel, child));
            } else if file_type.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
        for item in subdirs.into_iter().rev() {
            stack.push(item);
        }
    }
    total
}

#[allow(clippy::too_many_lines)]
fn walk_root(
    root: &Path,
    root_display: &str,
    opts: &JunkOptions,
    state: &mut WalkState,
    entries: &mut Vec<JunkEntry>,
) {
    let Some((root_entries, _had_error)) = list_directory(root, "", &mut state.issues) else {
        return;
    };
    let mut stack = vec![Frame {
        rel: String::new(),
        depth: 0,
        entries: root_entries,
        cursor: 0,
    }];
    loop {
        if state.stopped {
            break;
        }
        let exhausted = match stack.last() {
            Some(frame) => frame.cursor >= frame.entries.len(),
            None => break,
        };
        if exhausted {
            stack.pop();
            continue;
        }
        let (name, path, parent_rel, parent_depth) = {
            let frame = stack.last_mut().expect("non-empty stack");
            let item = frame.entries[frame.cursor].clone();
            frame.cursor += 1;
            (item.0, item.1, frame.rel.clone(), frame.depth)
        };
        if let Some(limit) = opts.max_entries {
            if state.entries_seen >= limit {
                state.truncated = true;
                state.stopped = true;
                break;
            }
        }
        state.entries_seen += 1;
        if !opts.include_hidden && name.starts_with('.') {
            continue;
        }
        let rel = join_rel(&parent_rel, &name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                state.issues.push(JunkIssue {
                    path: rel,
                    kind: JunkIssueKind::Unreadable,
                    error: error.to_string(),
                });
                continue;
            }
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            state.skipped_symlinks += 1;
            state.issues.push(JunkIssue {
                path: rel,
                kind: JunkIssueKind::SymlinkSkipped,
                error: "symlink skipped (not followed)".to_string(),
            });
            continue;
        }
        if file_type.is_dir() {
            let child_depth = parent_depth + 1;
            if opts.max_depth.is_some_and(|max| child_depth > max) {
                state.depth_limited = true;
                continue;
            }
            if let Some((category, reason)) = classify_dir_name(&name) {
                let size = measure_tree(&rel, &path, opts, state);
                push_entry(
                    entries,
                    opts,
                    JunkEntry {
                        path: rel,
                        root: root_display.to_string(),
                        category,
                        size_bytes: size,
                        modified_ms: modified_ms(&meta),
                        reason,
                        is_dir: true,
                    },
                );
                continue;
            }
            let Some((children, had_error)) = list_directory(&path, &rel, &mut state.issues) else {
                continue;
            };
            if children.is_empty() && !had_error {
                push_entry(
                    entries,
                    opts,
                    JunkEntry {
                        path: rel,
                        root: root_display.to_string(),
                        category: JunkCategory::Empty,
                        size_bytes: 0,
                        modified_ms: modified_ms(&meta),
                        reason: "empty directory".to_string(),
                        is_dir: true,
                    },
                );
                continue;
            }
            stack.push(Frame {
                rel,
                depth: child_depth,
                entries: children,
                cursor: 0,
            });
        } else if file_type.is_file() {
            let size = meta.len();
            let modified = modified_ms(&meta);
            if let Some((category, reason)) = classify_file(&name, size, modified, opts) {
                push_entry(
                    entries,
                    opts,
                    JunkEntry {
                        path: rel,
                        root: root_display.to_string(),
                        category,
                        size_bytes: size,
                        modified_ms: modified,
                        reason,
                        is_dir: false,
                    },
                );
            }
        }
    }
}

fn junk_privilege_hint(issues: &[JunkIssue]) -> Option<String> {
    privilege_hint_for_errors(
        issues
            .iter()
            .filter(|issue| issue.kind == JunkIssueKind::Unreadable)
            .map(|issue| issue.error.as_str()),
    )
}

/// Deterministically scan explicit roots for junk, old, and large-file
/// candidates. Read-only: never deletes, moves, or follows symlinks.
pub fn scan_junk(roots: &[PathBuf], opts: &JunkOptions) -> Result<JunkReport> {
    if roots.is_empty() {
        return Err(VaultError::InvalidInput(
            "at least one junk scan root is required".to_string(),
        ));
    }
    let mut requested: Vec<PathBuf> = roots.to_vec();
    requested.sort();
    let mut canonical: Vec<(PathBuf, String)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for root in requested {
        let meta = fs::symlink_metadata(&root).map_err(|error| {
            VaultError::InvalidInput(format!(
                "cannot read junk scan root {}: {error}",
                root.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(VaultError::InvalidInput(format!(
                "refusing to follow symlink scan root {}",
                root.display()
            )));
        }
        if !meta.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "junk scan root is not a directory: {}",
                root.display()
            )));
        }
        let canon = fs::canonicalize(&root)?;
        let display = canon.display().to_string();
        if seen.insert(display.clone()) {
            canonical.push((canon, display));
        }
    }
    canonical.sort_by(|a, b| a.1.cmp(&b.1));

    let mut state = WalkState::default();
    let mut entries: Vec<JunkEntry> = Vec::new();
    for (path, display) in &canonical {
        walk_root(path, display, opts, &mut state, &mut entries);
        if state.stopped {
            break;
        }
    }
    entries.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.root.cmp(&b.root))
    });
    let mut totals: BTreeMap<JunkCategory, (usize, u64)> = BTreeMap::new();
    let mut total_reclaimable_bytes = 0u64;
    for entry in &entries {
        let slot = totals.entry(entry.category).or_insert((0, 0));
        slot.0 += 1;
        slot.1 = slot.1.saturating_add(entry.size_bytes);
        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(entry.size_bytes);
    }
    let categories = JunkCategory::ALL
        .iter()
        .map(|category| {
            let (count, bytes) = totals.get(category).copied().unwrap_or((0, 0));
            JunkCategorySummary {
                category: *category,
                count,
                bytes,
            }
        })
        .collect();
    state.issues.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.error.cmp(&b.error))
    });
    let mut root_strings: Vec<String> = canonical
        .iter()
        .map(|(_, display)| display.clone())
        .collect();
    root_strings.sort();
    let privilege_hint = junk_privilege_hint(&state.issues);
    Ok(JunkReport {
        roots: root_strings,
        now_ms: opts.now_ms,
        min_age_days: opts.min_age_days,
        large_file_bytes: opts.large_file_bytes,
        total_entries: entries.len(),
        total_reclaimable_bytes,
        entries,
        categories,
        truncated: state.truncated,
        depth_limited: state.depth_limited,
        skipped_symlinks: state.skipped_symlinks,
        issues: state.issues,
        privilege_hint,
    })
}

/// Regular-file entries from a junk report as safe-cleanup candidates.
/// Directory entries (cache/temp/log directories, empty directories)
/// are reported but not plannable: the cleanup plan API moves regular
/// files only.
#[must_use]
pub fn junk_cleanup_candidates(report: &JunkReport) -> Vec<CleanupCandidate> {
    report
        .entries
        .iter()
        .filter(|entry| !entry.is_dir)
        .map(|entry| CleanupCandidate::new(entry.path.clone(), entry.reason.clone()))
        .collect()
}

/// Build a safe cleanup plan for a single-root junk report through the
/// existing plan/backup APIs. With `backup_tag`, `vault` must be `Some`
/// and the root is snapshotted before the listed files are fingerprinted.
pub fn plan_junk_cleanup(
    vault: Option<&mut crate::vault::Vault>,
    root: &Path,
    report: &JunkReport,
    backup_tag: Option<&str>,
) -> Result<crate::space::CleanupPlan> {
    if report.roots.len() != 1 {
        return Err(VaultError::InvalidInput(format!(
            "junk cleanup plan requires a single scan root (report has {})",
            report.roots.len()
        )));
    }
    let root_canon = fs::canonicalize(root)?;
    if root_canon.display().to_string() != report.roots[0] {
        return Err(VaultError::InvalidInput(format!(
            "junk report root {} does not match scan root {}",
            report.roots[0],
            root_canon.display()
        )));
    }
    let candidates = junk_cleanup_candidates(report);
    if let Some(tag) = backup_tag {
        crate::space::plan_cleanup_with_backup(
            vault,
            root,
            &candidates,
            JUNK_PLAN_SELECTOR,
            Some(tag),
        )
    } else {
        crate::space::build_cleanup_plan(root, &candidates, JUNK_PLAN_SELECTOR, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Work(PathBuf);

    impl Work {
        fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "limnium-core-junk-{}-{name}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("workdir");
            Self(dir)
        }

        fn root(&self) -> PathBuf {
            let root = self.0.join("root");
            fs::create_dir_all(&root).expect("root");
            root
        }
    }

    impl Drop for Work {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const NOW_MS: u64 = 2_000_000_000_000;
    const OLD_MS: u64 = NOW_MS - 40 * DAY_MS;
    const FRESH_MS: u64 = NOW_MS - DAY_MS;

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, bytes).expect("write");
    }

    fn set_mtime(path: &Path, ms: u64) {
        let file = fs::File::options()
            .write(true)
            .open(path)
            .expect("open for mtime");
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms);
        file.set_times(fs::FileTimes::new().set_modified(time))
            .expect("set mtime");
    }

    fn opts() -> JunkOptions {
        JunkOptions {
            now_ms: NOW_MS,
            min_age_days: 30,
            large_file_bytes: 1_000,
            ..JunkOptions::default()
        }
    }

    fn paths(report: &JunkReport) -> Vec<(&str, JunkCategory)> {
        report
            .entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry.category))
            .collect()
    }

    fn by_path<'a>(report: &'a JunkReport, path: &str) -> &'a JunkEntry {
        report
            .entries
            .iter()
            .find(|entry| entry.path == path)
            .unwrap_or_else(|| panic!("missing entry {path}: {report:?}"))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn classifies_every_category_with_age_gates_and_aggregates() {
        let work = Work::new("categories");
        let root = work.root();
        write(&root.join(".cache/item.bin"), &[b'c'; 100]);
        write(&root.join("tmp/scratch.dat"), &[b't'; 40]);
        write(&root.join("work.tmp"), &[b'w'; 10]);
        write(&root.join("logs/app.log"), &[b'l'; 25]);
        write(&root.join("session.log"), &[b's'; 5]);
        write(&root.join("session.log.2"), &[b'r'; 6]);
        write(&root.join("old.dmg"), &[b'd'; 50]);
        set_mtime(&root.join("old.dmg"), OLD_MS);
        write(&root.join("old.tar.gz"), &[b'g'; 60]);
        set_mtime(&root.join("old.tar.gz"), OLD_MS);
        write(&root.join("fresh.pkg"), &[b'p'; 50]);
        set_mtime(&root.join("fresh.pkg"), FRESH_MS);
        write(&root.join("archive.bin"), &[b'a'; 2_000]);
        set_mtime(&root.join("archive.bin"), OLD_MS);
        write(&root.join("freshbig.bin"), &[b'f'; 2_000]);
        set_mtime(&root.join("freshbig.bin"), FRESH_MS);
        write(&root.join("zero.dat"), b"");
        fs::create_dir_all(root.join("blank-dir")).expect("empty dir");
        write(&root.join("keep.txt"), b"keep me");

        let report = scan_junk(std::slice::from_ref(&root), &opts()).expect("scan");
        assert_eq!(report.now_ms, NOW_MS);
        assert_eq!(report.min_age_days, 30);
        assert_eq!(report.large_file_bytes, 1_000);
        assert!(!report.truncated, "small tree must not truncate");
        assert!(!report.depth_limited);
        assert_eq!(report.skipped_symlinks, 0);
        assert!(
            report.issues.is_empty(),
            "no unreadable entries expected: {:?}",
            report.issues
        );
        assert_eq!(
            report.privilege_hint, None,
            "clean scan produces no privilege hint"
        );
        assert_eq!(
            report.roots,
            vec![fs::canonicalize(&root)
                .expect("canon")
                .display()
                .to_string()]
        );
        assert_eq!(
            paths(&report),
            vec![
                (".cache", JunkCategory::Cache),
                ("tmp", JunkCategory::Temp),
                ("work.tmp", JunkCategory::Temp),
                ("logs", JunkCategory::Logs),
                ("session.log", JunkCategory::Logs),
                ("session.log.2", JunkCategory::Logs),
                ("old.dmg", JunkCategory::Installer),
                ("old.tar.gz", JunkCategory::Installer),
                ("archive.bin", JunkCategory::OldLarge),
                ("blank-dir", JunkCategory::Empty),
                ("zero.dat", JunkCategory::Empty),
            ],
            "{report:?}"
        );

        let cache = by_path(&report, ".cache");
        assert_eq!(cache.size_bytes, 100);
        assert!(cache.is_dir, "cache dir entry");
        assert!(cache.modified_ms.is_some());
        assert!(cache.reason.contains("cache directory"), "{}", cache.reason);
        let temp_dir = by_path(&report, "tmp");
        assert_eq!(temp_dir.size_bytes, 40);
        assert!(temp_dir.is_dir);
        let temp_file = by_path(&report, "work.tmp");
        assert_eq!(temp_file.size_bytes, 10);
        assert!(!temp_file.is_dir);
        assert_eq!(by_path(&report, "logs").size_bytes, 25);
        assert!(by_path(&report, "logs").is_dir);
        assert_eq!(by_path(&report, "session.log").size_bytes, 5);
        assert_eq!(by_path(&report, "session.log.2").size_bytes, 6);
        let installer = by_path(&report, "old.dmg");
        assert_eq!(installer.size_bytes, 50);
        assert!(installer.reason.contains(".dmg"), "{}", installer.reason);
        assert_eq!(installer.modified_ms, Some(OLD_MS));
        let old_large = by_path(&report, "archive.bin");
        assert_eq!(old_large.size_bytes, 2_000);
        assert!(
            old_large.reason.contains("2000 bytes"),
            "{}",
            old_large.reason
        );
        let empty_dir = by_path(&report, "blank-dir");
        assert_eq!(empty_dir.size_bytes, 0);
        assert!(empty_dir.is_dir);
        assert_eq!(by_path(&report, "zero.dat").size_bytes, 0);
        assert!(!by_path(&report, "zero.dat").is_dir);
        // Fresh installer and fresh large file are excluded.
        assert!(
            report
                .entries
                .iter()
                .all(|entry| entry.path != "fresh.pkg" && entry.path != "freshbig.bin"),
            "fresh age-gated entries must be excluded: {report:?}"
        );
        // Non-junk file excluded.
        assert!(report.entries.iter().all(|entry| entry.path != "keep.txt"));

        // Aggregates: all six rows in fixed order, total equals sum.
        let ordered: Vec<JunkCategory> = report.categories.iter().map(|row| row.category).collect();
        assert_eq!(ordered, JunkCategory::ALL.to_vec());
        let cache_row = report
            .categories
            .iter()
            .find(|row| row.category == JunkCategory::Cache)
            .expect("cache row");
        assert_eq!((cache_row.count, cache_row.bytes), (1, 100));
        let installer_row = report
            .categories
            .iter()
            .find(|row| row.category == JunkCategory::Installer)
            .expect("installer row");
        assert_eq!((installer_row.count, installer_row.bytes), (2, 110));
        let empty_row = report
            .categories
            .iter()
            .find(|row| row.category == JunkCategory::Empty)
            .expect("empty row");
        assert_eq!((empty_row.count, empty_row.bytes), (2, 0));
        let expected_total: u64 = report.entries.iter().map(|entry| entry.size_bytes).sum();
        assert_eq!(report.total_reclaimable_bytes, expected_total);
        assert_eq!(report.total_entries, report.entries.len());
        let summed: u64 = report.categories.iter().map(|row| row.bytes).sum();
        assert_eq!(summed, report.total_reclaimable_bytes);

        // Deterministic: a second scan returns the identical report.
        let again = scan_junk(std::slice::from_ref(&root), &opts()).expect("rescan");
        assert_eq!(report, again);
    }

    #[test]
    fn directory_name_heuristics_are_case_insensitive_and_nested_sizes_aggregate() {
        let work = Work::new("dirnames");
        let root = work.root();
        write(&root.join("Cache/a.bin"), b"aaaa");
        write(&root.join("Caches/nested/b.bin"), b"bbbbbb");
        write(&root.join("Temp/c.bin"), b"cc");
        write(&root.join("LOGS/d.bin"), b"ddd");
        // An empty cache-named directory is still cache (category priority).
        fs::create_dir_all(root.join(".tmp")).expect("empty tmp dir");

        let report = scan_junk(std::slice::from_ref(&root), &opts()).expect("scan");
        assert_eq!(
            paths(&report),
            vec![
                ("Cache", JunkCategory::Cache),
                ("Caches", JunkCategory::Cache),
                (".tmp", JunkCategory::Temp),
                ("Temp", JunkCategory::Temp),
                ("LOGS", JunkCategory::Logs),
            ],
            "{report:?}"
        );
        let sizes: Vec<u64> = report
            .entries
            .iter()
            .map(|entry| entry.size_bytes)
            .collect();
        assert_eq!(sizes, vec![4, 6, 0, 2, 3]);
    }

    #[test]
    fn covers_cache_plural_variants_and_installer_suffixes() {
        let work = Work::new("suffixes");
        let root = work.root();
        for name in [
            "a.dmg", "b.pkg", "c.iso", "d.msi", "e.zip", "f.tar.gz", "g.tgz", "h.xz",
        ] {
            write(&root.join(name), b"installer bytes");
            set_mtime(&root.join(name), OLD_MS);
        }
        write(&root.join("fresh.zip"), b"fresh installer");
        set_mtime(&root.join("fresh.zip"), FRESH_MS);
        write(&root.join("notes.log.12"), b"rotated");
        write(&root.join("notes.log"), b"plain");

        let report = scan_junk(std::slice::from_ref(&root), &opts()).expect("scan");
        let installers: Vec<&str> = report
            .entries
            .iter()
            .filter(|entry| entry.category == JunkCategory::Installer)
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(
            installers,
            vec!["a.dmg", "b.pkg", "c.iso", "d.msi", "e.zip", "f.tar.gz", "g.tgz", "h.xz"],
            "{report:?}"
        );
        let logs: Vec<&str> = report
            .entries
            .iter()
            .filter(|entry| entry.category == JunkCategory::Logs)
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(logs, vec!["notes.log", "notes.log.12"]);
    }

    #[test]
    fn max_entries_bounds_walk_and_sets_truncated() {
        let work = Work::new("bounds");
        let root = work.root();
        for name in ["a.tmp", "b.tmp", "c.tmp", "d.tmp"] {
            write(&root.join(name), b"x");
        }
        let truncated = scan_junk(
            std::slice::from_ref(&root),
            &JunkOptions {
                max_entries: Some(2),
                ..opts()
            },
        )
        .expect("bounded");
        assert!(truncated.truncated, "limit must set truncated");
        assert_eq!(
            paths(&truncated),
            vec![("a.tmp", JunkCategory::Temp), ("b.tmp", JunkCategory::Temp)],
            "{truncated:?}"
        );
        // Exactly the entry count does not truncate.
        let exact = scan_junk(
            std::slice::from_ref(&root),
            &JunkOptions {
                max_entries: Some(4),
                ..opts()
            },
        )
        .expect("exact");
        assert!(!exact.truncated, "exact budget must not truncate");
        assert_eq!(exact.entries.len(), 4, "{exact:?}");
    }

    #[test]
    fn max_entries_bounds_directory_measurement() {
        let work = Work::new("bounds-dir");
        let root = work.root();
        for name in ["one.bin", "two.bin", "three.bin"] {
            write(&root.join(".cache").join(name), &[b'z'; 10]);
        }
        write(&root.join("z.tmp"), b"z");
        let report = scan_junk(
            std::slice::from_ref(&root),
            &JunkOptions {
                max_entries: Some(3),
                ..opts()
            },
        )
        .expect("bounded container");
        assert!(
            report.truncated,
            "container measurement bounds must truncate"
        );
        assert_eq!(report.skipped_symlinks, 0);
        // The container entry is emitted with the bytes measured before
        // the budget ran out; the later root entry is never visited.
        let cache = report
            .entries
            .iter()
            .find(|entry| entry.path == ".cache")
            .expect("cache entry");
        assert!(cache.size_bytes <= 20, "partial cache bytes: {cache:?}");
        assert!(
            report.entries.iter().all(|entry| entry.path != "z.tmp"),
            "entries past the budget must not be emitted: {report:?}"
        );
    }

    #[test]
    fn max_depth_bounds_descent() {
        let work = Work::new("depth");
        let root = work.root();
        write(&root.join("a/b/old.log"), b"log bytes");
        write(&root.join("top.log"), b"top");
        let shallow = scan_junk(
            std::slice::from_ref(&root),
            &JunkOptions {
                max_depth: Some(1),
                ..opts()
            },
        )
        .expect("shallow");
        assert!(shallow.depth_limited, "depth limit must be reported");
        assert_eq!(
            paths(&shallow),
            vec![("top.log", JunkCategory::Logs)],
            "{shallow:?}"
        );
        let deep = scan_junk(std::slice::from_ref(&root), &opts()).expect("deep");
        assert!(!deep.depth_limited);
        assert_eq!(
            paths(&deep),
            vec![
                ("a/b/old.log", JunkCategory::Logs),
                ("top.log", JunkCategory::Logs)
            ],
            "{deep:?}"
        );
    }

    #[test]
    fn hidden_entries_are_included_by_default_and_skippable() {
        let work = Work::new("hidden");
        let root = work.root();
        write(&root.join(".cache/item.bin"), &[b'h'; 8]);
        write(&root.join(".hidden.log"), b"hidden");
        write(&root.join("visible.log"), b"visible");
        let included = scan_junk(std::slice::from_ref(&root), &opts()).expect("included");
        assert_eq!(
            paths(&included),
            vec![
                (".cache", JunkCategory::Cache),
                (".hidden.log", JunkCategory::Logs),
                ("visible.log", JunkCategory::Logs),
            ],
            "{included:?}"
        );
        let excluded = scan_junk(
            std::slice::from_ref(&root),
            &JunkOptions {
                include_hidden: false,
                ..opts()
            },
        )
        .expect("excluded");
        assert_eq!(
            paths(&excluded),
            vec![("visible.log", JunkCategory::Logs)],
            "{excluded:?}"
        );
    }

    #[test]
    fn category_filter_limits_entries_and_aggregates() {
        let work = Work::new("filter");
        let root = work.root();
        write(&root.join(".cache/item.bin"), &[b'c'; 100]);
        write(&root.join("logs/app.log"), &[b'l'; 20]);
        write(&root.join("zero.dat"), b"");
        let report = scan_junk(
            std::slice::from_ref(&root),
            &JunkOptions {
                categories: vec![JunkCategory::Logs, JunkCategory::Empty],
                ..opts()
            },
        )
        .expect("filtered");
        assert_eq!(
            paths(&report),
            vec![
                ("logs", JunkCategory::Logs),
                ("zero.dat", JunkCategory::Empty)
            ],
            "{report:?}"
        );
        assert_eq!(report.total_reclaimable_bytes, 20);
        let cache_row = report
            .categories
            .iter()
            .find(|row| row.category == JunkCategory::Cache)
            .expect("cache row present as zero");
        assert_eq!((cache_row.count, cache_row.bytes), (0, 0));
    }

    #[test]
    fn zero_min_age_days_includes_fresh_age_gated_entries() {
        let work = Work::new("zero-age");
        let root = work.root();
        write(&root.join("fresh.pkg"), b"fresh installer");
        set_mtime(&root.join("fresh.pkg"), FRESH_MS);
        write(&root.join("freshbig.bin"), &[b'f'; 2_000]);
        set_mtime(&root.join("freshbig.bin"), FRESH_MS);
        let report = scan_junk(
            std::slice::from_ref(&root),
            &JunkOptions {
                min_age_days: 0,
                ..opts()
            },
        )
        .expect("zero-age scan");
        assert_eq!(
            paths(&report),
            vec![
                ("fresh.pkg", JunkCategory::Installer),
                ("freshbig.bin", JunkCategory::OldLarge)
            ],
            "{report:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_skipped_and_reported_never_followed() {
        use std::os::unix::fs::symlink;

        let work = Work::new("symlink");
        let root = work.root();
        let outside = work.0.join("outside");
        write(&outside.join("huge.log"), b"outside bytes");
        write(&root.join("real.log"), b"real");
        symlink(outside.join("huge.log"), root.join("link.log")).expect("symlink file");
        symlink(&outside, root.join("linkdir")).expect("symlink dir");

        let report = scan_junk(std::slice::from_ref(&root), &opts()).expect("scan");
        assert_eq!(report.skipped_symlinks, 2);
        assert_eq!(
            paths(&report),
            vec![("real.log", JunkCategory::Logs)],
            "{report:?}"
        );
        let skipped: Vec<&str> = report
            .issues
            .iter()
            .filter(|issue| issue.kind == JunkIssueKind::SymlinkSkipped)
            .map(|issue| issue.path.as_str())
            .collect();
        assert_eq!(skipped, vec!["link.log", "linkdir"], "{report:?}");

        // A symlink root is refused.
        let link_root = work.0.join("rootlink");
        symlink(&root, &link_root).expect("symlink root");
        let error =
            scan_junk(std::slice::from_ref(&link_root), &opts()).expect_err("symlink root refused");
        assert!(matches!(error, VaultError::InvalidInput(_)));
    }

    #[test]
    fn rejects_empty_missing_and_non_directory_roots() {
        let work = Work::new("badroots");
        let error = scan_junk(&[], &opts()).expect_err("empty roots");
        assert!(matches!(error, VaultError::InvalidInput(_)));
        let missing = work.0.join("missing");
        let error = scan_junk(std::slice::from_ref(&missing), &opts()).expect_err("missing root");
        assert!(matches!(error, VaultError::InvalidInput(_)));
        let file = work.0.join("file.txt");
        write(&file, b"not a dir");
        let error = scan_junk(std::slice::from_ref(&file), &opts()).expect_err("file root");
        assert!(matches!(error, VaultError::InvalidInput(_)));
    }

    #[test]
    fn multiple_roots_merge_and_sort_deterministically() {
        let work = Work::new("multi");
        let first = work.0.join("first");
        let second = work.0.join("second");
        write(&first.join("same.log"), b"one");
        write(&second.join("same.log"), b"two");
        write(&second.join(".cache/x.bin"), &[b'x'; 4]);
        let report = scan_junk(&[second.clone(), first.clone()], &opts()).expect("multi-root");
        assert_eq!(report.roots.len(), 2);
        assert_eq!(report.entries.len(), 3, "{report:?}");
        // Category order, then path, then root.
        assert_eq!(
            paths(&report),
            vec![
                (".cache", JunkCategory::Cache),
                ("same.log", JunkCategory::Logs),
                ("same.log", JunkCategory::Logs),
            ]
        );
        assert!(report.entries[1].root < report.entries[2].root);
        let again = scan_junk(&[first.clone(), second], &opts()).expect("multi-root again");
        assert_eq!(report, again);
        // A two-root report cannot be planned as one cleanup plan.
        let error = plan_junk_cleanup(None, &first, &report, None).expect_err("two roots");
        assert!(matches!(error, VaultError::InvalidInput(_)));
    }

    #[test]
    fn junk_candidates_exclude_directories_and_feed_cleanup_plans() {
        let work = Work::new("plan");
        let root = work.root();
        write(&root.join(".cache/item.bin"), &[b'c'; 16]);
        write(&root.join("scratch.tmp"), &[b't'; 8]);
        write(&root.join("old.dmg"), &[b'd'; 4]);
        set_mtime(&root.join("old.dmg"), OLD_MS);
        write(&root.join("zero.dat"), b"");
        fs::create_dir_all(root.join("blank-dir")).expect("empty dir");
        let report = scan_junk(std::slice::from_ref(&root), &opts()).expect("scan");
        let candidates = junk_cleanup_candidates(&report);
        let candidate_paths: Vec<&str> = candidates.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(
            candidate_paths,
            vec!["scratch.tmp", "old.dmg", "zero.dat"],
            "only regular-file entries become candidate files: {candidates:?}"
        );
        let plan = plan_junk_cleanup(None, &root, &report, None).expect("plan");
        assert_eq!(plan.selector, JUNK_PLAN_SELECTOR);
        let plan_paths: Vec<&str> = plan.files.iter().map(|file| file.path.as_str()).collect();
        assert_eq!(plan_paths, vec!["old.dmg", "scratch.tmp", "zero.dat"]);
        assert_eq!(plan.total_bytes, 12);
        assert!(plan.backup_seq.is_none());
        assert!(
            root.join(".cache/item.bin").exists(),
            "planning never touches files"
        );
    }

    #[test]
    #[cfg(unix)]
    fn permission_denied_issue_produces_privilege_hint() {
        use std::os::unix::fs::PermissionsExt;
        let work = Work::new("privilege");
        let root = work.root();
        let locked = root.join("locked");
        fs::create_dir_all(&locked).expect("locked");
        write(&locked.join("secret.txt"), b"secret");
        let original = fs::metadata(&locked).expect("meta").permissions();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
        let report = scan_junk(std::slice::from_ref(&root), &opts()).expect("scan");
        // Restore permissions before Work::drop removes the temp tree.
        fs::set_permissions(&locked, original).expect("restore chmod");
        if report
            .issues
            .iter()
            .any(|issue| issue.kind == JunkIssueKind::Unreadable)
        {
            let hint = report
                .privilege_hint
                .as_deref()
                .expect("unreadable issue sets privilege_hint");
            assert!(hint.contains("permissions"), "{hint}");
            assert!(hint.contains("Administrator"), "{hint}");
            assert!(hint.contains("never escalates"), "{hint}");
        } else {
            // Running as root can read the locked directory.
            assert_eq!(report.privilege_hint, None);
        }
    }
}
