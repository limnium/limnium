//! Snapshot-wide search and time-travel queries (#113).
//!
//! [`search_vault`] backs `limnium find` / `limnium search`: it matches
//! filenames, paths, snapshot/entry metadata, and — opt-in via
//! [`SearchQuery::content`] — file text payloads across every selected
//! snapshot. [`path_history`] backs `limnium versions --history` and
//! groups a path's snapshots into content versions.
//!
//! ## Index lifecycle
//!
//! There is **no persistent index**. Every query streams the snapshot
//! catalog's thin manifests in ascending sequence order: one manifest is
//! parsed at a time, its derived path map is released before the next,
//! and the only cross-snapshot state is one compact record per unique
//! `(source, path)` (content identity + the current version run). An
//! index can never go stale, has no rebuild or repair step, and produces
//! the same output for the same vault state and query. Name/path/metadata
//! search reads zero slab bytes.
//!
//! Content search (`--content`) is opt-in and reads payload prefixes
//! through the existing vault slab source (respecting encryption keys,
//! locators, and the retrieval-tier ceiling). It is bounded by
//! [`DEFAULT_CONTENT_MAX_FILE_BYTES`] per file and
//! [`DEFAULT_CONTENT_BUDGET_BYTES`] per query; once the budget is spent
//! the remaining files are skipped and `content_truncated` is set.
//! Content is never uploaded or cached — the search runs locally
//! (air-gapped default). Files with a NUL byte in the inspected prefix
//! are treated as binary and skipped. Paths matching
//! [`DEFAULT_CONTENT_EXCLUDES`] (keys, `.env`, credential stores, …)
//! never have their payload read unless
//! [`SearchQuery::include_secrets`] is set.
//!
//! ## Version runs
//!
//! For each `(source, path)` the snapshots selected by the snapshot-level
//! filters are walked in sequence order. Consecutive observations of the
//! same source with an equal content identity (inline bytes fingerprint,
//! slice map, directory hash, symlink target) and kind form one *version
//! run*: its first snapshot is an `added` change; a differing content
//! identity in the immediately following selected snapshot of that source
//! is a `changed` change with `previous_size` and `delta_bytes`. A path
//! missing from the previous selected snapshot of its source starts a new
//! `added` run. `snapshots` lists at most [`MAX_HIT_SNAPSHOTS`] ascending
//! sequence ids; `snapshot_count` is always the full count.
//!
//! ## Ranking and ordering
//!
//! Filename and path matching is case-insensitive; a query containing `*`
//! or `?` is a glob there (`*` crosses `/`). Metadata and content matching
//! use a literal case-insensitive substring. Match weights are the
//! `SCORE_*` constants below. Hits are sorted by score descending, then
//! path, source, and first sequence number ascending, before the limit is
//! applied.

use std::collections::BTreeMap;
use std::path::Path;

use limnifs_core::inode::{ContentHandle, Inode, SliceRef};
use limnifs_core::query::{self, PathEntry};
use limnifs_core::slab_source::SlabSource;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::pit::normalize_snapshot_path;
use crate::retention::path_matches;
use crate::vault::{parse_manifest, NodeKind, SnapshotEntry, Vault};

/// Default maximum number of hits returned when [`SearchQuery::limit`] is
/// `None`.
pub const DEFAULT_SEARCH_LIMIT: usize = 100;
/// Default payload prefix inspected per file by opt-in content search.
pub const DEFAULT_CONTENT_MAX_FILE_BYTES: u64 = 1_048_576;
/// Default total payload bytes read across one content search.
pub const DEFAULT_CONTENT_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum snapshot ids listed in one [`SearchHit::snapshots`] /
/// [`PathVersion::snapshots`] entry (`snapshot_count` carries the total).
pub const MAX_HIT_SNAPSHOTS: usize = 128;

/// Metadata match weight.
pub const SCORE_METADATA_MATCH: u32 = 20;
/// Content match weight.
pub const SCORE_CONTENT_MATCH: u32 = 10;
/// Filename exact-match weight.
pub const SCORE_NAME_EXACT: u32 = 100;
/// Filename prefix-match weight.
pub const SCORE_NAME_PREFIX: u32 = 80;
/// Filename substring/glob-match weight.
pub const SCORE_NAME_MATCH: u32 = 60;
/// Path substring/glob-match weight.
pub const SCORE_PATH_MATCH: u32 = 40;

/// Path patterns whose payloads are never read by opt-in content search
/// unless [`SearchQuery::include_secrets`] is set. Matched
/// case-insensitively against the snapshot-relative path with the same
/// prefix/glob semantics as retention path rules.
pub const DEFAULT_CONTENT_EXCLUDES: &[&str] = &[
    ".env",
    ".env.*",
    "*.env",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_ecdsa",
    "id_ecdsa.*",
    "id_dsa",
    "id_dsa.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "secrets",
    "secrets.*",
    "*credential*",
    "*secret*",
];

/// Entry kind filter for search results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchKind {
    File,
    Dir,
}

/// What introduced a version run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchChange {
    Added,
    Changed,
}

/// One field a hit matched on, in canonical report order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchField {
    Filename,
    Path,
    Metadata,
    Content,
}

/// Search query and filters across snapshots (#113).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchQuery {
    /// Query text. Required (non-empty after trimming). Case-insensitive;
    /// `*`/`?` are globs for filename/path matching only.
    pub query: String,
    /// Snapshot source path prefix or glob.
    pub source: Option<String>,
    /// Exact snapshot tag.
    pub tag: Option<String>,
    /// First snapshot sequence number included (inclusive).
    pub seq_from: Option<u64>,
    /// Last snapshot sequence number included (inclusive).
    pub seq_to: Option<u64>,
    /// Earliest snapshot creation time included (unix ms, inclusive).
    pub since_ms: Option<u64>,
    /// Latest snapshot creation time included (unix ms, inclusive).
    pub until_ms: Option<u64>,
    /// Minimum entry size in bytes (inclusive).
    pub min_size: Option<u64>,
    /// Maximum entry size in bytes (inclusive).
    pub max_size: Option<u64>,
    /// Entry kind filter (`None` = files and directories).
    pub kind: Option<SearchKind>,
    /// Final extension filter (without the dot, case-insensitive).
    pub extension: Option<String>,
    /// Snapshot path prefix or glob, matched against the relative path.
    pub path: Option<String>,
    /// Also match metadata: snapshot tag/source, kind, extension, mode,
    /// uid/gid, mtime (UTC date-time), and size in decimal bytes.
    pub metadata: bool,
    /// Opt in to reading file payload prefixes and matching query text in
    /// them (literal case-insensitive substring).
    pub content: bool,
    /// Disable [`DEFAULT_CONTENT_EXCLUDES`] for content search.
    pub include_secrets: bool,
    /// Path patterns (prefix or glob) excluded from the results and from
    /// all inspection.
    pub exclude: Vec<String>,
    /// Maximum results returned; `None` = [`DEFAULT_SEARCH_LIMIT`].
    pub limit: Option<usize>,
    /// Per-file payload prefix bound for content search; `None` =
    /// [`DEFAULT_CONTENT_MAX_FILE_BYTES`].
    pub content_max_file_bytes: Option<u64>,
    /// Total payload read budget for one content search; `None` =
    /// [`DEFAULT_CONTENT_BUDGET_BYTES`].
    pub content_budget_bytes: Option<u64>,
}

impl SearchQuery {
    /// Reject empty or contradictory filters before touching the vault.
    ///
    /// # Errors
    ///
    /// [`VaultError::InvalidSearch`] for an empty query, inverted
    /// sequence/date/size range, empty filter pattern, zero limit, or a
    /// zero content bound.
    pub fn validate(&self) -> Result<()> {
        if self.query.trim().is_empty() {
            return Err(VaultError::InvalidSearch(
                "query must not be empty".to_string(),
            ));
        }
        if let (Some(from), Some(to)) = (self.seq_from, self.seq_to) {
            if from > to {
                return Err(VaultError::InvalidSearch(format!(
                    "snapshot range is empty: --from {from} > --to {to}"
                )));
            }
        }
        if let (Some(since), Some(until)) = (self.since_ms, self.until_ms) {
            if since > until {
                return Err(VaultError::InvalidSearch(
                    "date range is empty: --since is after --until".to_string(),
                ));
            }
        }
        if let (Some(min), Some(max)) = (self.min_size, self.max_size) {
            if min > max {
                return Err(VaultError::InvalidSearch(format!(
                    "size range is empty: min {min} > max {max}"
                )));
            }
        }
        if self.limit == Some(0) {
            return Err(VaultError::InvalidSearch(
                "limit must be at least 1".to_string(),
            ));
        }
        for (name, value) in [
            ("source", &self.source),
            ("tag", &self.tag),
            ("path", &self.path),
        ] {
            if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return Err(VaultError::InvalidSearch(format!(
                    "{name} filter must not be empty"
                )));
            }
        }
        if self.exclude.iter().any(|pattern| pattern.trim().is_empty()) {
            return Err(VaultError::InvalidSearch(
                "exclude pattern must not be empty".to_string(),
            ));
        }
        if self
            .extension
            .as_deref()
            .is_some_and(|ext| normalize_extension(ext).is_empty())
        {
            return Err(VaultError::InvalidSearch(
                "extension filter must not be empty".to_string(),
            ));
        }
        if self.content {
            if self.content_max_file_bytes == Some(0) {
                return Err(VaultError::InvalidSearch(
                    "content max file bytes must be at least 1".to_string(),
                ));
            }
            if self.content_budget_bytes == Some(0) {
                return Err(VaultError::InvalidSearch(
                    "content budget must be at least 1 byte".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// One matching version run returned by a search.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    /// Snapshot-relative path.
    pub path: String,
    /// Final path component.
    pub name: String,
    pub kind: NodeKind,
    pub size: u64,
    /// Canonical source path of the snapshot(s) holding this version.
    pub source: String,
    /// Snapshot where this version first appeared.
    pub first_seq: u64,
    pub first_seen_ms: u64,
    /// Latest snapshot containing this exact version.
    pub last_seq: u64,
    pub last_seen_ms: u64,
    /// Up to [`MAX_HIT_SNAPSHOTS`] ascending snapshot ids containing the
    /// version.
    pub snapshots: Vec<u64>,
    /// Total snapshots containing the version.
    pub snapshot_count: u64,
    pub change: SearchChange,
    /// Size of the preceding version when `change == changed`.
    pub previous_size: Option<u64>,
    pub delta_bytes: i64,
    pub score: u32,
    /// Fields that matched, in canonical order.
    pub matched: Vec<MatchField>,
    /// Bounded content excerpt when `matched` includes `content`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// The content hit was found within a bounded prefix shorter than
    /// the file.
    pub content_truncated: bool,
}

/// Result of one snapshot-wide search (#113).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchReport {
    pub query: String,
    /// Catalog snapshots before snapshot-level filtering.
    pub snapshots_total: usize,
    /// Snapshots selected by the snapshot-level filters and scanned.
    pub snapshots_scanned: usize,
    /// Hits before the limit was applied.
    pub total_hits: usize,
    /// Hits returned after the limit.
    pub returned: usize,
    pub limit: usize,
    /// `total_hits > returned`.
    pub truncated: bool,
    pub hits: Vec<SearchHit>,
    pub content_enabled: bool,
    /// Per-file payload bound actually used.
    pub content_max_file_bytes: u64,
    /// Total payload budget actually used.
    pub content_budget_bytes: u64,
    pub content_scanned_files: usize,
    pub content_scanned_bytes: u64,
    /// Version runs skipped by the default secret exclusion.
    pub content_redacted_files: usize,
    pub content_skipped_binary: usize,
    /// The content budget was exhausted or a file's inspected prefix was
    /// cut by the budget.
    pub content_truncated: bool,
}

/// Optional filters for [`path_history`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryOptions {
    /// Snapshot source path prefix or glob.
    pub source: Option<String>,
    /// Exact snapshot tag.
    pub tag: Option<String>,
}

/// One content version of a path.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PathVersion {
    pub path: String,
    pub source: String,
    pub kind: NodeKind,
    pub size: u64,
    pub first_seq: u64,
    pub first_seen_ms: u64,
    pub last_seq: u64,
    pub last_seen_ms: u64,
    pub snapshots: Vec<u64>,
    pub snapshot_count: u64,
    pub change: SearchChange,
    pub previous_size: Option<u64>,
    pub delta_bytes: i64,
}

/// Content version history of one snapshot path (#113).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PathHistoryReport {
    /// Normalized snapshot-relative path.
    pub path: String,
    pub snapshots_scanned: usize,
    pub versions: Vec<PathVersion>,
}

/// Search every selected snapshot for `query` (#113).
///
/// # Errors
///
/// [`VaultError::InvalidSearch`] for invalid query arguments,
/// [`VaultError::Corrupt`] for an encrypted vault without an unlocked
/// identity or corrupt manifests, and the underlying locator errors when
/// content search cannot read a payload.
#[allow(clippy::too_many_lines)] // one linear scan over the selected snapshots
pub fn search_vault(vault: &mut Vault, query: &SearchQuery) -> Result<SearchReport> {
    query.validate()?;
    let qtext = query.query.trim().to_string();
    let qlower = qtext.to_lowercase();
    vault.require_key_for_encrypted("search")?;
    if vault.is_multi_host() {
        vault.refresh()?;
    }
    let snapshots_total = vault.snapshots().len();
    let selection = build_selection(vault.snapshots(), |entry| snapshot_included(entry, query));
    let limit = query.limit.unwrap_or(DEFAULT_SEARCH_LIMIT);
    let content_enabled = query.content;
    let content_max_file = query
        .content_max_file_bytes
        .unwrap_or(DEFAULT_CONTENT_MAX_FILE_BYTES);
    let content_budget = query
        .content_budget_bytes
        .unwrap_or(DEFAULT_CONTENT_BUDGET_BYTES);
    let extension_filter = query.extension.as_deref().map(normalize_extension);
    let mut report = SearchReport {
        query: qtext.clone(),
        snapshots_total,
        snapshots_scanned: selection.entries.len(),
        total_hits: 0,
        returned: 0,
        limit,
        truncated: false,
        hits: Vec::new(),
        content_enabled,
        content_max_file_bytes: content_max_file,
        content_budget_bytes: content_budget,
        content_scanned_files: 0,
        content_scanned_bytes: 0,
        content_redacted_files: 0,
        content_skipped_binary: 0,
        content_truncated: false,
    };
    let mut hits: Vec<SearchHit> = Vec::new();
    let mut tracks: BTreeMap<usize, BTreeMap<String, PathTrack>> = BTreeMap::new();
    let mut content_remaining = content_budget;

    for (ord, snapshot) in selection.entries.iter().enumerate() {
        let manifest = vault.manifest_bytes(snapshot.seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let paths = query::path_map(&blob, root_inode)?;
        let source_id = selection.source_ids[ord];
        let prev_same = selection.prev_same_source[ord];
        let mut tasks: Vec<ContentTask<'_>> = Vec::new();
        for (path_buf, entry) in &paths {
            if path_buf.as_os_str().is_empty() {
                continue;
            }
            let display = path_buf.to_string_lossy().replace('\\', "/");
            if let Some(pattern) = query.path.as_deref() {
                if !path_matches(pattern, &display) {
                    continue;
                }
            }
            let kind = node_kind(entry.mode);
            if let Some(ext) = &extension_filter {
                if path_extension(&display).as_deref() != Some(ext.as_str()) {
                    continue;
                }
            }
            if query
                .exclude
                .iter()
                .any(|pattern| path_matches(pattern, &display))
            {
                continue;
            }
            let inode = blob.inode_by_number(entry.inode_number).ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "inode {} missing from metadata (snapshot #{})",
                    entry.inode_number, snapshot.seq
                ))
            })?;
            observe_entry(
                &selection,
                query,
                &qtext,
                &qlower,
                snapshot,
                source_id,
                ord,
                prev_same,
                &display,
                entry,
                kind,
                inode,
                content_enabled,
                &mut report,
                &mut hits,
                &mut tracks,
                &mut tasks,
            );
        }
        if !tasks.is_empty() {
            let reads =
                read_content_tasks(vault, &tasks, content_max_file, &mut content_remaining)?;
            apply_content_reads(&mut report, &mut tracks, &tasks, reads, &qtext);
        }
    }
    for (source_id, path_tracks) in tracks {
        for (path, track) in path_tracks {
            if let Some(hit) = finalize_run(&selection, source_id, &path, track) {
                hits.push(hit);
            }
        }
    }
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.first_seq.cmp(&b.first_seq))
    });
    report.total_hits = hits.len();
    if hits.len() > limit {
        hits.truncate(limit);
        report.truncated = true;
    }
    report.returned = hits.len();
    report.hits = hits;
    Ok(report)
}

/// Content-aware version history of normalized snapshot `path` (#113).
///
/// Groups consecutive snapshots (per source) whose content identity is
/// unchanged into one [`PathVersion`]; versions are ordered by source
/// then first sequence number. Snapshots are limited to those matching
/// `options`.
///
/// # Errors
///
/// [`VaultError::InvalidSearch`] for an empty path or filter, and
/// corrupt-manifest errors from the vault.
pub fn path_history(
    vault: &Vault,
    path: &str,
    options: &HistoryOptions,
) -> Result<PathHistoryReport> {
    let normalized = normalize_snapshot_path(path);
    if normalized.is_empty() {
        return Err(VaultError::InvalidSearch(
            "path history needs a non-empty snapshot path".to_string(),
        ));
    }
    validate_history_options(options)?;
    let selection = build_selection(vault.snapshots(), |entry| {
        options
            .source
            .as_deref()
            .is_none_or(|source| path_matches(source, &entry.source))
            && options.tag.as_deref().is_none_or(|tag| entry.tag == tag)
    });
    let target = Path::new(&normalized);
    let mut runs: BTreeMap<usize, VersionCore> = BTreeMap::new();
    let mut versions: Vec<PathVersion> = Vec::new();
    for (ord, snapshot) in selection.entries.iter().enumerate() {
        let manifest = vault.manifest_bytes(snapshot.seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let paths = query::path_map(&blob, root_inode)?;
        let Some(entry) = paths.get(target) else {
            continue;
        };
        let inode = blob.inode_by_number(entry.inode_number).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "inode {} missing from metadata (snapshot #{})",
                entry.inode_number, snapshot.seq
            ))
        })?;
        let source_id = selection.source_ids[ord];
        let prev_same = selection.prev_same_source[ord];
        let kind = node_kind(entry.mode);
        if let Some(run) = runs.get_mut(&source_id) {
            if prev_same == Some(run.end_ord)
                && run.kind == kind
                && inode_matches_key(&run.content_key, inode)
            {
                run.end_ord = ord;
                continue;
            }
            let contiguous = prev_same == Some(run.end_ord);
            let next = VersionCore::start(
                content_key_for(inode),
                kind,
                entry.size,
                ord,
                Some(run),
                contiguous,
            );
            let old = std::mem::replace(run, next);
            versions.push(history_version(&selection, source_id, &normalized, &old));
            continue;
        }
        runs.insert(
            source_id,
            VersionCore::start(content_key_for(inode), kind, entry.size, ord, None, false),
        );
    }
    for (source_id, run) in runs {
        versions.push(history_version(&selection, source_id, &normalized, &run));
    }
    versions.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then_with(|| a.first_seq.cmp(&b.first_seq))
    });
    Ok(PathHistoryReport {
        path: normalized,
        snapshots_scanned: selection.entries.len(),
        versions,
    })
}

/// Parse a search time bound: unix milliseconds (`all digits`) or a UTC
/// date/datetime `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM`, or
/// `YYYY-MM-DDTHH:MM:SSZ`. A date-only value means midnight UTC, or
/// 23:59:59.999 UTC when `end_of_day` is true.
///
/// # Errors
///
/// [`VaultError::InvalidSearch`] for malformed or out-of-range values.
pub fn parse_time_ms(text: &str, end_of_day: bool) -> Result<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidSearch(
            "time value must not be empty".to_string(),
        ));
    }
    if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return trimmed
            .parse::<u64>()
            .map_err(|_| VaultError::InvalidSearch(format!("invalid unix-ms time `{text}`")));
    }
    let split_at = trimmed.find(['T', 't', ' ']).unwrap_or(trimmed.len());
    let (date_part, time_part) = trimmed.split_at(split_at);
    let mut fields = date_part.split('-');
    let (Some(year_text), Some(month_text), Some(day_text)) =
        (fields.next(), fields.next(), fields.next())
    else {
        return Err(VaultError::InvalidSearch(format!(
            "invalid date `{text}` (expected YYYY-MM-DD or unix milliseconds)"
        )));
    };
    if fields.next().is_some() {
        return Err(VaultError::InvalidSearch(format!(
            "invalid date `{text}` (expected YYYY-MM-DD)"
        )));
    }
    let year = parse_component(year_text, 0, 9999, text)?;
    let month = parse_component(month_text, 1, 12, text)?;
    let day = parse_component(day_text, 1, 31, text)?;
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return Err(VaultError::InvalidSearch(format!(
            "invalid calendar date `{text}`"
        )));
    }
    let mut ms = days * 86_400_000;
    if time_part.is_empty() {
        if end_of_day {
            ms += 86_400_000 - 1;
        }
    } else {
        let clock = time_part.trim_start_matches(['T', 't', ' ']);
        let clock = clock.trim_end_matches(['Z', 'z']);
        ms += parse_clock_ms(clock, text)?;
    }
    u64::try_from(ms)
        .map_err(|_| VaultError::InvalidSearch(format!("time `{text}` is before the epoch")))
}

fn validate_history_options(options: &HistoryOptions) -> Result<()> {
    for (name, value) in [("source", &options.source), ("tag", &options.tag)] {
        if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
            return Err(VaultError::InvalidSearch(format!(
                "{name} filter must not be empty"
            )));
        }
    }
    Ok(())
}

fn parse_component(text: &str, min: i64, max: i64, whole: &str) -> Result<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VaultError::InvalidSearch(format!("invalid date `{whole}`")));
    }
    let value = text
        .parse::<i64>()
        .map_err(|_| VaultError::InvalidSearch(format!("invalid date `{whole}`")))?;
    if value < min || value > max {
        return Err(VaultError::InvalidSearch(format!("invalid date `{whole}`")));
    }
    Ok(value)
}

fn parse_clock_ms(clock: &str, whole: &str) -> Result<i64> {
    let parts: Vec<&str> = clock.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(VaultError::InvalidSearch(format!("invalid time `{whole}`")));
    }
    let hour = parse_component(parts[0], 0, 23, whole)?;
    let minute = parse_component(parts[1], 0, 59, whole)?;
    let second = if parts.len() == 3 {
        parse_component(parts[2], 0, 59, whole)?
    } else {
        0
    };
    Ok((hour * 3_600 + minute * 60 + second) * 1_000)
}

/// Days since the Unix epoch for a proleptic Gregorian civil date
/// (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Days since the epoch to `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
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

fn format_utc(ms: u64) -> String {
    let secs = (ms / 1_000) as i64;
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

/// Canonical content identity of one inode for version grouping.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ContentKey {
    Inline {
        len: usize,
        hash_a: u64,
        hash_b: u64,
    },
    Slices(Vec<SliceRef>),
    Directory([u8; 32]),
    Symlink(String),
    Opaque,
}

fn fingerprint(bytes: &[u8]) -> (u64, u64) {
    let mut a: u64 = 0xcbf2_9ce4_8422_2325;
    let mut b: u64 = 0xcbf2_9ce4_8422_2325 ^ 0x9e37_79b9_7f4a_7c15;
    for (index, byte) in bytes.iter().enumerate() {
        let value = u64::from(*byte);
        a = (a ^ value).wrapping_mul(0x0000_0100_0000_01b3);
        b = (b ^ value ^ (index as u64).wrapping_mul(0x9e37_79b9))
            .wrapping_mul(0x0000_0100_0000_01b3);
    }
    (a, b)
}

fn content_key_for(inode: &Inode) -> ContentKey {
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => {
            let (hash_a, hash_b) = fingerprint(bytes);
            ContentKey::Inline {
                len: bytes.len(),
                hash_a,
                hash_b,
            }
        }
        ContentHandle::SliceMap(slices) => ContentKey::Slices(slices.clone()),
        ContentHandle::Directory(hash) => ContentKey::Directory(*hash),
        ContentHandle::Symlink(target) => ContentKey::Symlink(target.clone()),
        ContentHandle::SharedInline(_) | ContentHandle::Device(_) | ContentHandle::Pipe(_) => {
            ContentKey::Opaque
        }
    }
}

fn inode_matches_key(key: &ContentKey, inode: &Inode) -> bool {
    match key {
        ContentKey::Inline {
            len,
            hash_a,
            hash_b,
        } => match &inode.content_handle {
            ContentHandle::InlineData(bytes) => {
                let (a, b) = fingerprint(bytes);
                *len == bytes.len() && *hash_a == a && *hash_b == b
            }
            _ => false,
        },
        ContentKey::Slices(slices) => matches!(
            &inode.content_handle,
            ContentHandle::SliceMap(candidate) if candidate == slices
        ),
        ContentKey::Directory(hash) => matches!(
            &inode.content_handle,
            ContentHandle::Directory(candidate) if candidate == hash
        ),
        ContentKey::Symlink(target) => matches!(
            &inode.content_handle,
            ContentHandle::Symlink(candidate) if candidate == target
        ),
        ContentKey::Opaque => matches!(
            &inode.content_handle,
            ContentHandle::SharedInline(_) | ContentHandle::Device(_) | ContentHandle::Pipe(_)
        ),
    }
}

/// One version run's shared, source-relative core.
#[derive(Clone, Debug)]
struct VersionCore {
    content_key: ContentKey,
    kind: NodeKind,
    size: u64,
    /// Ordinal in [`SnapshotSelection::entries`] of the first snapshot
    /// containing this version.
    start_ord: usize,
    /// Ordinal of the latest snapshot containing this version.
    end_ord: usize,
    change: SearchChange,
    previous_size: Option<u64>,
    delta_bytes: i64,
}

impl VersionCore {
    fn start(
        content_key: ContentKey,
        kind: NodeKind,
        size: u64,
        start_ord: usize,
        previous: Option<&Self>,
        contiguous: bool,
    ) -> Self {
        let (change, previous_size, delta_bytes) = match (previous, contiguous) {
            (Some(prev), true) => (
                SearchChange::Changed,
                Some(prev.size),
                size as i64 - prev.size as i64,
            ),
            _ => (SearchChange::Added, None, 0),
        };
        Self {
            content_key,
            kind,
            size,
            start_ord,
            end_ord: start_ord,
            change,
            previous_size,
            delta_bytes,
        }
    }
}

#[derive(Clone, Debug)]
struct ContentMatch {
    snippet: String,
    truncated: bool,
}

struct PathTrack {
    core: VersionCore,
    eligible: bool,
    name_score: u32,
    matched_path: bool,
    matched_metadata: bool,
    content_match: Option<ContentMatch>,
}

struct ContentTask<'a> {
    source_id: usize,
    path: String,
    inode: &'a Inode,
}

enum TaskRead {
    Skipped,
    Read { bytes: Vec<u8>, budget_cut: bool },
}

/// Snapshot selection shared by search and path history: selected
/// entries in ascending sequence order, interned source names, and each
/// entry's preceding selected snapshot ordinal for the same source.
struct SnapshotSelection {
    entries: Vec<SnapshotEntry>,
    source_names: Vec<String>,
    source_ids: Vec<usize>,
    prev_same_source: Vec<Option<usize>>,
}

fn build_selection(
    entries: &[SnapshotEntry],
    include: impl Fn(&SnapshotEntry) -> bool,
) -> SnapshotSelection {
    let mut selected: Vec<SnapshotEntry> = entries
        .iter()
        .filter(|entry| include(entry))
        .cloned()
        .collect();
    selected.sort_by_key(|entry| entry.seq);
    let mut source_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut source_names: Vec<String> = Vec::new();
    let mut source_ids: Vec<usize> = Vec::with_capacity(selected.len());
    for entry in &selected {
        let id = if let Some(&id) = source_map.get(&entry.source) {
            id
        } else {
            let id = source_names.len();
            source_names.push(entry.source.clone());
            source_map.insert(entry.source.clone(), id);
            id
        };
        source_ids.push(id);
    }
    let mut last_by_source: Vec<Option<usize>> = vec![None; source_names.len()];
    let mut prev_same_source: Vec<Option<usize>> = Vec::with_capacity(selected.len());
    for (ord, &id) in source_ids.iter().enumerate() {
        prev_same_source.push(last_by_source[id]);
        last_by_source[id] = Some(ord);
    }
    SnapshotSelection {
        entries: selected,
        source_names,
        source_ids,
        prev_same_source,
    }
}

fn snapshot_included(entry: &SnapshotEntry, query: &SearchQuery) -> bool {
    if let Some(source) = query.source.as_deref() {
        if !path_matches(source, &entry.source) {
            return false;
        }
    }
    if let Some(tag) = query.tag.as_deref() {
        if entry.tag != tag {
            return false;
        }
    }
    if query.seq_from.is_some_and(|from| entry.seq < from) {
        return false;
    }
    if query.seq_to.is_some_and(|to| entry.seq > to) {
        return false;
    }
    if query.since_ms.is_some_and(|since| entry.created_ms < since) {
        return false;
    }
    if query.until_ms.is_some_and(|until| entry.created_ms > until) {
        return false;
    }
    true
}

fn node_kind(mode: u32) -> NodeKind {
    if query::is_directory(mode) {
        NodeKind::Dir
    } else {
        NodeKind::File
    }
}

fn normalize_extension(extension: &str) -> String {
    extension
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

fn path_extension(path: &str) -> Option<String> {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
}

fn run_eligible(query: &SearchQuery, kind: NodeKind, size: u64) -> bool {
    let kind_ok = query.kind.is_none_or(|wanted| {
        matches!(
            (wanted, kind),
            (SearchKind::File, NodeKind::File) | (SearchKind::Dir, NodeKind::Dir)
        )
    });
    kind_ok
        && query.min_size.is_none_or(|min| size >= min)
        && query.max_size.is_none_or(|max| size <= max)
}

fn has_glob(text: &str) -> bool {
    text.contains('*') || text.contains('?')
}

fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let mut prev = vec![false; text.len() + 1];
    prev[0] = true;
    for p in &pattern {
        let mut cur = vec![false; text.len() + 1];
        if *p == '*' {
            cur[0] = prev[0];
        }
        for (index, t) in text.iter().enumerate() {
            cur[index + 1] = match p {
                '*' => prev[index + 1] || cur[index],
                '?' => prev[index],
                c => prev[index] && c == t,
            };
        }
        prev = cur;
    }
    prev[text.len()]
}

fn filename_score(query: &str, name: &str) -> Option<u32> {
    if has_glob(query) {
        return glob_match_ci(query, name).then_some(SCORE_NAME_MATCH);
    }
    let query_lower = query.to_lowercase();
    let name_lower = name.to_lowercase();
    if name_lower == query_lower {
        Some(SCORE_NAME_EXACT)
    } else if name_lower.starts_with(&query_lower) {
        Some(SCORE_NAME_PREFIX)
    } else if name_lower.contains(&query_lower) {
        Some(SCORE_NAME_MATCH)
    } else {
        None
    }
}

fn path_match_score(query: &str, path: &str) -> Option<u32> {
    let matched = if has_glob(query) {
        glob_match_ci(query, path)
    } else {
        path.to_lowercase().contains(&query.to_lowercase())
    };
    matched.then_some(SCORE_PATH_MATCH)
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    !needle_lower.is_empty() && haystack.to_lowercase().contains(needle_lower)
}

fn metadata_matches(
    query_lower: &str,
    snapshot: &SnapshotEntry,
    path: &str,
    entry: &PathEntry,
    inode: &Inode,
) -> bool {
    let kind = if query::is_directory(entry.mode) {
        "dir"
    } else {
        "file"
    };
    let extension = path_extension(path).unwrap_or_default();
    let mode = format!("{:04o}", entry.mode & 0o7777);
    let mtime = format_utc(entry.mtime_ns / 1_000_000);
    let uid = inode.uid.to_string();
    let gid = inode.gid.to_string();
    let size = entry.size.to_string();
    [
        snapshot.tag.as_str(),
        snapshot.source.as_str(),
        kind,
        extension.as_str(),
        mode.as_str(),
        mtime.as_str(),
        uid.as_str(),
        gid.as_str(),
        size.as_str(),
    ]
    .iter()
    .any(|field| contains_ci(field, query_lower))
}

fn secret_excluded(path: &str) -> bool {
    let lowered_path = path.to_lowercase();
    DEFAULT_CONTENT_EXCLUDES.iter().any(|pattern| {
        path_matches(pattern, path) || path_matches(&pattern.to_lowercase(), &lowered_path)
    })
}

#[allow(clippy::too_many_arguments)]
fn observe_entry<'a>(
    selection: &SnapshotSelection,
    query: &SearchQuery,
    qtext: &str,
    qlower: &str,
    snapshot: &SnapshotEntry,
    source_id: usize,
    ord: usize,
    prev_same: Option<usize>,
    display: &str,
    entry: &PathEntry,
    kind: NodeKind,
    inode: &'a Inode,
    content_enabled: bool,
    report: &mut SearchReport,
    hits: &mut Vec<SearchHit>,
    tracks: &mut BTreeMap<usize, BTreeMap<String, PathTrack>>,
    tasks: &mut Vec<ContentTask<'a>>,
) {
    let eligible = run_eligible(query, kind, entry.size);
    let name = display.rsplit('/').next().unwrap_or(display).to_string();
    let name_score = if eligible {
        filename_score(qtext, &name).unwrap_or(0)
    } else {
        0
    };
    let matched_path = eligible && path_match_score(qtext, display).is_some();
    let matched_metadata =
        query.metadata && eligible && metadata_matches(qlower, snapshot, display, entry, inode);
    let path_tracks = tracks.entry(source_id).or_default();
    if let Some(track) = path_tracks.get_mut(display) {
        if prev_same == Some(track.core.end_ord)
            && track.core.kind == kind
            && inode_matches_key(&track.core.content_key, inode)
        {
            track.core.end_ord = ord;
            if matched_metadata {
                track.matched_metadata = true;
            }
            return;
        }
    }
    let old = path_tracks.remove(display);
    let (contiguous, previous) = match &old {
        Some(track) => (prev_same == Some(track.core.end_ord), Some(&track.core)),
        None => (false, None),
    };
    let core = VersionCore::start(
        content_key_for(inode),
        kind,
        entry.size,
        ord,
        previous,
        contiguous,
    );
    path_tracks.insert(
        display.to_string(),
        PathTrack {
            core,
            eligible,
            name_score,
            matched_path,
            matched_metadata,
            content_match: None,
        },
    );
    if let Some(old) = old {
        if let Some(hit) = finalize_run(selection, source_id, display, old) {
            hits.push(hit);
        }
    }
    if content_enabled
        && eligible
        && kind == NodeKind::File
        && matches!(
            &inode.content_handle,
            ContentHandle::InlineData(_) | ContentHandle::SliceMap(_)
        )
    {
        if !query.include_secrets && secret_excluded(display) {
            report.content_redacted_files += 1;
        } else {
            tasks.push(ContentTask {
                source_id,
                path: display.to_string(),
                inode,
            });
        }
    }
}

fn read_content_tasks(
    vault: &mut Vault,
    tasks: &[ContentTask<'_>],
    content_max_file: u64,
    content_remaining: &mut u64,
) -> Result<Vec<TaskRead>> {
    vault.with_slab_source(|source| {
        let mut reads = Vec::with_capacity(tasks.len());
        for task in tasks {
            if *content_remaining == 0 {
                reads.push(TaskRead::Skipped);
                continue;
            }
            let limit = content_max_file.min(*content_remaining);
            let bytes = read_inode_prefix(task.inode, source, limit)
                .map_err(|error| annotate_content_error(&task.path, error))?;
            *content_remaining -= bytes.len() as u64;
            let budget_cut = limit < content_max_file;
            reads.push(TaskRead::Read { bytes, budget_cut });
        }
        Ok(reads)
    })
}

fn annotate_content_error(path: &str, error: VaultError) -> VaultError {
    match error {
        VaultError::Corrupt(message) => {
            VaultError::Corrupt(format!("content search at {path}: {message}"))
        }
        other => other,
    }
}

/// Read up to `max_bytes` from a regular-file inode (inline data or a
/// slice map) through the vault slab source. Bounded: stops fetching
/// slices once the prefix is filled.
pub(crate) fn read_inode_prefix(
    inode: &Inode,
    source: &dyn SlabSource,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => Ok(bytes[..bytes.len().min(limit)].to_vec()),
        ContentHandle::SliceMap(slices) => {
            let mut out = Vec::new();
            for slice in slices {
                if out.len() >= limit {
                    break;
                }
                let plain = source
                    .plaintext_for(slice.drop_id.as_bytes())
                    .ok_or_else(|| {
                        VaultError::Corrupt(format!("drop {} absent from vault", slice.drop_id))
                    })??;
                let start = slice.drop_byte_start as usize;
                let end = start + slice.drop_byte_len as usize;
                let Some(chunk) = plain.get(start..end) else {
                    return Err(VaultError::Corrupt(format!(
                        "slice range {start}..{end} exceeds drop {} length {}",
                        slice.drop_id,
                        plain.len()
                    )));
                };
                let room = limit - out.len();
                let take = chunk.len().min(room);
                out.extend_from_slice(&chunk[..take]);
            }
            Ok(out)
        }
        _ => Ok(Vec::new()),
    }
}

fn apply_content_reads(
    report: &mut SearchReport,
    tracks: &mut BTreeMap<usize, BTreeMap<String, PathTrack>>,
    tasks: &[ContentTask<'_>],
    reads: Vec<TaskRead>,
    query: &str,
) {
    for (task, read) in tasks.iter().zip(reads) {
        let TaskRead::Read { bytes, budget_cut } = read else {
            report.content_truncated = true;
            continue;
        };
        if budget_cut {
            report.content_truncated = true;
        }
        report.content_scanned_files += 1;
        report.content_scanned_bytes += bytes.len() as u64;
        if bytes.contains(&0) {
            report.content_skipped_binary += 1;
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let Some((start, end)) = find_case_insensitive(&text, query) else {
            continue;
        };
        let snippet = make_snippet(&text, start, end);
        if let Some(track) = tracks
            .get_mut(&task.source_id)
            .and_then(|path_tracks| path_tracks.get_mut(&task.path))
        {
            let truncated = (bytes.len() as u64) < track.core.size;
            track.content_match = Some(ContentMatch { snippet, truncated });
        }
    }
}

fn finalize_run(
    selection: &SnapshotSelection,
    source_id: usize,
    path: &str,
    track: PathTrack,
) -> Option<SearchHit> {
    if !track.eligible {
        return None;
    }
    let content_matched = track.content_match.is_some();
    if track.name_score == 0 && !track.matched_path && !track.matched_metadata && !content_matched {
        return None;
    }
    let mut score = track.name_score;
    let mut matched = Vec::new();
    if track.name_score > 0 {
        matched.push(MatchField::Filename);
    }
    if track.matched_path {
        score += SCORE_PATH_MATCH;
        matched.push(MatchField::Path);
    }
    if track.matched_metadata {
        score += SCORE_METADATA_MATCH;
        matched.push(MatchField::Metadata);
    }
    if content_matched {
        score += SCORE_CONTENT_MATCH;
        matched.push(MatchField::Content);
    }
    let core = track.core;
    let first = &selection.entries[core.start_ord];
    let last = &selection.entries[core.end_ord];
    let snapshot_count = (core.end_ord - core.start_ord + 1) as u64;
    let listed = (snapshot_count as usize).min(MAX_HIT_SNAPSHOTS);
    let snapshots: Vec<u64> = selection.entries[core.start_ord..core.start_ord + listed]
        .iter()
        .map(|entry| entry.seq)
        .collect();
    let (snippet, content_truncated) = match track.content_match {
        Some(found) => (Some(found.snippet), found.truncated),
        None => (None, false),
    };
    Some(SearchHit {
        path: path.to_string(),
        name: path.rsplit('/').next().unwrap_or(path).to_string(),
        kind: core.kind,
        size: core.size,
        source: selection.source_names[source_id].clone(),
        first_seq: first.seq,
        first_seen_ms: first.created_ms,
        last_seq: last.seq,
        last_seen_ms: last.created_ms,
        snapshots,
        snapshot_count,
        change: core.change,
        previous_size: core.previous_size,
        delta_bytes: core.delta_bytes,
        score,
        matched,
        snippet,
        content_truncated,
    })
}

fn history_version(
    selection: &SnapshotSelection,
    source_id: usize,
    path: &str,
    core: &VersionCore,
) -> PathVersion {
    let first = &selection.entries[core.start_ord];
    let last = &selection.entries[core.end_ord];
    let snapshot_count = (core.end_ord - core.start_ord + 1) as u64;
    let listed = (snapshot_count as usize).min(MAX_HIT_SNAPSHOTS);
    let snapshots: Vec<u64> = selection.entries[core.start_ord..core.start_ord + listed]
        .iter()
        .map(|entry| entry.seq)
        .collect();
    PathVersion {
        path: path.to_string(),
        source: selection.source_names[source_id].clone(),
        kind: core.kind,
        size: core.size,
        first_seq: first.seq,
        first_seen_ms: first.created_ms,
        last_seq: last.seq,
        last_seen_ms: last.created_ms,
        snapshots,
        snapshot_count,
        change: core.change,
        previous_size: core.previous_size,
        delta_bytes: core.delta_bytes,
    }
}

const SNIPPET_CONTEXT_CHARS: usize = 40;

fn find_case_insensitive(haystack: &str, needle: &str) -> Option<(usize, usize)> {
    if needle.is_empty() {
        return None;
    }
    let needle_lower = needle.to_lowercase();
    let mut lower = String::with_capacity(haystack.len());
    let mut boundaries: Vec<(usize, usize)> = Vec::new();
    for (orig_idx, ch) in haystack.char_indices() {
        boundaries.push((lower.len(), orig_idx));
        for lowered in ch.to_lowercase() {
            lower.push(lowered);
        }
    }
    boundaries.push((lower.len(), haystack.len()));
    let start = lower.find(&needle_lower)?;
    let end = start + needle_lower.len();
    let orig_start = boundaries
        .binary_search_by_key(&start, |(lower_idx, _)| *lower_idx)
        .ok()
        .map(|index| boundaries[index].1)?;
    let orig_end = boundaries
        .binary_search_by_key(&end, |(lower_idx, _)| *lower_idx)
        .ok()
        .map(|index| boundaries[index].1)?;
    Some((orig_start, orig_end))
}

fn make_snippet(text: &str, start: usize, end: usize) -> String {
    let before: Vec<(usize, char)> = text[..start]
        .char_indices()
        .rev()
        .take(SNIPPET_CONTEXT_CHARS)
        .collect();
    let window_start = before.last().map_or(start, |(index, _)| *index);
    let after: Vec<(usize, char)> = text[end..]
        .char_indices()
        .take(SNIPPET_CONTEXT_CHARS)
        .collect();
    let window_end = after
        .last()
        .map_or(end, |(offset, ch)| end + *offset + ch.len_utf8());
    let mut snippet = String::new();
    if window_start > 0 {
        snippet.push('…');
    }
    for ch in text[window_start..window_end].chars() {
        snippet.push(if ch.is_control() { ' ' } else { ch });
    }
    if window_end < text.len() {
        snippet.push('…');
    }
    snippet.trim().to_string()
}
