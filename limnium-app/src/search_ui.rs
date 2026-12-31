//! Pure search / time-travel form and formatting helpers (#113) — no
//! GPUI types, so everything here is unit-testable without a window.
//!
//! The GUI never implements vault logic: `SearchForm::build_query` only
//! assembles the same [`SearchQuery`] the CLI's `limnium find` builds and
//! validates it with the core validator before the daemon IPC call.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnium_core::search::{
    MatchField, PathHistoryReport, PathVersion, SearchChange, SearchHit, SearchQuery, SearchReport,
};
use limnium_core::{DiffChange, DiffEntry, DiffReport, NodeKind};

use crate::geometry::fmt_bytes;

/// Raw text inputs of the search box, mode toggles, and filter row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchForm {
    /// Query text (filename/path always match; `*`/`?` are globs).
    pub query: String,
    /// Opt in to metadata matching (tag/source, kind, mode, uid/gid,
    /// mtime, size).
    pub metadata: bool,
    /// Opt in to bounded local file-content matching.
    pub content: bool,
    /// Explicit opt-in to content-search paths skipped by default
    /// (`--include-secrets` in the CLI).
    pub include_secrets: bool,
    pub source: String,
    pub tag: String,
    pub extension: String,
    pub seq_from: String,
    pub seq_to: String,
    pub limit: String,
}

/// One filter input in the search panel's filter row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchField {
    Source,
    Tag,
    Extension,
    SeqFrom,
    SeqTo,
    Limit,
}

impl SearchField {
    /// All filter fields in display order.
    pub const ALL: [SearchField; 6] = [
        SearchField::Source,
        SearchField::Tag,
        SearchField::Extension,
        SearchField::SeqFrom,
        SearchField::SeqTo,
        SearchField::Limit,
    ];

    /// Index into the app's per-field focus handles.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            SearchField::Source => 0,
            SearchField::Tag => 1,
            SearchField::Extension => 2,
            SearchField::SeqFrom => 3,
            SearchField::SeqTo => 4,
            SearchField::Limit => 5,
        }
    }

    /// Borrow this field's raw text.
    #[must_use]
    pub fn get(self, form: &SearchForm) -> &str {
        match self {
            SearchField::Source => &form.source,
            SearchField::Tag => &form.tag,
            SearchField::Extension => &form.extension,
            SearchField::SeqFrom => &form.seq_from,
            SearchField::SeqTo => &form.seq_to,
            SearchField::Limit => &form.limit,
        }
    }

    /// Mutably borrow this field's raw text.
    pub fn get_mut(self, form: &mut SearchForm) -> &mut String {
        match self {
            SearchField::Source => &mut form.source,
            SearchField::Tag => &mut form.tag,
            SearchField::Extension => &mut form.extension,
            SearchField::SeqFrom => &mut form.seq_from,
            SearchField::SeqTo => &mut form.seq_to,
            SearchField::Limit => &mut form.limit,
        }
    }
}

impl SearchForm {
    /// Build the core [`SearchQuery`] from the raw inputs and validate it
    /// with the core validator (`limnium find` builds the same struct).
    ///
    /// # Errors
    ///
    /// Human-readable messages for an empty query, non-numeric snapshot
    /// bounds, a zero/non-numeric limit, or any core validation failure
    /// (inverted ranges, empty filter/extension text, ...).
    pub fn build_query(&self) -> Result<SearchQuery, String> {
        let query = self.query.trim();
        if query.is_empty() {
            return Err("enter a search term first".to_string());
        }
        let extension =
            optional_text(&self.extension).map(|text| text.trim_start_matches('.').to_string());
        let built = SearchQuery {
            query: query.to_string(),
            source: optional_text(&self.source),
            tag: optional_text(&self.tag),
            seq_from: parse_seq("snapshot from", &self.seq_from)?,
            seq_to: parse_seq("snapshot to", &self.seq_to)?,
            extension,
            metadata: self.metadata,
            content: self.content,
            include_secrets: self.content && self.include_secrets,
            limit: parse_limit(&self.limit)?,
            ..SearchQuery::default()
        };
        built.validate().map_err(|error| error.to_string())?;
        Ok(built)
    }

    /// True when the form or its results hold anything Esc can clear.
    #[must_use]
    pub fn has_state(&self, results_dirty: bool) -> bool {
        *self != SearchForm::default() || results_dirty
    }
}

fn optional_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_seq(label: &str, text: &str) -> Result<Option<u64>, String> {
    let trimmed = text.trim().trim_start_matches('#');
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<u64>()
        .map(Some)
        .map_err(|_| format!("{label} must be a snapshot number"))
}

fn parse_limit(text: &str) -> Result<Option<usize>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let limit = trimmed
        .parse::<usize>()
        .map_err(|_| "limit must be a whole number".to_string())?;
    if limit == 0 {
        return Err("limit must be at least 1".to_string());
    }
    Ok(Some(limit))
}

/// Lower-case label for an entry kind.
#[must_use]
pub fn kind_label(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Dir => "folder",
        NodeKind::File => "file",
        NodeKind::Group => "group",
    }
}

/// Lower-case change label (`added` / `changed`).
#[must_use]
pub fn change_text(change: SearchChange) -> &'static str {
    match change {
        SearchChange::Added => "added",
        SearchChange::Changed => "changed",
    }
}

/// Canonical-order `matched` field labels, joined for the result chip.
#[must_use]
pub fn matched_fields_text(fields: &[MatchField]) -> String {
    if fields.is_empty() {
        return "matched —".to_string();
    }
    fields
        .iter()
        .map(|field| match field {
            MatchField::Filename => "filename",
            MatchField::Path => "path",
            MatchField::Metadata => "metadata",
            MatchField::Content => "content",
            MatchField::Semantic => "semantic",
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Signed byte delta with the app's binary size units.
#[must_use]
pub fn delta_text(delta: i64) -> String {
    match delta.cmp(&0) {
        std::cmp::Ordering::Equal => "no size change".to_string(),
        std::cmp::Ordering::Greater => format!("+{}", fmt_bytes(delta.unsigned_abs())),
        std::cmp::Ordering::Less => format!("-{}", fmt_bytes(delta.unsigned_abs())),
    }
}

/// `4.2 MB`, or `4.2 MB (+1.2 MB, was 3.0 MB)` for a changed version.
#[must_use]
pub fn size_change_text(
    size: u64,
    previous_size: Option<u64>,
    change: SearchChange,
    delta: i64,
) -> String {
    match (change, previous_size) {
        (SearchChange::Changed, Some(previous)) => format!(
            "{} ({}, was {})",
            fmt_bytes(size),
            delta_text(delta),
            fmt_bytes(previous)
        ),
        _ => fmt_bytes(size),
    }
}

/// `#7` or `#7–#12`.
#[must_use]
pub fn snapshot_range_text(from: u64, to: u64) -> String {
    if from == to {
        format!("#{from}")
    } else {
        format!("#{from}–#{to}")
    }
}

/// Bounded snapshot-id list (`#1 #2 … (+N more)`), matching the core
/// report's bounded `snapshots` array plus the full `total` count.
#[must_use]
pub fn snapshots_list(snapshots: &[u64], total: u64) -> String {
    const SHOWN: usize = 8;
    if snapshots.is_empty() {
        return "—".to_string();
    }
    let shown = snapshots.len().min(SHOWN);
    let mut text = snapshots
        .iter()
        .take(shown)
        .map(|seq| format!("#{seq}"))
        .collect::<Vec<_>>()
        .join(" ");
    let total = total.max(u64::try_from(snapshots.len()).unwrap_or(u64::MAX));
    if total > u64::try_from(shown).unwrap_or(0) {
        let more = total - u64::try_from(shown).unwrap_or(0);
        let _ = write!(text, " … (+{more} more)");
    }
    text
}

/// One-line snapshot/version information for a search hit.
#[must_use]
pub fn hit_snapshot_line(hit: &SearchHit) -> String {
    format!(
        "snapshots {} · {} snapshot(s) · first {} · last {}",
        snapshot_range_text(hit.first_seq, hit.last_seq),
        hit.snapshot_count,
        limnium_cli::fmtutil::fmt_time(hit.first_seen_ms),
        limnium_cli::fmtutil::fmt_time(hit.last_seen_ms),
    )
}

/// Change + size line for a search hit.
#[must_use]
pub fn hit_change_line(hit: &SearchHit) -> String {
    format!(
        "{} · {}",
        change_text(hit.change),
        size_change_text(hit.size, hit.previous_size, hit.change, hit.delta_bytes)
    )
}

/// Snapshot ids that contain this hit's version.
#[must_use]
pub fn hit_snapshots_list(hit: &SearchHit) -> String {
    snapshots_list(&hit.snapshots, hit.snapshot_count)
}

/// Bounded content excerpt with the truncated-prefix note (content hits only).
#[must_use]
pub fn hit_snippet_line(hit: &SearchHit) -> Option<String> {
    let snippet = hit.snippet.as_ref()?;
    let suffix = if hit.content_truncated {
        " (prefix only)"
    } else {
        ""
    };
    Some(format!("“{snippet}”{suffix}"))
}

/// Change + size line for one content version of a path.
#[must_use]
pub fn version_change_line(version: &PathVersion) -> String {
    format!(
        "{} · {}",
        change_text(version.change),
        size_change_text(
            version.size,
            version.previous_size,
            version.change,
            version.delta_bytes,
        )
    )
}

/// Snapshot range / count / first+last seen times for one path version.
#[must_use]
pub fn version_range_line(version: &PathVersion) -> String {
    format!(
        "snapshots {} · {} snapshot(s) · first {} · last {}",
        snapshot_range_text(version.first_seq, version.last_seq),
        version.snapshot_count,
        limnium_cli::fmtutil::fmt_time(version.first_seen_ms),
        limnium_cli::fmtutil::fmt_time(version.last_seen_ms),
    )
}

/// Snapshot ids carrying one content version.
#[must_use]
pub fn version_snapshots_text(version: &PathVersion) -> String {
    snapshots_list(&version.snapshots, version.snapshot_count)
}

/// One-line summary of a [`PathHistoryReport`].
#[must_use]
pub fn history_summary(report: &PathHistoryReport) -> String {
    format!(
        "{} version(s) across {} scanned snapshot(s) for {}",
        report.versions.len(),
        report.snapshots_scanned,
        report.path
    )
}

/// The snapshot pair to diff for version `index`: the previous version
/// of the same source (if any) ending snapshot → this version's first
/// snapshot. `None` for the first version of a source or when both ends
/// resolve to the same snapshot.
#[must_use]
pub fn diff_pair(history: &PathHistoryReport, index: usize) -> Option<(u64, u64)> {
    let current = history.versions.get(index)?;
    let previous = history.versions[..index]
        .iter()
        .rev()
        .find(|version| version.source == current.source)?;
    (previous.last_seq != current.first_seq).then_some((previous.last_seq, current.first_seq))
}

/// Lower-case label for a manifest diff change.
#[must_use]
pub fn diff_change_text(change: DiffChange) -> &'static str {
    match change {
        DiffChange::Added => "added",
        DiffChange::Removed => "removed",
        DiffChange::Changed => "changed",
    }
}

/// One-line summary of a manifest [`DiffReport`].
#[must_use]
pub fn diff_summary(report: &DiffReport) -> String {
    let mut text = format!(
        "snapshot #{} → #{} · {} added · {} changed · {} removed · Δ {}",
        report.from,
        report.to,
        report.added,
        report.changed,
        report.removed,
        delta_text(report.delta_bytes),
    );
    if let Some(path) = &report.path {
        let _ = write!(text, " · path {path}");
    }
    text
}

/// One diff entry's kind, sizes, delta, and changed aspects.
#[must_use]
pub fn diff_entry_meta(entry: &DiffEntry) -> String {
    let sizes = match (entry.old_size, entry.new_size) {
        (Some(old), Some(new)) => format!("{} → {}", fmt_bytes(old), fmt_bytes(new)),
        (None, Some(new)) => fmt_bytes(new),
        (Some(old), None) => fmt_bytes(old),
        (None, None) => "—".to_string(),
    };
    let mut flags = Vec::new();
    if entry.content_changed {
        flags.push("content");
    }
    if entry.metadata_changed {
        flags.push("metadata");
    }
    let flags = if flags.is_empty() {
        String::new()
    } else {
        format!(" · {} changed", flags.join("+"))
    };
    format!(
        "{} · {} · Δ {}{}",
        kind_label(entry.kind),
        sizes,
        delta_text(entry.delta_bytes),
        flags
    )
}

/// Result-count line shown above the hit list.
#[must_use]
pub fn search_report_summary(report: &SearchReport) -> String {
    let mut parts = vec![format!(
        "{} hit(s) · {} returned · limit {}{}",
        report.total_hits,
        report.returned,
        report.limit,
        if report.truncated {
            " · truncated"
        } else {
            ""
        }
    )];
    parts.push(format!(
        "{} of {} snapshot(s) scanned",
        report.snapshots_scanned, report.snapshots_total
    ));
    if report.content_enabled {
        parts.push("content on".to_string());
    }
    parts.join(" · ")
}

/// Content-search work/privacy counters (only when content search ran).
#[must_use]
pub fn content_stats_line(report: &SearchReport) -> Option<String> {
    if !report.content_enabled {
        return None;
    }
    let mut text = format!(
        "content: {} file(s) · {} read · {} redacted path(s) skipped · {} binary skipped · prefix bound {} · budget {}",
        report.content_scanned_files,
        fmt_bytes(report.content_scanned_bytes),
        report.content_redacted_files,
        report.content_skipped_binary,
        fmt_bytes(report.content_max_file_bytes),
        fmt_bytes(report.content_budget_bytes),
    );
    if report.content_truncated {
        text.push_str(" · truncated (budget or prefix bound)");
    }
    Some(text)
}

/// Deterministic preview-copy root under the user's home:
/// `<home>/Limnium Restore/preview`.
#[must_use]
pub fn preview_root(home: &Path) -> PathBuf {
    home.join("Limnium Restore").join("preview")
}

fn snapshot_relative(path: &str) -> PathBuf {
    PathBuf::from(path.trim_start_matches('/'))
}

/// Where a restored preview copy of `path` at snapshot `seq` lives:
/// `<preview_root>/snapshot-<seq>/<path>`.
#[must_use]
pub fn preview_local_path(preview_root: &Path, seq: u64, path: &str) -> PathBuf {
    preview_root
        .join(format!("snapshot-{seq}"))
        .join(snapshot_relative(path))
}

/// `to` directory passed to `Request::Restore` so a single-path restore
/// lands at [`preview_local_path`]: for a folder that is the destination
/// itself; for a file it is the file's parent (the vault strips the
/// requested prefix and writes the basename under `to`).
#[must_use]
pub fn preview_dest_dir(preview_root: &Path, seq: u64, path: &str, kind: NodeKind) -> PathBuf {
    let local = preview_local_path(preview_root, seq, path);
    match kind {
        NodeKind::Dir => local,
        NodeKind::File | NodeKind::Group => local.parent().map_or_else(
            || preview_root.join(format!("snapshot-{seq}")),
            Path::to_path_buf,
        ),
    }
}

/// Honest offline/unavailable sentence for a search, history, diff,
/// preview, or drill action.
#[must_use]
pub fn unavailable_message(offline: bool, what: &str) -> String {
    if offline {
        format!("Sample data — connect limniumd to {what}")
    } else {
        format!("{what} unavailable — the daemon did not answer")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit() -> SearchHit {
        SearchHit {
            path: "docs/thesis.ch".to_string(),
            name: "thesis.ch".to_string(),
            kind: NodeKind::File,
            size: 4_200_000,
            source: "/Users/lake/Documents".to_string(),
            first_seq: 11,
            first_seen_ms: 1_765_500_000_000,
            last_seq: 18,
            last_seen_ms: 1_765_600_000_000,
            snapshots: vec![11, 12, 13, 14, 15, 16, 17, 18],
            snapshot_count: 8,
            change: SearchChange::Changed,
            previous_size: Some(3_000_000),
            delta_bytes: 1_200_000,
            score: 60,
            matched: vec![MatchField::Filename, MatchField::Path],
            snippet: None,
            content_truncated: false,
            semantic_score: None,
            extracted: None,
            classification: Vec::new(),
        }
    }

    fn version(
        source: &str,
        first_seq: u64,
        last_seq: u64,
        size: u64,
        change: SearchChange,
        previous_size: Option<u64>,
    ) -> PathVersion {
        PathVersion {
            path: "docs/thesis.ch".to_string(),
            source: source.to_string(),
            kind: NodeKind::File,
            size,
            first_seq,
            first_seen_ms: 1_765_500_000_000,
            last_seq,
            last_seen_ms: 1_765_600_000_000,
            snapshots: (first_seq..=last_seq).collect(),
            snapshot_count: last_seq - first_seq + 1,
            change,
            previous_size,
            delta_bytes: previous_size.map_or(0, |prev| size as i64 - prev as i64),
        }
    }

    #[test]
    fn form_builds_the_cli_search_query() {
        let form = SearchForm {
            query: "  thesis  ".to_string(),
            metadata: true,
            content: true,
            include_secrets: true,
            source: " /Users/lake/Documents ".to_string(),
            tag: " nightly ".to_string(),
            extension: ".PDF".to_string(),
            seq_from: "#10".to_string(),
            seq_to: "20".to_string(),
            limit: "25".to_string(),
        };
        let query = form.build_query().expect("valid query");
        assert_eq!(query.query, "thesis");
        assert!(query.metadata && query.content && query.include_secrets);
        assert_eq!(query.source.as_deref(), Some("/Users/lake/Documents"));
        assert_eq!(query.tag.as_deref(), Some("nightly"));
        assert_eq!(query.extension.as_deref(), Some("PDF"));
        assert_eq!(query.seq_from, Some(10));
        assert_eq!(query.seq_to, Some(20));
        assert_eq!(query.limit, Some(25));
        assert!(query.kind.is_none(), "kind is not a GUI filter");
        assert!(query.exclude.is_empty(), "expected empty");
    }

    #[test]
    fn form_defaults_are_minimal_name_and_path_query() {
        let query = SearchForm {
            query: "notes".to_string(),
            ..SearchForm::default()
        }
        .build_query()
        .expect("valid query");
        assert_eq!(query.query, "notes");
        assert!(!query.metadata);
        assert!(!query.content);
        assert!(!query.include_secrets);
        assert_eq!(query.source, None);
        assert_eq!(query.tag, None);
        assert_eq!(query.extension, None);
        assert_eq!(query.seq_from, None);
        assert_eq!(query.seq_to, None);
        assert_eq!(query.limit, None, "default limit is the core default");
    }

    #[test]
    fn include_secrets_only_applies_with_content_search() {
        let form = SearchForm {
            query: "api_key".to_string(),
            include_secrets: true,
            ..SearchForm::default()
        };
        let query = form.build_query().expect("valid query");
        assert!(!query.content);
        assert!(!query.include_secrets, "secret opt-in needs content mode");
    }

    #[test]
    fn form_reports_honest_validation_errors() {
        let empty = SearchForm::default().build_query();
        assert_eq!(empty, Err("enter a search term first".to_string()));

        let mut form = SearchForm {
            query: "x".to_string(),
            seq_from: "12".to_string(),
            seq_to: "3".to_string(),
            ..SearchForm::default()
        };
        let error = form.build_query().expect_err("inverted range rejected");
        assert!(error.contains("snapshot range is empty"), "{error}");

        form = SearchForm {
            query: "x".to_string(),
            seq_from: "abc".to_string(),
            ..SearchForm::default()
        };
        assert_eq!(
            form.build_query().expect_err("non-numeric seq"),
            "snapshot from must be a snapshot number"
        );

        for bad_limit in ["0", "-1", "many"] {
            let form = SearchForm {
                query: "x".to_string(),
                limit: bad_limit.to_string(),
                ..SearchForm::default()
            };
            assert!(form.build_query().is_err(), "limit {bad_limit} rejected");
        }

        let form = SearchForm {
            query: "x".to_string(),
            extension: ".".to_string(),
            ..SearchForm::default()
        };
        let error = form.build_query().expect_err("empty extension rejected");
        assert!(
            error.contains("extension filter must not be empty"),
            "{error}"
        );
    }

    #[test]
    fn filter_fields_roundtrip_through_get_and_get_mut() {
        let mut form = SearchForm::default();
        for (field, value) in SearchField::ALL
            .into_iter()
            .zip(["docs", "nightly", "md", "10", "20", "50"])
        {
            field.get_mut(&mut form).push_str(value);
        }
        let values: Vec<&str> = SearchField::ALL
            .iter()
            .map(|field| field.get(&form))
            .collect();
        assert_eq!(values, vec!["docs", "nightly", "md", "10", "20", "50"]);
        for (index, field) in SearchField::ALL.iter().enumerate() {
            assert_eq!(field.index(), index, "focus-handle index matches order");
        }
    }

    #[test]
    fn has_state_detects_form_and_result_state() {
        let clean = SearchForm::default();
        assert!(!clean.has_state(false));
        assert!(clean.has_state(true));
        let mut dirty = SearchForm {
            tag: "x".to_string(),
            ..SearchForm::default()
        };
        assert!(dirty.has_state(false));
        dirty.tag.clear();
        assert!(!dirty.has_state(false));
    }

    #[test]
    fn formats_hit_change_and_snapshot_lines() {
        let hit = hit();
        assert_eq!(matched_fields_text(&hit.matched), "filename · path");
        assert_eq!(matched_fields_text(&[]), "matched —");
        assert_eq!(hit_change_line(&hit), "changed · 4 MB (+1 MB, was 3 MB)");
        let line = hit_snapshot_line(&hit);
        assert!(line.contains("#11–#18"), "{line}");
        assert!(line.contains("8 snapshot(s)"), "{line}");
        assert_eq!(hit_snapshots_list(&hit), "#11 #12 #13 #14 #15 #16 #17 #18");
        assert_eq!(snapshot_range_text(7, 7), "#7");
        assert_eq!(snapshot_range_text(7, 12), "#7–#12");
        assert_eq!(hit_snippet_line(&hit), None);

        let mut added = hit.clone();
        added.change = SearchChange::Added;
        added.previous_size = None;
        added.delta_bytes = 0;
        assert_eq!(hit_change_line(&added), "added · 4 MB");
        let mut snippet = hit.clone();
        snippet.snippet = Some("quarterly forecast".to_string());
        snippet.content_truncated = true;
        assert_eq!(
            hit_snippet_line(&snippet).as_deref(),
            Some("“quarterly forecast” (prefix only)")
        );
    }

    #[test]
    fn snapshots_list_is_bounded_with_total_count() {
        let many: Vec<u64> = (1..=20).collect();
        let text = snapshots_list(&many, 200);
        assert!(text.starts_with("#1 #2 #3 #4 #5 #6 #7 #8"), "{text}");
        assert!(text.ends_with("… (+192 more)"), "{text}");
        assert_eq!(snapshots_list(&[], 0), "—");
        assert_eq!(snapshots_list(&[3, 4], 2), "#3 #4");
        // total smaller than the listed ids falls back to the listed length.
        assert_eq!(snapshots_list(&[3, 4], 1), "#3 #4");
    }

    #[test]
    fn delta_text_is_signed_and_unit_formatted() {
        assert_eq!(delta_text(0), "no size change");
        assert_eq!(delta_text(1024), "+1 KB");
        assert_eq!(delta_text(-2048), "-2 KB");
        assert_eq!(delta_text(-1), "-1 B");
    }

    #[test]
    fn version_lines_and_diff_pair_follow_the_same_source() {
        let history = PathHistoryReport {
            path: "docs/thesis.ch".to_string(),
            snapshots_scanned: 10,
            versions: vec![
                version("src-a", 1, 3, 1000, SearchChange::Added, None),
                version("src-b", 2, 4, 2000, SearchChange::Added, None),
                version("src-a", 5, 7, 1500, SearchChange::Changed, Some(1000)),
                version("src-a", 8, 9, 1800, SearchChange::Changed, Some(1500)),
            ],
        };
        assert_eq!(
            history_summary(&history),
            "4 version(s) across 10 scanned snapshot(s) for docs/thesis.ch"
        );
        assert_eq!(
            version_change_line(&history.versions[2]),
            "changed · 1 KB (+500 B, was 1000 B)"
        );
        assert!(version_range_line(&history.versions[0]).contains("#1–#3"));
        assert_eq!(version_snapshots_text(&history.versions[0]), "#1 #2 #3");
        // index 2 is src-a's second version: previous src-a run ended at #3.
        assert_eq!(
            diff_pair(&history, 2),
            Some((3, 5)),
            "skips the other source"
        );
        assert_eq!(diff_pair(&history, 3), Some((7, 8)));
        assert_eq!(
            diff_pair(&history, 0),
            None,
            "first version has no previous"
        );
        assert_eq!(diff_pair(&history, 1), None, "first src-b version");
        assert_eq!(diff_pair(&history, 99), None);
    }

    #[test]
    fn version_delta_is_reported_with_previous_size() {
        let changed = version(
            "src",
            2,
            4,
            4_200_000,
            SearchChange::Changed,
            Some(3_000_000),
        );
        assert_eq!(
            version_change_line(&changed),
            "changed · 4 MB (+1 MB, was 3 MB)"
        );
        let added = version("src", 1, 1, 4_200_000, SearchChange::Added, None);
        assert_eq!(version_change_line(&added), "added · 4 MB");
    }

    #[test]
    fn diff_summary_and_entry_meta() {
        let report = DiffReport {
            from: 3,
            to: 5,
            path: Some("docs/thesis.ch".to_string()),
            added: 0,
            removed: 0,
            changed: 1,
            delta_bytes: 1_200_000,
            entries: vec![DiffEntry {
                path: "docs/thesis.ch".to_string(),
                change: DiffChange::Changed,
                kind: NodeKind::File,
                old_size: Some(3_000_000),
                new_size: Some(4_200_000),
                delta_bytes: 1_200_000,
                content_changed: true,
                metadata_changed: true,
            }],
        };
        assert_eq!(
            diff_summary(&report),
            "snapshot #3 → #5 · 0 added · 1 changed · 0 removed · Δ +1 MB · path docs/thesis.ch"
        );
        assert_eq!(diff_change_text(report.entries[0].change), "changed");
        assert_eq!(
            diff_entry_meta(&report.entries[0]),
            "file · 3 MB → 4 MB · Δ +1 MB · content+metadata changed"
        );
        let added = DiffEntry {
            path: "new.txt".to_string(),
            change: DiffChange::Added,
            kind: NodeKind::File,
            old_size: None,
            new_size: Some(5),
            delta_bytes: 5,
            content_changed: false,
            metadata_changed: false,
        };
        assert_eq!(diff_change_text(added.change), "added");
        assert_eq!(diff_entry_meta(&added), "file · 5 B · Δ +5 B");
        let removed = DiffEntry {
            change: DiffChange::Removed,
            new_size: None,
            old_size: Some(5),
            delta_bytes: -5,
            ..added
        };
        assert_eq!(diff_entry_meta(&removed), "file · 5 B · Δ -5 B");
    }

    #[test]
    fn report_summaries_include_content_counters() {
        let report = SearchReport {
            query: "thesis".to_string(),
            snapshots_total: 20,
            snapshots_scanned: 8,
            total_hits: 12,
            returned: 10,
            limit: 10,
            truncated: true,
            hits: Vec::new(),
            content_enabled: true,
            content_max_file_bytes: 1_048_576,
            content_budget_bytes: 67_108_864,
            content_scanned_files: 4,
            content_scanned_bytes: 2048,
            content_redacted_files: 2,
            content_skipped_binary: 1,
            content_extracted_files: 0,
            extracted_records: 0,
            content_truncated: true,
            semantic_enabled: false,
            semantic_model: None,
            semantic_threshold: 0.0,
            semantic_scanned_files: 0,
            classification_filter: Vec::new(),
            classification_redacted: 0,
            classification_blocked: 0,
        };
        let summary = search_report_summary(&report);
        assert!(summary.contains("12 hit(s)"), "{summary}");
        assert!(summary.contains("10 returned"), "{summary}");
        assert!(summary.contains("truncated"), "{summary}");
        assert!(summary.contains("8 of 20 snapshot(s) scanned"), "{summary}");
        let content = content_stats_line(&report).expect("content stats");
        assert!(content.contains("4 file(s)"), "{content}");
        assert!(content.contains("2 redacted"), "{content}");
        assert!(content.contains("1 binary skipped"), "{content}");
        assert!(content.contains("truncated"), "{content}");
        let mut name_only = report.clone();
        name_only.content_enabled = false;
        assert_eq!(content_stats_line(&name_only), None);
        assert!(!search_report_summary(&name_only).contains("content on"));
    }

    #[test]
    fn preview_paths_are_deterministic_and_kind_aware() {
        let root = preview_root(Path::new("/Users/lake"));
        assert_eq!(root, PathBuf::from("/Users/lake/Limnium Restore/preview"));
        assert_eq!(
            preview_local_path(&root, 7, "docs/thesis.ch"),
            root.join("snapshot-7").join("docs/thesis.ch")
        );
        assert_eq!(
            preview_local_path(&root, 7, "/docs/thesis.ch"),
            root.join("snapshot-7").join("docs/thesis.ch"),
            "leading slash is normalized away"
        );
        assert_eq!(
            preview_dest_dir(&root, 7, "docs/thesis.ch", NodeKind::File),
            root.join("snapshot-7").join("docs")
        );
        assert_eq!(
            preview_dest_dir(&root, 7, "docs", NodeKind::Dir),
            root.join("snapshot-7").join("docs")
        );
        assert_eq!(
            preview_dest_dir(&root, 7, "a.txt", NodeKind::File),
            root.join("snapshot-7")
        );
    }

    #[test]
    fn unavailable_message_names_the_offline_state() {
        assert_eq!(
            unavailable_message(true, "search snapshots"),
            "Sample data — connect limniumd to search snapshots"
        );
        assert_eq!(
            unavailable_message(false, "search snapshots"),
            "search snapshots unavailable — the daemon did not answer"
        );
    }

    #[test]
    fn kind_labels_are_plain_language() {
        assert_eq!(kind_label(NodeKind::File), "file");
        assert_eq!(kind_label(NodeKind::Dir), "folder");
        assert_eq!(kind_label(NodeKind::Group), "group");
    }
}
