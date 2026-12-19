//! Pure live-disk duplicates form, Trust-law selection, and formatting
//! helpers (#96, #111) — no GPUI types, so everything here is
//! unit-testable without a window.
//!
//! The GUI never implements duplicate detection: `DuplicatesForm` only
//! assembles the same request the CLI's `limnium duplicates scan` builds
//! (`Request::DuplicatesScan`) and formats the core `DuplicateReport`.
//! Under the Trust law only exact content-hash clusters are
//! auto-selectable; near/perceptual clusters stay review-only. Safe
//! cleanup plans are exact-only and explicitly confirmed: build the plan
//! (`Request::DuplicatesCleanupPlan`) → confirm the exact plan id →
//! execute → undo from the pre-cleanup vault snapshot.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnium_core::duplicates::{
    select_exact_cleanup, DuplicateCluster, DuplicateKind, DuplicateMember, DuplicatePolicy,
    DuplicateReport, MemberOrigin, SelectedCleanup,
};
use limnium_core::space::CleanupPlan;

use crate::geometry::fmt_bytes;
use crate::model::{DuplicatesCleanupOutcome, DuplicatesCleanupPlanRequest, DuplicatesScanRequest};

/// Raw inputs of the live duplicates scan panel.
#[allow(clippy::struct_excessive_bools)] // independent filter toggles, not a state machine
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicatesForm {
    /// Live folders to scan (one per line or comma-separated).
    pub paths: String,
    /// Analyze vault snapshots instead of live paths.
    pub from_snapshots: bool,
    /// Add vault snapshot files to live paths.
    pub include_snapshots: bool,
    /// Optional snapshot sequence subset.
    pub seqs: String,
    /// Minimum file size (e.g. `1MB`); empty = 0.
    pub min_size: String,
    /// Maximum file size (e.g. `2GB`); empty = no cap.
    pub max_size: String,
    /// Extension allow-list (comma or whitespace separated).
    pub extensions: String,
    /// Near-duplicate Jaccard threshold (default `0.25`).
    pub min_jaccard: String,
    /// Perceptual image clustering toggle.
    pub perceptual: bool,
    /// Combined aHash+dHash Hamming threshold (default `24`).
    pub perceptual_distance: String,
    /// Optional accepted-files cap.
    pub max_files: String,
    /// Hide near/perceptual clusters from the report.
    pub only_exact: bool,
}

impl Default for DuplicatesForm {
    fn default() -> Self {
        Self {
            paths: String::new(),
            from_snapshots: false,
            include_snapshots: false,
            seqs: String::new(),
            min_size: String::new(),
            max_size: String::new(),
            extensions: String::new(),
            min_jaccard: "0.25".to_string(),
            perceptual: true,
            perceptual_distance: "24".to_string(),
            max_files: String::new(),
            only_exact: false,
        }
    }
}

/// One text field in the duplicates panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicatesField {
    Paths,
    Seqs,
    MinSize,
    MaxSize,
    Extensions,
    MinJaccard,
    PerceptualDistance,
    MaxFiles,
}

impl DuplicatesField {
    /// Every field in display order (matches the focus-handle array).
    pub const ALL: [DuplicatesField; 8] = [
        DuplicatesField::Paths,
        DuplicatesField::Seqs,
        DuplicatesField::MinSize,
        DuplicatesField::MaxSize,
        DuplicatesField::Extensions,
        DuplicatesField::MinJaccard,
        DuplicatesField::PerceptualDistance,
        DuplicatesField::MaxFiles,
    ];

    /// Index into the app's per-field focus handles.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            DuplicatesField::Paths => 0,
            DuplicatesField::Seqs => 1,
            DuplicatesField::MinSize => 2,
            DuplicatesField::MaxSize => 3,
            DuplicatesField::Extensions => 4,
            DuplicatesField::MinJaccard => 5,
            DuplicatesField::PerceptualDistance => 6,
            DuplicatesField::MaxFiles => 7,
        }
    }

    /// Short uppercase label above the input.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            DuplicatesField::Paths => "LIVE FOLDERS",
            DuplicatesField::Seqs => "SNAPSHOTS",
            DuplicatesField::MinSize => "MIN SIZE",
            DuplicatesField::MaxSize => "MAX SIZE",
            DuplicatesField::Extensions => "EXTENSIONS",
            DuplicatesField::MinJaccard => "MIN JACCARD",
            DuplicatesField::PerceptualDistance => "PERCEPTUAL DISTANCE",
            DuplicatesField::MaxFiles => "MAX FILES",
        }
    }

    /// Placeholder shown while the field is empty.
    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            DuplicatesField::Paths => "one folder per line, or comma-separated",
            DuplicatesField::Seqs => "e.g. 2, 3 (empty = all)",
            DuplicatesField::MinSize => "e.g. 1MB",
            DuplicatesField::MaxSize => "e.g. 2GB",
            DuplicatesField::Extensions => "e.g. jpg, png, pdf",
            DuplicatesField::MinJaccard => "0.25",
            DuplicatesField::PerceptualDistance => "24 (of 128)",
            DuplicatesField::MaxFiles => "cap accepted files",
        }
    }

    /// Borrow this field's raw text.
    #[must_use]
    pub fn get(self, form: &DuplicatesForm) -> &str {
        match self {
            DuplicatesField::Paths => &form.paths,
            DuplicatesField::Seqs => &form.seqs,
            DuplicatesField::MinSize => &form.min_size,
            DuplicatesField::MaxSize => &form.max_size,
            DuplicatesField::Extensions => &form.extensions,
            DuplicatesField::MinJaccard => &form.min_jaccard,
            DuplicatesField::PerceptualDistance => &form.perceptual_distance,
            DuplicatesField::MaxFiles => &form.max_files,
        }
    }

    /// Mutably borrow this field's raw text.
    pub fn get_mut(self, form: &mut DuplicatesForm) -> &mut String {
        match self {
            DuplicatesField::Paths => &mut form.paths,
            DuplicatesField::Seqs => &mut form.seqs,
            DuplicatesField::MinSize => &mut form.min_size,
            DuplicatesField::MaxSize => &mut form.max_size,
            DuplicatesField::Extensions => &mut form.extensions,
            DuplicatesField::MinJaccard => &mut form.min_jaccard,
            DuplicatesField::PerceptualDistance => &mut form.perceptual_distance,
            DuplicatesField::MaxFiles => &mut form.max_files,
        }
    }
}

fn optional_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Split a comma/newline-delimited path list into trimmed non-empty
/// entries.
#[must_use]
pub fn parse_paths(text: &str) -> Vec<String> {
    text.split(['\n', ','])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

/// Append a picked folder to the live-folders field without duplicating
/// an existing entry (keeps the manual text field as the fallback).
#[must_use]
pub fn append_path(existing: &str, path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return existing.to_string();
    }
    let mut entries = parse_paths(existing);
    if entries.iter().any(|entry| entry == trimmed) {
        return existing.to_string();
    }
    entries.push(trimmed.to_string());
    entries.join("\n")
}

/// Parse a comma/whitespace separated snapshot-id list.
fn parse_seqs(text: &str) -> Result<Vec<u64>, String> {
    let mut seqs = Vec::new();
    for token in text.split(|c: char| c == ',' || c.is_whitespace()) {
        let trimmed = token.trim().trim_start_matches('#');
        if trimmed.is_empty() {
            continue;
        }
        let seq = trimmed
            .parse::<u64>()
            .map_err(|_| "snapshot numbers must be whole numbers".to_string())?;
        if !seqs.contains(&seq) {
            seqs.push(seq);
        }
    }
    Ok(seqs)
}

/// Parse and normalize the extension allow-list (lower-case, no leading
/// dot, sorted and deduplicated like the core `normalize_extensions`).
#[must_use]
pub fn parse_extensions(text: &str) -> Vec<String> {
    let mut extensions: Vec<String> = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|token| token.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect();
    extensions.sort();
    extensions.dedup();
    extensions
}

impl DuplicatesForm {
    /// Build the `Request::DuplicatesScan` request from the raw inputs,
    /// validating the same invariants the daemon enforces.
    ///
    /// # Errors
    ///
    /// Human-readable messages for an empty scope, `--from-snapshots`
    /// combined with live paths without `include_snapshots`, malformed
    /// numbers/sizes, an out-of-range Jaccard or perceptual threshold, or
    /// a max size below the min size.
    pub fn build_request(&self, home: Option<&Path>) -> Result<DuplicatesScanRequest, String> {
        let paths: Vec<String> = parse_paths(&self.paths)
            .into_iter()
            .map(|path| crate::model::expand_home(&path, home))
            .collect();
        let seqs = parse_seqs(&self.seqs)?;
        let scan_vault = self.from_snapshots || self.include_snapshots || !seqs.is_empty();
        if paths.is_empty() && !scan_vault {
            return Err(
                "enter at least one folder path, or enable snapshots to scan the vault".to_string(),
            );
        }
        if self.from_snapshots && !self.include_snapshots && !paths.is_empty() {
            return Err(
                "from-snapshots scans snapshots instead of live paths; drop the paths or also include snapshots"
                    .to_string(),
            );
        }
        let min_file_size = match optional_text(&self.min_size) {
            None => 0,
            Some(text) => {
                limnium_core::parse_size(&text).map_err(|error| format!("min size: {error}"))?
            }
        };
        let max_file_size = match optional_text(&self.max_size) {
            None => None,
            Some(text) => Some(
                limnium_core::parse_size(&text).map_err(|error| format!("max size: {error}"))?,
            ),
        };
        if let Some(max) = max_file_size {
            if max < min_file_size {
                return Err("max size must be at least the min size".to_string());
            }
        }
        let min_jaccard = match optional_text(&self.min_jaccard) {
            None => limnium_core::duplicates::DEFAULT_MIN_JACCARD,
            Some(text) => {
                let value = text
                    .parse::<f64>()
                    .map_err(|_| "minimum Jaccard must be a number".to_string())?;
                if !value.is_finite() || value <= 0.0 || value > 1.0 {
                    return Err("minimum Jaccard must be between 0 and 1".to_string());
                }
                value
            }
        };
        let perceptual_max_distance = match optional_text(&self.perceptual_distance) {
            None => limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
            Some(text) => {
                let value = text
                    .parse::<u32>()
                    .map_err(|_| "perceptual distance must be a whole number".to_string())?;
                if value > 128 {
                    return Err("perceptual distance must be 0..=128".to_string());
                }
                value
            }
        };
        let max_files = match optional_text(&self.max_files) {
            None => None,
            Some(text) => {
                let value = text
                    .parse::<usize>()
                    .map_err(|_| "max files must be a whole number".to_string())?;
                if value == 0 {
                    return Err("max files must be at least 1".to_string());
                }
                Some(value)
            }
        };
        Ok(DuplicatesScanRequest {
            paths,
            from_snapshots: self.from_snapshots,
            include_snapshots: self.include_snapshots,
            seqs,
            min_jaccard,
            chunk_kb: None,
            min_file_size,
            max_file_size,
            extensions: parse_extensions(&self.extensions),
            perceptual: self.perceptual,
            perceptual_max_distance,
            max_files,
            only_exact: self.only_exact,
            top_clusters: None,
        })
    }

    /// Build an exact-only duplicates cleanup plan request
    /// (`Request::DuplicatesCleanupPlan`). Requires exactly one live folder
    /// (snapshot flags are rejected) and a selecting policy; near/perceptual
    /// clusters are never selected (Trust law). Building the plan never
    /// moves files.
    pub fn build_cleanup_plan(
        &self,
        policy: DuplicatePolicy,
        backup: bool,
        tag: Option<&str>,
        home: Option<&Path>,
    ) -> Result<DuplicatesCleanupPlanRequest, String> {
        let scan = self.build_request(home)?;
        if scan.from_snapshots || scan.include_snapshots || !scan.seqs.is_empty() {
            return Err(
                "cleanup plans scan live folders only — turn off snapshot options".to_string(),
            );
        }
        if scan.paths.len() != 1 {
            return Err("select exactly one live folder for a cleanup plan".to_string());
        }
        if !PREVIEW_POLICIES.contains(&policy) {
            return Err(
                "choose newest-wins or largest-wins to select exact duplicates".to_string(),
            );
        }
        let tag = tag
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        Ok(DuplicatesCleanupPlanRequest {
            scan,
            policy,
            backup,
            tag,
            dry_run: false,
        })
    }
}

// ---------------------------------------------------------------------------
// Trust-law selection and formatting helpers
// ---------------------------------------------------------------------------

/// All clusters in deterministic report order: exact first, then near,
/// then perceptual.
#[must_use]
pub fn ordered_clusters(report: &DuplicateReport) -> Vec<&DuplicateCluster> {
    report
        .exact_clusters
        .iter()
        .chain(report.near_clusters.iter())
        .chain(report.perceptual_clusters.iter())
        .collect()
}

/// Human label for a cluster kind.
#[must_use]
pub const fn cluster_kind_label(kind: DuplicateKind) -> &'static str {
    match kind {
        DuplicateKind::Exact => "exact",
        DuplicateKind::Near => "near",
        DuplicateKind::Perceptual => "perceptual",
    }
}

/// Trust-law badge: only exact content-hash clusters are auto-selectable.
#[must_use]
pub fn trust_badge(cluster: &DuplicateCluster) -> String {
    if cluster.auto_selectable && cluster.kind == DuplicateKind::Exact {
        "auto-selectable · exact content match".to_string()
    } else {
        "review required · similar files are never auto-selected".to_string()
    }
}

/// Cluster heading with kind, member count, and reclaimable bytes.
#[must_use]
pub fn cluster_heading(cluster: &DuplicateCluster) -> String {
    format!(
        "{} · {} file(s) · {} reclaimable · {}",
        cluster_kind_label(cluster.kind),
        cluster.members.len(),
        fmt_bytes(cluster.reclaimable_bytes),
        cluster.id
    )
}

/// Origin label for one member: live root or snapshot id/tag.
#[must_use]
pub fn member_origin_label(origin: &MemberOrigin) -> String {
    match origin {
        MemberOrigin::Live { root } => format!("live · {root}"),
        MemberOrigin::Snapshot { seq, tag } => {
            let tag = tag.trim();
            if tag.is_empty() {
                format!("snapshot #{seq}")
            } else {
                format!("snapshot #{seq} · {tag}")
            }
        }
    }
}

/// Resolve a live duplicate member to an existing path inside its scan
/// root (the same safety checks as `space_ui::resolve_live_path`).
/// Snapshot members and stale or escaping paths return `None`.
#[must_use]
pub fn resolve_live_member_path(member: &DuplicateMember) -> Option<PathBuf> {
    match &member.origin {
        MemberOrigin::Live { root } => crate::space_ui::resolve_live_path(root, &member.path),
        MemberOrigin::Snapshot { .. } => None,
    }
}

/// One duplicate member line: path, origin, size, mtime, chunk count.
#[must_use]
pub fn member_line(member: &DuplicateMember) -> String {
    format!(
        "{} · {} · {} · {} · {} chunk(s) · fingerprint {}",
        member.path,
        member_origin_label(&member.origin),
        fmt_bytes(member.size),
        limnium_cli::fmtutil::fmt_time(member.modified_ms),
        member.chunks,
        member.fingerprint
    )
}

/// Evidence lines for a cluster (`kind: detail`).
#[must_use]
pub fn evidence_lines(cluster: &DuplicateCluster) -> Vec<String> {
    cluster
        .evidence
        .iter()
        .map(|evidence| format!("{}: {}", evidence.kind, evidence.detail))
        .collect()
}

/// Policy suggestion line with reason and suggested keep paths.
#[must_use]
pub fn policy_line(cluster: &DuplicateCluster) -> String {
    let keep = if cluster.suggested_keep.is_empty() {
        "no automatic keep suggestion".to_string()
    } else {
        format!("keep {}", cluster.suggested_keep.join(", "))
    };
    format!(
        "suggested {} · {} · {}",
        cluster.suggested_policy.as_str(),
        keep,
        cluster.policy_reason
    )
}

/// Effective keep path for a cluster: the user's explicit choice when
/// set, otherwise the core's deterministic suggestion (if any).
#[must_use]
pub fn effective_keep(
    cluster: &DuplicateCluster,
    chosen: &BTreeMap<String, String>,
) -> Option<String> {
    chosen
        .get(&cluster.id)
        .cloned()
        .or_else(|| cluster.suggested_keep.first().cloned())
}

/// True when `path` is the effective keep for this cluster.
#[must_use]
pub fn is_keep(cluster: &DuplicateCluster, chosen: &BTreeMap<String, String>, path: &str) -> bool {
    effective_keep(cluster, chosen).is_some_and(|keep| keep == path)
}

/// Headline summary for a duplicate scan report.
#[must_use]
pub fn report_headline(report: &DuplicateReport) -> String {
    format!(
        "{} file(s) scanned · {} · {} exact cluster(s) ({} reclaimable) · {} near · {} perceptual ({} potential, review required)",
        report.files_scanned,
        fmt_bytes(report.bytes_scanned),
        report.exact_clusters.len(),
        fmt_bytes(report.exact_reclaimable_bytes),
        report.near_clusters.len(),
        report.perceptual_clusters.len(),
        fmt_bytes(report.similar_potential_bytes)
    )
}

/// Bounded-scan counters and flags line.
#[must_use]
pub fn report_counters_line(report: &DuplicateReport) -> String {
    let mut line = format!(
        "skipped: {} symlink(s) · {} hardlink alias(es) · {} oversized · {} filtered · {} error(s)",
        report.skipped_symlinks,
        report.skipped_hardlinks,
        report.skipped_oversized,
        report.skipped_filtered,
        report.errors.len()
    );
    if report.truncated {
        line.push_str(" · truncated (cap reached)");
    }
    if !report.roots.is_empty() {
        let _ = write!(line, " · roots {}", report.roots.join(", "));
    }
    if !report.snapshots_scanned.is_empty() {
        let _ = write!(
            line,
            " · snapshots {}",
            report
                .snapshots_scanned
                .iter()
                .map(|seq| format!("#{seq}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    line
}

/// One error line from a duplicates scan.
#[must_use]
pub fn issue_line(issue: &limnium_core::space::ScanIssue) -> String {
    format!("{}: {}", issue.path, issue.error)
}

/// Exact-only cleanup preview under the Trust law. Only live exact
/// duplicate losers are ever selected; near/perceptual and snapshot
/// members stay untouched. This is a read-only preview — the plan is
/// built and confirmed separately (`Request::DuplicatesCleanupPlan` then
/// the confirmed execute request).
#[must_use]
pub fn exact_cleanup_preview(report: &DuplicateReport, policy: DuplicatePolicy) -> SelectedCleanup {
    select_exact_cleanup(report, policy)
}

/// Cleanup preview policy choices (never keep-all/decide-later because
/// they select nobody).
pub const PREVIEW_POLICIES: [DuplicatePolicy; 2] =
    [DuplicatePolicy::NewestWins, DuplicatePolicy::LargestWins];

/// Preview lines for `SelectedCleanup` (decision report excerpt).
#[must_use]
pub fn cleanup_preview_lines(selected: &SelectedCleanup) -> Vec<String> {
    let mut lines = vec![format!(
        "exact-only preview ({}): {} cluster(s) selected · {} candidate(s) · {} selected · {} review-only cluster(s) untouched",
        selected.policy.as_str(),
        selected.clusters_selected,
        selected.candidates.len(),
        fmt_bytes(selected.bytes_selected),
        selected.review_only_clusters
    )];
    for candidate in &selected.candidates {
        lines.push(format!("{} · {}", candidate.path, candidate.reason));
    }
    for kept in &selected.kept {
        lines.push(format!("keep {kept}"));
    }
    for note in &selected.notes {
        lines.push(note.clone());
    }
    lines
}

/// Decision-report excerpt + plan summary lines for a duplicates cleanup
/// plan built over IPC (`Request::DuplicatesCleanupPlan`). The plan is
/// exact-only; near/perceptual clusters appear only as untouched
/// review-only counts.
#[must_use]
pub fn cleanup_outcome_lines(outcome: &DuplicatesCleanupOutcome) -> Vec<String> {
    let selected = &outcome.selected;
    let mut lines = vec![format!(
        "exact-only selection ({}): {} cluster(s) selected · {} candidate(s) · {} selected · {} review-only cluster(s) untouched",
        selected.policy.as_str(),
        selected.clusters_selected,
        selected.candidates.len(),
        fmt_bytes(selected.bytes_selected),
        selected.review_only_clusters
    )];
    for kept in &selected.kept {
        lines.push(format!("keep {kept}"));
    }
    lines.extend(selected.notes.iter().cloned());
    lines.push(format!(
        "scanned {} file(s) · {} · exact {} · near {} · perceptual {}",
        outcome.summary.files_scanned,
        fmt_bytes(outcome.summary.bytes_scanned),
        outcome.summary.exact_clusters,
        outcome.summary.near_clusters,
        outcome.summary.perceptual_clusters
    ));
    lines.extend(crate::space_ui::cleanup_plan_summary_lines(&outcome.plan));
    lines
}

/// Confirmation gate for a duplicates cleanup plan: the exact plan id
/// must have been confirmed before any move. Returns the confirmation
/// token for `SpaceCleanupExecuteRequest::confirm`.
pub fn confirm_cleanup_plan(
    plan: &CleanupPlan,
    confirmed_plan_id: Option<&str>,
) -> Result<String, String> {
    crate::space_ui::confirmed_plan_token(plan, confirmed_plan_id)
}

/// Vault-backed undo availability for a duplicates cleanup plan (only
/// plans built with `backup` carry a restorable snapshot).
#[must_use]
pub fn cleanup_undo_available(plan: &CleanupPlan) -> bool {
    crate::space_ui::cleanup_undo_available(plan)
}

/// Honest offline/unavailable sentence.
#[must_use]
pub fn unavailable_message(offline: bool, what: &str) -> String {
    crate::search_ui::unavailable_message(offline, what)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_lines)]
    fn sample_report() -> DuplicateReport {
        let json = serde_json::json!({
            "roots": ["/tmp/src"],
            "snapshots_scanned": [],
            "files_scanned": 4,
            "bytes_scanned": 3_000,
            "skipped_symlinks": 1,
            "skipped_hardlinks": 2,
            "skipped_oversized": 0,
            "skipped_filtered": 1,
            "truncated": true,
            "errors": [{"path": "/tmp/src/locked", "error": "permission denied"}],
            "exact_clusters": [{
                "id": "exact-aaaa",
                "kind": "exact",
                "members": [
                    {
                        "origin": {"kind": "live", "root": "/tmp/src"},
                        "source": "/tmp/src",
                        "path": "/tmp/src/a.bin",
                        "size": 1000,
                        "modified_ms": 1_700_000_000_000u64,
                        "chunks": 1,
                        "fingerprint": "f1"
                    },
                    {
                        "origin": {"kind": "live", "root": "/tmp/src"},
                        "source": "/tmp/src",
                        "path": "/tmp/src/b.bin",
                        "size": 1000,
                        "modified_ms": 1_700_000_001_000u64,
                        "chunks": 1,
                        "fingerprint": "f1"
                    }
                ],
                "reclaimable_bytes": 1000,
                "auto_selectable": true,
                "evidence": [{"kind": "content", "detail": "byte-identical"}],
                "suggested_policy": "newest-wins",
                "policy_reason": "identical content",
                "suggested_keep": ["/tmp/src/b.bin"]
            }],
            "near_clusters": [{
                "id": "near-bbbb",
                "kind": "near",
                "members": [
                    {
                        "origin": {"kind": "live", "root": "/tmp/src"},
                        "source": "/tmp/src",
                        "path": "/tmp/src/near_a.bin",
                        "size": 2000,
                        "modified_ms": 1_700_000_000_000u64,
                        "chunks": 2,
                        "fingerprint": "f2"
                    },
                    {
                        "origin": {"kind": "snapshot", "seq": 2, "tag": "t2"},
                        "source": "/Users/lake/Docs",
                        "path": "docs/near_b.bin",
                        "size": 2100,
                        "modified_ms": 1_700_000_000_000u64,
                        "chunks": 2,
                        "fingerprint": "f3"
                    }
                ],
                "reclaimable_bytes": 2000,
                "auto_selectable": false,
                "evidence": [{"kind": "chunks", "detail": "shared chunks: max 2 shared"}],
                "suggested_policy": "largest-wins",
                "policy_reason": "sizes differ; review required",
                "suggested_keep": ["docs/near_b.bin"],
                "max_jaccard": 0.8,
                "min_jaccard": 0.5,
                "shared_chunks": 2
            }],
            "perceptual_clusters": [{
                "id": "perceptual-cccc",
                "kind": "perceptual",
                "members": [
                    {
                        "origin": {"kind": "live", "root": "/tmp/src"},
                        "source": "/tmp/src",
                        "path": "/tmp/src/photo1.jpg",
                        "size": 500,
                        "modified_ms": 1_700_000_000_000u64,
                        "chunks": 1,
                        "fingerprint": "f4"
                    },
                    {
                        "origin": {"kind": "live", "root": "/tmp/src"},
                        "source": "/tmp/src",
                        "path": "/tmp/src/photo2.jpg",
                        "size": 400,
                        "modified_ms": 1_700_000_000_000u64,
                        "chunks": 1,
                        "fingerprint": "f5"
                    }
                ],
                "reclaimable_bytes": 400,
                "auto_selectable": false,
                "evidence": [{"kind": "perceptual", "detail": "Hamming max 8/128"}],
                "suggested_policy": "largest-wins",
                "policy_reason": "sizes differ; review required",
                "suggested_keep": ["/tmp/src/photo1.jpg"],
                "max_hamming": 8
            }],
            "exact_reclaimable_bytes": 1000,
            "similar_potential_bytes": 2400
        });
        serde_json::from_value(json).expect("parse duplicate report")
    }

    #[test]
    fn default_form_builds_cli_defaults() {
        let request = DuplicatesForm::default()
            .build_request(None)
            .expect_err("empty scope rejected");
        assert_eq!(
            request,
            "enter at least one folder path, or enable snapshots to scan the vault"
        );

        let form = DuplicatesForm {
            paths: " /tmp/src ".to_string(),
            ..DuplicatesForm::default()
        };
        let request = form.build_request(None).expect("request");
        assert_eq!(request.paths, vec!["/tmp/src".to_string()]);
        assert!((request.min_jaccard - 0.25).abs() < 1e-12);
        assert!(request.perceptual);
        assert_eq!(request.perceptual_max_distance, 24);
        assert_eq!(request.min_file_size, 0);
        assert_eq!(request.max_file_size, None);
        assert!(
            request.extensions.is_empty(),
            "extensions assembled from input"
        );
        assert_eq!(request.max_files, None);
        assert!(!request.only_exact);
        assert!(request.seqs.is_empty(), "seqs assembled from input");
        assert_eq!(request.chunk_kb, None);
    }

    #[test]
    fn form_parses_paths_snapshots_and_filters() {
        let home = Path::new("/Users/lake");
        let form = DuplicatesForm {
            paths: "~/Pictures, /Volumes/External\n~/Pictures".to_string(),
            include_snapshots: true,
            seqs: " 2, #3 3 ".to_string(),
            min_size: "1MB".to_string(),
            max_size: "2GB".to_string(),
            extensions: ".JPG, png,  jpg".to_string(),
            min_jaccard: "0.5".to_string(),
            perceptual: false,
            perceptual_distance: "12".to_string(),
            max_files: "10000".to_string(),
            only_exact: true,
            ..DuplicatesForm::default()
        };
        let request = form.build_request(Some(home)).expect("request");
        let pictures = home.join("Pictures").display().to_string();
        assert_eq!(
            request.paths,
            vec![pictures.clone(), "/Volumes/External".to_string(), pictures]
        );
        assert!(request.include_snapshots);
        assert!(!request.from_snapshots);
        assert_eq!(request.seqs, vec![2, 3]);
        assert_eq!(request.min_file_size, 1_000_000);
        assert_eq!(request.max_file_size, Some(2_000_000_000));
        assert_eq!(
            request.extensions,
            vec!["jpg".to_string(), "png".to_string()]
        );
        assert!((request.min_jaccard - 0.5).abs() < 1e-12);
        assert!(!request.perceptual);
        assert_eq!(request.perceptual_max_distance, 12);
        assert_eq!(request.max_files, Some(10_000));
        assert!(request.only_exact);
    }

    #[test]
    fn snapshot_only_form_needs_no_live_path() {
        let request = DuplicatesForm {
            from_snapshots: true,
            ..DuplicatesForm::default()
        }
        .build_request(None)
        .expect("snapshot-only request");
        assert!(request.paths.is_empty(), "paths assembled from input");
        assert!(request.from_snapshots);
        assert!(request.seqs.is_empty(), "seqs assembled from input");
    }

    #[test]
    fn form_reports_honest_validation_errors() {
        let err = |form: DuplicatesForm| form.build_request(None).expect_err("invalid form");
        assert!(err(DuplicatesForm {
            paths: "/tmp/src".to_string(),
            from_snapshots: true,
            ..DuplicatesForm::default()
        })
        .contains("from-snapshots scans snapshots instead of live paths"));
        assert_eq!(
            err(DuplicatesForm {
                from_snapshots: true,
                seqs: "two".to_string(),
                ..DuplicatesForm::default()
            }),
            "snapshot numbers must be whole numbers"
        );
        assert_eq!(
            err(DuplicatesForm {
                paths: "/tmp/src".to_string(),
                min_size: "1XB".to_string(),
                ..DuplicatesForm::default()
            }),
            "min size: unknown size unit `xb` in `1XB`"
        );
        assert_eq!(
            err(DuplicatesForm {
                paths: "/tmp/src".to_string(),
                min_size: "10MB".to_string(),
                max_size: "1MB".to_string(),
                ..DuplicatesForm::default()
            }),
            "max size must be at least the min size"
        );
        for bad in ["0", "1.5", "-0.2", "nan"] {
            let error = err(DuplicatesForm {
                paths: "/tmp/src".to_string(),
                min_jaccard: bad.to_string(),
                ..DuplicatesForm::default()
            });
            assert!(error.contains("minimum Jaccard"), "jaccard {bad}: {error}");
        }
        assert_eq!(
            err(DuplicatesForm {
                paths: "/tmp/src".to_string(),
                perceptual_distance: "129".to_string(),
                ..DuplicatesForm::default()
            }),
            "perceptual distance must be 0..=128"
        );
        assert_eq!(
            err(DuplicatesForm {
                paths: "/tmp/src".to_string(),
                max_files: "0".to_string(),
                ..DuplicatesForm::default()
            }),
            "max files must be at least 1"
        );
        assert_eq!(
            err(DuplicatesForm {
                paths: "/tmp/src".to_string(),
                max_files: "many".to_string(),
                ..DuplicatesForm::default()
            }),
            "max files must be a whole number"
        );
    }

    #[test]
    fn field_roundtrip_and_path_append() {
        let mut form = DuplicatesForm {
            min_jaccard: String::new(),
            perceptual_distance: String::new(),
            ..DuplicatesForm::default()
        };
        for (field, value) in DuplicatesField::ALL.into_iter().zip(1..=8) {
            let _ = write!(field.get_mut(&mut form), "v{value}");
        }
        for (index, field) in DuplicatesField::ALL.iter().enumerate() {
            assert_eq!(field.index(), index, "focus-handle index matches order");
            assert_eq!(field.get(&form), format!("v{}", index + 1));
            assert!(!field.label().is_empty(), "field label must render");
            assert!(!field.placeholder().is_empty(), "placeholder must render");
        }
        assert_eq!(append_path("", "/tmp/a"), "/tmp/a");
        assert_eq!(append_path("/tmp/a", "/tmp/b"), "/tmp/a\n/tmp/b");
        assert_eq!(append_path("/tmp/a\n/tmp/b", "/tmp/a"), "/tmp/a\n/tmp/b");
        assert_eq!(append_path("/tmp/a", "  "), "/tmp/a");
        assert_eq!(parse_paths(" a ,\n b \n"), vec!["a", "b"]);
        assert_eq!(parse_extensions(".TXT, md\ntxt"), vec!["md", "txt"]);
    }

    #[test]
    fn trust_law_labels_and_keep_selection() {
        let report = sample_report();
        assert_eq!(ordered_clusters(&report).len(), 3);
        let exact = &report.exact_clusters[0];
        let near = &report.near_clusters[0];
        let perceptual = &report.perceptual_clusters[0];
        assert!(exact.auto_selectable);
        assert!(!near.auto_selectable);
        assert!(!perceptual.auto_selectable);
        assert!(trust_badge(exact).starts_with("auto-selectable"));
        assert!(trust_badge(near).starts_with("review required"));
        assert!(trust_badge(perceptual).starts_with("review required"));
        assert_eq!(cluster_kind_label(exact.kind), "exact");
        assert_eq!(cluster_kind_label(near.kind), "near");
        assert_eq!(cluster_kind_label(perceptual.kind), "perceptual");

        let heading = cluster_heading(near);
        assert!(heading.starts_with("near · 2 file(s)"), "{heading}");
        assert!(heading.contains("near-bbbb"), "{heading}");
        let evidence = evidence_lines(near);
        assert_eq!(
            evidence,
            vec!["chunks: shared chunks: max 2 shared".to_string()]
        );
        let policy = policy_line(near);
        assert!(policy.contains("suggested largest-wins"), "{policy}");
        assert!(policy.contains("keep docs/near_b.bin"), "{policy}");
        let member = member_line(&near.members[1]);
        assert!(member.contains("docs/near_b.bin"), "{member}");
        assert!(member.contains("snapshot #2 · t2"), "{member}");
        assert!(member.contains("2 chunk(s)"), "{member}");
        assert_eq!(
            member_origin_label(&near.members[0].origin),
            "live · /tmp/src"
        );

        let mut chosen = BTreeMap::new();
        assert_eq!(
            effective_keep(near, &chosen).as_deref(),
            Some("docs/near_b.bin")
        );
        assert!(is_keep(near, &chosen, "docs/near_b.bin"));
        assert!(!is_keep(near, &chosen, "/tmp/src/near_a.bin"));
        chosen.insert(near.id.clone(), "/tmp/src/near_a.bin".to_string());
        assert_eq!(
            effective_keep(near, &chosen).as_deref(),
            Some("/tmp/src/near_a.bin")
        );
        assert!(is_keep(near, &chosen, "/tmp/src/near_a.bin"));
        // No suggestion and no choice: no effective keep.
        let mut empty_cluster = perceptual.clone();
        empty_cluster.suggested_keep.clear();
        assert_eq!(effective_keep(&empty_cluster, &BTreeMap::new()), None);
    }

    #[test]
    fn report_formatting_and_exact_only_cleanup_preview() {
        let report = sample_report();
        let headline = report_headline(&report);
        assert!(headline.contains("4 file(s) scanned"), "{headline}");
        assert!(headline.contains("1 exact cluster(s)"), "{headline}");
        assert!(headline.contains("1 near"), "{headline}");
        assert!(headline.contains("1 perceptual"), "{headline}");
        let counters = report_counters_line(&report);
        assert!(counters.contains("1 symlink(s)"), "{counters}");
        assert!(counters.contains("2 hardlink alias(es)"), "{counters}");
        assert!(counters.contains("truncated"), "{counters}");
        assert!(counters.contains("roots /tmp/src"), "{counters}");
        assert_eq!(
            issue_line(&report.errors[0]),
            "/tmp/src/locked: permission denied"
        );

        // Trust law: exact cleanup preview selects exact live losers only.
        let preview = exact_cleanup_preview(&report, DuplicatePolicy::NewestWins);
        assert_eq!(preview.clusters_selected, 1);
        assert_eq!(preview.review_only_clusters, 2);
        assert_eq!(preview.candidates.len(), 1);
        assert_eq!(preview.candidates[0].path, "/tmp/src/a.bin");
        assert_eq!(preview.kept, vec!["/tmp/src/b.bin".to_string()]);
        assert_eq!(preview.bytes_selected, 1000);
        assert!(!preview
            .candidates
            .iter()
            .any(|candidate| candidate.path.contains("near") || candidate.path.contains("photo")));
        let lines = cleanup_preview_lines(&preview);
        assert!(
            lines[0].contains("exact-only preview (newest-wins)"),
            "{lines:?}"
        );
        assert!(lines.iter().any(|line| line.contains("/tmp/src/a.bin")));
        assert!(lines.iter().any(|line| line.starts_with("keep ")));
        assert!(lines.iter().any(|line| line.contains("Trust law")));
        for policy in PREVIEW_POLICIES {
            assert!(
                !cleanup_preview_lines(&exact_cleanup_preview(&report, policy)).is_empty(),
                "cleanup preview must not be empty"
            );
        }
        assert_eq!(
            unavailable_message(true, "scan for duplicates"),
            "Sample data — connect limniumd to scan for duplicates"
        );
    }

    fn sample_cleanup_outcome(plan_id: &str, backup_seq: Option<u64>) -> DuplicatesCleanupOutcome {
        DuplicatesCleanupOutcome {
            plan: CleanupPlan {
                plan_id: plan_id.to_string(),
                source: "/tmp/src".to_string(),
                selector: "duplicates:exact:newest-wins".to_string(),
                backup_seq,
                backup_tag: backup_seq.map(|_| "pre-cleanup".to_string()),
                files: vec![limnium_core::space::CleanupPlanFile {
                    path: "/tmp/src/a.bin".to_string(),
                    size: 1000,
                    mtime_ms: 1,
                    fingerprint: "f1".to_string(),
                    reason: "exact duplicate (newest-wins)".to_string(),
                }],
                total_bytes: 1000,
                notes: vec!["no files are deleted or moved by this plan".to_string()],
            },
            selected: SelectedCleanup {
                policy: DuplicatePolicy::NewestWins,
                clusters_selected: 1,
                review_only_clusters: 2,
                candidates: vec![limnium_core::space::CleanupCandidate::new(
                    "/tmp/src/a.bin",
                    "exact duplicate",
                )],
                kept: vec!["/tmp/src/b.bin".to_string()],
                bytes_selected: 1000,
                notes: vec!["Trust law: only exact duplicates are selected".to_string()],
            },
            summary: crate::model::DuplicatesCleanupSummary {
                files_scanned: 4,
                bytes_scanned: 3000,
                exact_clusters: 1,
                near_clusters: 1,
                perceptual_clusters: 1,
                exact_reclaimable_bytes: 1000,
                similar_potential_bytes: 2400,
            },
        }
    }

    #[test]
    fn cleanup_plan_request_is_exact_only_single_live_folder() {
        let home = Path::new("/Users/lake");
        let empty = DuplicatesForm::default();
        assert_eq!(
            empty.build_cleanup_plan(DuplicatePolicy::NewestWins, true, None, Some(home)),
            Err(
                "enter at least one folder path, or enable snapshots to scan the vault".to_string()
            )
        );

        let form = DuplicatesForm {
            paths: " ~/Pictures ".to_string(),
            min_size: "1KB".to_string(),
            ..DuplicatesForm::default()
        };
        let request = form
            .build_cleanup_plan(
                DuplicatePolicy::NewestWins,
                true,
                Some(" pre-cleanup "),
                Some(home),
            )
            .expect("cleanup plan request");
        assert_eq!(
            request.scan.paths,
            vec![home.join("Pictures").display().to_string()]
        );
        assert_eq!(request.scan.min_file_size, 1000);
        assert_eq!(request.policy, DuplicatePolicy::NewestWins);
        assert!(request.backup);
        assert_eq!(request.tag.as_deref(), Some("pre-cleanup"));
        assert!(!request.dry_run);

        let snapshot_only = DuplicatesForm {
            from_snapshots: true,
            ..DuplicatesForm::default()
        };
        assert_eq!(
            snapshot_only.build_cleanup_plan(DuplicatePolicy::NewestWins, true, None, None),
            Err("cleanup plans scan live folders only — turn off snapshot options".to_string())
        );
        let including = DuplicatesForm {
            paths: "/tmp/src".to_string(),
            include_snapshots: true,
            ..DuplicatesForm::default()
        };
        assert_eq!(
            including.build_cleanup_plan(DuplicatePolicy::NewestWins, true, None, None),
            Err("cleanup plans scan live folders only — turn off snapshot options".to_string())
        );
        let seqs = DuplicatesForm {
            paths: "/tmp/src".to_string(),
            seqs: "2".to_string(),
            ..DuplicatesForm::default()
        };
        assert_eq!(
            seqs.build_cleanup_plan(DuplicatePolicy::NewestWins, true, None, None),
            Err("cleanup plans scan live folders only — turn off snapshot options".to_string())
        );
        let two_paths = DuplicatesForm {
            paths: "/tmp/a\n/tmp/b".to_string(),
            ..DuplicatesForm::default()
        };
        assert_eq!(
            two_paths.build_cleanup_plan(DuplicatePolicy::NewestWins, true, None, None),
            Err("select exactly one live folder for a cleanup plan".to_string())
        );
        for policy in [DuplicatePolicy::KeepAll, DuplicatePolicy::DecideLater] {
            assert_eq!(
                form.build_cleanup_plan(policy, true, None, Some(home)),
                Err("choose newest-wins or largest-wins to select exact duplicates".to_string())
            );
        }
        let no_backup = form
            .build_cleanup_plan(DuplicatePolicy::LargestWins, false, Some("  "), Some(home))
            .expect("no backup request");
        assert!(!no_backup.backup);
        assert_eq!(no_backup.tag, None);
        assert_eq!(no_backup.policy, DuplicatePolicy::LargestWins);
    }

    #[test]
    fn duplicates_cleanup_outcome_lines_show_selection_and_plan() {
        let outcome = sample_cleanup_outcome("abcdef0123456789", Some(2));
        let lines = cleanup_outcome_lines(&outcome);
        assert!(
            lines[0].contains("exact-only selection (newest-wins)"),
            "{lines:?}"
        );
        assert!(lines[0].contains("1 cluster(s) selected"), "{lines:?}");
        assert!(lines[0].contains("1 candidate(s)"), "{lines:?}");
        assert!(
            lines[0].contains("2 review-only cluster(s) untouched"),
            "{lines:?}"
        );
        assert!(lines.iter().any(|line| line == "keep /tmp/src/b.bin"));
        assert!(lines
            .iter()
            .any(|line| line.contains("Trust law: only exact duplicates are selected")));
        assert!(lines
            .iter()
            .any(|line| line.contains("scanned 4 file(s)") && line.contains("near 1")));
        assert!(lines
            .iter()
            .any(|line| line.contains("cleanup plan abcdef0123456789")));
        assert!(lines
            .iter()
            .any(|line| line.contains("pre-cleanup vault snapshot #2")));
        assert!(lines.iter().any(|line| line.contains("/tmp/src/a.bin")));
        assert!(cleanup_undo_available(&outcome.plan));

        let no_backup = sample_cleanup_outcome("plan-2", None);
        let lines = cleanup_outcome_lines(&no_backup);
        assert!(
            lines
                .iter()
                .any(|line| line.contains("no pre-cleanup vault snapshot")),
            "{lines:?}"
        );
        assert!(!cleanup_undo_available(&no_backup.plan));
    }

    #[test]
    fn duplicates_cleanup_confirmation_gate_requires_plan_id() {
        let outcome = sample_cleanup_outcome("plan-abc", Some(2));
        let plan = &outcome.plan;
        assert_eq!(
            confirm_cleanup_plan(plan, None),
            Err("confirm the cleanup plan before moving files to Trash".to_string())
        );
        assert!(confirm_cleanup_plan(plan, Some("other"))
            .expect_err("wrong id")
            .contains("different plan"));
        assert_eq!(
            confirm_cleanup_plan(plan, Some("plan-abc")),
            Ok("plan-abc".to_string())
        );
    }

    #[test]
    fn resolve_live_member_path_guards_origin_existence_and_root() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let work =
            std::env::temp_dir().join(format!("limnium-dups-ui-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        let root = work.join("live");
        std::fs::create_dir_all(&root).expect("root");
        let file = root.join("a.bin");
        std::fs::write(&file, b"bytes").expect("file");
        let outside = work.join("outside.bin");
        std::fs::write(&outside, b"secret").expect("outside");
        let root_s = root.display().to_string();
        let member = |origin: MemberOrigin, path: String| DuplicateMember {
            origin,
            source: root_s.clone(),
            path,
            size: 5,
            modified_ms: 0,
            chunks: 1,
            fingerprint: "f".to_string(),
        };

        let live = member(
            MemberOrigin::Live {
                root: root_s.clone(),
            },
            file.display().to_string(),
        );
        assert_eq!(resolve_live_member_path(&live), Some(file.clone()));

        let missing = member(
            MemberOrigin::Live {
                root: root_s.clone(),
            },
            root.join("missing.bin").display().to_string(),
        );
        assert_eq!(
            resolve_live_member_path(&missing),
            None,
            "missing live member is refused"
        );

        let escaping = member(
            MemberOrigin::Live {
                root: root_s.clone(),
            },
            outside.display().to_string(),
        );
        assert_eq!(
            resolve_live_member_path(&escaping),
            None,
            "out-of-root live member is refused"
        );

        let snapshot = member(
            MemberOrigin::Snapshot {
                seq: 2,
                tag: "t".to_string(),
            },
            "docs/a.bin".to_string(),
        );
        assert_eq!(
            resolve_live_member_path(&snapshot),
            None,
            "snapshot members are never resolved against live disk"
        );
    }
}
