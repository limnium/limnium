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
//! By default every query streams the snapshot catalog's thin manifests
//! in ascending sequence order: one manifest is parsed at a time, its
//! derived path map is released before the next, and the only
//! cross-snapshot state is one compact record per unique `(source, path)`
//! (content identity + the current version run). Streaming can never go
//! stale, has no rebuild or repair step, and produces the same output
//! for the same vault state and query. Name/path/metadata search reads
//! zero slab bytes.
//!
//! The optional persistent index ([`crate::search_index`], #255) is a
//! local derived cache under `<vault>/search-index/` keyed by snapshot
//! manifest root. When it exists and its snapshot references match the
//! catalog exactly, [`search_vault`] and [`path_history`] serve path/
//! name/metadata queries from it instead of parsing manifests; both
//! paths share the same ranking, version-run, and ordering code, so
//! results are identical. A missing, stale, unreadable, or incompatible
//! index falls back to streaming with a notice. Content search
//! (`--content`) always streams manifests and payloads, so the
//! secret-exclusion and budget rules below apply unchanged.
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
//! Extracted OCR/PDF text from the opt-in `limnium index extract`
//! store ([`crate::text_extract`], #212) is matched in the same content
//! field when a record exists for the file's content identity; hits
//! carry `extracted: ocr|pdf` and the snippet comes from the extracted
//! text. Semantic search ([`SearchQuery::semantic`], #212) embeds the
//! query with the installed local model ([`crate::semantic`]), compares
//! cosine similarity against indexed vectors for every entry that
//! passes the same filters, and adds a `semantic` match with
//! `semantic_score` to the hit.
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

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::query;
use limnifs_core::slab_source::SlabSource;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::pit::normalize_snapshot_path;
use crate::retention::path_matches;
pub use crate::search_index::SearchIndexUsage;
use crate::search_index::{
    content_identity_for, ContentIdentity, SearchIndexFile, SearchIndexLoad,
};
use crate::semantic::{SemanticQueryEngine, DEFAULT_SEMANTIC_THRESHOLD};
use crate::text_extract::{ExtractedKind, ExtractedTextIndex};
use crate::vault::{parse_manifest_at, NodeKind, SnapshotEntry, Vault};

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
/// Semantic match base weight (plus up to 100 similarity points).
pub const SCORE_SEMANTIC_MATCH: u32 = 30;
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
    Semantic,
}

/// Search query and filters across snapshots (#113).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // independent opt-in query toggles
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
    /// them (literal case-insensitive substring). Extracted OCR/PDF text
    /// from `limnium index extract` is matched too when present.
    pub content: bool,
    /// Opt in to on-device semantic search (#212): embed the query with
    /// the installed local model and match indexed file vectors. Blends
    /// with every filter on this query.
    pub semantic: bool,
    /// Cosine-similarity floor for semantic hits (`None` =
    /// [`DEFAULT_SEMANTIC_THRESHOLD`]).
    pub semantic_threshold: Option<f32>,
    /// Disable [`DEFAULT_CONTENT_EXCLUDES`] for content search.
    pub include_secrets: bool,
    /// Classification filter (#299): category or rule names matched
    /// against the sealed classification index (`find --classification`).
    /// Empty = no classification filter.
    #[serde(default)]
    pub classification: Vec<String>,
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
        if let Some(threshold) = self.semantic_threshold {
            if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
                return Err(VaultError::InvalidSearch(
                    "semantic threshold must be between 0 and 1".to_string(),
                ));
            }
        }
        if self
            .classification
            .iter()
            .any(|entry| entry.trim().is_empty())
        {
            return Err(VaultError::InvalidSearch(
                "classification filter must not be empty".to_string(),
            ));
        }
        if !self.classification.is_empty() {
            crate::classify::Category::parse_list(&self.classification.join(","))
                .map_err(|error| VaultError::InvalidSearch(error.to_string()))?;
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
    /// the file (or extracted text cut at the per-content byte cap).
    pub content_truncated: bool,
    /// Cosine similarity when `matched` includes `semantic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_score: Option<f32>,
    /// Extraction kind when the content match came from indexed OCR/PDF
    /// text rather than a raw payload prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted: Option<ExtractedKind>,
    /// Classification tags (`category`, `rule`) recorded for this path in
    /// the sealed classification index (#299); empty when unclassified.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classification: Vec<String>,
}

/// Result of one snapshot-wide search (#113).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // feature/capability flags on the report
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
    /// Files whose content match consulted indexed extracted text (#212).
    #[serde(default)]
    pub content_extracted_files: usize,
    /// Records available in the extracted-text store (#212).
    #[serde(default)]
    pub extracted_records: usize,
    /// The content budget was exhausted or a file's inspected prefix was
    /// cut by the budget.
    pub content_truncated: bool,
    /// Semantic search was requested and its vector index was loaded.
    #[serde(default)]
    pub semantic_enabled: bool,
    /// Name of the embedding model that served the semantic query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_model: Option<String>,
    /// Cosine-similarity threshold applied to semantic hits.
    #[serde(default)]
    pub semantic_threshold: f32,
    /// Eligible files that had an indexed vector compared to the query.
    #[serde(default)]
    pub semantic_scanned_files: usize,
    /// Classification filter requested (`find --classification`).
    #[serde(default)]
    pub classification_filter: Vec<String>,
    /// Hits whose snippets were redacted by the classification policy.
    #[serde(default)]
    pub classification_redacted: usize,
    /// Hits removed because the classification policy blocks them.
    #[serde(default)]
    pub classification_blocked: usize,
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
/// The optional persistent index ([`crate::search_index`], #255) serves
/// path/name/metadata queries when it exists and is fresh; otherwise
/// (and always for opt-in content search) the selected manifests are
/// streamed. Both paths produce identical reports.
///
/// # Errors
///
/// [`VaultError::InvalidSearch`] for invalid query arguments,
/// [`VaultError::Corrupt`] for an encrypted vault without an unlocked
/// identity or corrupt manifests, and the underlying locator errors when
/// content search cannot read a payload.
pub fn search_vault(vault: &mut Vault, query: &SearchQuery) -> Result<SearchReport> {
    search_vault_with_usage(vault, query).map(|(report, _usage)| report)
}

/// [`search_vault`] plus how the query was served: the fresh index fast
/// path, a streaming fallback with its notice, or content streaming
/// (#255).
///
/// # Errors
///
/// Same as [`search_vault`].
pub fn search_vault_with_usage(
    vault: &mut Vault,
    query: &SearchQuery,
) -> Result<(SearchReport, SearchIndexUsage)> {
    search_vault_common_prepare(vault, query)?;
    let extracted = if query.content {
        Some(crate::text_extract::load_extracted_index_for_query(vault))
    } else {
        None
    };
    let semantic = if query.semantic {
        Some(SemanticQueryEngine::load(vault, query.query.trim())?)
    } else {
        None
    };
    if query.content {
        let report = search_vault_inner(vault, query, None, extracted.as_ref(), semantic.as_ref())?;
        return Ok((report, SearchIndexUsage::content_streaming()));
    }
    match crate::search_index::load_fresh_index(vault) {
        SearchIndexLoad::Fresh(index) => {
            let report =
                search_vault_inner(vault, query, Some(index.as_ref()), None, semantic.as_ref())?;
            Ok((report, SearchIndexUsage::used()))
        }
        SearchIndexLoad::Fallback { state, notice } => {
            let report = search_vault_inner(vault, query, None, None, semantic.as_ref())?;
            Ok((report, SearchIndexUsage::fallback(state, notice)))
        }
    }
}

/// Force the streaming manifest scan for [`search_vault`], bypassing any
/// persistent index. Exposed for the parity tests and callers that want
/// the streaming path explicitly.
///
/// # Errors
///
/// Same as [`search_vault`].
pub fn search_vault_streaming(vault: &mut Vault, query: &SearchQuery) -> Result<SearchReport> {
    search_vault_common_prepare(vault, query)?;
    let extracted = if query.content {
        Some(crate::text_extract::load_extracted_index_for_query(vault))
    } else {
        None
    };
    let semantic = if query.semantic {
        Some(SemanticQueryEngine::load(vault, query.query.trim())?)
    } else {
        None
    };
    search_vault_inner(vault, query, None, extracted.as_ref(), semantic.as_ref())
}

fn search_vault_common_prepare(vault: &mut Vault, query: &SearchQuery) -> Result<()> {
    query.validate()?;
    vault.require_key_for_encrypted("search")?;
    if vault.is_multi_host() {
        vault.refresh()?;
    }
    if !query.classification.is_empty() {
        let vault_dir = vault.dir().to_path_buf();
        if crate::classify::load_index(&vault_dir)?.is_none() {
            return Err(VaultError::InvalidSearch(
                "classification filter needs a classification index: run `limnium classify scan` first"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // one linear scan over the selected snapshots
fn search_vault_inner(
    vault: &mut Vault,
    query: &SearchQuery,
    index: Option<&SearchIndexFile>,
    extracted: Option<&ExtractedTextIndex>,
    semantic: Option<&SemanticQueryEngine>,
) -> Result<SearchReport> {
    let qtext = query.query.trim().to_string();
    let qlower = qtext.to_lowercase();
    let snapshots_total = vault.snapshots().len();
    let selection = build_selection(vault.snapshots(), |entry| snapshot_included(entry, query));
    let limit = query.limit.unwrap_or(DEFAULT_SEARCH_LIMIT);
    let content_enabled = query.content;
    debug_assert!(
        index.is_none() || !content_enabled,
        "content search must stream manifests"
    );
    let content_max_file = query
        .content_max_file_bytes
        .unwrap_or(DEFAULT_CONTENT_MAX_FILE_BYTES);
    let content_budget = query
        .content_budget_bytes
        .unwrap_or(DEFAULT_CONTENT_BUDGET_BYTES);
    let extension_filter = query.extension.as_deref().map(normalize_extension);
    let semantic_threshold = query
        .semantic_threshold
        .unwrap_or(DEFAULT_SEMANTIC_THRESHOLD);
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
        content_extracted_files: 0,
        extracted_records: extracted.map_or(0, |store| store.records.len()),
        content_truncated: false,
        semantic_enabled: semantic.is_some(),
        semantic_model: semantic.map(|engine| engine.model_name().to_string()),
        semantic_threshold,
        semantic_scanned_files: 0,
        classification_filter: query.classification.clone(),
        classification_redacted: 0,
        classification_blocked: 0,
    };
    let mut hits: Vec<SearchHit> = Vec::new();
    let mut tracks: BTreeMap<usize, BTreeMap<String, PathTrack>> = BTreeMap::new();
    let mut content_remaining = content_budget;

    for (ord, snapshot) in selection.entries.iter().enumerate() {
        let source_id = selection.source_ids[ord];
        let prev_same = selection.prev_same_source[ord];
        if let Some(index) = index {
            let entries = index.root_entries(&snapshot.root).ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "search index has no path table for snapshot #{} root {}",
                    snapshot.seq, snapshot.root
                ))
            })?;
            let mut tasks: Vec<ContentTask<'_>> = Vec::new();
            for item in entries {
                if !entry_passes(query, extension_filter.as_deref(), &item.path) {
                    continue;
                }
                let view = EntryView {
                    display: &item.path,
                    kind: item.kind,
                    size: item.size,
                    mode: item.mode,
                    mtime_ns: item.mtime_ns,
                    uid: item.uid,
                    gid: item.gid,
                    content: &item.content,
                    inode: None,
                };
                observe_entry(
                    &selection,
                    query,
                    &qtext,
                    &qlower,
                    snapshot,
                    source_id,
                    ord,
                    prev_same,
                    &view,
                    content_enabled,
                    extracted,
                    semantic,
                    semantic_threshold,
                    &mut report,
                    &mut hits,
                    &mut tracks,
                    &mut tasks,
                );
            }
            continue;
        }
        let manifest = vault.manifest_bytes(snapshot.seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
        let paths = query::path_map(&blob, root_inode)?;
        let mut tasks: Vec<ContentTask<'_>> = Vec::new();
        for (path_buf, entry) in &paths {
            if path_buf.as_os_str().is_empty() {
                continue;
            }
            let display = path_buf.to_string_lossy().replace('\\', "/");
            if !entry_passes(query, extension_filter.as_deref(), &display) {
                continue;
            }
            let inode = blob.inode_by_number(entry.inode_number).ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "inode {} missing from metadata (snapshot #{})",
                    entry.inode_number, snapshot.seq
                ))
            })?;
            let content = content_identity_for(inode);
            let view = EntryView {
                display: &display,
                kind: node_kind(entry.mode),
                size: entry.size,
                mode: entry.mode,
                mtime_ns: entry.mtime_ns,
                uid: inode.uid,
                gid: inode.gid,
                content: &content,
                inode: Some(inode),
            };
            observe_entry(
                &selection,
                query,
                &qtext,
                &qlower,
                snapshot,
                source_id,
                ord,
                prev_same,
                &view,
                content_enabled,
                extracted,
                semantic,
                semantic_threshold,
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
    apply_classification(vault, query, &mut hits, &mut report)?;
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
/// `options`. Uses the fresh persistent index when available (#255).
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
    path_history_with_usage(vault, path, options).map(|(report, _usage)| report)
}

/// [`path_history`] plus how the query was served (index fast path vs
/// streaming fallback with its notice) (#255).
///
/// # Errors
///
/// Same as [`path_history`].
pub fn path_history_with_usage(
    vault: &Vault,
    path: &str,
    options: &HistoryOptions,
) -> Result<(PathHistoryReport, SearchIndexUsage)> {
    let normalized = validate_history_path(path)?;
    validate_history_options(options)?;
    match crate::search_index::load_fresh_index(vault) {
        SearchIndexLoad::Fresh(index) => {
            let report = path_history_inner(vault, &normalized, options, Some(index.as_ref()))?;
            Ok((report, SearchIndexUsage::used()))
        }
        SearchIndexLoad::Fallback { state, notice } => {
            let report = path_history_inner(vault, &normalized, options, None)?;
            Ok((report, SearchIndexUsage::fallback(state, notice)))
        }
    }
}

/// Force the streaming manifest scan for [`path_history`], bypassing any
/// persistent index. Exposed for the parity tests and callers that want
/// the streaming path explicitly.
///
/// # Errors
///
/// Same as [`path_history`].
pub fn path_history_streaming(
    vault: &Vault,
    path: &str,
    options: &HistoryOptions,
) -> Result<PathHistoryReport> {
    let normalized = validate_history_path(path)?;
    validate_history_options(options)?;
    path_history_inner(vault, &normalized, options, None)
}

fn validate_history_path(path: &str) -> Result<String> {
    let normalized = normalize_snapshot_path(path);
    if normalized.is_empty() {
        return Err(VaultError::InvalidSearch(
            "path history needs a non-empty snapshot path".to_string(),
        ));
    }
    Ok(normalized)
}

fn path_history_inner(
    vault: &Vault,
    normalized: &str,
    options: &HistoryOptions,
    index: Option<&SearchIndexFile>,
) -> Result<PathHistoryReport> {
    let selection = build_selection(vault.snapshots(), |entry| {
        options
            .source
            .as_deref()
            .is_none_or(|source| path_matches(source, &entry.source))
            && options.tag.as_deref().is_none_or(|tag| entry.tag == tag)
    });
    let target = Path::new(normalized);
    let target_display = target.to_string_lossy().replace('\\', "/");
    let mut runs: BTreeMap<usize, VersionCore> = BTreeMap::new();
    let mut versions: Vec<PathVersion> = Vec::new();
    for (ord, snapshot) in selection.entries.iter().enumerate() {
        let (kind, size, content) = if let Some(index) = index {
            let entries = index.root_entries(&snapshot.root).ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "search index has no path table for snapshot #{} root {}",
                    snapshot.seq, snapshot.root
                ))
            })?;
            let Some(entry) = entries.iter().find(|entry| entry.path == target_display) else {
                continue;
            };
            (entry.kind, entry.size, entry.content.clone())
        } else {
            let manifest = vault.manifest_bytes(snapshot.seq)?;
            let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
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
            (
                node_kind(entry.mode),
                entry.size,
                content_identity_for(inode),
            )
        };
        let source_id = selection.source_ids[ord];
        let prev_same = selection.prev_same_source[ord];
        if let Some(run) = runs.get_mut(&source_id) {
            if prev_same == Some(run.end_ord) && run.kind == kind && run.content_key == content {
                run.end_ord = ord;
                continue;
            }
            let contiguous = prev_same == Some(run.end_ord);
            let next = VersionCore::start(content, kind, size, ord, Some(run), contiguous);
            let old = std::mem::replace(run, next);
            versions.push(history_version(&selection, source_id, normalized, &old));
            continue;
        }
        runs.insert(
            source_id,
            VersionCore::start(content, kind, size, ord, None, false),
        );
    }
    for (source_id, run) in runs {
        versions.push(history_version(&selection, source_id, normalized, &run));
    }
    versions.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then_with(|| a.first_seq.cmp(&b.first_seq))
    });
    Ok(PathHistoryReport {
        path: normalized.to_string(),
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

/// One path observation fed to the shared search/history engine. The
/// streaming path fills `inode` (for opt-in content reads); the indexed
/// path borrows the stored path table entry.
struct EntryView<'a, 'b> {
    display: &'a str,
    kind: NodeKind,
    size: u64,
    mode: u32,
    mtime_ns: u64,
    uid: u32,
    gid: u32,
    content: &'a ContentIdentity,
    inode: Option<&'b Inode>,
}

/// Path-level filters shared by both backends (`--path`, `--extension`,
/// `--exclude`), applied before any per-entry work.
fn entry_passes(query: &SearchQuery, extension_filter: Option<&str>, display: &str) -> bool {
    if let Some(pattern) = query.path.as_deref() {
        if !path_matches(pattern, display) {
            return false;
        }
    }
    if let Some(ext) = extension_filter {
        if path_extension(display).as_deref() != Some(ext) {
            return false;
        }
    }
    !query
        .exclude
        .iter()
        .any(|pattern| path_matches(pattern, display))
}

/// One version run's shared, source-relative core.
#[derive(Clone, Debug)]
struct VersionCore {
    content_key: ContentIdentity,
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
        content_key: ContentIdentity,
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
    semantic_score: Option<f32>,
    extracted: Option<ExtractedKind>,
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

#[allow(clippy::too_many_arguments)]
fn metadata_matches(
    query_lower: &str,
    snapshot: &SnapshotEntry,
    path: &str,
    mode: u32,
    mtime_ns: u64,
    uid: u32,
    gid: u32,
    size: u64,
) -> bool {
    let kind = if query::is_directory(mode) {
        "dir"
    } else {
        "file"
    };
    let extension = path_extension(path).unwrap_or_default();
    let mode = format!("{:04o}", mode & 0o7777);
    let mtime = format_utc(mtime_ns / 1_000_000);
    let uid = uid.to_string();
    let gid = gid.to_string();
    let size = size.to_string();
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

pub(crate) fn secret_excluded(path: &str) -> bool {
    let lowered_path = path.to_lowercase();
    DEFAULT_CONTENT_EXCLUDES.iter().any(|pattern| {
        path_matches(pattern, path) || path_matches(&pattern.to_lowercase(), &lowered_path)
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn observe_entry<'b>(
    selection: &SnapshotSelection,
    query: &SearchQuery,
    qtext: &str,
    qlower: &str,
    snapshot: &SnapshotEntry,
    source_id: usize,
    ord: usize,
    prev_same: Option<usize>,
    view: &EntryView<'_, 'b>,
    content_enabled: bool,
    extracted: Option<&ExtractedTextIndex>,
    semantic: Option<&SemanticQueryEngine>,
    semantic_threshold: f32,
    report: &mut SearchReport,
    hits: &mut Vec<SearchHit>,
    tracks: &mut BTreeMap<usize, BTreeMap<String, PathTrack>>,
    tasks: &mut Vec<ContentTask<'b>>,
) {
    let display = view.display;
    let kind = view.kind;
    let eligible = run_eligible(query, kind, view.size);
    let name = display.rsplit('/').next().unwrap_or(display);
    let name_score = if eligible {
        filename_score(qtext, name).unwrap_or(0)
    } else {
        0
    };
    let matched_path = eligible && path_match_score(qtext, display).is_some();
    let matched_metadata = query.metadata
        && eligible
        && metadata_matches(
            qlower,
            snapshot,
            display,
            view.mode,
            view.mtime_ns,
            view.uid,
            view.gid,
            view.size,
        );
    let semantic_score = if let Some(engine) = semantic {
        if eligible && kind == NodeKind::File {
            match engine.similarity(view.content) {
                Some(similarity) => {
                    report.semantic_scanned_files += 1;
                    (similarity >= semantic_threshold).then_some(similarity)
                }
                None => None,
            }
        } else {
            None
        }
    } else {
        None
    };
    let path_tracks = tracks.entry(source_id).or_default();
    if let Some(track) = path_tracks.get_mut(display) {
        if prev_same == Some(track.core.end_ord)
            && track.core.kind == kind
            && track.core.content_key == *view.content
        {
            track.core.end_ord = ord;
            if matched_metadata {
                track.matched_metadata = true;
            }
            if track.semantic_score.is_none() {
                track.semantic_score = semantic_score;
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
        view.content.clone(),
        kind,
        view.size,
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
            semantic_score,
            extracted: None,
        },
    );
    if let Some(old) = old {
        if let Some(hit) = finalize_run(selection, source_id, display, old) {
            hits.push(hit);
        }
    }
    if content_enabled && eligible && kind == NodeKind::File {
        if let Some(inode) = view.inode {
            if matches!(
                &inode.content_handle,
                ContentHandle::InlineData(_) | ContentHandle::SliceMap(_)
            ) {
                if !query.include_secrets && secret_excluded(display) {
                    report.content_redacted_files += 1;
                } else if let Some(record) =
                    extracted.and_then(|store| store.record_for(view.content))
                {
                    report.content_extracted_files += 1;
                    if let Some((start, end)) = find_case_insensitive(&record.text, qtext) {
                        let snippet = make_snippet(&record.text, start, end);
                        if let Some(track) = tracks
                            .get_mut(&source_id)
                            .and_then(|path_tracks| path_tracks.get_mut(display))
                        {
                            track.content_match = Some(ContentMatch {
                                snippet,
                                truncated: record.truncated,
                            });
                            track.extracted = Some(record.kind);
                        }
                    }
                } else {
                    tasks.push(ContentTask {
                        source_id,
                        path: display.to_string(),
                        inode,
                    });
                }
            }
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
    let semantic_matched = track.semantic_score.is_some();
    if track.name_score == 0
        && !track.matched_path
        && !track.matched_metadata
        && !content_matched
        && !semantic_matched
    {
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
    if let Some(similarity) = track.semantic_score {
        score += SCORE_SEMANTIC_MATCH + (similarity.clamp(0.0, 1.0) * 100.0).round() as u32;
        matched.push(MatchField::Semantic);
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
        semantic_score: track.semantic_score,
        extracted: track.extracted,
        classification: Vec::new(),
    })
}

/// Apply the #299 classification filter, tags, and policy redaction/block
/// to finished search hits.
fn apply_classification(
    vault: &Vault,
    query: &SearchQuery,
    hits: &mut Vec<SearchHit>,
    report: &mut SearchReport,
) -> Result<()> {
    let vault_dir = vault.dir();
    let policy = crate::policy::Policy::load(vault_dir)?
        .map(|policy| policy.classification)
        .unwrap_or_default();
    let need_tags = !query.classification.is_empty() || policy.enabled;
    if !need_tags {
        return Ok(());
    }
    let scope = if policy.enabled {
        policy.categories.as_slice()
    } else {
        &[]
    };
    let tags = crate::classify::ClassificationTags::load(vault_dir, scope);
    if !query.classification.is_empty() {
        hits.retain(|hit| tags.matches_filter(&hit.source, &hit.path, &query.classification));
    }
    if policy.enabled && policy.search == crate::policy::DlpAction::Block {
        let before = hits.len();
        hits.retain(|hit| tags.tags_for(&hit.source, &hit.path).is_empty());
        report.classification_blocked = before - hits.len();
    }
    if policy.enabled && policy.search != crate::policy::DlpAction::Allow {
        let config = crate::classify::ClassifyConfig::load(vault_dir)?;
        let redact = policy.search == crate::policy::DlpAction::Redact;
        for hit in hits.iter_mut() {
            let hit_tags = tags.tags_for(&hit.source, &hit.path);
            hit.classification = hit_tags;
            if redact {
                if let Some(snippet) = &hit.snippet {
                    let redacted = crate::classify::redact_text(snippet, &config)?;
                    if redacted.redacted > 0 {
                        hit.snippet = Some(redacted.text);
                        report.classification_redacted += 1;
                    }
                }
            }
        }
    } else {
        for hit in hits.iter_mut() {
            hit.classification = tags.tags_for(&hit.source, &hit.path);
        }
    }
    Ok(())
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
