//! Data-subject-request (DSR) / eDiscovery support (#295).
//!
//! [#295]: search, export, and delete data subjects' files across
//! snapshots with a hash-chained audit ledger (`<vault>/dsr-ledger.jsonl`),
//! cost/impact preview, and a decision report:
//!
//! - **search** — runs the existing snapshot search ([`crate::search`])
//!   and records the query digest + hit summary in the DSR ledger;
//! - **export** — copies matching files (or metadata only) to a
//!   destination directory outside the vault with a JSON manifest and
//!   audit entry; `--dry-run` reports cost/impact without writing;
//! - **delete** — computes the matching drops across snapshots, reuses
//!   the cryptographic-erasure plan ([`crate::erase`]) so legal holds,
//!   WORM locks, and per-drop-key eligibility are enforced, and returns
//!   a decision report. A snapshot under legal hold is **refused** by
//!   default; `--override-legal-hold --justification <text>` records an
//!   explicit, audited override (WORM refusals and non-per-drop-key
//!   vaults are never overridable). Nothing is deleted until the exact
//!   plan id is confirmed.
//!
//! The DSR ledger is append-only and hash-chained like the egress ledger
//! (`crate::residency`), so tampering is detected by
//! [`verify_dsr_ledger`] and summarized in compliance packs.
//!
//! [#295]: https://github.com/limnium/limnium/issues/295

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use limnifs_core::query;
use limnifs_format::DropId;
use serde::{Deserialize, Serialize};

use crate::erase::{self, EraseReport, ERASE_PLAN_VERSION};
use crate::error::{Result, VaultError};
use crate::search::{self, SearchQuery, SearchReport};
use crate::vault::{NodeKind, Vault};
use crate::vaultkeys::blake3_hex;

/// Append-only DSR audit ledger inside the vault directory.
pub const DSR_LEDGER_FILE: &str = "dsr-ledger.jsonl";
/// Schema version of a DSR ledger entry.
pub const DSR_LEDGER_VERSION: u32 = 1;
/// Schema version of DSR reports/plans.
pub const DSR_SCHEMA_VERSION: u32 = 1;
/// Default hit limit for DSR export/delete when the query sets none.
pub const DSR_DEFAULT_LIMIT: usize = 10_000;
/// Export manifest file name written into the destination directory.
pub const DSR_EXPORT_MANIFEST_FILE: &str = "dsr-export-manifest.json";
/// Maximum paths listed verbatim in a delete plan (the total is kept).
const MAX_PLAN_PATHS: usize = 1_000;
/// Maximum items listed in an export report (the totals are kept).
const MAX_EXPORT_ITEMS: usize = 10_000;
/// Maximum export path length (characters) written under the destination.
const MAX_EXPORT_PATH_CHARS: usize = 1_024;

// ---------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------

/// One DSR audit-ledger record (search, export, delete, or refusal).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsrLedgerEntry {
    pub version: u32,
    pub ts_ms: u64,
    /// `search` | `export` | `delete` | `delete-refused`.
    pub action: String,
    /// BLAKE3 digest of the canonical search query.
    pub query_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default)]
    pub snapshots: Vec<u64>,
    #[serde(default)]
    pub files: u64,
    #[serde(default)]
    pub drops: u64,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub allowed: bool,
    #[serde(default)]
    pub legal_hold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    pub decision: String,
    pub prev_hash: String,
    pub hash: String,
}

impl DsrLedgerEntry {
    fn compute_hash(&self) -> Result<String> {
        let mut unsigned = self.clone();
        unsigned.hash.clear();
        let bytes = serde_json::to_vec(&unsigned)
            .map_err(|e| VaultError::Corrupt(format!("serialize DSR entry: {e}")))?;
        Ok(blake3_hex(&bytes))
    }
}

fn genesis_hash() -> String {
    "0".repeat(64)
}

/// BLAKE3 digest of a canonical search query.
///
/// # Errors
///
/// Propagates serialization errors.
pub fn query_digest(query: &SearchQuery) -> Result<String> {
    let bytes = serde_json::to_vec(query)
        .map_err(|e| VaultError::Corrupt(format!("serialize DSR query: {e}")))?;
    Ok(blake3_hex(&bytes))
}

/// Load the DSR ledger (empty when absent).
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on malformed lines or I/O errors.
pub fn load_dsr_ledger(vault_dir: &Path) -> Result<Vec<DsrLedgerEntry>> {
    let path = vault_dir.join(DSR_LEDGER_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: DsrLedgerEntry = serde_json::from_str(line).map_err(|e| {
            VaultError::Corrupt(format!(
                "{DSR_LEDGER_FILE}:{}: invalid entry: {e}",
                index + 1
            ))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Append one DSR ledger entry linked to the current tail.
///
/// # Errors
///
/// Propagates ledger load, serialization, and I/O errors.
#[allow(clippy::too_many_arguments)]
pub fn append_dsr_entry(
    vault_dir: &Path,
    ts_ms: u64,
    action: &str,
    query_digest: &str,
    plan_id: Option<&str>,
    snapshots: Vec<u64>,
    files: u64,
    drops: u64,
    bytes: u64,
    allowed: bool,
    legal_hold: bool,
    override_reason: Option<&str>,
    decision: impl Into<String>,
) -> Result<DsrLedgerEntry> {
    let existing = load_dsr_ledger(vault_dir)?;
    let prev_hash = existing
        .last()
        .map_or_else(genesis_hash, |last| last.hash.clone());
    let mut entry = DsrLedgerEntry {
        version: DSR_LEDGER_VERSION,
        ts_ms,
        action: action.to_string(),
        query_digest: query_digest.to_string(),
        plan_id: plan_id.map(str::to_string),
        snapshots,
        files,
        drops,
        bytes,
        allowed,
        legal_hold,
        override_reason: override_reason.map(str::to_string),
        decision: decision.into(),
        prev_hash,
        hash: String::new(),
    };
    entry.hash = entry.compute_hash()?;
    let line = serde_json::to_string(&entry)
        .map_err(|e| VaultError::Corrupt(format!("serialize DSR entry: {e}")))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(vault_dir.join(DSR_LEDGER_FILE))?;
    writeln!(file, "{line}")?;
    Ok(entry)
}

/// Result of verifying the DSR ledger hash chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsrLedgerVerification {
    pub entries: usize,
    pub valid: bool,
    pub errors: Vec<String>,
    pub head_hash: Option<String>,
}

/// Verify the DSR ledger hash chain and every entry hash.
///
/// # Errors
///
/// Returns an error when the ledger cannot be read/parsed; chain
/// mismatches are reported in [`DsrLedgerVerification::errors`].
pub fn verify_dsr_ledger(vault_dir: &Path) -> Result<DsrLedgerVerification> {
    let entries = load_dsr_ledger(vault_dir)?;
    let mut errors = Vec::new();
    let mut expected_prev = genesis_hash();
    for (index, entry) in entries.iter().enumerate() {
        if entry.version != DSR_LEDGER_VERSION {
            errors.push(format!(
                "entry {}: unsupported version {}",
                index + 1,
                entry.version
            ));
        }
        if entry.prev_hash != expected_prev {
            errors.push(format!(
                "entry {}: prev_hash mismatch (expected {}, found {})",
                index + 1,
                expected_prev,
                entry.prev_hash
            ));
        }
        match entry.compute_hash() {
            Ok(hash) if hash == entry.hash => {}
            Ok(hash) => errors.push(format!(
                "entry {}: hash mismatch (expected {}, found {})",
                index + 1,
                hash,
                entry.hash
            )),
            Err(error) => errors.push(format!("entry {}: {error}", index + 1)),
        }
        expected_prev = entry.hash.clone();
    }
    Ok(DsrLedgerVerification {
        entries: entries.len(),
        valid: errors.is_empty(),
        errors,
        head_hash: entries.last().map(|entry| entry.hash.clone()),
    })
}

/// DSR ledger summary embedded in compliance packs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsrLedgerSummary {
    pub entries: usize,
    pub valid: bool,
    pub searches: usize,
    pub exports: usize,
    pub deletes: usize,
    pub refused: usize,
    pub last_ms: Option<u64>,
    pub head_hash: Option<String>,
    pub errors: Vec<String>,
}

/// Summarize the DSR ledger (verification included).
///
/// # Errors
///
/// Propagates ledger load errors.
pub fn dsr_ledger_summary(vault_dir: &Path) -> Result<DsrLedgerSummary> {
    let entries = load_dsr_ledger(vault_dir)?;
    let verification = verify_dsr_ledger(vault_dir)?;
    let count = |action: &str| {
        entries
            .iter()
            .filter(|entry| entry.action == action)
            .count()
    };
    Ok(DsrLedgerSummary {
        entries: entries.len(),
        valid: verification.valid,
        searches: count("search"),
        exports: count("export"),
        deletes: count("delete"),
        refused: count("delete-refused"),
        last_ms: entries.last().map(|entry| entry.ts_ms),
        head_hash: verification.head_hash,
        errors: verification.errors,
    })
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

/// Result of `limnium dsr search`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DsrSearchReport {
    pub version: u32,
    pub query_digest: String,
    pub report: SearchReport,
    pub audit: DsrLedgerEntry,
}

/// Run a DSR search and record it in the DSR ledger.
///
/// # Errors
///
/// Propagates search/validation errors and ledger I/O errors.
pub fn dsr_search(vault: &mut Vault, query: &SearchQuery, now_ms: u64) -> Result<DsrSearchReport> {
    let report = search::search_vault(vault, query)?;
    let digest = query_digest(query)?;
    let snapshots = hit_snapshots(&report);
    let bytes: u64 = report.hits.iter().map(|hit| hit.size).sum();
    let decision = format!(
        "search returned {} of {} hit(s) across {} scanned snapshot(s){}",
        report.returned,
        report.total_hits,
        report.snapshots_scanned,
        if report.truncated { " (truncated)" } else { "" }
    );
    let audit = append_dsr_entry(
        vault.dir(),
        now_ms,
        "search",
        &digest,
        None,
        snapshots,
        report.total_hits as u64,
        0,
        bytes,
        true,
        false,
        None,
        decision,
    )?;
    Ok(DsrSearchReport {
        version: DSR_SCHEMA_VERSION,
        query_digest: digest,
        report,
        audit,
    })
}

fn hit_snapshots(report: &SearchReport) -> Vec<u64> {
    snapshots_of(&report.hits.iter().collect::<Vec<_>>())
}

fn snapshots_of(hits: &[&crate::search::SearchHit]) -> Vec<u64> {
    let mut snapshots: Vec<u64> = hits
        .iter()
        .flat_map(|hit| hit.snapshots.iter().copied())
        .collect();
    snapshots.sort_unstable();
    snapshots.dedup();
    snapshots
}

fn file_hits(report: &SearchReport) -> Vec<&crate::search::SearchHit> {
    report
        .hits
        .iter()
        .filter(|hit| hit.kind == NodeKind::File)
        .collect()
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

/// One exported (or planned / skipped) file in a DSR export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsrExportItem {
    pub path: String,
    /// Snapshot sequence the version was read from.
    pub seq: u64,
    pub size: u64,
    pub source: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// Destination path relative to the export directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    pub exported: bool,
    pub bytes_written: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

/// Result of `limnium dsr export` (and its cost/impact preview).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DsrExportReport {
    pub version: u32,
    pub action: String,
    pub query_digest: String,
    pub dry_run: bool,
    pub executed: bool,
    pub metadata_only: bool,
    pub destination: String,
    pub hits: usize,
    pub files_planned: usize,
    pub files_exported: usize,
    pub matched_snapshots: Vec<u64>,
    pub logical_bytes: u64,
    pub bytes_exported: u64,
    pub truncated: bool,
    pub local_only: bool,
    pub provider_operations: u64,
    pub projected_cost_usd: f64,
    pub items: Vec<DsrExportItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_entry_hash: Option<String>,
    pub warnings: Vec<String>,
}

/// The JSON manifest written beside exported files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsrExportManifest {
    pub version: u32,
    pub kind: String,
    pub generated_ms: u64,
    pub query_digest: String,
    pub metadata_only: bool,
    pub truncated: bool,
    pub items: Vec<DsrExportItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_entry_hash: Option<String>,
}

/// Sanitize a snapshot-relative path for writing under the export
/// destination. Returns `None` when the path escapes the destination or
/// cannot be represented safely.
fn safe_relative_path(path: &str) -> Option<PathBuf> {
    if path.is_empty() || path.chars().count() > MAX_EXPORT_PATH_CHARS {
        return None;
    }
    let normalized = path.replace('\\', "/");
    if normalized.starts_with('/') {
        return None;
    }
    let mut out = PathBuf::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains(':') || part.contains('\0') {
            return None;
        }
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        return None;
    }
    let mut components = out.components();
    match components.next() {
        Some(Component::Normal(_)) => Some(out),
        _ => None,
    }
}

/// Export matching files (or metadata only) for a DSR request.
///
/// `dry_run` writes nothing and records no ledger entry; it returns the
/// same cost/impact preview. Actual exports require `dest` to be outside
/// the vault directory and write `dsr-export-manifest.json` plus one DSR
/// ledger entry.
///
/// # Errors
///
/// Propagates search, restore/read, filesystem, and ledger errors;
/// refuses an invalid destination.
#[allow(clippy::too_many_lines)]
pub fn dsr_export(
    vault: &mut Vault,
    query: &SearchQuery,
    dest: &Path,
    metadata_only: bool,
    dry_run: bool,
    now_ms: u64,
) -> Result<DsrExportReport> {
    let mut effective = query.clone();
    effective.limit = Some(query.limit.unwrap_or(DSR_DEFAULT_LIMIT));
    let digest = query_digest(&effective)?;
    if !dry_run {
        if dest.starts_with(vault.dir()) {
            return Err(VaultError::InvalidInput(format!(
                "DSR export destination must be outside the vault directory: {}",
                dest.display()
            )));
        }
        fs::create_dir_all(dest)?;
    }
    let report = search::search_vault(vault, &effective)?;
    let files = file_hits(&report);
    let matched_snapshots = snapshots_of(&files);
    let mut warnings = Vec::new();
    if report.truncated {
        warnings.push(format!(
            "search result truncated at {} hit(s); narrow the query for a complete export",
            report.returned
        ));
    }
    if metadata_only {
        warnings.push(
            "metadata-only export: file contents are not copied; only paths, sizes, and \
             snapshot metadata are listed"
                .to_string(),
        );
    }
    let logical_bytes: u64 = files.iter().map(|hit| hit.size).sum();
    let mut items = Vec::new();
    let mut files_exported = 0usize;
    let mut bytes_exported = 0u64;
    for hit in files.iter().take(MAX_EXPORT_ITEMS) {
        let seq = hit.last_seq;
        let rel = match safe_relative_path(&hit.path) {
            Some(rel) => rel,
            None => {
                warnings.push(format!("skipped unsafe export path: {}", hit.path));
                items.push(DsrExportItem {
                    path: hit.path.clone(),
                    seq,
                    size: hit.size,
                    source: hit.source.clone(),
                    first_seen_ms: hit.first_seen_ms,
                    last_seen_ms: hit.last_seen_ms,
                    destination: None,
                    exported: false,
                    bytes_written: 0,
                    skipped_reason: Some("unsafe path".to_string()),
                });
                continue;
            }
        };
        let rel_text = rel.to_string_lossy().replace('\\', "/");
        let out_path = dest.join(&rel);
        let mut bytes_written = 0u64;
        let mut exported = false;
        if !dry_run {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if metadata_only {
                exported = true;
            } else {
                let mut file = fs::File::create(&out_path)?;
                bytes_written = vault.cat(seq, &hit.path, &mut file)?;
                exported = true;
                bytes_exported = bytes_exported.saturating_add(bytes_written);
            }
            if exported {
                files_exported += 1;
            }
        }
        items.push(DsrExportItem {
            path: hit.path.clone(),
            seq,
            size: hit.size,
            source: hit.source.clone(),
            first_seen_ms: hit.first_seen_ms,
            last_seen_ms: hit.last_seen_ms,
            destination: Some(rel_text),
            exported,
            bytes_written,
            skipped_reason: None,
        });
    }
    let mut ledger_entry_hash = None;
    if !dry_run {
        let decision = format!(
            "exported {} file(s) ({} mode) from {} file hit(s), {} byte(s)",
            files_exported,
            if metadata_only {
                "metadata-only"
            } else {
                "content"
            },
            files.len(),
            bytes_exported
        );
        let audit = append_dsr_entry(
            vault.dir(),
            now_ms,
            "export",
            &digest,
            None,
            matched_snapshots.clone(),
            files_exported as u64,
            0,
            bytes_exported,
            true,
            false,
            None,
            decision,
        )?;
        ledger_entry_hash = Some(audit.hash.clone());
        let manifest = DsrExportManifest {
            version: DSR_SCHEMA_VERSION,
            kind: "limnium-dsr-export".to_string(),
            generated_ms: now_ms,
            query_digest: digest.clone(),
            metadata_only,
            truncated: report.truncated,
            items: items.clone(),
            ledger_entry_hash: ledger_entry_hash.clone(),
        };
        let text = serde_json::to_string_pretty(&manifest)
            .map_err(|e| VaultError::Corrupt(format!("serialize DSR export manifest: {e}")))?;
        fs::write(dest.join(DSR_EXPORT_MANIFEST_FILE), format!("{text}\n"))?;
    }
    Ok(DsrExportReport {
        version: DSR_SCHEMA_VERSION,
        action: "export".to_string(),
        query_digest: digest,
        dry_run,
        executed: !dry_run,
        metadata_only,
        destination: dest.to_string_lossy().to_string(),
        hits: files.len(),
        files_planned: files.len(),
        files_exported,
        matched_snapshots,
        logical_bytes,
        bytes_exported,
        truncated: report.truncated,
        local_only: true,
        provider_operations: 0,
        projected_cost_usd: 0.0,
        items,
        ledger_entry_hash,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

/// Read-only DSR delete plan (also the cost/impact preview).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DsrDeletePlan {
    pub version: u32,
    /// Deterministic plan id required verbatim as `--confirm`.
    pub plan_id: String,
    /// Underlying cryptographic-erasure plan id (`limnium erase`).
    pub erase_plan_id: Option<String>,
    pub query_digest: String,
    pub truncated: bool,
    /// A matched version spans more snapshots than a search hit lists.
    pub capped_snapshots: bool,
    pub total_hits: usize,
    pub matched_paths_total: usize,
    pub matched_paths: Vec<String>,
    pub matched_snapshots: Vec<u64>,
    pub drops: Vec<String>,
    pub envelopes_present: usize,
    pub envelopes_missing: usize,
    pub unknown_drops: Vec<String>,
    pub per_drop_key_vault: bool,
    pub eligible: bool,
    pub referencing_snapshots: Vec<u64>,
    pub held_snapshots: Vec<u64>,
    pub held_drops: Vec<String>,
    pub worm_refusals: Vec<String>,
    pub blocked_reasons: Vec<String>,
    /// An explicit `--override-legal-hold` can unblock this plan.
    pub hold_override_available: bool,
    /// The plan is blocked solely by legal holds (override or refusal).
    pub legal_hold_blocked: bool,
    pub logical_bytes: u64,
    pub slab_bytes_freed: u64,
    pub provider_operations: u64,
    pub projected_cost_usd: f64,
    pub local_only: bool,
    pub warnings: Vec<String>,
    pub generated_ms: u64,
}

#[derive(Serialize)]
struct DsrPlanDigest<'a> {
    version: u32,
    erase_plan_id: Option<&'a str>,
    query_digest: &'a str,
    truncated: bool,
    capped_snapshots: bool,
    matched_paths: &'a [String],
    matched_snapshots: &'a [u64],
    drops: &'a [String],
    held_snapshots: &'a [u64],
    held_drops: &'a [String],
    worm_refusals: &'a [String],
    blocked_reasons: &'a [String],
    per_drop_key_vault: bool,
}

impl DsrDeletePlan {
    /// Digest string used by `--confirm` and the ledger.
    ///
    /// # Errors
    ///
    /// Propagates serialization errors.
    pub fn digest_input_id(&self) -> Result<String> {
        let digest = DsrPlanDigest {
            version: self.version,
            erase_plan_id: self.erase_plan_id.as_deref(),
            query_digest: &self.query_digest,
            truncated: self.truncated,
            capped_snapshots: self.capped_snapshots,
            matched_paths: &self.matched_paths,
            matched_snapshots: &self.matched_snapshots,
            drops: &self.drops,
            held_snapshots: &self.held_snapshots,
            held_drops: &self.held_drops,
            worm_refusals: &self.worm_refusals,
            blocked_reasons: &self.blocked_reasons,
            per_drop_key_vault: self.per_drop_key_vault,
        };
        let bytes = serde_json::to_vec(&digest)
            .map_err(|e| VaultError::Corrupt(format!("serialize DSR plan: {e}")))?;
        Ok(blake3_hex(&bytes))
    }
}

/// Drops referenced by `paths` in snapshot `seq`.
fn drops_for_paths(vault: &mut Vault, seq: u64, paths: &BTreeSet<String>) -> Result<Vec<DropId>> {
    let manifest = vault.manifest_bytes(seq)?;
    let (blob, root_inode) = crate::vault::parse_manifest(&manifest)?;
    let path_map = query::path_map(&blob, root_inode)?;
    let mut drops: BTreeSet<DropId> = BTreeSet::new();
    for path in paths {
        let key = PathBuf::from(crate::pit::normalize_snapshot_path(path));
        if let Some(entry) = path_map.get(&key) {
            if let Some(inode) = blob.inode_by_number(entry.inode_number) {
                for drop in query::file_drops(inode) {
                    drops.insert(drop);
                }
            }
        }
    }
    Ok(drops.into_iter().collect())
}

/// Build the read-only DSR delete plan for `query`. Nothing is written.
///
/// # Errors
///
/// Propagates search, manifest, erase-plan, and serialization errors.
#[allow(clippy::too_many_lines)]
pub fn plan_dsr_delete(
    vault: &mut Vault,
    query: &SearchQuery,
    now_ms: u64,
) -> Result<DsrDeletePlan> {
    let mut effective = query.clone();
    effective.limit = Some(query.limit.unwrap_or(DSR_DEFAULT_LIMIT));
    let digest = query_digest(&effective)?;
    let report = search::search_vault(vault, &effective)?;
    let truncated = report.truncated;
    let files = file_hits(&report);
    let capped_snapshots = files
        .iter()
        .any(|hit| hit.snapshot_count as usize > hit.snapshots.len());
    let mut matched_paths: Vec<String> = files.iter().map(|hit| hit.path.clone()).collect();
    matched_paths.sort();
    matched_paths.dedup();
    let matched_paths_total = matched_paths.len();
    matched_paths.truncate(MAX_PLAN_PATHS);
    let matched_snapshots = snapshots_of(&files);
    let logical_bytes: u64 = files.iter().map(|hit| hit.size).sum();
    let path_set: BTreeSet<String> = files.iter().map(|hit| hit.path.clone()).collect();
    let mut drop_ids: BTreeSet<DropId> = BTreeSet::new();
    for seq in &matched_snapshots {
        for drop in drops_for_paths(vault, *seq, &path_set)? {
            drop_ids.insert(drop);
        }
    }
    let drops: Vec<DropId> = drop_ids.into_iter().collect();
    let drop_hex: Vec<String> = drops
        .iter()
        .map(|drop| crate::por::hex(drop.as_bytes()))
        .collect();

    let erase_plan = if drops.is_empty() {
        None
    } else {
        Some(erase::plan_erase(vault, &drops, now_ms)?)
    };
    let mut blocked_reasons: Vec<String> = erase_plan
        .as_ref()
        .map(|plan| plan.blocked_reasons.clone())
        .unwrap_or_default();
    let warnings: Vec<String> = erase_plan
        .as_ref()
        .map(|plan| plan.warnings.clone())
        .unwrap_or_default();
    if files.is_empty() {
        blocked_reasons.push("query matched no files in any snapshot".to_string());
    } else if drops.is_empty() {
        blocked_reasons.push(
            "matched files have no drop ids (inline-only data); there is nothing to \
             cryptographically erase"
                .to_string(),
        );
    }
    if truncated {
        blocked_reasons.push(format!(
            "search result truncated at {} hit(s); narrow the query before deleting",
            report.returned
        ));
    }
    if capped_snapshots {
        blocked_reasons.push(
            "a matched version spans more snapshots than a search hit lists; narrow the \
             query before deleting"
                .to_string(),
        );
    }
    let per_drop_key_vault = erase_plan
        .as_ref()
        .is_some_and(|plan| plan.per_drop_key_vault);
    let held_snapshots = erase_plan
        .as_ref()
        .map(|plan| plan.held_snapshots.clone())
        .unwrap_or_default();
    let held_drops = erase_plan
        .as_ref()
        .map(|plan| plan.held_drops.clone())
        .unwrap_or_default();
    let worm_refusals = erase_plan
        .as_ref()
        .map(|plan| plan.worm_refusals.clone())
        .unwrap_or_default();
    let legal_hold_blocked = !held_snapshots.is_empty() || !held_drops.is_empty();
    let hold_override_available = per_drop_key_vault
        && legal_hold_blocked
        && worm_refusals.is_empty()
        && !truncated
        && !capped_snapshots
        && !drops.is_empty()
        && erase_plan.is_some();
    let mut plan = DsrDeletePlan {
        version: DSR_SCHEMA_VERSION,
        plan_id: String::new(),
        erase_plan_id: erase_plan.as_ref().map(|plan| plan.plan_id.clone()),
        query_digest: digest,
        truncated,
        capped_snapshots,
        total_hits: files.len(),
        matched_paths_total,
        matched_paths,
        matched_snapshots,
        drops: drop_hex,
        envelopes_present: erase_plan.as_ref().map_or(0, |plan| plan.envelopes_present),
        envelopes_missing: erase_plan.as_ref().map_or(0, |plan| plan.envelopes_missing),
        unknown_drops: erase_plan
            .as_ref()
            .map(|plan| plan.unknown_drops.clone())
            .unwrap_or_default(),
        per_drop_key_vault,
        eligible: erase_plan.as_ref().is_some_and(|plan| plan.eligible),
        referencing_snapshots: erase_plan
            .as_ref()
            .map(|plan| plan.referencing_snapshots.clone())
            .unwrap_or_default(),
        held_snapshots,
        held_drops,
        worm_refusals,
        blocked_reasons,
        hold_override_available,
        legal_hold_blocked,
        logical_bytes,
        slab_bytes_freed: 0,
        provider_operations: 0,
        projected_cost_usd: 0.0,
        local_only: true,
        warnings,
        generated_ms: now_ms,
    };
    plan.plan_id = plan.digest_input_id()?;
    Ok(plan)
}

/// Result of `limnium dsr delete` (plan, refusal, or execution).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DsrDeleteReport {
    pub version: u32,
    pub action: String,
    pub plan: DsrDeletePlan,
    pub dry_run: bool,
    pub executed: bool,
    pub refused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_reason: Option<String>,
    pub override_used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erase: Option<EraseReport>,
    pub decision_report: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_entry_hash: Option<String>,
    pub warnings: Vec<String>,
}

fn decision_lines(plan: &DsrDeletePlan, override_reason: Option<&str>) -> Vec<String> {
    let mut lines = vec![
        format!("DSR delete decision for query digest {}", plan.query_digest),
        format!(
            "matched {} hit(s): {} path(s) across snapshot(s) {}",
            plan.total_hits,
            plan.matched_paths_total,
            if plan.matched_snapshots.is_empty() {
                "none".to_string()
            } else {
                plan.matched_snapshots
                    .iter()
                    .map(|seq| format!("#{seq}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
        format!(
            "target drops: {} ({} envelope(s) present, {} already erased/unknown)",
            plan.drops.len(),
            plan.envelopes_present,
            plan.envelopes_missing
        ),
        format!(
            "referencing snapshots: {}",
            if plan.referencing_snapshots.is_empty() {
                "none".to_string()
            } else {
                plan.referencing_snapshots
                    .iter()
                    .map(|seq| format!("#{seq}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
    ];
    if plan.legal_hold_blocked {
        lines.push(format!(
            "legal hold applies to snapshot(s) {} (drops: {}); refusal is the default",
            plan.held_snapshots
                .iter()
                .map(|seq| format!("#{seq}"))
                .collect::<Vec<_>>()
                .join(", "),
            plan.held_drops.len()
        ));
    }
    if !plan.worm_refusals.is_empty() {
        lines.push(format!(
            "WORM / Object Lock refusals (not overridable): {}",
            plan.worm_refusals.join("; ")
        ));
    }
    if !plan.per_drop_key_vault && !plan.drops.is_empty() {
        lines.push(
            "vault is not sealed with per-drop key envelopes; cryptographic erasure is \
             unavailable and no data will be deleted"
                .to_string(),
        );
    }
    if plan.truncated {
        lines.push(
            "search result was truncated; deletion refused until the query is narrower".to_string(),
        );
    }
    if plan.capped_snapshots {
        lines.push(
            "a matched version spans more snapshots than a search hit lists; deletion refused"
                .to_string(),
        );
    }
    if let Some(reason) = override_reason {
        lines.push(format!(
            "legal-hold override recorded with justification: {reason}"
        ));
    }
    lines.push(
        "cryptographic erasure destroys this vault's key envelopes only; slab ciphertext, \
         metadata, and unchanged snapshots remain, and provider/replica copies are not touched"
            .to_string(),
    );
    lines
}

/// Execute (or plan) a DSR delete.
///
/// With `confirm == None` this is a read-only plan (nothing written).
/// With `confirm == Some(plan_id)`:
///
/// * a mismatched id is an error;
/// * a plan blocked by legal holds is **refused** with a decision report
///   unless `override_hold` carries a non-empty justification (an
///   audited override; WORM refusals, truncated searches, and non
///   per-drop-key vaults remain refused);
/// * an unblocked plan executes cryptographic erasure through
///   [`erase::erase_confirmed`].
///
/// Every confirmed attempt (executed, overridden, or refused) appends one
/// DSR ledger entry.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for a plan-id mismatch, a
/// missing/empty override justification, an override requested when no
/// hold blocks the plan, or when the matched drops cannot be parsed;
/// propagates erase and ledger errors.
#[allow(clippy::too_many_lines)]
pub fn dsr_delete(
    vault: &mut Vault,
    query: &SearchQuery,
    confirm: Option<&str>,
    override_hold: bool,
    justification: Option<&str>,
    now_ms: u64,
) -> Result<DsrDeleteReport> {
    let plan = plan_dsr_delete(vault, query, now_ms)?;
    if confirm.is_none() {
        let decision_report = decision_lines(&plan, None);
        return Ok(DsrDeleteReport {
            version: DSR_SCHEMA_VERSION,
            action: "delete".to_string(),
            warnings: plan.warnings.clone(),
            plan,
            dry_run: true,
            executed: false,
            refused: false,
            refused_reason: None,
            override_used: false,
            override_reason: None,
            erase: None,
            decision_report,
            ledger_entry_hash: None,
        });
    }
    let confirm = confirm.unwrap_or_default();
    if confirm != plan.plan_id {
        return Err(VaultError::InvalidInput(format!(
            "refusing DSR delete without the exact plan id: expected --confirm {}",
            plan.plan_id
        )));
    }
    if override_hold {
        if justification.is_none_or(|text| text.trim().is_empty()) {
            return Err(VaultError::InvalidInput(
                "--override-legal-hold requires --justification <text>".to_string(),
            ));
        }
        if !plan.legal_hold_blocked {
            return Err(VaultError::InvalidInput(
                "--override-legal-hold is only valid when a legal hold blocks the plan".to_string(),
            ));
        }
        if !plan.hold_override_available {
            return Err(VaultError::PolicyRefused(
                "the plan cannot be overridden: only legal holds are overridable (WORM \
                 refusals, truncated searches, and non-per-drop-key vaults always refuse)"
                    .to_string(),
            ));
        }
    }
    let override_reason = if override_hold {
        justification.map(|text| text.trim().to_string())
    } else {
        None
    };

    let mut refusal: Option<String> = None;
    if plan.truncated || plan.capped_snapshots {
        refusal =
            Some("search result was truncated or capped; narrow the query and retry".to_string());
    } else if plan.drops.is_empty() || !plan.per_drop_key_vault {
        refusal = Some(
            "cryptographic erasure requires a per-drop-key vault and matched drops; \
             nothing was deleted"
                .to_string(),
        );
    } else if !plan.worm_refusals.is_empty() {
        refusal = Some(format!(
            "WORM / Object Lock refuses deletion: {}",
            plan.worm_refusals.join("; ")
        ));
    } else if plan.legal_hold_blocked && override_reason.is_none() {
        refusal = Some(format!(
            "target data is referenced by snapshot(s) under legal hold: {}; supply \
             --override-legal-hold --justification <text> to override with an audited decision \
             report",
            plan.held_snapshots
                .iter()
                .map(|seq| format!("#{seq}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    if let Some(reason) = refusal {
        let mut decision_report = decision_lines(&plan, None);
        decision_report.push(format!("REFUSED: {reason}"));
        let audit = append_dsr_entry(
            vault.dir(),
            now_ms,
            "delete-refused",
            &plan.query_digest,
            Some(&plan.plan_id),
            plan.matched_snapshots.clone(),
            plan.total_hits as u64,
            plan.drops.len() as u64,
            0,
            false,
            plan.legal_hold_blocked,
            None,
            reason.clone(),
        )?;
        return Ok(DsrDeleteReport {
            version: DSR_SCHEMA_VERSION,
            action: "delete".to_string(),
            warnings: plan.warnings.clone(),
            plan,
            dry_run: false,
            executed: false,
            refused: true,
            refused_reason: Some(reason),
            override_used: false,
            override_reason: None,
            erase: None,
            decision_report,
            ledger_entry_hash: Some(audit.hash),
        });
    }

    let drop_ids: Vec<DropId> = plan
        .drops
        .iter()
        .map(|hex| {
            crate::parse_drop_id(hex)
                .map_err(|e| VaultError::Corrupt(format!("DSR plan drop id: {e}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let erase_report = if override_reason.is_some() {
        // Audited legal-hold override: the operator explicitly instructed
        // erasure despite the hold; record the justification in the DSR
        // ledger and decision report. WORM refusals were excluded above.
        let raw: Vec<[u8; 32]> = drop_ids.iter().map(|drop| *drop.as_bytes()).collect();
        let result = limnifs_core::erasure::erase_drops(vault.dir(), &raw, now_ms / 1_000)?;
        let audit_records = limnifs_core::erasure::read_erasure_log(vault.dir())?.len();
        EraseReport {
            version: ERASE_PLAN_VERSION,
            plan_id: plan.erase_plan_id.clone().unwrap_or_default(),
            result,
            audit_records,
            slab_bytes_freed: 0,
            provider_operations: 0,
            projected_cost_usd: 0.0,
            local_only: true,
            warnings: plan.warnings.clone(),
        }
    } else {
        erase::erase_confirmed(
            vault,
            &drop_ids,
            plan.erase_plan_id.as_deref().unwrap_or_default(),
            now_ms,
        )?
    };
    let audit = append_dsr_entry(
        vault.dir(),
        now_ms,
        "delete",
        &plan.query_digest,
        Some(&plan.plan_id),
        plan.matched_snapshots.clone(),
        plan.total_hits as u64,
        plan.drops.len() as u64,
        plan.logical_bytes,
        true,
        plan.legal_hold_blocked,
        override_reason.as_deref(),
        format!(
            "erased {} drop(s){}",
            plan.drops.len(),
            if override_reason.is_some() {
                " under recorded legal-hold override"
            } else {
                ""
            }
        ),
    )?;
    let mut decision_report = decision_lines(&plan, override_reason.as_deref());
    decision_report.push(format!(
        "EXECUTED: {} drop(s) erased; {} erasure-log record(s){}",
        plan.drops.len(),
        erase_report.audit_records,
        if override_reason.is_some() {
            "; legal hold remains in place and the override is recorded"
        } else {
            ""
        }
    ));
    let mut warnings = plan.warnings.clone();
    if override_reason.is_some() {
        warnings.push(
            "legal-hold override used: the hold record was not released; review the override \
             justification and document the legal basis"
                .to_string(),
        );
    }
    Ok(DsrDeleteReport {
        version: DSR_SCHEMA_VERSION,
        action: "delete".to_string(),
        warnings,
        plan,
        dry_run: false,
        executed: true,
        refused: false,
        refused_reason: None,
        override_used: override_reason.is_some(),
        override_reason,
        erase: Some(erase_report),
        decision_report,
        ledger_entry_hash: Some(audit.hash),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_relative_path_rejects_traversal_and_absolute() {
        assert_eq!(
            safe_relative_path("docs/a.txt"),
            Some(PathBuf::from("docs/a.txt"))
        );
        assert_eq!(
            safe_relative_path("docs\\a.txt"),
            Some(PathBuf::from("docs/a.txt"))
        );
        assert_eq!(safe_relative_path("../etc/passwd"), None);
        assert_eq!(safe_relative_path("a/../../b"), None);
        assert_eq!(safe_relative_path("/etc/passwd"), None);
        assert_eq!(safe_relative_path(""), None);
        assert_eq!(safe_relative_path("C:/x"), None);
        assert_eq!(safe_relative_path("./a"), Some(PathBuf::from("a")));
    }

    #[test]
    fn ledger_chain_detects_tampering() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("limnium-dsr-ledger-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let first = append_dsr_entry(
            &dir,
            1_000,
            "search",
            "digest-a",
            None,
            vec![1],
            1,
            0,
            10,
            true,
            false,
            None,
            "ok",
        )
        .unwrap();
        let second = append_dsr_entry(
            &dir,
            2_000,
            "delete-refused",
            "digest-b",
            Some("plan"),
            vec![1],
            1,
            2,
            0,
            false,
            true,
            None,
            "hold",
        )
        .unwrap();
        assert_eq!(first.prev_hash, genesis_hash());
        assert_eq!(second.prev_hash, first.hash);
        let verified = verify_dsr_ledger(&dir).unwrap();
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.entries, 2);
        let summary = dsr_ledger_summary(&dir).unwrap();
        assert_eq!(summary.searches, 1);
        assert_eq!(summary.refused, 1);
        assert_eq!(summary.last_ms, Some(2_000));
        assert!(summary.valid);

        // Tamper the first entry.
        let path = dir.join(DSR_LEDGER_FILE);
        let text = fs::read_to_string(&path)
            .unwrap()
            .replacen("digest-a", "digest-x", 1);
        fs::write(&path, text).unwrap();
        let verified = verify_dsr_ledger(&dir).unwrap();
        assert!(!verified.valid);
        assert!(verified.errors.iter().any(|e| e.contains("hash mismatch")));
    }
}
