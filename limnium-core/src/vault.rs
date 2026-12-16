//! The vault: one content-addressed slab namespace plus a catalog of
//! thin snapshot manifests — the flat snapshot model (#17).
//!
//! Layout under the vault directory:
//!
//! ```text
//! vault.idx / vault.wal   engine-owned index + crash-safe WAL
//! <slab files>            engine-written content slabs
//! snapshots/NNNNNN-<root>.lim   thin snapshot manifests
//! catalog.json            the snapshot catalog (atomic rewrites)
//! vault.lock              single-writer advisory lock (#25)
//! journal.log             change journal (#16)
//! ```
//!
//! Crash safety: slabs and their WAL registration are durable before
//! `commit_vault_snapshot` returns; the manifest file and catalog are
//! written atomically after that. A crash in between leaves at most an
//! orphaned slab (reclaimable by prune) or an unreferenced manifest —
//! never a torn snapshot.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use limnifs_core::cursor::ManifestCursor;
use limnifs_core::locator::LocatorEntry;
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query;
use limnifs_core::slab_hints::{SlabHintEntry, SlabHints, STORAGE_CLASS_COLD};
use limnifs_core::slab_index::{SlabIndex, SlabIndexEntry};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::vault::{VaultReverseIndex, VaultSlabSource, VaultStore};
use limnifs_core::{parse_metadata_blob, verify};
use limnifs_format::{DropId, SlabId};
use limnifs_write::{commit_vault_snapshot_with_progress, WriteConfig, WriteProgress};
use serde::{Deserialize, Serialize};

use crate::cost::{self, CostConfig, CostsReport, PriceTable, StorageClass};
use crate::error::{Result, VaultError};
use crate::lock::LockGuard;
use crate::restore::{materialize, RestoreReport};
use crate::retention::{keep_set, RetentionPolicy};
use crate::tierpolicy::{
    self, TierApplyReport, TierClass, TierPlan, TierSlab, TierState, TierSummary, WarmBackReport,
    WarmBackSelect,
};
use crate::vault_config::VaultConfig;

const LOCK_FILE: &str = "vault.lock";
const CATALOG_FILE: &str = "catalog.json";
const SNAPSHOTS_DIR: &str = "snapshots";
const JOURNAL_FILE: &str = "journal.log";
const CATALOG_VERSION: u32 = 1;

/// One snapshot in the vault catalog.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub seq: u64,
    /// Manifest root, hex — the snapshot's content identity and the
    /// id the reverse index and prune plan key on.
    pub root: String,
    pub created_ms: u64,
    pub tag: String,
    /// Canonical source path this snapshot was taken from.
    pub source: String,
    /// Manifest file name under `snapshots/`.
    pub manifest: String,
    pub new_slabs: u64,
    pub new_drops: u64,
    pub logical_bytes: u64,
    pub regular_files: u64,
    pub duration_ms: u64,
}

impl SnapshotEntry {
    /// The manifest root as raw bytes (the snapshot's identity for
    /// the reverse index and prune plan).
    pub fn root_bytes(&self) -> Result<[u8; 32]> {
        let bytes = decode_hex(&self.root)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

fn decode_hex(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(VaultError::Corrupt("malformed root hex".to_string()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hex_pair = std::str::from_utf8(pair)
            .map_err(|_| VaultError::Corrupt("malformed root hex".to_string()))?;
        out.push(
            u8::from_str_radix(hex_pair, 16)
                .map_err(|_| VaultError::Corrupt("malformed root hex".to_string()))?,
        );
    }
    Ok(out)
}

#[derive(Serialize, Deserialize)]
struct Catalog {
    version: u32,
    snapshots: Vec<SnapshotEntry>,
}

/// Per-snapshot knobs. Carry-forward is the incremental engine's
/// stat-prefilter (#16): unchanged files are referenced without being
/// read.
#[derive(Clone, Debug)]
pub struct SnapshotOptions {
    pub carry_forward: bool,
    pub capture_extended_metadata: bool,
    /// `FastCDC` average chunk target in bytes (`None` = engine
    /// default, 256 KiB). Larger chunks trade dedup granularity for
    /// snapshot speed; VM images and frequently-edited large files
    /// want 64–128 KiB.
    pub avg_chunk_size: Option<u32>,
    /// Engine compression profile (`max-speed`, `balanced`,
    /// `max-ratio-fast`, `max-ratio`, `competitive`; `None` = engine default).
    pub profile: Option<String>,
    /// Advisory storage class for the snapshot's slabs (engine
    /// `slab_hints` constants: 0 hot, 1 warm, 2 cold; `None` =
    /// unhinted/hot). Drives per-tier cost accounting and cold-restore
    /// hints (#2, #59).
    pub slab_storage_class: Option<u8>,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            carry_forward: true,
            capture_extended_metadata: true,
            avg_chunk_size: None,
            profile: None,
            slab_storage_class: None,
        }
    }
}

/// Live progress of a running snapshot (#57): the engine's write
/// callback counts, serializable for the daemon IPC
/// (`in_progress.progress`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotProgress {
    /// Files whose compression work has completed.
    pub files_done: u64,
    /// Files the snapshot compresses in this pass.
    pub files_total: u64,
    /// Source bytes covered by the completed files.
    pub bytes_done: u64,
    /// Source bytes across all files compressed in this pass.
    pub bytes_total: u64,
}

impl From<WriteProgress> for SnapshotProgress {
    fn from(progress: WriteProgress) -> Self {
        Self {
            files_done: progress.files_done,
            files_total: progress.files_total,
            bytes_done: progress.bytes_done,
            bytes_total: progress.bytes_total,
        }
    }
}

/// Top-level vault status for `limnium status` and the daemon IPC.
#[derive(Clone, Debug, Serialize)]
pub struct VaultStatusReport {
    pub dir: String,
    pub snapshots: usize,
    pub slabs: usize,
    /// Bytes held by slab files on disk.
    pub slab_bytes: u64,
    pub latest: Option<SnapshotEntry>,
    /// Parsed `vault.toml` (#4); defaults when the file is absent.
    pub vault_config: VaultConfig,
    /// Tier schedule, effective bytes per class, and monthly cost
    /// projection (#18).
    pub tiers: TierSummary,
}

pub struct Vault {
    dir: PathBuf,
    store: VaultStore,
    catalog: Catalog,
    _lock: LockGuard,
}

/// Outcome of a BLAKE3 drop verification: run stats plus the
/// 64-bit prefixes of the drops actually verified — the raw material
/// for accumulated coverage (#54).
#[derive(Clone, Debug, serde::Serialize)]
pub struct VerifyOutcome {
    pub snapshot: u64,
    pub verified: usize,
    pub failed: Vec<String>,
    pub plaintext_bytes: u64,
    /// Prefixes of distinct drops this run verified (sample or universe).
    pub drops: Vec<u64>,
    /// Size of the snapshot's full drop universe.
    pub universe: usize,
}

/// First 8 drop-id bytes as a u64 — a compact ledger key with
/// collision odds ~n²/2⁶⁵ (negligible at vault scale).
#[must_use]
pub fn drop_prefix(d: &DropId) -> u64 {
    let bytes = d.as_bytes();
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Outcome of a frame-level (sub-drop, LMSK v2) PoR-lite audit
/// (#58, #22).
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct VerifyFramesReport {
    pub snapshot: u64,
    pub drops_audited: usize,
    pub frames_verified: usize,
    pub failed_frames: Vec<String>,
    /// Sampled drops whose container has no LMSK v2 per-frame
    /// commitments (LMSK v1 seekable or monolithic drops) — reported,
    /// never silently skipped.
    pub not_auditable: usize,
    pub plaintext_bytes: u64,
}

/// Classification of one drop's raw container for frame auditing.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ContainerAudit {
    /// LMSK v1 (or otherwise footprint-less) container: no per-frame
    /// BLAKE3 commitments to check.
    NotAuditable,
    /// LMSK v2 container: sampled frames verified against commitments.
    Audited {
        verified: usize,
        failed_frames: Vec<usize>,
        plaintext_bytes: u64,
    },
    /// The container cannot be parsed as a seekable footer.
    Corrupt(String),
}

fn audit_container(
    codec: u8,
    container: &[u8],
    seed: u64,
    frames_per_drop: usize,
) -> ContainerAudit {
    use limnifs_core::seekable::{parse_seek_footer, SEEKABLE_VERSION_V2};
    let footer = match parse_seek_footer(container) {
        Ok(footer) => footer,
        Err(e) => return ContainerAudit::Corrupt(e.to_string()),
    };
    if footer.version < SEEKABLE_VERSION_V2 {
        return ContainerAudit::NotAuditable;
    }
    match verify::verify_sampled_frames(codec, container, seed, frames_per_drop) {
        Ok(audit) => ContainerAudit::Audited {
            verified: audit.verified,
            failed_frames: audit.failed_frames,
            plaintext_bytes: audit.plaintext_bytes,
        },
        Err(e) => ContainerAudit::Corrupt(e.to_string()),
    }
}

/// One row of a snapshot's flat listing (GUI restore browser).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ListingRow {
    pub path: String,
    pub kind: NodeKind,
    pub size: u64,
    /// Snapshots containing this path.
    pub versions: u64,
    /// When this content last changed (oldest snapshot of the current
    /// size run), unix ms.
    pub last_change_ms: u64,
    /// Stored compressed bytes of this file's drops that live in
    /// retrieval-class (cold) slabs — 0 when every slab is hot.
    #[serde(default)]
    pub cold_bytes: u64,
}

/// A snapshot's flat listing for the GUI restore browser.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RestoreListingReport {
    pub seq: u64,
    pub rows: Vec<ListingRow>,
}

impl Vault {
    /// Create (or open) the vault at `dir`, taking the single-writer
    /// lock.
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        fs::create_dir_all(dir.join(SNAPSHOTS_DIR))?;
        let lock = LockGuard::acquire(&dir.join(LOCK_FILE))?;
        let is_vault = dir.join("vault.idx").exists() || dir.join(CATALOG_FILE).exists();
        let store = VaultStore::open(dir)?;
        let catalog_path = dir.join(CATALOG_FILE);
        let catalog = if catalog_path.exists() {
            let text = fs::read_to_string(&catalog_path)?;
            serde_json::from_str(&text)?
        } else {
            Catalog {
                version: CATALOG_VERSION,
                snapshots: Vec::new(),
            }
        };
        let vault = Self {
            dir: dir.to_path_buf(),
            store,
            catalog,
            _lock: lock,
        };
        if !is_vault {
            vault.write_catalog()?;
        }
        // Crash recovery (#4): a manifest file written before the
        // catalog commit is an uncommitted snapshot — drop it so the
        // vault's on-disk state matches the committed catalog.
        vault.remove_unreferenced_manifests();
        Ok(vault)
    }

    /// Remove `.lim` manifest files under `snapshots/` that no catalog
    /// entry references (crash remnants from an uncommitted snapshot).
    fn remove_unreferenced_manifests(&self) {
        let Ok(entries) = fs::read_dir(self.dir.join(SNAPSHOTS_DIR)) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
            {
                continue;
            }
            if self.catalog.snapshots.iter().any(|e| e.manifest == name) {
                continue;
            }
            let _ = fs::remove_file(entry.path());
        }
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Journal path for the daemon's change recorder.
    #[must_use]
    pub fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE)
    }

    /// The snapshot catalog, oldest first.
    #[must_use]
    pub fn snapshots(&self) -> &[SnapshotEntry] {
        &self.catalog.snapshots
    }

    #[must_use]
    pub fn latest(&self) -> Option<&SnapshotEntry> {
        self.catalog.snapshots.last()
    }

    /// Take a snapshot of `source` into the vault.
    ///
    /// Carry-forward compares against the newest snapshot of the same
    /// source (a `(size, mtime, ctime)` match references the base
    /// without reading a byte); all content still deduplicates against
    /// the whole vault.
    pub fn snapshot(
        &mut self,
        source: &Path,
        tag: &str,
        opts: &SnapshotOptions,
    ) -> Result<SnapshotEntry> {
        let mut noop = |_: SnapshotProgress| true;
        self.snapshot_with_progress(source, tag, opts, &mut noop)
    }

    /// [`Vault::snapshot`] with live progress and cancellation (#57).
    ///
    /// `on_progress` receives engine [`SnapshotProgress`] updates while
    /// files are compressed and returns `true` to continue or `false`
    /// to cancel. A cancelled run returns [`VaultError::Cancelled`]
    /// and leaves the vault untouched — no manifest, no catalog entry,
    /// no new slab; prior snapshots remain restorable.
    pub fn snapshot_with_progress(
        &mut self,
        source: &Path,
        tag: &str,
        opts: &SnapshotOptions,
        on_progress: &mut dyn FnMut(SnapshotProgress) -> bool,
    ) -> Result<SnapshotEntry> {
        let started = now_ms();
        let source_key = canonical_key(source);
        let prev_bytes: Option<Vec<u8>> = self
            .catalog
            .snapshots
            .iter()
            .rev()
            .find(|e| e.source == source_key)
            .map(|e| self.manifest_bytes(e.seq))
            .transpose()?;

        let mut config = match opts.profile.as_deref() {
            Some(name) => WriteConfig::from_profile(name)
                .ok_or_else(|| VaultError::Corrupt(format!("unknown profile: {name}")))?,
            None => WriteConfig::default_v0_1(),
        };
        config.carry_forward = opts.carry_forward;
        config.capture_extended_metadata = opts.capture_extended_metadata;
        if let Some(avg) = opts.avg_chunk_size {
            config.chunking.avg_chunk_size = avg;
            config.chunking.min_chunk_size = avg / 4;
            config.chunking.max_chunk_size = avg.saturating_mul(4);
        }
        if let Some(class) = opts.slab_storage_class {
            // One advisory class for every slab packed by this snapshot;
            // tiered placement (#2) narrows this per slab later.
            config.slab_hints = Some(limnifs_write::slab_hints::SlabHintClassifier(Arc::new(
                move |slab_id, slab_len| {
                    Some(limnifs_write::slab_hints::hint_entry(
                        slab_id,
                        slab_len,
                        class,
                        "vault storage class",
                    ))
                },
            )));
        }
        let mut engine_progress = |progress: WriteProgress| on_progress(progress.into());
        let out = commit_vault_snapshot_with_progress(
            &mut self.store,
            source,
            prev_bytes.as_deref(),
            &config,
            &mut engine_progress,
        )?;
        let root_hex = hex(out.merkle_root.as_bytes());

        let seq = self.catalog.snapshots.last().map_or(1, |e| e.seq + 1);
        let manifest_name = format!("{seq:08}-{root_hex}.lim");
        atomic_write(
            &self.dir.join(SNAPSHOTS_DIR).join(&manifest_name),
            &out.thin_manifest,
        )?;

        let (blob, root_inode) = parse_manifest(&out.thin_manifest)?;
        let summary = query::size_summary(&blob, root_inode)?;

        let entry = SnapshotEntry {
            seq,
            root: root_hex,
            created_ms: started,
            tag: tag.to_string(),
            source: source_key,
            manifest: manifest_name,
            new_slabs: out.new_slabs as u64,
            new_drops: out.new_drops as u64,
            logical_bytes: summary.logical_bytes,
            regular_files: summary.regular_files,
            duration_ms: now_ms().saturating_sub(started),
        };
        self.catalog.snapshots.push(entry.clone());
        self.write_catalog()?;
        self.store.checkpoint()?;
        Ok(entry)
    }

    /// Thin manifest bytes for a snapshot.
    pub fn manifest_bytes(&self, seq: u64) -> Result<Vec<u8>> {
        let entry = self.entry(seq)?;
        Ok(fs::read(
            self.dir.join(SNAPSHOTS_DIR).join(&entry.manifest),
        )?)
    }

    fn entry(&self, seq: u64) -> Result<&SnapshotEntry> {
        self.catalog
            .snapshots
            .iter()
            .find(|e| e.seq == seq)
            .ok_or(VaultError::SnapshotNotFound(seq))
    }

    /// Vault status: counts plus the bytes slab files hold on disk,
    /// the parsed `vault.toml`, and the tier schedule summary.
    pub fn status(&self) -> Result<VaultStatusReport> {
        let mut slab_bytes = 0u64;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if is_vault_metadata(&name) {
                continue;
            }
            slab_bytes += entry.metadata()?.len();
        }
        let vault_config = VaultConfig::load_or_default(&self.dir)?;
        let tiers = self.tier_summary()?;
        Ok(VaultStatusReport {
            dir: self.dir.to_string_lossy().to_string(),
            snapshots: self.catalog.snapshots.len(),
            slabs: self.store.index.slab_count(),
            slab_bytes,
            latest: self.latest().cloned(),
            vault_config,
            tiers,
        })
    }

    /// Shared tiering inputs for every slab in the index: bytes on
    /// disk, base class from the engine record, and (when `births` is
    /// supplied) the slab's age timestamp. Slabs unreferenced by any
    /// snapshot get `born_ms = now_ms` (they stay hot until pruned).
    fn tier_slabs(
        &self,
        births: Option<&std::collections::BTreeMap<limnifs_format::SlabId, u64>>,
        now_ms: u64,
    ) -> Vec<TierSlab> {
        let mut slabs = Vec::new();
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let base_class = TierClass::from_storage_class(
                record
                    .storage_class
                    .unwrap_or(limnifs_core::slab_hints::STORAGE_CLASS_HOT),
            );
            let born_ms = births
                .and_then(|map| map.get(&slab_id).copied())
                .unwrap_or(now_ms);
            slabs.push(TierSlab {
                key: tierpolicy::slab_key(&slab_id),
                label: tierpolicy::slab_locator_stem(&slab_id),
                bytes: self.slab_local_bytes(&slab_id),
                born_ms,
                base_class,
            });
        }
        slabs
    }

    /// On-disk byte length of a slab's local sidecar (0 when absent).
    fn slab_local_bytes(&self, slab_id: &limnifs_format::SlabId) -> u64 {
        let Some(record) = self.store.index.slab_record(slab_id) else {
            return 0;
        };
        for locator in &record.locators {
            let Ok(name) = limnifs_core::locator::local_sidecar_name(locator) else {
                continue;
            };
            if let Ok(meta) = fs::metadata(self.dir.join(name)) {
                return meta.len();
            }
        }
        0
    }

    /// Earliest snapshot creation time per slab: the slab was born no
    /// later than the oldest snapshot referencing it. Deterministic
    /// (iterates the catalog in order).
    fn slab_births(&self) -> Result<std::collections::BTreeMap<limnifs_format::SlabId, u64>> {
        use limnifs_core::drop_registry::DropRegistry;
        let mut births = std::collections::BTreeMap::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest(&manifest)?;
            for drop in crate::restore::drop_universe(&blob, root_inode)? {
                if let Some(slab) = DropRegistry::slab_of(&self.store.index, drop.as_bytes()) {
                    births
                        .entry(slab)
                        .and_modify(|born: &mut u64| *born = (*born).min(entry.created_ms))
                        .or_insert(entry.created_ms);
                }
            }
        }
        Ok(births)
    }

    /// The tier transition schedule with proposed transitions and
    /// monthly cost projection, evaluated at `now_ms`.
    pub fn tier_plan_at(&self, now_ms: u64) -> Result<TierPlan> {
        let config = VaultConfig::load_or_default(&self.dir)?;
        let state = TierState::load(&self.dir)?;
        let births = self.slab_births()?;
        let slabs = self.tier_slabs(Some(&births), now_ms);
        Ok(tierpolicy::plan_tiering(
            &slabs,
            &state,
            &config.tiers,
            &PriceTable::indicative(),
            now_ms,
        ))
    }

    /// The current tier transition plan (at wall-clock now).
    pub fn tier_plan(&self) -> Result<TierPlan> {
        self.tier_plan_at(now_ms())
    }

    /// Apply the tier transition plan at `now_ms`, recording one
    /// override per moved slab in `<vault>/tiers.json`. The report
    /// carries the plan (and its cost projection) so callers print
    /// the projected cost alongside what changed.
    pub fn tier_apply_at(&mut self, now_ms: u64) -> Result<TierApplyReport> {
        let plan = self.tier_plan_at(now_ms)?;
        let mut state = TierState::load(&self.dir)?;
        let applied = state.apply(&plan.transitions);
        state.save(&self.dir)?;
        Ok(TierApplyReport { applied, plan })
    }

    /// Apply the tier transition plan at wall-clock now.
    pub fn tier_apply(&mut self) -> Result<TierApplyReport> {
        self.tier_apply_at(now_ms())
    }

    /// Restore selected tiered slabs to the class they had before
    /// tiering, returning the retrieval cost estimate.
    pub fn warm_back(&mut self, select: &WarmBackSelect) -> Result<WarmBackReport> {
        let slabs = self.tier_slabs(None, 0);
        let mut state = TierState::load(&self.dir)?;
        let before = state.clone();
        let report = tierpolicy::warm_back(&mut state, &slabs, select, &PriceTable::indicative())?;
        if state != before {
            state.save(&self.dir)?;
        }
        Ok(report)
    }

    /// Monthly cost projection for the vault's live snapshot (#20, #59):
    /// per-storage-class stored bytes (engine `stored_size_summary` with
    /// the vault index's `VaultSlabRecord.storage_class`) × the vault's
    /// price config (`<vault>/cost.json`, default 2026 list prices).
    pub fn costs(&self) -> Result<CostsReport> {
        self.costs_at(now_ms())
    }

    /// `costs` at an explicit clock — deterministic for tests (drives
    /// the month-to-date projection).
    pub fn costs_at(&self, now_ms: u64) -> Result<CostsReport> {
        let config = CostConfig::load(&self.dir)?;
        let Some(entry) = self.latest() else {
            return Ok(CostsReport::default());
        };
        let manifest = self.manifest_bytes(entry.seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let slab_index = self.engine_slab_index();
        let slab_store = SlabStore::load_mmap_in(&self.dir, &slab_index)?;
        let hints = self.slab_hints();
        let tier_slabs = self.referenced_slab_counts(&blob, root_inode, &slab_store)?;
        let summary = query::stored_size_summary(&blob, root_inode, &slab_store, Some(&hints))?;
        let mut tier_bytes: std::collections::BTreeMap<StorageClass, u64> =
            std::collections::BTreeMap::new();
        for (class_code, bytes) in &summary.per_tier_stored {
            let class = StorageClass::from_engine(Some(*class_code));
            *tier_bytes.entry(class).or_insert(0) += *bytes;
        }
        // Inline metadata always lives on the hot tier (cost honesty
        // law #11: manifests/index are never retrieval-class).
        *tier_bytes.entry(StorageClass::Hot).or_insert(0) += summary.inline_bytes;
        let mut per_codec_bytes = std::collections::BTreeMap::new();
        for (codec, bytes) in &summary.per_codec_stored {
            let name = limnifs_core::codec::codec_name(*codec)
                .map_or_else(|| format!("0x{codec:02x}"), str::to_string);
            per_codec_bytes.insert(name, *bytes);
        }
        let mut report = cost::build_costs_report(
            Some(entry.seq),
            summary.stored_bytes,
            per_codec_bytes,
            &tier_bytes,
            &tier_slabs,
            &config,
            now_ms,
        )?;
        if summary.unresolved_drops > 0 {
            report.warnings.push(format!(
                "{} drop(s) referenced by snapshot #{} are missing from the vault slabs.",
                summary.unresolved_drops, entry.seq
            ));
        }
        Ok(report)
    }

    /// Effective tier schedule, bytes/slabs per class, and monthly
    /// storage cost projection (no manifest reads — O(slabs)).
    pub fn tier_summary(&self) -> Result<TierSummary> {
        let config = VaultConfig::load_or_default(&self.dir)?;
        let state = TierState::load(&self.dir)?;
        let slabs = self.tier_slabs(None, 0);
        Ok(tierpolicy::summarize(
            &slabs,
            &state,
            &config.tiers,
            &PriceTable::indicative(),
        ))
    }

    /// Export the vault as a sparsebundle-shaped bundle of slab bands
    /// (#4) at `out`, using the configured band target size.
    pub fn export_sparsebundle(&self, out: &Path) -> Result<crate::sparse::SparsebundleReport> {
        let config = VaultConfig::load_or_default(&self.dir)?;
        let mut slabs = Vec::new();
        for (id, path) in self.slab_paths()? {
            let name = path.file_name().map_or_else(
                || format!("{}.bin", tierpolicy::slab_locator_stem(&id)),
                |name| name.to_string_lossy().to_string(),
            );
            slabs.push(crate::sparse::ExportSlab { name, path });
        }
        crate::sparse::export(
            out,
            config.band_target_bytes,
            &self.store.index.vault_id(),
            &slabs,
        )
    }

    /// Engine slab index built from the vault index's registered slabs.
    fn engine_slab_index(&self) -> SlabIndex {
        let mut entries = Vec::new();
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let Some(locator) = record.locators.first() else {
                continue;
            };
            entries.push(SlabIndexEntry {
                slab_id,
                locators: vec![LocatorEntry {
                    uri: locator.clone(),
                }],
            });
        }
        SlabIndex { entries }
    }

    /// Slab-hint entries derived from `VaultSlabRecord.storage_class`
    /// (for `stored_size_summary`). Hot slabs stay unhinted.
    fn slab_hints(&self) -> SlabHints {
        let mut hints = SlabHints::default();
        for slab_id in self.store.index.slab_ids() {
            let raw = self
                .store
                .index
                .slab_record(&slab_id)
                .and_then(|record| record.storage_class);
            let class = StorageClass::from_engine(raw);
            if class != StorageClass::Hot {
                hints.entries.push(SlabHintEntry {
                    slab_id,
                    storage_class: class.to_engine(),
                    role: 0,
                    slab_len: 0,
                    hint: String::new(),
                });
            }
        }
        hints
    }

    /// Distinct slabs referenced by the live tree, counted per storage
    /// class — the object count behind request fees (one slab = one PUT).
    fn referenced_slab_counts(
        &self,
        blob: &MetadataBlob,
        root_inode: u64,
        slab_store: &SlabStore,
    ) -> Result<std::collections::BTreeMap<StorageClass, u64>> {
        let mut slabs: std::collections::BTreeMap<
            StorageClass,
            std::collections::BTreeSet<SlabId>,
        > = std::collections::BTreeMap::new();
        for (_, item) in query::path_map(blob, root_inode)? {
            let Some(inode) = blob.inode_by_number(item.inode_number) else {
                continue;
            };
            for drop_id in query::file_drops(inode) {
                let Some((_, slab_id)) = slab_store.drop_record(drop_id.as_bytes()) else {
                    continue;
                };
                let raw = self
                    .store
                    .index
                    .slab_record(&slab_id)
                    .and_then(|record| record.storage_class);
                let class = StorageClass::from_engine(raw);
                slabs.entry(class).or_default().insert(slab_id);
            }
        }
        Ok(slabs
            .into_iter()
            .map(|(class, ids)| (class, ids.len() as u64))
            .collect())
    }

    /// Stored compressed bytes of every drop in a retrieval-class (cold)
    /// slab, keyed by drop id. Reads only cold slabs; returns empty when
    /// every slab is hot.
    fn cold_drop_bytes(&self) -> Result<std::collections::BTreeMap<[u8; 32], u64>> {
        let mut out = std::collections::BTreeMap::new();
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            if record.storage_class != Some(STORAGE_CLASS_COLD) {
                continue;
            }
            let Some(uri) = record.locators.first() else {
                continue;
            };
            let name = limnifs_core::locator::local_sidecar_name(uri)
                .map_err(|e| VaultError::Corrupt(format!("slab locator: {e}")))?;
            let bytes = fs::read(self.dir.join(name))?;
            let view = limnifs_core::slab_reader::parse_slab(&bytes)
                .map_err(|e| VaultError::Corrupt(format!("slab {name}: {e}")))?;
            for drop in view.drop_records() {
                out.insert(*drop.drop_id.as_bytes(), u64::from(drop.len_in_window));
            }
        }
        Ok(out)
    }

    /// On-disk path of every slab in the vault index, resolved through
    /// the slab record's local locator (#65 parity/repair).
    pub fn slab_paths(&self) -> Result<Vec<(limnifs_format::SlabId, PathBuf)>> {
        let mut out = Vec::new();
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let Some(uri) = record.locators.first() else {
                continue;
            };
            let name = limnifs_core::locator::local_sidecar_name(uri)
                .map_err(|e| VaultError::Corrupt(format!("slab locator: {e}")))?;
            out.push((slab_id, self.dir.join(name)));
        }
        Ok(out)
    }

    /// Create `.ec` Reed-Solomon parity sidecars for every slab (#65).
    pub fn parity_create(
        &self,
        k: u8,
        m: u8,
        overwrite: bool,
    ) -> Result<crate::parity::ParityCreateReport> {
        crate::parity::parity_create(&self.slab_paths()?, k, m, overwrite)
    }

    /// Verify every slab against its `.ec` parity sidecar and repair
    /// up to `m` corrupt or missing shards per slab (#65).
    pub fn repair(&self) -> Result<crate::parity::RepairReport> {
        crate::parity::repair(self.dir())
    }

    /// Frame-level (sub-drop, LMSK v2) audit (#58, #22): deterministic
    /// sample over a snapshot's drops, verifying sampled frames
    /// against the per-frame BLAKE3 commitments in each seekable
    /// container's LMSK v2 footer, read from the raw slab bytes.
    /// Containers without v2 commitments are counted as
    /// `not_auditable`, never silently skipped.
    pub fn verify_frames(
        &self,
        seq: Option<u64>,
        sample: Option<(u64, usize)>,
        frames_per_drop: usize,
    ) -> Result<VerifyFramesReport> {
        use limnifs_core::seekable::DROP_FLAG_SEEKABLE;

        let seq = seq.or_else(|| self.latest().map(|e| e.seq)).unwrap_or(0);
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let mut ids: Vec<DropId> = crate::restore::drop_universe(&blob, root_inode)?;
        ids.sort_unstable();
        ids.dedup();
        let mut report = VerifyFramesReport {
            snapshot: seq,
            ..VerifyFramesReport::default()
        };
        if ids.is_empty() {
            return Ok(report);
        }
        let selected: std::collections::BTreeSet<DropId> = match sample {
            Some((seed, count)) => verify::sample_plan(seed, ids.len(), count)
                .into_iter()
                .map(|i| ids[i])
                .collect(),
            None => ids.into_iter().collect(),
        };
        let frame_seed = sample.map_or(0, |(seed, _)| seed);
        let mut seen: std::collections::BTreeSet<DropId> = std::collections::BTreeSet::new();
        for (_, path) in self.slab_paths()? {
            let bytes = fs::read(&path)?;
            let view = limnifs_core::slab_reader::parse_slab(&bytes)
                .map_err(|e| VaultError::Corrupt(format!("slab {}: {e}", path.display())))?;
            let solid = view.solid_window_offset();
            for record in view.drop_records() {
                if !selected.contains(&record.drop_id) {
                    continue;
                }
                seen.insert(record.drop_id);
                if record.flags & DROP_FLAG_SEEKABLE == 0 {
                    report.not_auditable += 1;
                    continue;
                }
                let start = solid + record.offset_in_window as usize;
                let end = start + record.len_in_window as usize;
                let Some(container) = bytes.get(start..end) else {
                    report.failed_frames.push(format!(
                        "{}: container range out of bounds",
                        record.drop_id.to_text()
                    ));
                    continue;
                };
                let audited = audit_container(
                    record.representation.codec,
                    container,
                    frame_seed,
                    frames_per_drop,
                );
                match audited {
                    ContainerAudit::NotAuditable => report.not_auditable += 1,
                    ContainerAudit::Audited {
                        verified,
                        failed_frames,
                        plaintext_bytes,
                    } => {
                        report.drops_audited += 1;
                        report.frames_verified += verified;
                        report.plaintext_bytes += plaintext_bytes;
                        for frame in failed_frames {
                            report
                                .failed_frames
                                .push(format!("{}: frame {frame}", record.drop_id.to_text()));
                        }
                    }
                    ContainerAudit::Corrupt(reason) => report
                        .failed_frames
                        .push(format!("{}: {reason}", record.drop_id.to_text())),
                }
            }
        }
        // A selected drop with no slab record is an integrity anomaly
        // (drop-level verify reports it absent too) — fail loudly.
        for id in selected.difference(&seen) {
            report
                .failed_frames
                .push(format!("{}: drop record not found in slabs", id.to_text()));
        }
        report.failed_frames.sort();
        Ok(report)
    }

    /// Verify a snapshot's drops (all, or a deterministic sample).
    /// Returns the verified count, failed drop ids, plaintext bytes
    /// hashed, and the ids actually verified (the sample) — the raw
    /// material for the accumulated coverage ledger (#54).
    pub fn verify(
        &mut self,
        seq: Option<u64>,
        sample: Option<(u64, usize)>,
    ) -> Result<VerifyOutcome> {
        let seq = seq.or_else(|| self.latest().map(|e| e.seq)).unwrap_or(0);
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let mut ids: Vec<DropId> = crate::restore::drop_universe(&blob, root_inode)?;
        ids.dedup();
        if ids.is_empty() {
            return Ok(VerifyOutcome {
                snapshot: seq,
                verified: 0,
                failed: Vec::new(),
                plaintext_bytes: 0,
                drops: Vec::new(),
                universe: 0,
            });
        }
        let universe = ids.len();
        self.with_slab_source(|source| {
            let (report, mut drops) = if let Some((seed, count)) = sample {
                let plan = verify::sample_plan(seed, universe, count);
                let sample_ids: Vec<DropId> = plan.iter().map(|&i| ids[i]).collect();
                let report = verify::verify_drops(source, &sample_ids);
                let prefixes: Vec<u64> = plan.into_iter().map(|i| drop_prefix(&ids[i])).collect();
                (report, prefixes)
            } else {
                let report = verify::verify_drops(source, &ids);
                let prefixes = ids.iter().map(drop_prefix).collect();
                (report, prefixes)
            };
            drops.sort_unstable();
            drops.dedup();
            let failed = report.failed.iter().map(|d| d.to_text()).collect();
            Ok(VerifyOutcome {
                snapshot: seq,
                verified: report.verified,
                failed,
                plaintext_bytes: report.plaintext_bytes,
                drops,
                universe,
            })
        })
    }

    /// Prefixes (first 8 drop-id bytes) of the snapshot's full drop
    /// universe — the denominator for accumulated coverage (#54).
    pub fn drop_prefix_universe(
        &mut self,
        seq: Option<u64>,
    ) -> Result<std::collections::BTreeSet<u64>> {
        let seq = seq.or_else(|| self.latest().map(|e| e.seq)).unwrap_or(0);
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        Ok(crate::restore::drop_universe(&blob, root_inode)?
            .into_iter()
            .map(|d| drop_prefix(&d))
            .collect())
    }

    /// Restore a snapshot (or its subtree under `subpath`) into `dest`.
    pub fn restore(
        &mut self,
        seq: u64,
        subpath: Option<&str>,
        dest: &Path,
        overwrite: bool,
    ) -> Result<RestoreReport> {
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let paths = query::path_map(&blob, root_inode)?;
        let prefix = match subpath {
            Some(sub) => {
                let sub_path = Path::new(sub);
                if !paths.contains_key(sub_path) {
                    return Err(VaultError::PathNotFound(sub.to_string()));
                }
                sub_path.to_path_buf()
            }
            None => PathBuf::new(),
        };
        self.with_slab_source(|source| {
            materialize(&blob, &paths, &prefix, source, dest, overwrite, |_, _| {})
        })
    }

    /// Prune to the newest `keep` snapshots: decrements refcounts over
    /// parsed manifests only (zero slab reads), removes dead drops and
    /// slabs from the index, deletes dead slab files and manifests.
    /// Prune to the newest `keep` snapshots (retention-free prune).
    pub fn prune_keep_latest(&mut self, keep: usize) -> Result<PruneReport> {
        let keep_set: std::collections::BTreeSet<u64> = self
            .catalog
            .snapshots
            .iter()
            .rev()
            .take(keep)
            .map(|e| e.seq)
            .collect();
        self.prune_keep(&keep_set)
    }

    /// Prune under a GFS retention policy (#18). An empty policy is a
    /// no-op — a misconfigured prune must never wipe a vault.
    pub fn prune_with_policy(&mut self, policy: &RetentionPolicy) -> Result<PruneReport> {
        if policy.is_empty() {
            return Ok(PruneReport::default());
        }
        let keep = keep_set(&self.catalog.snapshots, policy, now_ms());
        self.prune_keep(&keep)
    }

    /// The exact deletion set a policy would produce — nothing is
    /// touched. Refcounts walk parsed manifests only (zero slab reads).
    pub fn prune_preview(&self, policy: &RetentionPolicy) -> Result<PrunePreview> {
        let keep = keep_set(&self.catalog.snapshots, policy, now_ms());
        let mut rev = VaultReverseIndex::default();
        let mut keep_roots: Vec<[u8; 32]> = Vec::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest(&manifest)?;
            let root = entry.root_bytes()?;
            if keep.contains(&entry.seq) {
                keep_roots.push(root);
            }
            rev.add_snapshot(root, &blob, root_inode)?;
        }
        let plan = rev.prune_plan(&self.store.index, &keep_roots);
        let mut reclaimed = 0u64;
        for slab in &plan.dead_slabs {
            if let Some(record) = self.store.index.slab_record(slab) {
                for locator in &record.locators {
                    let name = locator.rsplit(['/', ':']).next().unwrap_or(locator);
                    let path = self.dir.join(name);
                    if path.exists() {
                        reclaimed += fs::metadata(&path).map_or(0, |m| m.len());
                    }
                }
            }
        }
        let (kept, deleted): (Vec<SnapshotEntry>, Vec<SnapshotEntry>) = self
            .catalog
            .snapshots
            .iter()
            .cloned()
            .partition(|e| keep.contains(&e.seq));
        Ok(PrunePreview {
            keep: kept,
            delete: deleted,
            dead_drops: plan.dead_drops.len() as u64,
            dead_slabs: plan.dead_slabs.len() as u64,
            reclaimed_bytes: reclaimed,
        })
    }

    /// Prune everything outside `keep` (internal; the public entry
    /// points compute the keep set from a count or a policy).
    fn prune_keep(&mut self, keep: &std::collections::BTreeSet<u64>) -> Result<PruneReport> {
        let dead: Vec<SnapshotEntry> = self
            .catalog
            .snapshots
            .iter()
            .filter(|e| !keep.contains(&e.seq))
            .cloned()
            .collect();

        let mut rev = VaultReverseIndex::default();
        let mut keep_roots: Vec<[u8; 32]> = Vec::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest(&manifest)?;
            let root = entry.root_bytes()?;
            if keep.contains(&entry.seq) {
                keep_roots.push(root);
            }
            rev.add_snapshot(root, &blob, root_inode)?;
        }

        let plan = rev.prune_plan(&self.store.index, &keep_roots);
        let mut reclaimed = 0u64;
        let mut dead_files: Vec<PathBuf> = Vec::new();
        for slab in &plan.dead_slabs {
            if let Some(record) = self.store.index.slab_record(slab) {
                for locator in &record.locators {
                    let name = locator.rsplit(['/', ':']).next().unwrap_or(locator);
                    let path = self.dir.join(name);
                    if path.exists() {
                        reclaimed += fs::metadata(&path).map_or(0, |m| m.len());
                        dead_files.push(path);
                    }
                }
            }
        }

        self.store.apply_prune(&plan.dead_drops, &plan.dead_slabs)?;
        for path in dead_files {
            let _ = fs::remove_file(&path);
        }
        let mut pruned_manifests = 0u64;
        for entry in &dead {
            if fs::remove_file(self.dir.join(SNAPSHOTS_DIR).join(&entry.manifest)).is_ok() {
                pruned_manifests += 1;
            }
        }
        self.catalog.snapshots.retain(|e| keep.contains(&e.seq));
        self.write_catalog()?;
        self.store.checkpoint()?;
        Ok(PruneReport {
            pruned_snapshots: dead.len() as u64,
            pruned_manifests,
            dead_drops: plan.dead_drops.len() as u64,
            dead_slabs: plan.dead_slabs.len() as u64,
            reclaimed_bytes: reclaimed,
        })
    }

    /// Flush the engine index to disk (`vault.idx`).
    pub fn checkpoint(&mut self) -> Result<()> {
        Ok(self.store.checkpoint()?)
    }

    /// Run `f` with an O(1) slab source over the vault, then restore
    /// the index into the store (the engine's own take/unwrap dance —
    /// never leaves the store empty, even on error paths propagate).
    fn with_slab_source<T>(&mut self, f: impl FnOnce(&VaultSlabSource) -> Result<T>) -> Result<T> {
        let owned = std::mem::take(&mut self.store.index);
        let shared = Arc::new(owned);
        // The source (and every Arc clone it holds) must be dropped
        // before the index is unwrapped back into the store — the
        // engine's own take/drop/unwrap pattern.
        let result = {
            let source = VaultSlabSource::new(Arc::clone(&shared), &self.dir);
            f(&source)
        };
        match Arc::try_unwrap(shared) {
            Ok(index) => self.store.index = index,
            Err(_) => {
                return Err(VaultError::Corrupt(
                    "internal: slab source clones leaked the vault index".to_string(),
                ));
            }
        }
        result
    }

    fn write_catalog(&self) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.catalog)?;
        atomic_write(&self.dir.join(CATALOG_FILE), text.as_bytes())?;
        Ok(())
    }
}

/// What a retention policy would delete — computed, not executed.
#[derive(Clone, Debug, Serialize)]
pub struct PrunePreview {
    pub keep: Vec<SnapshotEntry>,
    pub delete: Vec<SnapshotEntry>,
    pub dead_drops: u64,
    pub dead_slabs: u64,
    pub reclaimed_bytes: u64,
}

/// Prune outcome.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct PruneReport {
    pub pruned_snapshots: u64,
    pub pruned_manifests: u64,
    pub dead_drops: u64,
    pub dead_slabs: u64,
    pub reclaimed_bytes: u64,
}

/// Parse a thin (or standalone) manifest into its metadata blob and
/// root inode number.
pub fn parse_manifest(bytes: &[u8]) -> Result<(MetadataBlob, u64)> {
    let mut cursor = ManifestCursor::new(bytes);
    limnifs_core::parse_manifest_header(&mut cursor)?;
    limnifs_core::parse_feature_flags_section(&mut cursor)?;
    let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor)?;
    let Some(raw) = meta_ref.inline_metadata else {
        return Err(VaultError::Corrupt(
            "manifest carries external metadata; vault manifests must inline it".to_string(),
        ));
    };
    let raw = Vec::from(&*raw);
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw))?;
    let root = blob
        .root_inode_number()
        .ok_or_else(|| VaultError::Corrupt("manifest metadata has no root inode".to_string()))?;
    Ok((blob, root))
}

/// Unix milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn canonical_key(path: &Path) -> String {
    fs::canonicalize(path).map_or_else(
        |_| path.to_string_lossy().to_string(),
        |p| p.to_string_lossy().to_string(),
    )
}

/// Engine-owned and Limnium-owned files that are not content slabs.
fn is_vault_metadata(name: &str) -> bool {
    if matches!(
        name,
        "vault.idx" | "vault.wal" | "vault.lock" | "vault.sock" | "vault.toml"
    ) {
        return true;
    }
    let ext = Path::new(name)
        .extension()
        .map_or(String::new(), |e| e.to_string_lossy().to_lowercase());
    matches!(ext.as_str(), "json" | "lim" | "log" | "sock" | "tmp" | "ec")
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Atomic file replace: write a sibling temp file, fsync, rename.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Kind of a tree node, shared by IPC consumers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NodeKind {
    Dir,
    File,
    /// Consolidated "smaller objects" group (GUI display only).
    Group,
}

/// One node of a snapshot's file tree, nested for GUI/IPC consumers.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FileNode {
    pub label: String,
    pub size: u64,
    pub kind: NodeKind,
    /// 1.0 when the node's contents were carried forward from the
    /// previous snapshot of the same source, 0.0 when new.
    pub carried_ratio: f64,
    pub children: Vec<FileNode>,
}

/// Every recorded revision of one path, oldest first.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct FileVersion {
    /// Snapshot sequence number.
    pub seq: u64,
    /// Snapshot creation time (unix ms).
    pub at_ms: u64,
    pub size: u64,
    /// Size change from the previous revision.
    pub delta_bytes: i64,
}

impl Vault {
    /// The nested file tree of a snapshot, with each node marked
    /// carried-forward when its `(size, mtime)` matches the same path
    /// in the previous snapshot of the same source.
    pub fn snapshot_tree(&self, seq: u64) -> Result<FileNode> {
        let entry = self
            .catalog
            .snapshots
            .iter()
            .find(|e| e.seq == seq)
            .ok_or(VaultError::SnapshotNotFound(seq))?;
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let paths = query::path_map(&blob, root_inode)?;

        // Previous snapshot of the same source, for carried markers.
        let source_key = &entry.source;
        let prev_paths: Option<std::collections::BTreeMap<PathBuf, query::PathEntry>> = self
            .catalog
            .snapshots
            .iter()
            .rev()
            .find(|e| e.seq < seq && e.source == *source_key)
            .map(|e| {
                self.manifest_bytes(e.seq)
                    .ok()
                    .and_then(|bytes| parse_manifest(&bytes).ok())
                    .and_then(|(blob, root)| query::path_map(&blob, root).ok())
            })
            .unwrap_or_default();

        // Build the nested tree from the flat path map (sorted, so
        // parents precede children).
        let mut tree_root = FileNode {
            label: entry
                .source
                .rsplit('/')
                .next()
                .unwrap_or("root")
                .to_string(),
            size: 0,
            kind: NodeKind::Dir,
            carried_ratio: 0.0,
            children: Vec::new(),
        };
        for (path, entry) in &paths {
            if path.as_os_str().is_empty() {
                continue; // the manifest's root itself
            }
            let size = if query::is_directory(entry.mode) {
                0
            } else {
                entry.size
            };
            let carried = prev_paths
                .as_ref()
                .and_then(|prev| prev.get(path))
                .is_some_and(|prev_entry| {
                    prev_entry.size == entry.size && prev_entry.mtime_ns == entry.mtime_ns
                });
            let node = FileNode {
                label: path.file_name().map_or_else(
                    || path.to_string_lossy().to_string(),
                    |n| n.to_string_lossy().to_string(),
                ),
                size,
                kind: if query::is_directory(entry.mode) {
                    NodeKind::Dir
                } else {
                    NodeKind::File
                },
                carried_ratio: if carried { 1.0 } else { 0.0 },
                children: Vec::new(),
            };
            insert_node(&mut tree_root, path, node);
        }
        // Sum directory sizes bottom-up.
        sum_sizes(&mut tree_root);
        Ok(tree_root)
    }

    /// Every revision of `path` across all snapshots, oldest first.
    pub fn file_versions(&self, path: &str) -> Result<Vec<FileVersion>> {
        let target = Path::new(path);
        let mut versions: Vec<FileVersion> = Vec::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest(&manifest)?;
            let paths = query::path_map(&blob, root_inode)?;
            let Some(item) = paths.get(target) else {
                continue;
            };
            let delta = match versions.last() {
                Some(last) => item.size as i64 - last.size as i64,
                None => 0,
            };
            versions.push(FileVersion {
                seq: entry.seq,
                at_ms: entry.created_ms,
                size: item.size,
                delta_bytes: delta,
            });
        }
        Ok(versions)
    }

    /// Flat listing of a snapshot for the GUI restore browser: every
    /// path with its size, how many snapshots contain it, and when its
    /// content last changed. One pass over the catalog's manifests —
    /// zero slab reads.
    pub fn restore_listing(&self, seq: u64) -> Result<RestoreListingReport> {
        if !self.catalog.snapshots.iter().any(|e| e.seq == seq) {
            return Err(VaultError::SnapshotNotFound(seq));
        }
        // Newest → oldest: the first sight of a path is its newest
        // state; each older snapshot whose size differs marks the
        // change point for everything newer.
        let mut seen: std::collections::BTreeMap<String, (u64, Option<u64>, u64)> =
            std::collections::BTreeMap::new();
        for entry in self.catalog.snapshots.iter().rev() {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest(&manifest)?;
            for (path, item) in query::path_map(&blob, root_inode)? {
                let key = path.to_string_lossy().replace('\\', "/");
                let slot = seen.entry(key).or_insert((0, None, entry.created_ms));
                slot.0 += 1;
                // Same size as the newer snapshot: the current content
                // already existed here — the change point moves older.
                // Different size: the change happened after this
                // snapshot; keep the newer time.
                if slot.1.is_some_and(|newer| newer == item.size) {
                    slot.2 = entry.created_ms;
                }
                slot.1 = Some(item.size);
            }
        }
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let cold_drops = self.cold_drop_bytes()?;
        let rows = query::path_map(&blob, root_inode)?
            .into_iter()
            .filter(|(path, _)| !path.as_os_str().is_empty())
            .map(|(path, item)| {
                let key = path.to_string_lossy().replace('\\', "/");
                let (versions, _, last_change_ms) = seen.get(&key).copied().unwrap_or((1, None, 0));
                let kind = if item.mode & 0o170_000 == 0o040_000 {
                    NodeKind::Dir
                } else {
                    NodeKind::File
                };
                let cold_bytes = if cold_drops.is_empty() {
                    0
                } else {
                    blob.inode_by_number(item.inode_number).map_or(0, |inode| {
                        query::file_drops(inode)
                            .iter()
                            .map(|drop_id| cold_drops.get(drop_id.as_bytes()).copied().unwrap_or(0))
                            .sum()
                    })
                };
                ListingRow {
                    path: key,
                    kind,
                    size: item.size,
                    versions,
                    last_change_ms,
                    cold_bytes,
                }
            })
            .collect();
        Ok(RestoreListingReport { seq, rows })
    }
}

/// Insert `node` at `path` under `root`, creating directory nodes as
/// needed. `path` is relative to the snapshot root.
fn insert_node(root: &mut FileNode, path: &Path, node: FileNode) {
    let mut components: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    if components.is_empty() {
        return;
    }
    components.pop();
    let mut cursor = root;
    for component in components {
        let index = cursor
            .children
            .iter()
            .position(|c| c.label == component && c.kind == NodeKind::Dir)
            .unwrap_or_else(|| {
                cursor.children.push(FileNode {
                    label: component,
                    size: 0,
                    kind: NodeKind::Dir,
                    carried_ratio: 0.0,
                    children: Vec::new(),
                });
                cursor.children.len() - 1
            });
        cursor = &mut cursor.children[index];
    }
    cursor.children.push(node);
}

fn sum_sizes(node: &mut FileNode) {
    for child in &mut node.children {
        sum_sizes(child);
        node.size += child.size;
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::is_vault_metadata;

    #[test]
    fn vault_metadata_files_are_not_slabs() {
        assert!(is_vault_metadata("vault.toml"), "vault.toml is metadata");
        assert!(is_vault_metadata("tiers.json"), "tier state is metadata");
        assert!(is_vault_metadata("catalog.json"), "catalog is metadata");
        assert!(is_vault_metadata("vault.idx"), "index is metadata");
        assert!(
            is_vault_metadata("daemon.json"),
            "daemon config is metadata"
        );
        assert!(
            !is_vault_metadata("slab-0-abcd1234.bin"),
            "slab files stay counted"
        );
    }
}

#[cfg(test)]
mod crash_tests {
    use super::*;

    fn workdir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("limnium-vault-crash-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    #[test]
    fn crash_after_slab_commit_and_manifest_write_keeps_prior_snapshot() {
        let work = workdir("mid-snapshot");
        let vault_dir = work.join("vault");
        let src = work.join("src");
        fs::create_dir_all(&src).expect("src");
        let first = b"first snapshot content\n".repeat(1_000);
        fs::write(src.join("a.txt"), &first).expect("write first");

        let mut vault = Vault::open(&vault_dir).expect("open");
        vault
            .snapshot(&src, "s1", &SnapshotOptions::default())
            .expect("snap 1");
        let prior_manifest = vault.manifest_bytes(1).expect("manifest 1");
        drop(vault);

        // Simulate kill -9 in the snapshot window: the engine wrote the
        // new slabs + their WAL registration and the manifest file was
        // written atomically, but the catalog was never updated.
        let second = b"second snapshot content\n".repeat(1_000);
        fs::write(src.join("a.txt"), &second).expect("write second");
        fs::write(src.join("b.txt"), b"brand new file").expect("write new");
        let outcome = {
            let mut store = limnifs_core::vault::VaultStore::open(&vault_dir).expect("store");
            let mut config = limnifs_write::WriteConfig::default_v0_1();
            config.carry_forward = true;
            let outcome = limnifs_write::commit_vault_snapshot(
                &mut store,
                &src,
                Some(&prior_manifest),
                &config,
            )
            .expect("engine commit");
            // Drop without checkpoint: the WAL frames stay on disk and
            // replay on the next open, exactly like a SIGKILL.
            outcome
        };
        assert!(outcome.new_slabs >= 1, "crashed snapshot wrote new slabs");
        let orphan_manifest = format!("000002-{}.lim", hex(outcome.merkle_root.as_bytes()));
        fs::write(
            vault_dir.join(SNAPSHOTS_DIR).join(&orphan_manifest),
            &outcome.thin_manifest,
        )
        .expect("orphan manifest");

        // Reopen: vault opens, the uncommitted snapshot is dropped, the
        // prior snapshot is intact and restores byte-exact.
        let mut vault = Vault::open(&vault_dir).expect("reopen after crash");
        let seqs: Vec<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![1], "uncommitted snapshot dropped");
        assert!(
            !vault_dir
                .join(SNAPSHOTS_DIR)
                .join(&orphan_manifest)
                .exists(),
            "orphan manifest cleaned on open"
        );
        let outcome = vault.verify(Some(1), None).expect("verify prior");
        assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        let restored = work.join("restored");
        vault
            .restore(1, None, &restored, false)
            .expect("restore prior");
        assert_eq!(fs::read(restored.join("a.txt")).expect("a.txt"), first);

        // The orphaned slabs are reclaimable by prune even though no
        // catalog snapshot is deleted.
        let before = vault.status().expect("status").slab_bytes;
        let report = vault.prune_keep_latest(1).expect("prune orphans");
        assert!(
            report.dead_slabs >= 1,
            "orphan slabs must be reclaimable: {report:?}"
        );
        assert!(report.reclaimed_bytes > 0, "{report:?}");
        let after = vault.status().expect("status after").slab_bytes;
        assert!(after < before, "prune reclaimed orphan slab bytes");

        // Recovery continues: the next snapshot commits as seq 2 and
        // restores byte-exact.
        vault
            .snapshot(&src, "after-recovery", &SnapshotOptions::default())
            .expect("snap after recovery");
        let seqs: Vec<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![1, 2]);
        let restored2 = work.join("restored2");
        vault
            .restore(2, None, &restored2, false)
            .expect("restore 2");
        assert_eq!(fs::read(restored2.join("a.txt")).expect("a.txt"), second);
        let _ = fs::remove_dir_all(&work);
    }
}

#[cfg(test)]
mod frame_audit_tests {
    use super::{audit_container, ContainerAudit};
    use limnifs_core::codec::{CodecTunables, CODEC_LZ4};
    use limnifs_core::seekable::{encode_seekable, encode_seekable_v2};

    fn plaintext() -> Vec<u8> {
        let mut out = Vec::with_capacity(1_200_000);
        for i in 0..20_000 {
            out.extend_from_slice(
                format!("line {i}: the quick brown limnium fox jumps over the lazy lake\n")
                    .as_bytes(),
            );
        }
        out
    }

    #[test]
    fn audit_container_classifies_v1_and_v2_and_catches_frame_bitrot() {
        let pt = plaintext();
        assert!(pt.len() > 1_048_576);
        let tunables = CodecTunables::default();

        let v1 = encode_seekable(CODEC_LZ4, &pt, &tunables).expect("v1 container");
        assert_eq!(
            audit_container(CODEC_LZ4, &v1, 7, 8),
            ContainerAudit::NotAuditable
        );

        let v2 = encode_seekable_v2(CODEC_LZ4, &pt, &tunables).expect("v2 container");
        match audit_container(CODEC_LZ4, &v2, 7, 8) {
            ContainerAudit::Audited {
                verified,
                failed_frames,
                plaintext_bytes,
            } => {
                assert!(verified >= 4, "all sampled frames verified");
                assert!(failed_frames.is_empty(), "{failed_frames:?}");
                assert_eq!(plaintext_bytes, pt.len() as u64);
            }
            other => panic!("expected audited v2 container, got {other:?}"),
        }

        // Flip one byte inside the first frame body: its BLAKE3
        // commitment (or decode) must report frame 0 as failed.
        let mut damaged = v2;
        damaged[0] ^= 0xFF;
        match audit_container(CODEC_LZ4, &damaged, 7, 8) {
            ContainerAudit::Audited { failed_frames, .. } => {
                assert!(failed_frames.contains(&0), "{failed_frames:?}");
            }
            other => panic!("expected audited container with failed frame, got {other:?}"),
        }

        assert!(matches!(
            audit_container(CODEC_LZ4, b"not a seekable container", 1, 4),
            ContainerAudit::Corrupt(_)
        ));
    }
}
