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
//! limnium.lock            single-writer advisory lock (#25); shared
//!                         in multi-host mode (#7)
//! catalog.lock            short product catalog critical section (#7)
//! journal.log             change journal (#16)
//! ```
//!
//! Multi-host (#7): `Vault::open` remains the exclusive single-writer
//! mode (daemon / offline CLI). `Vault::open_multi_host` takes a
//! *shared* advisory lock on `limnium.lock` so several hosts can
//! snapshot into the same vault concurrently: slab writes happen
//! outside any vault-wide lock (content-addressed, idempotent), the
//! engine CAS oplog commits index registrations, and the product
//! catalog is merged under the short `catalog.lock` critical section.
//!
//! Crash safety: slabs and their index registration are durable before
//! the thin snapshot manifest and catalog are written atomically; a
//! crash in between leaves at most an orphaned slab (reclaimable by
//! prune) or an unreferenced manifest — never a torn snapshot.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use limnifs_core::cursor::ManifestCursor;
use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::locator::LocatorEntry;
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query;
use limnifs_core::slab_hints::{SlabHintEntry, SlabHints, STORAGE_CLASS_COLD, STORAGE_CLASS_HOT};
use limnifs_core::slab_index::{SlabIndex, SlabIndexEntry};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::vault::{
    SnapshotSlabRegistration, VaultReverseIndex, VaultSlabRecord, VaultStore,
};
use limnifs_core::vault_crypto::{DropKeyring, VaultKey};
use limnifs_core::{parse_metadata_blob, verify};
use limnifs_format::{DropId, SlabId};
use limnifs_write::{WriteConfig, WriteProgress};
use serde::{Deserialize, Serialize};

use crate::compact::{
    encode_drop_id, CompactJournal, CompactJournalEntry, CompactReport, CompactSlab,
    OldSlabRemoval, RebuildOutcome,
};
use crate::cost::{self, CostConfig, CostsReport, PriceTable, StorageClass};
use crate::error::{Result, VaultError};
use crate::hydrate::HydrationCache;
use crate::locator::{LocatorRegistry, LocatorSlabSource, LocatorStatsSnapshot, TieredLocator};
use crate::lock::LockGuard;
use crate::multihost::{self, Catalog, CATALOG_FILE, SNAPSHOTS_DIR};
use crate::parity::PARITY_EXT;
use crate::restore::{materialize, RestoreOptions, RestoreReport};
use crate::retention::{keep_set, RetentionPolicy};
use crate::sealmeta::MetadataKey;
use crate::tier::{effective_class, CostEstimate, RetrievalTier, TierConfig};
use crate::tierpolicy::{
    self, HotCopyPolicy, TierApplyReport, TierClass, TierPlan, TierPolicy, TierSlab, TierState,
    TierSummary, TierTransferCostProjection, TierTransferFailure, TierTransferPlan, TierTransition,
    WarmBackEntry, WarmBackFailure, WarmBackReport, WarmBackSelect,
};
use crate::tombstone::{encode_slab_id, Tombstone, TombstoneManifest};
use crate::vault_config::VaultConfig;

const LOCK_FILE: &str = "limnium.lock";
const JOURNAL_FILE: &str = "journal.log";
const HYDRATION_DIR: &str = "hydration";
/// Default disk-backed hydration cache capacity (64 MiB).
pub const DEFAULT_HYDRATION_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;

/// Injectable clock (unix milliseconds) for deterministic tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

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
    /// Manifest signature sidecar name under `snapshots/`
    /// (`<manifest>.sig`); `None` for unsigned snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Regular files skipped by source exclusions (#157); omitted from
    /// serialization for snapshots taken without exclusions.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub excluded_files: u64,
    /// Logical bytes of the regular files skipped by source exclusions
    /// (#157).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub excluded_bytes: u64,
    /// Crash-consistency capture session recorded for this snapshot (#195):
    /// provider and outcome (`off`, `live` fallback, or `btrfs`/`zfs`/`lvm`
    /// snapshot created). Omitted for catalogs written before #195.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_session: Option<crate::snapshot_session::SnapshotSessionRecord>,
    /// Block-device / VM disk-image metadata recorded for device
    /// snapshots (#251): size, sector size, partition table and hash.
    /// Omitted for ordinary tree snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<crate::device::DeviceMetadata>,
    /// True when this snapshot holds disk-recovery output whose names
    /// and mtimes are untrusted (#335). Winner selection in
    /// `consolidate merge` never lets a recovered mtime outrank a
    /// trusted snapshot. Omitted for ordinary snapshots.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recovered: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u64(value: &u64) -> bool {
    *value == 0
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

pub(crate) fn decode_hex(text: &str) -> Result<Vec<u8>> {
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

/// Per-snapshot knobs. Carry-forward is the incremental engine's
/// stat-prefilter (#16): unchanged files are referenced without being
/// read.
#[derive(Clone, Debug)]
pub struct SnapshotOptions {
    pub carry_forward: bool,
    pub capture_extended_metadata: bool,
    /// `FastCDC` average chunk target in bytes (`None` = the chosen
    /// profile's chunker: 64 KiB for `balanced`, 128 KiB for
    /// `archive`/`max-ratio`). Larger chunks trade dedup granularity
    /// for snapshot speed; VM images and frequently-edited large files
    /// want 64–128 KiB.
    pub avg_chunk_size: Option<u32>,
    /// Engine compression profile (see [`crate::profile::PROFILES`]:
    /// `max-speed`, `balanced`, `competitive`, `web`, `embedded`,
    /// `max-ratio-fast`, `balanced-solid`, `max-ratio-seekable`,
    /// `archive`, `max-ratio-blocks`, `max-ratio`, `max-ratio-ultra`,
    /// `max-read`, `max-write`, `max-write-rw`, `max-read-rw`,
    /// `balanced-rw`). `None` picks the tier default (#273): `balanced`
    /// for active-tier snapshots, `archive` for archive-tier (cold)
    /// snapshots (see [`crate::profile::default_for_snapshot`]).
    pub profile: Option<String>,
    /// Advisory storage class for the snapshot's slabs (engine
    /// `slab_hints` constants: 0 hot, 1 warm, 2 cold; `None` =
    /// unhinted/hot). Drives per-tier cost accounting and cold-restore
    /// hints (#2, #59).
    pub slab_storage_class: Option<u8>,
    /// Ed25519 signing identity for the thin manifest; `None` leaves
    /// snapshots unsigned (legacy-compatible).
    pub signing: Option<crate::vaultkeys::SigningIdentity>,
    /// External (KMS-held) ML-DSA-87 signer (#293): signs the thin
    /// manifest through the external-key handle, writing a version-3
    /// `.limsig` sidecar carrying the non-secret key reference. The
    /// private key never enters Limnium and verification works offline.
    pub external_signing: Option<crate::externalkeys::ExternalSignerRecord>,
    /// Optional second identity for a dual-signature transition window
    /// (#292): the manifest sidecar carries both `.limsig` blobs so old
    /// and new verification keys accept the same manifest.
    pub transition_signing: Option<crate::vaultkeys::SigningIdentity>,
    /// Exclusion rules applied to this snapshot (#157): matching paths
    /// and oversized/undersized files never enter the snapshot. Empty
    /// by default (the snapshot path is unchanged).
    pub exclusions: crate::exclusions::ExclusionRules,
    /// Linux crash-consistency snapshot policy (#195): `auto`, `btrfs`,
    /// `zfs:<cmd>`, `lvm:<cmd>`, or `off`; `None` uses the platform default
    /// (`auto` on Linux, `off` elsewhere).
    pub snapshot_policy: Option<String>,
    /// Windows VSS crash-consistency policy (#194): `required`,
    /// `preferred`, or `off`. `None` requests no Windows VSS session at
    /// this API layer (the CLI and daemon default to `preferred` on
    /// Windows).
    pub windows_vss: Option<String>,
    /// Mark the snapshot as disk-recovery output whose names and mtimes
    /// are untrusted (#335). Recorded on the catalog entry and surfaced
    /// in consolidate reports.
    pub recovered: bool,
    /// Override the single-snapshot memory budget in bytes. `None`
    /// uses the host-derived safe default (a quarter of physical RAM,
    /// clamped to 512 MiB–8 GiB). The engine retains new compressed
    /// slabs in memory until assembly, so snapshots whose worst-case
    /// working set exceeds this budget are refused before any engine
    /// write starts.
    pub memory_budget_bytes: Option<u64>,
    /// Catalog source identity override for staged batch snapshots:
    /// the walked tree lives in a staging mirror while catalog entries
    /// and carry-forward lookup must belong to the original source.
    /// `None` records the canonical path of `source`.
    pub source_override: Option<PathBuf>,
    /// Internal bounded-batch hint: `(files, logical_bytes)` of the new
    /// content in an incremental staged snapshot. Carry-forward
    /// references the rest of the tree without reading or compressing
    /// it, so the memory guard checks this new-content working set
    /// instead of the whole accumulated tree. `None` checks the whole
    /// walked tree.
    pub memory_guard_new_content: Option<(u64, u64)>,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            carry_forward: true,
            capture_extended_metadata: true,
            avg_chunk_size: None,
            profile: None,
            slab_storage_class: None,
            signing: None,
            external_signing: None,
            transition_signing: None,
            exclusions: crate::exclusions::ExclusionRules::default(),
            snapshot_policy: None,
            windows_vss: None,
            recovered: false,
            memory_budget_bytes: None,
            source_override: None,
            memory_guard_new_content: None,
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

/// Outcome of the engine write phase of one snapshot: the thin
/// manifest plus the root and fresh-slab/drop counts to record.
struct SnapshotWrite {
    thin_manifest: Vec<u8>,
    root: [u8; 32],
    new_slabs: u64,
    new_drops: u64,
}

/// Inputs for the unsealed snapshot write path.
struct PlainSnapshot<'a> {
    source: &'a Path,
    tag: &'a str,
    opts: &'a SnapshotOptions,
    on_progress: &'a mut dyn FnMut(SnapshotProgress) -> bool,
    started: u64,
    source_key: String,
    prev_bytes: Option<Vec<u8>>,
    config: WriteConfig,
    files_total: u64,
    bytes_total: u64,
    excluded: crate::exclusions::ExcludedCounts,
    session_record: crate::snapshot_session::SnapshotSessionRecord,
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
    /// Bytes of tombstoned slabs still awaiting their billable horizon.
    pub pending_reclaim_bytes: u64,
    /// Number of tombstoned slabs awaiting GC.
    pub tombstones: usize,
    /// Bytes live in each storage class (effective: unhinted = hot).
    pub hot_bytes: u64,
    pub warm_bytes: u64,
    pub cold_bytes: u64,
    /// Parsed `vault.toml` (#4); defaults when the file is absent.
    pub vault_config: VaultConfig,
    /// Tier schedule, effective bytes per class, and monthly cost
    /// projection (#18).
    pub tiers: TierSummary,
}

#[allow(clippy::struct_excessive_bools)] // independent mode/lock flags
pub struct Vault {
    dir: PathBuf,
    store: VaultStore,
    catalog: Catalog,
    _lock: LockGuard,
    multi_host: bool,
    tier: TierConfig,
    max_retrieval_tier: Option<RetrievalTier>,
    registry: LocatorRegistry,
    hydration: Arc<HydrationCache>,
    clock: Clock,
    /// Engine vault key for sealing/opening drops (#5); `None` for an
    /// unencrypted vault or an encrypted vault that has not been
    /// unlocked with a recipient identity yet.
    master_key: Option<VaultKey>,
    /// Master-key-derived metadata key (#253) used to seal/read
    /// `snapshots/*.lim` and `catalog.json` when metadata sealing is
    /// enabled; set by [`Vault::unlock_with_identity`] or
    /// [`Vault::set_metadata_key`].
    metadata_key: Option<MetadataKey>,
    /// Per-drop key ring for drops sealed with per-drop key envelopes
    /// (#498, #201); `None` until [`Vault::unlock_with_identity`] loads
    /// it (or when the vault has no `drop-keys/` directory).
    drop_keyring: Option<DropKeyring>,
    /// Recipient identity supplied at unlock, kept only to refresh the
    /// per-drop key ring after a per-drop snapshot writes new envelopes.
    unlock_identity: Option<crate::vaultkeys::RecipientIdentity>,
    /// Cached `keys/state.json` `per_drop_keys` mode (#201): new
    /// snapshots seal each drop with its own key envelope.
    per_drop_keys: bool,
    /// Cached `keys/state.json` `metadata_sealed` flag (#253).
    metadata_sealed: bool,
    /// True when `catalog.json` is a sealed envelope that has not been
    /// decrypted yet (opened without a recipient identity). Reads fail
    /// closed until [`Vault::unlock_with_identity`] supplies the key.
    catalog_locked: bool,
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

/// Verify `ids` through `source`, keeping each failed drop's error
/// reason alongside the engine report so reports name the offending
/// slab (engine decode/open errors carry the slab id).
fn verify_with_reasons(
    source: &dyn limnifs_core::slab_source::SlabSource,
    ids: &[DropId],
) -> (verify::VerifyReport, Vec<String>) {
    let mut report = verify::VerifyReport::default();
    let mut reasons = Vec::new();
    for id in ids {
        match verify::verify_drop(source, id) {
            Ok(len) => {
                report.verified += 1;
                report.plaintext_bytes += len;
            }
            Err(e) => {
                report.failed.push(*id);
                reasons.push(e.to_string());
            }
        }
    }
    (report, reasons)
}

/// Render one verify failure naming the drop and its slab id.
pub(crate) fn format_verify_failure(drop: &DropId, slab: Option<SlabId>, reason: &str) -> String {
    let drop_text = drop.to_text();
    match slab {
        Some(slab) => {
            let slab_text = encode_slab_id(&slab);
            if reason.contains(&slab_text) {
                format!("{drop_text}: {reason}")
            } else {
                format!("{drop_text} (slab {slab_text}): {reason}")
            }
        }
        None => format!("{drop_text}: {reason}"),
    }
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

/// Sealing mode for an encrypted snapshot write (#201).
enum SnapshotSeal {
    /// Vault-level master key (`commit_vault_snapshot_with_key`).
    Master(VaultKey),
    /// Per-drop key envelopes (`commit_vault_snapshot_with_drop_keys`)
    /// wrapped to the vault's X25519 recipient public keys.
    PerDrop(Vec<[u8; 32]>),
    /// Hybrid per-drop key envelopes
    /// (`commit_vault_snapshot_with_hybrid_drop_keys`) wrapped to the
    /// vault's `MLKEM768-X25519` recipient public keys.
    PerDropHybrid(Vec<limnifs_core::key_wrap_pq::HybridPublicKey>),
}

impl Vault {
    /// Create (or open) the vault at `dir`, taking the exclusive
    /// single-writer lock (`limnium.lock`).
    ///
    /// This is the daemon / offline CLI mode (#25). For concurrent
    /// snapshot writers sharing one vault across hosts, use
    /// [`Vault::open_multi_host`] (#7).
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with_mode(dir, false)
    }

    /// Create (or open) the vault at `dir` in shared multi-host mode
    /// (#7): several hosts (processes) may snapshot into the vault
    /// concurrently.
    ///
    /// The vault's `limnium.lock` is taken in **shared** mode (so an
    /// exclusive daemon/CLI owner still blocks multi-host writers),
    /// slab writes happen outside any vault-wide lock, index
    /// registrations commit through the engine's generation CAS, and
    /// the product catalog is merged under the short `catalog.lock`.
    /// Destructive maintenance (prune/gc) still expects quiescent
    /// writers and is not coordinated across hosts.
    pub fn open_multi_host(dir: &Path) -> Result<Self> {
        Self::open_with_mode(dir, true)
    }

    /// Alias for [`Vault::open_multi_host`].
    pub fn open_shared(dir: &Path) -> Result<Self> {
        Self::open_multi_host(dir)
    }

    fn open_with_mode(dir: &Path, multi_host: bool) -> Result<Self> {
        fs::create_dir_all(dir)?;
        fs::create_dir_all(dir.join(SNAPSHOTS_DIR))?;
        let lock_path = dir.join(LOCK_FILE);
        let lock = if multi_host {
            LockGuard::acquire_shared(&lock_path)?
        } else {
            let lock = LockGuard::acquire(&lock_path)?;
            // The engine's `vault.lock` is a create-new marker removed
            // only by Drop, so a SIGKILL mid-commit leaves it behind.
            // We hold the product exclusive single-writer lock, so any
            // leftover marker is from a dead process and must not
            // block crash recovery. (Multi-host mode shares the lock
            // with other live hosts, so it cannot clear it blindly.)
            let _ = fs::remove_file(dir.join("vault.lock"));
            lock
        };
        let store = VaultStore::open(dir)?;
        let sealed_state = crate::vaultkeys::vault_metadata_sealed(dir)?;
        let catalog_envelope = multihost::catalog_is_sealed(dir)?;
        let catalog_present = dir.join(CATALOG_FILE).exists();
        if sealed_state && catalog_present && !catalog_envelope {
            return Err(VaultError::Corrupt(
                "vault metadata is sealed but catalog.json is plaintext (tampered or downgraded)"
                    .to_string(),
            ));
        }
        if sealed_state && !catalog_present {
            return Err(VaultError::Corrupt(
                "vault metadata is sealed but catalog.json is missing".to_string(),
            ));
        }
        // A sealed catalog envelope cannot be decrypted until a
        // recipient identity is supplied via `unlock_with_identity`;
        // defer it rather than failing `Vault::open` before unlock.
        let catalog_locked = catalog_envelope;
        let mut catalog = if catalog_locked {
            Catalog::empty()
        } else {
            multihost::load_catalog_with_key(dir, None)?
        };
        if !catalog_present && !sealed_state {
            // First open creates the catalog under the short catalog
            // lock, re-reading first so a concurrent first open (or a
            // commit that raced the initial probe) is never
            // overwritten with an empty catalog.
            let _guard = multihost::CatalogLock::acquire(dir)?;
            if dir.join(CATALOG_FILE).exists() {
                catalog = multihost::load_catalog_with_key(dir, None)?;
            } else {
                multihost::save_catalog(dir, &catalog)?;
            }
        }
        let tier = TierConfig::load(dir)?;
        let max_retrieval_tier = tier.max_retrieval_tier;
        let hydration = Arc::new(HydrationCache::open(
            &dir.join(HYDRATION_DIR),
            DEFAULT_HYDRATION_CAPACITY_BYTES,
        )?);
        let vault = Self {
            dir: dir.to_path_buf(),
            store,
            catalog,
            _lock: lock,
            multi_host,
            tier,
            max_retrieval_tier,
            registry: LocatorRegistry::for_vault(dir),
            hydration,
            clock: Arc::new(now_ms),
            master_key: None,
            metadata_key: None,
            drop_keyring: None,
            unlock_identity: None,
            per_drop_keys: false,
            metadata_sealed: sealed_state,
            catalog_locked,
        };
        vault.sync_provider_ledger();
        if !multi_host && !vault.catalog_locked {
            // Crash recovery (#4): a manifest file written before the
            // catalog commit is an uncommitted snapshot — drop it so
            // the vault's on-disk state matches the committed catalog.
            // In multi-host mode another host may be between its
            // manifest write and catalog commit, so cleanup is unsafe
            // (the exclusive/shared lock keeps single-host cleanup
            // disjoint from any live shared writer).
            vault.remove_unreferenced_manifests();
        }
        Ok(vault)
    }

    /// Whether this vault was opened in shared multi-host mode (#7).
    #[must_use]
    pub const fn is_multi_host(&self) -> bool {
        self.multi_host
    }

    /// Refresh the in-memory vault registry and snapshot catalog from
    /// disk, merging any snapshots/catalog rows other hosts committed
    /// since the last refresh (#7). Cheap when unchanged (two engine
    /// size stats plus a catalog read only when the JSON changed).
    ///
    /// Multi-host readers call this to see snapshots written by other
    /// hosts; `snapshot` and the read paths (`verify`, `restore`,
    /// `cat`, `sync`, `scrub`) do it automatically in shared mode.
    pub fn refresh(&mut self) -> Result<()> {
        self.ensure_catalog_unlocked()?;
        self.store.refresh()?;
        multihost::refresh_catalog_with_key(
            &self.dir,
            &mut self.catalog,
            self.metadata_key.as_ref(),
        )?;
        Ok(())
    }

    /// Fail closed when `catalog.json` is sealed and no metadata key has
    /// been supplied yet (vault opened without a recipient identity).
    ///
    /// # Errors
    ///
    /// Returns a clear [`VaultError::Corrupt`] when the sealed catalog
    /// has not been unlocked.
    pub fn ensure_catalog_unlocked(&self) -> Result<()> {
        if self.catalog_locked {
            return Err(VaultError::Corrupt(
                "vault metadata is sealed: provide a recipient identity (--identity or $LIMNIUM_IDENTITY) to read snapshot metadata"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Whether the vault's sealed catalog is still awaiting a key.
    #[must_use]
    pub const fn is_catalog_locked(&self) -> bool {
        self.catalog_locked
    }

    /// Whether this vault has opt-in sealed metadata (#253).
    #[must_use]
    pub const fn metadata_sealed(&self) -> bool {
        self.metadata_sealed
    }

    /// Remove `.lim` manifest files under `snapshots/` that no catalog
    /// entry references (crash remnants from an uncommitted snapshot).
    fn remove_unreferenced_manifests(&self) {
        if self.catalog_locked {
            return;
        }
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

    /// The vault's tier / placement configuration.
    #[must_use]
    pub fn tier_config(&self) -> &TierConfig {
        &self.tier
    }

    /// Replace and persist the tier config (`<vault>/tier.json`).
    pub fn set_tier_config(&mut self, config: TierConfig) -> Result<()> {
        config.validate()?;
        config.save(&self.dir)?;
        self.max_retrieval_tier = config.max_retrieval_tier;
        self.tier = config;
        Ok(())
    }

    /// Runtime override for the retrieval-tier ceiling (CLI
    /// `--max-retrieval-tier`); `None` falls back to the configured
    /// value.
    pub fn set_max_retrieval_tier(&mut self, ceiling: Option<RetrievalTier>) {
        self.max_retrieval_tier = ceiling;
    }

    /// Effective retrieval-tier ceiling: runtime override, then config.
    #[must_use]
    pub fn effective_max_retrieval_tier(&self) -> Option<RetrievalTier> {
        self.max_retrieval_tier.or(self.tier.max_retrieval_tier)
    }

    /// Register a locator backend (e.g. a mocked deep archive in tests).
    pub fn register_locator(&mut self, backend: Arc<dyn TieredLocator>, tier: RetrievalTier) {
        self.registry.register(backend, tier);
    }

    /// The locator registry (shared per-tier stats included).
    #[must_use]
    pub fn registry(&self) -> &LocatorRegistry {
        &self.registry
    }

    /// Per-tier locator access counters since the vault opened.
    #[must_use]
    pub fn locator_stats(&self) -> LocatorStatsSnapshot {
        self.registry.stats()
    }

    /// Provider endpoint configuration (`<vault>/providers.json`).
    pub fn provider_config(&self) -> Result<crate::provider_route::ProviderConfig> {
        crate::provider_route::ProviderConfig::load(&self.dir)
    }

    /// Replace and persist the provider configuration (rebuilds the
    /// provider router and refreshes the stored-bytes egress ledger).
    pub fn set_provider_config(
        &mut self,
        config: &crate::provider_route::ProviderConfig,
    ) -> Result<()> {
        config.validate()?;
        config.save(&self.dir)?;
        let book = CostConfig::load(&self.dir)?.price_book();
        let router = crate::provider_route::ProviderRouter::from_config(&self.dir, config, &book)?;
        router.load_usage(&self.dir)?;
        self.registry.set_provider_router(router);
        self.sync_provider_ledger();
        Ok(())
    }

    /// Register an in-process provider transport (tests / mocks).
    pub fn register_provider(&mut self, provider: std::sync::Arc<dyn crate::cost::SlabProvider>) {
        self.registry.register_provider(provider);
        self.sync_provider_ledger();
    }

    /// Apply transfer bandwidth limits and pause windows to routed
    /// provider transfers (#97). The limiter is shared by every
    /// provider read/write through this vault.
    pub fn set_rate_limits(&mut self, limits: &crate::ratelimit::RateLimitConfig) -> Result<()> {
        let limiter = std::sync::Arc::new(crate::ratelimit::RateLimiter::from_config(limits)?);
        self.registry.set_provider_limiter(limiter);
        Ok(())
    }

    /// Per-provider routed-read counters since the vault opened.
    #[must_use]
    pub fn provider_stats(
        &self,
    ) -> std::collections::BTreeMap<String, crate::provider_route::ProviderUsage> {
        self.registry.provider_stats()
    }

    /// Month-to-date provider egress ledger snapshot.
    #[must_use]
    pub fn provider_ledger(&self) -> crate::cost::EgressLedger {
        self.registry.provider_ledger()
    }

    /// Refresh the router's stored-bytes ledger from the vault's slab
    /// replicas (the free-egress allowance base for read routing).
    ///
    /// Computed from local slab sidecars only: opening a manifest-only
    /// vault must not perform network I/O (remote slab lengths would
    /// need HEAD/GetObject probes on every command). When any slab has
    /// no local sidecar, the persisted ledger loaded from
    /// `provider-usage.json` is kept; cost/tier projections still
    /// resolve remote lengths on demand through [`Self::slab_size_bytes`].
    pub(crate) fn sync_provider_ledger(&self) {
        let mut stored: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let Some(size) = self.local_slab_size_bytes(record) else {
                return;
            };
            for uri in &record.locators {
                if let Some((provider, _)) = crate::provider_route::parse_provider_locator(uri) {
                    *stored.entry(provider.to_string()).or_insert(0) += size;
                }
            }
        }
        self.registry.set_provider_stored_bytes(stored);
    }

    /// Slab size from an existing local `file:` sidecar, without any
    /// network probe.
    fn local_slab_size_bytes(&self, record: &VaultSlabRecord) -> Option<u64> {
        for uri in &record.locators {
            if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
                let path = self.dir.join(name);
                if let Ok(meta) = fs::metadata(&path) {
                    return Some(meta.len());
                }
            }
        }
        None
    }

    /// Snapshot of each slab's locator list and storage class.
    pub fn slab_locators(&self) -> Vec<(limnifs_format::SlabId, Vec<String>, Option<u8>)> {
        self.store
            .index
            .slab_ids()
            .into_iter()
            .filter_map(|id| {
                let record = self.store.index.slab_record(&id)?;
                Some((id, record.locators.clone(), record.storage_class))
            })
            .collect()
    }

    /// Copy every slab to the listed providers and record provider
    /// replica locators in the vault index (#20).
    pub fn place_provider_replicas(
        &mut self,
        provider_ids: &[String],
    ) -> Result<crate::provider_route::ProviderPlacementReport> {
        let report = crate::provider_route::place_replicas(self, provider_ids)?;
        self.sync_provider_ledger();
        Ok(report)
    }

    /// The vault's disk-backed hydration cache.
    #[must_use]
    pub fn hydration_cache(&self) -> Arc<HydrationCache> {
        Arc::clone(&self.hydration)
    }

    /// Install an injectable clock (unix ms) for deterministic tests.
    pub fn set_clock(&mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) {
        self.clock = Arc::new(clock);
    }

    pub(crate) fn clock_ms(&self) -> u64 {
        (self.clock)()
    }

    /// The vault master key attached to this handle, if any.
    #[must_use]
    pub fn master_key(&self) -> Option<&VaultKey> {
        self.master_key.as_ref()
    }

    /// Attach (or clear) the engine vault key used to seal snapshots
    /// and open sealed drops (#5).
    pub fn set_master_key(&mut self, key: Option<VaultKey>) {
        self.master_key = key;
    }

    /// The per-drop key ring loaded at unlock, if the vault has
    /// per-drop key envelopes.
    #[must_use]
    pub fn drop_keyring(&self) -> Option<&DropKeyring> {
        self.drop_keyring.as_ref()
    }

    /// Whether new snapshots seal drops with per-drop key envelopes
    /// (`keys/state.json` `per_drop_keys`, #201).
    #[must_use]
    pub const fn per_drop_keys(&self) -> bool {
        self.per_drop_keys
    }

    /// Reload the per-drop key ring after a per-drop snapshot wrote new
    /// `.lkey` envelopes (the unlock identity is held for this).
    fn refresh_drop_keyring(&mut self) -> Result<()> {
        let Some(identity) = self.unlock_identity.as_ref() else {
            return Ok(());
        };
        let store = crate::vaultkeys::VaultKeyStore::new(&self.dir);
        self.drop_keyring = if self.per_drop_keys || store.has_drop_key_envelopes()? {
            Some(store.load_drop_keyring(identity)?)
        } else {
            None
        };
        Ok(())
    }

    /// Attach the engine vault key (builder form).
    #[must_use]
    pub fn with_master_key(mut self, key: VaultKey) -> Self {
        self.master_key = Some(key);
        self
    }

    /// The metadata sealing key (#253), if the vault was unlocked with
    /// a recipient identity or one was attached explicitly.
    #[must_use]
    pub fn metadata_key(&self) -> Option<&MetadataKey> {
        self.metadata_key.as_ref()
    }

    /// Attach (or clear) the metadata sealing key (#253) explicitly.
    pub fn set_metadata_key(&mut self, key: Option<MetadataKey>) {
        self.metadata_key = key;
    }

    /// Attach the metadata sealing key (builder form).
    #[must_use]
    pub fn with_metadata_key(mut self, key: MetadataKey) -> Self {
        self.metadata_key = Some(key);
        self
    }

    /// Attach the metadata sealing key and reload a deferred sealed
    /// catalog (or refresh the catalog once the vault is known sealed).
    /// Unlike [`Vault::unlock_with_identity`] this does not need the
    /// engine vault key. Used by read paths that already hold the
    /// metadata key (e.g. the serve browser portal).
    ///
    /// # Errors
    ///
    /// Returns a sealed-metadata error when the catalog cannot be
    /// decrypted (wrong key or tampered envelope).
    pub fn unlock_with_metadata_key(&mut self, key: MetadataKey) -> Result<()> {
        self.metadata_key = Some(key);
        self.metadata_sealed = crate::vaultkeys::vault_metadata_sealed(&self.dir)?;
        if self.catalog_locked || self.metadata_sealed {
            self.catalog = multihost::load_catalog_with_key(&self.dir, self.metadata_key.as_ref())?;
            self.catalog_locked = false;
            if !self.multi_host {
                self.remove_unreferenced_manifests();
            }
        }
        Ok(())
    }

    /// Derive the metadata key from a raw 32-byte master key and attach
    /// it (builder form) — convenience for callers that construct the
    /// engine [`VaultKey`] from known master bytes.
    #[must_use]
    pub fn with_metadata_master_key(mut self, master_key: &[u8; 32]) -> Self {
        self.metadata_key = Some(MetadataKey::derive_from_master(master_key));
        self
    }

    /// Whether the vault has configured encryption keys (engine
    /// `vault.key` envelope file or legacy `keys/state.json`).
    #[must_use]
    pub fn has_encryption_keys(&self) -> bool {
        self.dir
            .join(limnifs_core::vault_crypto::VAULT_KEY_FILE)
            .exists()
            || crate::vaultkeys::VaultKeyStore::new(&self.dir)
                .state_path()
                .exists()
    }

    /// Unlock the vault master key with a recipient identity. Plain
    /// (unencrypted) vaults are a no-op. `--identity` /
    /// `$LIMNIUM_IDENTITY` and the daemon config feed this.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is encrypted and `identity` is
    /// not a current recipient or its envelope fails to unwrap.
    pub fn unlock_with_identity(
        &mut self,
        identity: &crate::vaultkeys::RecipientIdentity,
    ) -> Result<()> {
        if !self.has_encryption_keys() {
            return Ok(());
        }
        let store = crate::vaultkeys::VaultKeyStore::new(&self.dir);
        let key = store.load_vault_key(identity)?;
        let master = store.unwrap(identity)?.master_key;
        let metadata_key = store.derive_metadata_key(identity)?;
        self.master_key = Some(key);
        self.per_drop_keys = store.per_drop_keys()?;
        self.drop_keyring = if self.per_drop_keys || store.has_drop_key_envelopes()? {
            Some(store.load_drop_keyring(identity)?)
        } else {
            None
        };
        self.unlock_identity = Some(identity.clone());
        self.hydration.set_seal_key(Some(&master));
        self.metadata_key = Some(metadata_key);
        self.metadata_sealed = store.metadata_sealed()?;
        if self.catalog_locked || self.metadata_sealed {
            self.catalog = multihost::load_catalog_with_key(&self.dir, self.metadata_key.as_ref())?;
            self.catalog_locked = false;
            if !self.multi_host {
                self.remove_unreferenced_manifests();
            }
        }
        Ok(())
    }

    /// Load a recipient identity file and unlock the vault with it.
    ///
    /// # Errors
    ///
    /// Propagates identity-file or unlock errors.
    pub fn unlock_with_identity_path(&mut self, identity: &Path) -> Result<()> {
        let identity = crate::vaultkeys::RecipientIdentity::load(identity)?;
        self.unlock_with_identity(&identity)
    }

    /// Whether the vault master key is bound to a hardware key (#204).
    ///
    /// # Errors
    ///
    /// Returns an error if `keys/state.json` is malformed.
    pub fn has_hardware_custody(&self) -> Result<bool> {
        Ok(crate::vaultkeys::VaultKeyStore::new(&self.dir)
            .custody_state()?
            .is_some())
    }

    /// Unlock the vault master key through the hardware key custodied
    /// on this device (#204). Plain vaults and software-custody vaults
    /// are a no-op (software vaults still need `--identity`).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is hardware-bound but the
    /// hardware key is unavailable or cannot unwrap `vault.key`.
    pub fn unlock_with_custody(&mut self) -> Result<()> {
        if !self.has_encryption_keys() {
            return Ok(());
        }
        let store = crate::vaultkeys::VaultKeyStore::new(&self.dir);
        if store.custody_state()?.is_none() {
            return Ok(());
        }
        let key = store.load_vault_key_with_custody()?;
        let master = store.unwrap_with_custody()?.master_key;
        let metadata_key = store.derive_metadata_key_with_custody()?;
        self.master_key = Some(key);
        self.hydration.set_seal_key(Some(&master));
        self.metadata_key = Some(metadata_key);
        self.metadata_sealed = store.metadata_sealed()?;
        if self.catalog_locked || self.metadata_sealed {
            self.catalog = multihost::load_catalog_with_key(&self.dir, self.metadata_key.as_ref())?;
            self.catalog_locked = false;
            if !self.multi_host {
                self.remove_unreferenced_manifests();
            }
        }
        Ok(())
    }

    /// Fail closed when the vault is encrypted but no key is attached.
    pub(crate) fn require_key_for_encrypted(&self, action: &str) -> Result<()> {
        if self.master_key.is_none() && self.has_encryption_keys() {
            return Err(VaultError::Corrupt(format!(
                "vault is encrypted: provide a recipient identity (--identity or $LIMNIUM_IDENTITY) to {action}"
            )));
        }
        Ok(())
    }

    /// Every slab id in the vault index, ascending.
    #[must_use]
    pub fn slab_ids(&self) -> Vec<SlabId> {
        self.store.index.slab_ids()
    }

    /// Slab ids referenced by snapshot `seq`'s manifest, ascending and
    /// deduplicated. Unmapped drops (no slab owner in the index) are
    /// skipped; a missing or corrupt manifest is an error.
    pub fn snapshot_slab_ids(&mut self, seq: u64) -> Result<Vec<SlabId>> {
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        let drops = crate::restore::drop_universe(&blob, root_inode)?;
        let mut slabs: std::collections::BTreeSet<SlabId> = std::collections::BTreeSet::new();
        for drop in drops {
            if let Some(slab_id) = self.store.index.slab_of(drop.as_bytes()) {
                slabs.insert(slab_id);
            }
        }
        Ok(slabs.into_iter().collect())
    }

    /// Sorted, deduplicated drop ids referenced by snapshot `seq`
    /// (default: latest). Returns an empty vector when the vault has no
    /// snapshots.
    pub fn snapshot_drop_ids(&self, seq: Option<u64>) -> Result<Vec<DropId>> {
        self.ensure_catalog_unlocked()?;
        let Some(latest) = self.latest() else {
            return Ok(Vec::new());
        };
        let seq = seq.unwrap_or(latest.seq);
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        let mut drops = crate::restore::drop_universe(&blob, root_inode)?;
        drops.sort_unstable();
        drops.dedup();
        Ok(drops)
    }

    /// The slab that owns `drop_id` in the vault index, if any.
    #[must_use]
    pub fn slab_for_drop(&self, drop_id: &DropId) -> Option<SlabId> {
        self.store.index.slab_of(drop_id.as_bytes())
    }

    /// Whether `drop_id` is registered in the vault index (any locator).
    #[must_use]
    pub fn has_drop(&self, drop_id: &DropId) -> bool {
        self.store.index.slab_of(drop_id.as_bytes()).is_some()
    }

    /// Build an engine `SlabStore` over the local `file:` slab sidecars
    /// that hold any of `drops`, together with the subset of `drops`
    /// that has a local slab copy. Drops whose slab is remote-only (or
    /// unregistered) are omitted so callers can report them as skipped
    /// rather than failing the whole read.
    pub(crate) fn local_slab_store_for_drops(
        &self,
        drops: &[DropId],
    ) -> Result<(SlabStore, Vec<DropId>)> {
        let mut entries: Vec<SlabIndexEntry> = Vec::new();
        let mut seen: std::collections::BTreeSet<SlabId> = std::collections::BTreeSet::new();
        let mut local_drops = Vec::new();
        for drop_id in drops {
            let Some(slab_id) = self.store.index.slab_of(drop_id.as_bytes()) else {
                continue;
            };
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let Some(locator) = record
                .locators
                .iter()
                .find(|uri| limnifs_core::locator::local_sidecar_name(uri).is_ok())
            else {
                continue;
            };
            let name = limnifs_core::locator::local_sidecar_name(locator)
                .map_err(|error| VaultError::Corrupt(format!("slab locator: {error}")))?;
            if !self.dir.join(name).is_file() {
                continue;
            }
            if seen.insert(slab_id) {
                entries.push(SlabIndexEntry {
                    slab_id,
                    locators: vec![LocatorEntry {
                        uri: locator.clone(),
                    }],
                });
            }
            local_drops.push(*drop_id);
        }
        let index = SlabIndex { entries };
        let store = SlabStore::load_mmap_in(&self.dir, &index)?;
        Ok((store, local_drops))
    }

    /// A slab's recorded storage class (`None` = unhinted/hot).
    #[must_use]
    pub fn slab_storage_class(&self, slab_id: &SlabId) -> Option<u8> {
        self.store
            .index
            .slab_record(slab_id)
            .and_then(|record| record.storage_class)
    }

    /// Re-point a slab to new locators / storage class, preserving its
    /// drop mappings (the migration / test setup path for tiered
    /// placement).
    pub fn set_slab_placement(
        &mut self,
        slab_id: &SlabId,
        locators: Vec<String>,
        storage_class: Option<u8>,
    ) -> Result<()> {
        if self.store.index.slab_record(slab_id).is_none() {
            return Err(VaultError::Corrupt(format!(
                "unknown slab {}",
                encode_slab_id(slab_id)
            )));
        }
        let mut drops: Vec<[u8; 32]> = Vec::new();
        self.store.index.for_each_drop(&mut |drop_id, owner| {
            if owner == *slab_id {
                drops.push(*drop_id);
            }
        });
        drops.sort_unstable();
        self.store.apply_prune(&[], &[*slab_id])?;
        self.store.register_slab(
            *slab_id,
            VaultSlabRecord {
                locators,
                storage_class,
            },
            &drops,
        )?;
        self.store.checkpoint()?;
        Ok(())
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
    /// `on_progress` receives [`SnapshotProgress`] updates while files
    /// are compressed and returns `true` to continue or `false` to
    /// cancel. A cancelled run returns [`VaultError::Cancelled`] and
    /// leaves the vault untouched — no manifest, no catalog entry, no
    /// new slab; prior snapshots remain restorable.
    #[allow(clippy::too_many_lines)] // lock/sealing checks keep the snapshot flow in one place
    pub fn snapshot_with_progress(
        &mut self,
        source: &Path,
        tag: &str,
        opts: &SnapshotOptions,
        on_progress: &mut dyn FnMut(SnapshotProgress) -> bool,
    ) -> Result<SnapshotEntry> {
        self.ensure_catalog_unlocked()?;
        let started = self.clock_ms();
        self.require_key_for_encrypted("snapshot")?;
        // Multi-host (#7): merge other writers' index entries and
        // catalog rows before choosing the carry-forward base and
        // consulting the drop registry.
        if self.multi_host {
            self.refresh()?;
        }
        let source_key = opts
            .source_override
            .as_deref()
            .map_or_else(|| canonical_key(source), canonical_key);
        let policy = crate::snapshot_session::resolve_policy(opts.snapshot_policy.as_deref())?;
        let windows_policy =
            crate::snapshot_session::resolve_windows_policy(opts.windows_vss.as_deref())?;
        let session = if opts.snapshot_policy.is_none() && opts.windows_vss.is_some() {
            crate::snapshot_session::begin_windows(source, &windows_policy, started)?
        } else {
            crate::snapshot_session::begin(
                source,
                &policy,
                &crate::snapshot_session::SystemRunner,
                started,
            )?
        };
        let read_source = session.read_path().to_path_buf();
        let session_record = session.record().clone();
        let result = (|| -> Result<SnapshotEntry> {
            let prev_bytes = self.previous_manifest(&source_key)?;
            let mut config = snapshot_config(opts, &self.tier)?;
            let inline_threshold = u64::from(config.defaults.inline_threshold);
            // Source exclusions (#157): mirror the included subset of the
            // source into a staging tree the engine writer can walk. With
            // no exclusions configured the source is walked directly,
            // exactly as before.
            let staged = if opts.exclusions.is_empty() {
                None
            } else {
                Some(crate::exclusions::StagedTree::prepare(
                    &read_source,
                    &opts.exclusions,
                )?)
            };
            if staged.is_some() {
                // A staged mirror's directories are freshly created inodes:
                // their birthtime cannot be reproduced (Linux cannot set it
                // at all), so extended-metadata capture would make the
                // manifest root differ between two snapshots of the same
                // unchanged source (#157 determinism). Permissions, mtimes
                // and contents still mirror the source.
                config.capture_extended_metadata = false;
            }
            let excluded = staged
                .as_ref()
                .map_or_else(crate::exclusions::ExcludedCounts::default, |tree| {
                    tree.counts()
                });
            let write_root = staged
                .as_ref()
                .map_or(read_source.as_path(), crate::exclusions::StagedTree::root);
            let (files_total, bytes_total, logical_bytes, regular_files) =
                scan_snapshot_totals(write_root, inline_threshold);
            let memory_budget_bytes = opts
                .memory_budget_bytes
                .unwrap_or_else(crate::policy::default_snapshot_memory_budget_bytes);
            let (guard_files, guard_logical) = opts
                .memory_guard_new_content
                .unwrap_or((regular_files, logical_bytes));
            let worst_case_bytes =
                crate::policy::snapshot_worst_case_memory_bytes(guard_logical, guard_files);
            if worst_case_bytes > memory_budget_bytes {
                let display_source = opts.source_override.as_deref().unwrap_or(source);
                return Err(VaultError::MemoryBudgetExceeded {
                    source_path: display_source.display().to_string(),
                    worst_case_bytes,
                    budget_bytes: memory_budget_bytes,
                });
            }
            if !on_progress(SnapshotProgress {
                files_done: 0,
                files_total,
                bytes_done: 0,
                bytes_total,
            }) {
                return Err(VaultError::Cancelled);
            }
            if let Some(seal) = self.snapshot_seal()? {
                let written = self.write_snapshot_sealed(
                    write_root,
                    prev_bytes.as_deref(),
                    &config,
                    opts,
                    &seal,
                )?;
                let _ = on_progress(SnapshotProgress {
                    files_done: files_total,
                    files_total,
                    bytes_done: bytes_total,
                    bytes_total,
                });
                let catalog_lock = multihost::CatalogLock::acquire(&self.dir)?;
                let entry = self.record_snapshot_locked(
                    &written,
                    opts,
                    started,
                    source_key.clone(),
                    tag,
                    excluded,
                    Some(session_record.clone()),
                    None,
                )?;
                drop(catalog_lock);
                self.store.checkpoint()?;
                return Ok(entry);
            }
            self.snapshot_plain(PlainSnapshot {
                source: write_root,
                tag,
                opts,
                on_progress,
                started,
                source_key: source_key.clone(),
                prev_bytes,
                config,
                files_total,
                bytes_total,
                excluded,
                session_record: session_record.clone(),
            })
        })();
        let _ = session.finish();
        result.inspect(|_| {
            let _ = crate::search_index::update_index_after_change(self);
        })
    }

    /// Unsealed snapshot write + commit path (upstream multi-host flow).
    fn snapshot_plain(&mut self, plan: PlainSnapshot<'_>) -> Result<SnapshotEntry> {
        let PlainSnapshot {
            source,
            tag,
            opts,
            on_progress,
            started,
            source_key,
            prev_bytes,
            config,
            files_total,
            bytes_total,
            excluded,
            session_record,
        } = plan;
        // Refresh once more immediately before the dedup consult:
        // another host may have committed while we scanned.
        if self.multi_host {
            self.store.refresh()?;
        }
        let artifact = self.write_against_vault(source, prev_bytes.as_deref(), &config)?;
        // The write artifact is still in memory here: a cancellation
        // observed at completion leaves the vault untouched.
        if !on_progress(SnapshotProgress {
            files_done: files_total,
            files_total,
            bytes_done: bytes_total,
            bytes_total,
        }) {
            return Err(VaultError::Cancelled);
        }
        let placement = self.placement_for(&artifact.slabs, opts.slab_storage_class);
        let registrations = Self::slab_registrations(&artifact, &placement);
        self.write_artifact_files(&artifact)?;
        // Short critical section: orders the engine CAS index commit,
        // manifest write, and catalog write across hosts. Compression
        // and slab writes happened outside it.
        let catalog_lock = multihost::CatalogLock::acquire(&self.dir)?;
        let commit = self
            .store
            .commit_snapshot_with_retry(&registrations, &mut |vault_ref| {
                let (_, root) = limnifs_core::vault::rewrite_as_thin(&artifact.bytes, vault_ref)?;
                Ok(*root.as_bytes())
            })?;
        let entry = self.record_snapshot(
            &artifact,
            &commit,
            opts,
            started,
            source_key,
            tag,
            excluded,
            Some(session_record),
            None,
        )?;
        drop(catalog_lock);
        self.store.checkpoint()?;
        Ok(entry)
    }

    /// Back up a raw block device/image or a qcow2 disk image into the
    /// vault (#251).
    ///
    /// The image is streamed through the bounded [`crate::device`] block
    /// source into a sparse `device.img` staging file (all-zero chunks
    /// never touch the staging file), then committed through the same
    /// flat snapshot write path as directory snapshots: content-defined
    /// chunks deduplicate against the whole vault registry, snapshots
    /// stay thin manifests, and device metadata (size, sector size,
    /// partition-table hash) is recorded on the catalog entry.
    ///
    /// With `device_opts.changed_bitmap`, unchanged regions are copied
    /// from the previous device snapshot of the same source and only the
    /// flagged regions are re-read from the live device.
    #[allow(clippy::too_many_lines)]
    pub fn snapshot_device(
        &mut self,
        source: &Path,
        tag: &str,
        opts: &SnapshotOptions,
        device_opts: &crate::device::DeviceBackupOptions,
    ) -> Result<crate::device::DeviceBackupReport> {
        let started = self.clock_ms();
        self.require_key_for_encrypted("snapshot")?;
        if self.multi_host {
            self.refresh()?;
        }
        let source_key = format!("device:{}", canonical_key(source));
        let mut block = crate::device::open_block_source(source, device_opts.format)?;
        let mut metadata = crate::device::detect_metadata(block.as_mut())?;
        crate::device::apply_sector_size_override(&mut metadata, device_opts.sector_size)?;

        let staging = crate::device::TempStaging::new()?;
        let staged_root = staging.path().to_path_buf();
        let staged_image = staged_root.join(crate::device::DEVICE_IMAGE_NAME);
        let (stats, changed_bytes) = self.stage_device_source(
            &mut *block,
            &source_key,
            &metadata,
            &staged_image,
            device_opts,
        )?;
        crate::device::normalize_staged_file(&staged_image)?;
        drop(block);

        let mut config = snapshot_config(opts, &self.tier)?;
        // Device snapshots dedupe by content-defined chunks against the
        // vault registry; the freshly created staging inode's stat data
        // (ctime) must never trigger the directory carry-forward
        // prefilter, and temp-dir metadata is not reproducible.
        config.carry_forward = false;
        config.capture_extended_metadata = false;

        let excluded = crate::exclusions::ExcludedCounts::default();
        let entry = if let Some(seal) = self.snapshot_seal()? {
            let written = self.write_snapshot_sealed(&staged_root, None, &config, opts, &seal)?;
            let catalog_lock = multihost::CatalogLock::acquire(&self.dir)?;
            let entry = self.record_snapshot_locked(
                &written,
                opts,
                started,
                source_key,
                tag,
                excluded,
                None,
                Some(metadata.clone()),
            )?;
            drop(catalog_lock);
            self.store.checkpoint()?;
            entry
        } else {
            if self.multi_host {
                self.store.refresh()?;
            }
            let artifact = self.write_against_vault(&staged_root, None, &config)?;
            let placement = self.placement_for(&artifact.slabs, opts.slab_storage_class);
            let registrations = Self::slab_registrations(&artifact, &placement);
            self.write_artifact_files(&artifact)?;
            let catalog_lock = multihost::CatalogLock::acquire(&self.dir)?;
            let commit =
                self.store
                    .commit_snapshot_with_retry(&registrations, &mut |vault_ref| {
                        let (_, root) =
                            limnifs_core::vault::rewrite_as_thin(&artifact.bytes, vault_ref)?;
                        Ok(*root.as_bytes())
                    })?;
            let entry = self.record_snapshot(
                &artifact,
                &commit,
                opts,
                started,
                source_key,
                tag,
                excluded,
                None,
                Some(metadata.clone()),
            )?;
            drop(catalog_lock);
            self.store.checkpoint()?;
            entry
        };
        drop(staging);
        Ok(crate::device::DeviceBackupReport {
            snapshot: entry.seq,
            source: entry.source.clone(),
            format: metadata.format.clone(),
            virtual_size: metadata.virtual_size,
            sector_size: metadata.sector_size,
            partition_table: metadata.partition_table.clone(),
            partition_table_hash: metadata.partition_table_hash.clone(),
            cluster_size: metadata.cluster_size,
            data_bytes: stats.data_bytes,
            sparse_bytes: stats.hole_bytes,
            changed_bytes,
            new_slabs: entry.new_slabs,
            new_drops: entry.new_drops,
            logical_bytes: entry.logical_bytes,
            duration_ms: entry.duration_ms,
        })
    }

    /// Stage the device image: full sparse copy, or previous-snapshot
    /// copy overlaid with the changed regions from the live source.
    fn stage_device_source(
        &mut self,
        block: &mut dyn crate::device::BlockSource,
        source_key: &str,
        metadata: &crate::device::DeviceMetadata,
        staged_image: &Path,
        device_opts: &crate::device::DeviceBackupOptions,
    ) -> Result<(crate::device::SparseStreamStats, Option<u64>)> {
        let Some(bitmap_path) = &device_opts.changed_bitmap else {
            let stats = crate::device::stage_sparse_image(
                block,
                staged_image,
                crate::device::DEFAULT_CHUNK_BYTES,
            )?;
            return Ok((stats, None));
        };
        let bitmap = crate::device::ChangedBitmap::load(bitmap_path)?;
        let regions = bitmap.regions(metadata.virtual_size)?;
        let previous = self
            .catalog
            .snapshots
            .iter()
            .rev()
            .find(|entry| entry.source == source_key && entry.device.is_some())
            .cloned()
            .ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "changed-region bitmap requires a previous device snapshot for `{source_key}`"
                ))
            })?;
        let previous_metadata = previous.device.clone().ok_or_else(|| {
            VaultError::Corrupt(format!(
                "snapshot {} is missing device metadata",
                previous.seq
            ))
        })?;
        if previous_metadata.virtual_size != metadata.virtual_size {
            return Err(VaultError::InvalidInput(format!(
                "changed-region bitmap requires the same image size: previous snapshot {} is {} bytes, current source is {} bytes",
                previous.seq, previous_metadata.virtual_size, metadata.virtual_size
            )));
        }
        let (inode, _) = self.device_snapshot_inode(previous.seq)?;
        let drops = query::file_drops(&inode);
        self.ensure_drop_ceiling(&drops)?;
        let expected_size = metadata.virtual_size;
        self.with_slab_source(|slab_source| {
            crate::device::materialize_inode_sparse(
                &inode,
                slab_source,
                expected_size,
                staged_image,
                crate::device::DEFAULT_CHUNK_BYTES,
            )
        })?;
        let stats = crate::device::overlay_regions(
            block,
            staged_image,
            &regions,
            crate::device::DEFAULT_CHUNK_BYTES,
        )?;
        let changed_bytes = regions.iter().map(|(begin, end)| end - begin).sum();
        Ok((stats, Some(changed_bytes)))
    }

    /// Locate the `device.img` inode of a device snapshot.
    fn device_snapshot_inode(
        &self,
        seq: u64,
    ) -> Result<(limnifs_core::inode::Inode, crate::device::DeviceMetadata)> {
        let entry = self.entry_owned(seq)?;
        let metadata = entry.device.ok_or_else(|| {
            VaultError::InvalidInput(format!("snapshot {seq} is not a device snapshot"))
        })?;
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        let paths = query::path_map(&blob, root_inode)?;
        let image_path = PathBuf::from(crate::device::DEVICE_IMAGE_NAME);
        let path_entry = paths.get(&image_path).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "snapshot {seq} has no {} payload",
                crate::device::DEVICE_IMAGE_NAME
            ))
        })?;
        let inode = blob
            .inode_by_number(path_entry.inode_number)
            .ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "inode {} missing from metadata",
                    path_entry.inode_number
                ))
            })?
            .clone();
        Ok((inode, metadata))
    }

    /// Device metadata recorded for snapshot `seq`.
    pub fn device_info(&self, seq: u64) -> Result<crate::device::DeviceMetadata> {
        let entry = self.entry_owned(seq)?;
        entry.device.ok_or_else(|| {
            VaultError::InvalidInput(format!("snapshot {seq} is not a device snapshot"))
        })
    }

    /// Restore a device snapshot to a raw image file or block device.
    /// Block-device targets require `opts.confirm_block_device`.
    pub fn restore_device(
        &mut self,
        seq: u64,
        target: &Path,
        opts: &crate::device::DeviceRestoreOptions,
    ) -> Result<crate::device::DeviceRestoreReport> {
        self.require_key_for_encrypted("restore")?;
        if self.multi_host {
            self.refresh()?;
        }
        let (inode, metadata) = self.device_snapshot_inode(seq)?;
        let drops = query::file_drops(&inode);
        self.ensure_drop_ceiling(&drops)?;
        self.with_slab_source(|source| {
            crate::device::restore_image(seq, &inode, source, &metadata, target, opts)
        })
    }

    /// Export a device snapshot as a raw or qcow2 disk image that
    /// preserves the original partition table.
    pub fn export_device(
        &mut self,
        seq: u64,
        to: &Path,
        opts: &crate::device::DeviceExportOptions,
    ) -> Result<crate::device::DeviceExportReport> {
        self.require_key_for_encrypted("export")?;
        if self.multi_host {
            self.refresh()?;
        }
        let (inode, metadata) = self.device_snapshot_inode(seq)?;
        let drops = query::file_drops(&inode);
        self.ensure_drop_ceiling(&drops)?;
        self.with_slab_source(|source| match opts.format {
            crate::device::DeviceExportFormat::Raw => {
                crate::device::export_raw_image(seq, &inode, source, &metadata, to, opts.overwrite)
            }
            crate::device::DeviceExportFormat::Qcow2 => crate::device::export_qcow2_image(
                seq,
                &inode,
                source,
                &metadata,
                to,
                opts.overwrite,
                crate::device::DEFAULT_QCOW2_CLUSTER_BYTES,
            ),
        })
    }

    /// Previous snapshot manifest for the same canonical source, if
    /// any (carry-forward base), from the refreshed catalog.
    fn previous_manifest(&self, source_key: &str) -> Result<Option<Vec<u8>>> {
        self.catalog
            .snapshots
            .iter()
            .rev()
            .find(|e| e.source == source_key)
            .map(|e| self.manifest_bytes(e.seq))
            .transpose()
    }

    /// Run the engine writer against the refreshed vault registry. The
    /// registry is consulted for every drop, so drops committed by any
    /// prior snapshot (including other hosts in multi-host mode) are
    /// referenced rather than recompressed.
    fn write_against_vault(
        &mut self,
        source: &Path,
        prev_bytes: Option<&[u8]>,
        config: &WriteConfig,
    ) -> Result<limnifs_write::WriteArtifact> {
        let anchor = self.dir.join("vault.idx");
        let owned = std::mem::take(&mut self.store.index);
        let shared = Arc::new(owned);
        let registry: Arc<dyn limnifs_core::drop_registry::DropRegistry> = Arc::clone(&shared) as _;
        let write_result = limnifs_write::write_against_registry(
            source,
            registry,
            prev_bytes.map(|bytes| (bytes, anchor.as_path())),
            config,
        );
        self.store.index = Arc::try_unwrap(shared).map_err(|_| {
            VaultError::Corrupt(
                "internal: snapshot registry clones leaked the vault index".to_string(),
            )
        })?;
        Ok(write_result?)
    }

    /// Finish a committed snapshot under the held catalog lock: write
    /// the thin manifest (and signature sidecar), assign the next
    /// sequence number in the merged catalog, and persist the catalog.
    #[allow(clippy::too_many_arguments)]
    fn record_snapshot(
        &mut self,
        artifact: &limnifs_write::WriteArtifact,
        commit: &limnifs_core::vault::SnapshotCommit,
        opts: &SnapshotOptions,
        started: u64,
        source_key: String,
        tag: &str,
        excluded: crate::exclusions::ExcludedCounts,
        session_record: Option<crate::snapshot_session::SnapshotSessionRecord>,
        device: Option<crate::device::DeviceMetadata>,
    ) -> Result<SnapshotEntry> {
        let (thin_manifest, merkle_root) =
            limnifs_core::vault::rewrite_as_thin(&artifact.bytes, &commit.vault_ref)?;
        let written = SnapshotWrite {
            thin_manifest,
            root: *merkle_root.as_bytes(),
            new_slabs: commit.new_slabs as u64,
            new_drops: commit.new_drops as u64,
        };
        self.record_snapshot_locked(
            &written,
            opts,
            started,
            source_key,
            tag,
            excluded,
            session_record,
            device,
        )
    }

    /// Write the thin manifest (and signature sidecar), assign the next
    /// sequence number in the merged catalog, and persist the catalog
    /// for an already-committed snapshot write.
    #[allow(clippy::too_many_arguments)]
    fn record_snapshot_locked(
        &mut self,
        written: &SnapshotWrite,
        opts: &SnapshotOptions,
        started: u64,
        source_key: String,
        tag: &str,
        excluded: crate::exclusions::ExcludedCounts,
        session_record: Option<crate::snapshot_session::SnapshotSessionRecord>,
        device: Option<crate::device::DeviceMetadata>,
    ) -> Result<SnapshotEntry> {
        let root_hex = hex(&written.root);
        let (blob, root_inode) = parse_manifest_at(&written.thin_manifest, &self.dir)?;
        let summary = query::size_summary(&blob, root_inode)?;

        self.ensure_catalog_unlocked()?;
        let mut catalog = multihost::load_catalog_with_key(&self.dir, self.metadata_key.as_ref())?;
        multihost::merge_catalog(&self.dir, &mut catalog, &self.catalog);
        multihost::reconcile_collisions(&self.dir, &mut catalog)?;
        let seq = multihost::next_seq(&self.dir, &catalog);
        let manifest_name = format!("{seq:08}-{root_hex}.lim");
        let stored_manifest = crate::sealmeta::encode_manifest_for_write(
            self.metadata_key.as_ref(),
            &written.thin_manifest,
            self.metadata_sealed,
        )?;
        atomic_write(
            &self.dir.join(SNAPSHOTS_DIR).join(&manifest_name),
            &stored_manifest,
        )?;
        let signature = self.write_signature(opts, &manifest_name, &written.thin_manifest)?;
        let entry = SnapshotEntry {
            seq,
            root: root_hex,
            created_ms: started,
            tag: tag.to_string(),
            source: source_key,
            manifest: manifest_name,
            new_slabs: written.new_slabs,
            new_drops: written.new_drops,
            logical_bytes: summary.logical_bytes,
            regular_files: summary.regular_files,
            duration_ms: self.clock_ms().saturating_sub(started),
            signature,
            excluded_files: excluded.files,
            excluded_bytes: excluded.bytes,
            snapshot_session: session_record,
            device,
            recovered: opts.recovered,
        };
        catalog.snapshots.push(entry.clone());
        catalog
            .snapshots
            .sort_by(|a, b| (a.seq, a.manifest.as_str()).cmp(&(b.seq, b.manifest.as_str())));
        multihost::save_catalog_with_key(&self.dir, &catalog, self.metadata_key.as_ref())?;
        if let Some(identity) = &opts.signing {
            crate::catalog_anchor::sign_catalog_anchor_with_key(
                &self.dir,
                identity,
                self.clock_ms(),
                self.metadata_key.as_ref(),
            )?;
        }
        self.catalog = catalog;
        Ok(entry)
    }

    /// Sign the thin manifest and pin the signer when configured.
    fn write_signature(
        &self,
        opts: &SnapshotOptions,
        manifest_name: &str,
        thin_manifest: &[u8],
    ) -> Result<Option<String>> {
        if let Some(record) = &opts.external_signing {
            let dir = crate::externalkeys::mock_dir_from_env().ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "external signing backend is not configured; set {} for the in-process mock KMS",
                    crate::externalkeys::KMS_MOCK_DIR_ENV
                ))
            })?;
            let handle = crate::externalkeys::ExternalSigningHandle::from_record(record, &dir)
                .map_err(VaultError::from)?;
            let digest = limnifs_core::hash_section(thin_manifest);
            let sig_bytes = limnifs_core::external_key::sign_manifest_to_limsig_with_external_key(
                &handle, &digest,
            )
            .map_err(|error| {
                VaultError::Corrupt(format!("external manifest signing failed: {error}"))
            })?;
            let sig_name = format!("{manifest_name}.sig");
            atomic_write(&self.dir.join(SNAPSHOTS_DIR).join(&sig_name), &sig_bytes)?;
            crate::vaultkeys::register_external_signer(self.dir(), record)?;
            return Ok(Some(sig_name));
        }
        let Some(identity) = &opts.signing else {
            return Ok(None);
        };
        let sig_name = format!("{manifest_name}.sig");
        let sig_bytes = match &opts.transition_signing {
            Some(transition) => {
                crate::vaultkeys::sign_manifest_dual(identity, transition, thin_manifest)?
            }
            None => crate::vaultkeys::sign_manifest(identity, thin_manifest)?.to_limsig(),
        };
        atomic_write(&self.dir.join(SNAPSHOTS_DIR).join(&sig_name), &sig_bytes)?;
        crate::vaultkeys::register_signer(self.dir(), &identity.signer_key())?;
        if let Some(transition) = &opts.transition_signing {
            crate::vaultkeys::register_signer(self.dir(), &transition.signer_key())?;
        }
        Ok(Some(sig_name))
    }

    /// Register a slab replicated from another vault (#245). Idempotent
    /// per slab and drop, exactly like the snapshot write path: the
    /// engine WAL frame is appended only when something is missing.
    pub(crate) fn register_replicated_slab(
        &mut self,
        slab_id: SlabId,
        record: VaultSlabRecord,
        drop_ids: &[[u8; 32]],
    ) -> Result<usize> {
        Ok(self.store.register_slab(slab_id, record, drop_ids)?)
    }

    /// Record a snapshot copied from another vault (#245): writes the
    /// preserved manifest bytes (and the target signer's sidecar when
    /// configured) under the next target sequence number and commits
    /// the catalog row. The manifest is keyed by its content root, so
    /// an existing target snapshot with the same root is returned
    /// unchanged — copying the same snapshot twice never duplicates a
    /// catalog row or rewrites the manifest.
    ///
    /// Returns `(entry, already_present)`.
    pub(crate) fn record_copied_snapshot(
        &mut self,
        source: &SnapshotEntry,
        manifest_bytes: &[u8],
        signing: Option<&crate::vaultkeys::SigningIdentity>,
        staging_dir: &Path,
    ) -> Result<(SnapshotEntry, bool)> {
        let report = limnifs_core::verify::manifest_root(manifest_bytes)?;
        let root_hex = hex(report.root.as_bytes());
        if !source.root.eq_ignore_ascii_case(&root_hex) {
            return Err(VaultError::Corrupt(format!(
                "source snapshot #{} catalog root {} does not match manifest root {root_hex}",
                source.seq, source.root
            )));
        }
        let _catalog_lock = multihost::CatalogLock::acquire(&self.dir)?;
        let mut catalog = multihost::load_catalog(&self.dir)?;
        multihost::merge_catalog(&self.dir, &mut catalog, &self.catalog);
        multihost::reconcile_collisions(&self.dir, &mut catalog)?;
        if let Some(existing) = catalog
            .snapshots
            .iter()
            .find(|entry| entry.root.eq_ignore_ascii_case(&root_hex))
        {
            let path = self.dir.join(SNAPSHOTS_DIR).join(&existing.manifest);
            let bytes = fs::read(&path).map_err(|e| {
                VaultError::Corrupt(format!(
                    "target snapshot #{} manifest {} is unreadable: {e}",
                    existing.seq, existing.manifest
                ))
            })?;
            if bytes != manifest_bytes {
                return Err(VaultError::Corrupt(format!(
                    "target snapshot #{} has root {root_hex} but different manifest bytes",
                    existing.seq
                )));
            }
            let entry = existing.clone();
            self.catalog = catalog;
            return Ok((entry, true));
        }
        let seq = multihost::next_seq(&self.dir, &catalog);
        let manifest_name = format!("{seq:08}-{root_hex}.lim");
        let manifest_path = self.dir.join(SNAPSHOTS_DIR).join(&manifest_name);
        if manifest_path.exists() {
            let existing = fs::read(&manifest_path)?;
            if existing != manifest_bytes {
                let ledger = crate::worm::WormLedger::load(&self.dir)?;
                ledger.check_delete(
                    crate::worm::WormObjectKind::Manifest,
                    &manifest_name,
                    self.clock_ms(),
                )?;
            }
        }
        write_staged(staging_dir, &manifest_path, manifest_bytes)?;
        let signature =
            self.write_copy_signature(signing, &manifest_name, manifest_bytes, staging_dir)?;
        let entry = SnapshotEntry {
            seq,
            root: root_hex,
            created_ms: source.created_ms,
            tag: source.tag.clone(),
            source: source.source.clone(),
            manifest: manifest_name,
            new_slabs: source.new_slabs,
            new_drops: source.new_drops,
            logical_bytes: source.logical_bytes,
            regular_files: source.regular_files,
            duration_ms: source.duration_ms,
            signature,
            excluded_files: source.excluded_files,
            excluded_bytes: source.excluded_bytes,
            snapshot_session: source.snapshot_session.clone(),
            device: source.device.clone(),
            recovered: source.recovered,
        };
        catalog.snapshots.push(entry.clone());
        catalog
            .snapshots
            .sort_by(|a, b| (a.seq, a.manifest.as_str()).cmp(&(b.seq, b.manifest.as_str())));
        multihost::save_catalog(&self.dir, &catalog)?;
        if let Some(identity) = signing {
            crate::catalog_anchor::sign_catalog_anchor(&self.dir, identity, self.clock_ms())?;
        }
        self.catalog = catalog;
        Ok((entry, false))
    }

    /// Sign a copied manifest with the target vault's signer via the
    /// crash-safe staging directory and pin the signer as trusted.
    fn write_copy_signature(
        &self,
        signing: Option<&crate::vaultkeys::SigningIdentity>,
        manifest_name: &str,
        manifest_bytes: &[u8],
        staging_dir: &Path,
    ) -> Result<Option<String>> {
        let Some(identity) = signing else {
            return Ok(None);
        };
        let bundle = crate::vaultkeys::sign_manifest(identity, manifest_bytes)?;
        let sig_name = format!("{manifest_name}.sig");
        write_staged(
            staging_dir,
            &self.dir.join(SNAPSHOTS_DIR).join(&sig_name),
            &bundle.to_limsig(),
        )?;
        crate::vaultkeys::register_signer(self.dir(), &identity.signer_key())?;
        Ok(Some(sig_name))
    }

    /// Which sealing mode the next snapshot uses: vault master key
    /// (default for encrypted vaults) or per-drop key envelopes
    /// (`keys/state.json` `per_drop_keys`, #498/#201). `None` = the
    /// vault is unencrypted.
    fn snapshot_seal(&self) -> Result<Option<SnapshotSeal>> {
        let Some(key) = self.master_key.clone() else {
            return Ok(None);
        };
        if self.per_drop_keys {
            let keys = crate::vaultkeys::VaultKeyStore::new(&self.dir).recipient_keys()?;
            let mut classical = Vec::new();
            let mut hybrid = Vec::new();
            for key in keys {
                match key {
                    crate::vaultkeys::RecipientKey::X25519(public) => classical.push(public),
                    crate::vaultkeys::RecipientKey::MlKem768X25519(public) => {
                        hybrid.push(*public);
                    }
                    crate::vaultkeys::RecipientKey::MlKem1024(_) => {
                        return Err(VaultError::InvalidInput(
                            "per-drop key mode is not supported with CNSA 2.0 ML-KEM-1024 envelopes; disable it with `limnium key per-drop --disable`"
                                .to_string(),
                        ));
                    }
                }
            }
            if classical.is_empty() && hybrid.is_empty() {
                return Err(VaultError::Corrupt(
                    "per-drop key mode requires at least one recipient in vault.key".to_string(),
                ));
            }
            if !classical.is_empty() && !hybrid.is_empty() {
                return Err(VaultError::InvalidInput(
                    "per-drop key mode requires uniform recipients: recompute the key                      envelopes to all-X25519 or all-MLKEM768-X25519 recipients"
                        .to_string(),
                ));
            }
            if hybrid.is_empty() {
                Ok(Some(SnapshotSeal::PerDrop(classical)))
            } else {
                Ok(Some(SnapshotSeal::PerDropHybrid(hybrid)))
            }
        } else {
            Ok(Some(SnapshotSeal::Master(key)))
        }
    }

    /// Sealed snapshot write path (encrypted vault): the engine seals
    /// every local drop payload — with `key` via
    /// `commit_vault_snapshot_with_key`, or with a fresh per-drop key
    /// wrapped to `recipients` via `commit_vault_snapshot_with_drop_keys`
    /// — and commits the slab registrations itself. Seekable containers
    /// are disabled by the engine for sealed writes.
    fn write_snapshot_sealed(
        &mut self,
        source: &Path,
        prev_bytes: Option<&[u8]>,
        config: &WriteConfig,
        opts: &SnapshotOptions,
        seal: &SnapshotSeal,
    ) -> Result<SnapshotWrite> {
        let before: std::collections::BTreeSet<SlabId> =
            self.store.index.slab_ids().into_iter().collect();
        let store = &mut self.store;
        let snapshot = match seal {
            SnapshotSeal::Master(key) => limnifs_write::commit_vault_snapshot_with_key(
                store, source, prev_bytes, config, key,
            ),
            SnapshotSeal::PerDrop(recipients) => {
                limnifs_write::commit_vault_snapshot_with_drop_keys(
                    store, source, prev_bytes, config, recipients,
                )
            }
            SnapshotSeal::PerDropHybrid(recipients) => {
                limnifs_write::commit_vault_snapshot_with_hybrid_drop_keys(
                    store, source, prev_bytes, config, recipients,
                )
            }
        }?;
        if matches!(
            seal,
            SnapshotSeal::PerDrop(_) | SnapshotSeal::PerDropHybrid(_)
        ) {
            self.refresh_drop_keyring()?;
        }
        // Apply the product's tier placement to the freshly committed
        // slabs (engine registrations default to unhinted/hot).
        let new_ids: Vec<SlabId> = self
            .store
            .index
            .slab_ids()
            .into_iter()
            .filter(|id| !before.contains(id))
            .collect();
        let total = new_ids.len();
        for (index, slab_id) in new_ids.iter().enumerate() {
            let class = opts
                .slab_storage_class
                .unwrap_or_else(|| self.tier.placement_class(index, total));
            if class != STORAGE_CLASS_HOT {
                let locators = self
                    .store
                    .index
                    .slab_record(slab_id)
                    .map(|record| record.locators.clone())
                    .unwrap_or_default();
                self.set_slab_placement(slab_id, locators, Some(class))?;
            }
        }
        Ok(SnapshotWrite {
            thin_manifest: snapshot.thin_manifest,
            root: *snapshot.merkle_root.as_bytes(),
            new_slabs: snapshot.new_slabs as u64,
            new_drops: snapshot.new_drops as u64,
        })
    }

    /// Storage class for each freshly written slab: the last
    /// `hot_slabs` slabs of this write are hot, the rest take
    /// `cold_class`.
    fn placement_for(
        &self,
        slabs: &[limnifs_write::SlabArtifact],
        slab_storage_class: Option<u8>,
    ) -> std::collections::BTreeMap<SlabId, u8> {
        let total = slabs.len();
        let mut placement = std::collections::BTreeMap::new();
        for (index, slab) in slabs.iter().enumerate() {
            let class =
                slab_storage_class.unwrap_or_else(|| self.tier.placement_class(index, total));
            placement.insert(slab.id, class);
        }
        placement
    }

    /// Build the engine snapshot registrations (slab record + drop ids)
    /// with storage classes from the placement-hint pipeline.
    fn slab_registrations(
        artifact: &limnifs_write::WriteArtifact,
        placement: &std::collections::BTreeMap<SlabId, u8>,
    ) -> Vec<SnapshotSlabRegistration> {
        let classifier_map = Arc::new(placement.clone());
        let classifier = limnifs_write::slab_hints::SlabHintClassifier(Arc::new(
            move |slab_id: &SlabId, slab_len: u64| {
                classifier_map.get(slab_id).map(|&class| {
                    limnifs_write::slab_hints::hint_entry(
                        slab_id,
                        slab_len,
                        class,
                        "limnium-placement",
                    )
                })
            },
        ));
        let hint_entries =
            limnifs_write::slab_hints::build_hint_entries(classifier.0.as_ref(), &artifact.slabs);
        let hint_classes: std::collections::BTreeMap<SlabId, u8> = hint_entries
            .iter()
            .map(|entry| (entry.slab_id, entry.storage_class))
            .collect();
        artifact
            .slabs
            .iter()
            .map(|slab| {
                let class = hint_classes
                    .get(&slab.id)
                    .copied()
                    .unwrap_or(STORAGE_CLASS_HOT);
                let storage_class = if class == STORAGE_CLASS_HOT {
                    None
                } else {
                    Some(class)
                };
                SnapshotSlabRegistration {
                    slab_id: slab.id,
                    record: VaultSlabRecord {
                        locators: vec![slab.locator.clone()],
                        storage_class,
                    },
                    drop_ids: slab.drop_ids.clone(),
                }
            })
            .collect()
    }

    /// Persist freshly written slabs and the metadata sidecar. Names
    /// are content-addressed, so the write is idempotent: concurrent
    /// hosts may race on the same path with identical bytes and the
    /// unique-temp rename leaves a complete file either way.
    fn write_artifact_files(&self, artifact: &limnifs_write::WriteArtifact) -> Result<()> {
        for slab in &artifact.slabs {
            let fname = slab.locator.rsplit(['/', ':']).next().unwrap_or("slab.bin");
            write_content_addressed(&self.dir.join(fname), &slab.bytes)?;
        }
        if let Some(sidecar) = &artifact.metadata_sidecar {
            let fname = sidecar
                .locator
                .rsplit(['/', ':'])
                .next()
                .unwrap_or("metadata.bin");
            write_content_addressed(&self.dir.join(fname), &sidecar.bytes)?;
        }
        Ok(())
    }

    /// Thin manifest bytes for a snapshot. Signed snapshots are
    /// verified (Ed25519 over the manifest digest, pinned signer)
    /// before the bytes are returned, so restore/verify/prune all
    /// fail loudly on a tampered manifest or signature.
    pub fn manifest_bytes(&self, seq: u64) -> Result<Vec<u8>> {
        let entry = self.entry_owned(seq)?;
        let manifest_dir = self.dir.join(SNAPSHOTS_DIR);
        let raw = fs::read(manifest_dir.join(&entry.manifest))?;
        // Sealed manifests (#253) are unwrapped before signature
        // verification: signatures always cover the plaintext bytes.
        let bytes = crate::sealmeta::open_manifest(
            self.metadata_key.as_ref(),
            &raw,
            self.metadata_sealed,
            &format!("snapshot {seq} manifest"),
        )?;
        if let Some(sig_name) = &entry.signature {
            let sig_bytes = fs::read(manifest_dir.join(sig_name)).map_err(|e| {
                VaultError::Corrupt(format!(
                    "snapshot {seq}: unreadable manifest signature sidecar {sig_name}: {e}"
                ))
            })?;
            let trusted = crate::vaultkeys::trusted_signers(&self.dir)?;
            crate::vaultkeys::verify_manifest_signature(&bytes, &sig_bytes, &trusted)?;
        }
        Ok(bytes)
    }

    /// Look up a catalog row by sequence number, falling back to the
    /// on-disk catalog for a snapshot another host committed after our
    /// last in-memory refresh (#7).
    fn entry_owned(&self, seq: u64) -> Result<SnapshotEntry> {
        self.ensure_catalog_unlocked()?;
        if let Some(entry) = self.catalog.snapshots.iter().find(|e| e.seq == seq) {
            return Ok(entry.clone());
        }
        if self.multi_host {
            let disk = multihost::load_catalog_with_key(&self.dir, self.metadata_key.as_ref())?;
            if let Some(entry) = disk.snapshots.into_iter().find(|e| e.seq == seq) {
                return Ok(entry);
            }
        }
        Err(VaultError::SnapshotNotFound(seq))
    }

    /// Vault status: counts, bytes on disk, per-tier bytes,
    /// pending-reclaim bytes from tombstones, the parsed `vault.toml`,
    /// and the tier schedule summary.
    pub fn status(&self) -> Result<VaultStatusReport> {
        self.ensure_catalog_unlocked()?;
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
        let mut hot_bytes = 0u64;
        let mut warm_bytes = 0u64;
        let mut cold_bytes = 0u64;
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let size = self.slab_size_bytes(&slab_id, Some(record));
            match effective_class(record.storage_class) {
                limnifs_core::slab_hints::STORAGE_CLASS_HOT => hot_bytes += size,
                limnifs_core::slab_hints::STORAGE_CLASS_WARM => warm_bytes += size,
                _ => cold_bytes += size,
            }
        }
        let tombstones = TombstoneManifest::load(&self.dir)?;
        let vault_config = VaultConfig::load_or_default(&self.dir)?;
        let tiers = self.tier_summary()?;
        Ok(VaultStatusReport {
            dir: self.dir.to_string_lossy().to_string(),
            snapshots: self.catalog.snapshots.len(),
            slabs: self.store.index.slab_count(),
            slab_bytes,
            latest: self.latest().cloned(),
            pending_reclaim_bytes: tombstones.pending_bytes(),
            tombstones: tombstones.tombstones.len(),
            hot_bytes,
            warm_bytes,
            cold_bytes,
            vault_config,
            tiers,
        })
    }

    /// Best-effort slab byte size: local file metadata when a `file:`
    /// locator exists, otherwise the locator backend's length.
    fn slab_size_bytes(&self, _slab_id: &SlabId, record: Option<&VaultSlabRecord>) -> u64 {
        let Some(record) = record else {
            return 0;
        };
        for uri in &record.locators {
            if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
                let path = self.dir.join(name);
                if let Ok(meta) = fs::metadata(&path) {
                    return meta.len();
                }
            }
        }
        for uri in &record.locators {
            if let Ok(Some(len)) = self.registry.length(uri) {
                return len;
            }
        }
        0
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
                bytes: self.slab_size_bytes(&slab_id, Some(record)),
                born_ms,
                base_class,
            });
        }
        slabs
    }

    /// Earliest snapshot creation time per slab: the slab was born no
    /// later than the oldest snapshot referencing it. Deterministic
    /// (iterates the catalog in order).
    fn slab_births(&self) -> Result<std::collections::BTreeMap<limnifs_format::SlabId, u64>> {
        use limnifs_core::drop_registry::DropRegistry;
        let mut births = std::collections::BTreeMap::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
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
        self.tier_plan_policy_at(&config.tiers, now_ms)
    }

    /// The tier transition schedule under an explicit [`TierPolicy`] at
    /// `now_ms` (reclaim simulator: project a policy without saving it
    /// or changing `<vault>/tiers.json`).
    pub fn tier_plan_policy_at(&self, policy: &TierPolicy, now_ms: u64) -> Result<TierPlan> {
        policy.validate()?;
        let state = TierState::load(&self.dir)?;
        let births = self.slab_births()?;
        let slabs = self.tier_slabs(Some(&births), now_ms);
        Ok(tierpolicy::plan_tiering(
            &slabs,
            &state,
            policy,
            &PriceTable::indicative(),
            now_ms,
        ))
    }

    /// The current tier transition plan (at wall-clock now).
    pub fn tier_plan(&self) -> Result<TierPlan> {
        self.tier_plan_at(now_ms())
    }

    /// Apply the tier transition plan at `now_ms`, recording one
    /// override per moved slab in `<vault>/tiers.json` (the legacy
    /// metadata-only path used by the daemon maintenance action; no
    /// bytes move — use [`Vault::tier_apply_execute_at`] to transfer
    /// slabs). The report carries the plan (and its cost projection)
    /// so callers print the projected cost alongside what changed.
    pub fn tier_apply_at(&mut self, now_ms: u64) -> Result<TierApplyReport> {
        let plan = self.tier_plan_at(now_ms)?;
        let mut state = TierState::load(&self.dir)?;
        let applied = state.apply(&plan.transitions);
        state.save(&self.dir)?;
        let planned = plan.transitions.len();
        Ok(TierApplyReport {
            applied,
            planned,
            dry_run: false,
            hot_copy_policy: HotCopyPolicy::Remove,
            plan,
            transfers: Vec::new(),
            projected: TierTransferCostProjection::default(),
            failures: Vec::new(),
            complete: true,
            warnings: Vec::new(),
        })
    }

    /// Apply the tier transition plan at wall-clock now (metadata-only
    /// legacy path).
    pub fn tier_apply(&mut self) -> Result<TierApplyReport> {
        self.tier_apply_at(now_ms())
    }

    /// Dry-run the tier apply at `now_ms`: resolve each transition's
    /// target provider, project transfer and storage costs, and mutate
    /// nothing.
    pub fn tier_apply_plan_at(&self, now_ms: u64) -> Result<TierApplyReport> {
        self.tier_apply_plan_with_policy(now_ms, HotCopyPolicy::Remove)
    }

    /// Dry-run the tier apply at wall-clock now (see
    /// [`Vault::tier_apply_plan_at`]).
    pub fn tier_apply_plan(&self) -> Result<TierApplyReport> {
        self.tier_apply_plan_at(now_ms())
    }

    #[allow(clippy::too_many_lines)]
    fn tier_apply_plan_with_policy(
        &self,
        now_ms: u64,
        policy: HotCopyPolicy,
    ) -> Result<TierApplyReport> {
        let plan = self.tier_plan_at(now_ms)?;
        let provider_config = crate::provider_route::ProviderConfig::load(&self.dir)?;
        provider_config.validate()?;
        let cost_config = CostConfig::load(&self.dir)?;
        let book = cost_config.price_book();
        let storage_overrides = crate::policy::Policy::load(&self.dir)?
            .map(|policy| policy.tiers.storage_class)
            .unwrap_or_default();
        let slabs_by_key: std::collections::BTreeMap<String, SlabId> = self
            .store
            .index
            .slab_ids()
            .into_iter()
            .map(|id| (tierpolicy::slab_key(&id), id))
            .collect();
        let mut transfers = Vec::with_capacity(plan.transitions.len());
        let mut projected = TierTransferCostProjection {
            storage_before_monthly_usd: plan.projected.before_monthly_usd,
            storage_after_monthly_usd: plan.projected.after_monthly_usd,
            ..TierTransferCostProjection::default()
        };
        let mut warnings = Vec::new();
        let mut saw_cold = false;
        let mut cold_restore_bytes = 0u64;
        let mut cold_restore_usd = 0.0f64;
        for transition in &plan.transitions {
            projected.bytes += transition.bytes;
            let (object, provider, mut error) = match slabs_by_key.get(&transition.slab) {
                Some(slab_id) => {
                    let locators = self
                        .store
                        .index
                        .slab_record(slab_id)
                        .map_or_else(Vec::new, |record| record.locators.clone());
                    let object = crate::provider_route::slab_object_name(slab_id, &locators);
                    match tierpolicy::target_provider(
                        transition.to,
                        &provider_config,
                        &cost_config,
                        &book,
                    ) {
                        Some(provider) => (object, Some(provider), None),
                        None => (
                            object,
                            None,
                            Some(format!(
                                "no configured provider matches the `{}` tier (see providers.json / cost.json)",
                                transition.to.as_str()
                            )),
                        ),
                    }
                }
                None => (
                    format!("{}.bin", transition.label),
                    None,
                    Some("slab is no longer present in the vault index".to_string()),
                ),
            };
            let mut storage_usd = 0.0;
            let mut transfer_usd = 0.0;
            let mut total_usd = 0.0;
            let mut native_storage_class = None;
            if let Some(provider_id) = &provider {
                if let Some(endpoint) = provider_config.endpoint(provider_id) {
                    match tierpolicy::resolve_tier_storage_class(
                        endpoint,
                        transition.to,
                        &storage_overrides,
                    ) {
                        Ok(class) => native_storage_class = class,
                        Err(message) => error = error.or(Some(message)),
                    }
                }
                match book.provider(provider_id) {
                    Some(pricing) => {
                        let line = pricing.line(transition.bytes, 0, 0, 1);
                        storage_usd = line.storage_usd;
                        transfer_usd = line.request_usd;
                        total_usd = line.total_usd;
                        if transition.to == TierClass::Cold {
                            saw_cold = true;
                            cold_restore_bytes =
                                cold_restore_bytes.saturating_add(transition.bytes);
                            cold_restore_usd +=
                                pricing.restore_charge(transition.bytes, transition.bytes);
                        }
                    }
                    None => {
                        error = Some(format!(
                            "provider `{provider_id}` has no price row in cost.json / the default table"
                        ));
                    }
                }
            }
            if error.is_none() {
                projected.objects += 1;
                projected.transfer_usd += transfer_usd;
                projected.target_storage_usd += storage_usd;
                projected.total_usd += total_usd;
            }
            transfers.push(TierTransferPlan {
                slab: transition.slab.clone(),
                label: transition.label.clone(),
                bytes: transition.bytes,
                from: transition.from,
                to: transition.to,
                provider,
                object,
                storage_class: native_storage_class,
                storage_usd,
                transfer_usd,
                total_usd,
                error,
            });
        }
        if saw_cold {
            warnings.push(
                "read-back verification reads each target object; archive-class targets may \
                 charge retrieval/egress fees for the verification read"
                    .to_string(),
            );
            warnings.push(format!(
                "cold-tier restore of {} costs ≈ ${:.2} (retrieval + egress at the price-book \
                 rates); a full restore is not free — check the target provider's restore time \
                 and minimum-storage horizon before relying on the cold copy",
                crate::cost::format_size(cold_restore_bytes),
                cold_restore_usd
            ));
        }
        let complete = transfers.iter().all(|transfer| transfer.error.is_none());
        Ok(TierApplyReport {
            applied: 0,
            planned: plan.transitions.len(),
            dry_run: true,
            hot_copy_policy: policy,
            plan,
            transfers,
            projected,
            failures: Vec::new(),
            complete,
            warnings,
        })
    }

    /// Execute the tier transition plan at `now_ms`: copy each slab to
    /// its target provider, verify the read-back hash, update the slab
    /// placement/locators and tier state, then remove the local hot
    /// copy per `policy` once the target is durable. A failed transfer
    /// leaves the prior locator/placement/data intact and is reported
    /// in `failures`.
    #[allow(clippy::too_many_lines)]
    pub fn tier_apply_execute_at(
        &mut self,
        now_ms: u64,
        policy: HotCopyPolicy,
    ) -> Result<TierApplyReport> {
        let mut report = self.tier_apply_plan_with_policy(now_ms, policy)?;
        report.dry_run = false;
        if report.plan.transitions.is_empty() {
            report.complete = true;
            return Ok(report);
        }
        let slabs_by_key: std::collections::BTreeMap<String, SlabId> = self
            .store
            .index
            .slab_ids()
            .into_iter()
            .map(|id| (tierpolicy::slab_key(&id), id))
            .collect();
        let mut state = TierState::load(&self.dir)?;
        let mut succeeded: Vec<TierTransition> = Vec::new();
        let mut succeeded_slabs: Vec<(SlabId, Vec<String>)> = Vec::new();
        let mut warnings = std::mem::take(&mut report.warnings);
        let transfers = report.transfers.clone();
        for transfer in &transfers {
            let Some(transition) = report
                .plan
                .transitions
                .iter()
                .find(|transition| transition.slab == transfer.slab)
                .cloned()
            else {
                continue;
            };
            if let Some(error) = transfer.error.clone() {
                report.failures.push(TierTransferFailure {
                    slab: transfer.slab.clone(),
                    label: transfer.label.clone(),
                    from: transition.from,
                    to: transition.to,
                    provider: transfer.provider.clone(),
                    error,
                });
                continue;
            }
            let Some(provider_id) = transfer.provider.clone() else {
                continue;
            };
            let Some(slab_id) = slabs_by_key.get(&transfer.slab).copied() else {
                report.failures.push(TierTransferFailure {
                    slab: transfer.slab.clone(),
                    label: transfer.label.clone(),
                    from: transition.from,
                    to: transition.to,
                    provider: Some(provider_id),
                    error: "slab is no longer present in the vault index".to_string(),
                });
                continue;
            };
            let Some(record) = self.store.index.slab_record(&slab_id).cloned() else {
                report.failures.push(TierTransferFailure {
                    slab: transfer.slab.clone(),
                    label: transfer.label.clone(),
                    from: transition.from,
                    to: transition.to,
                    provider: Some(provider_id),
                    error: "slab record missing from the vault index".to_string(),
                });
                continue;
            };
            match execute_tier_transfer(
                self,
                &slab_id,
                &record.locators,
                &transition,
                transfer,
                &provider_id,
                policy,
            ) {
                Ok(()) => {
                    succeeded.push(transition);
                    succeeded_slabs.push((slab_id, record.locators));
                }
                Err(error) => {
                    report.failures.push(TierTransferFailure {
                        slab: transfer.slab.clone(),
                        label: transfer.label.clone(),
                        from: transition.from,
                        to: transition.to,
                        provider: Some(provider_id),
                        error: error.to_string(),
                    });
                }
            }
        }
        if !succeeded.is_empty() {
            state.apply(&succeeded);
            state.save(&self.dir)?;
        }
        if policy == HotCopyPolicy::Remove {
            for (slab_id, old_locators) in &succeeded_slabs {
                for uri in old_locators {
                    let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) else {
                        continue;
                    };
                    if let Err(error) = self.registry.delete(uri) {
                        warnings.push(format!(
                            "slab {}: failed to remove hot copy `{name}`: {error}",
                            tierpolicy::slab_key(slab_id)
                        ));
                    }
                    let parity = self.dir.join(format!("{name}.{PARITY_EXT}"));
                    if parity.exists() {
                        if let Err(error) = fs::remove_file(&parity) {
                            warnings.push(format!(
                                "slab {}: failed to remove parity sidecar `{name}.{PARITY_EXT}`: {error}",
                                tierpolicy::slab_key(slab_id)
                            ));
                        }
                    }
                }
            }
        }
        self.sync_provider_ledger();
        self.checkpoint()?;
        report.applied = succeeded.len();
        report.warnings = warnings;
        report.complete = report.failures.is_empty() && report.applied == report.planned;
        Ok(report)
    }

    /// Execute the tier transition plan at wall-clock now, removing
    /// local hot copies once targets are verified durable.
    pub fn tier_apply_execute(&mut self, policy: HotCopyPolicy) -> Result<TierApplyReport> {
        self.tier_apply_execute_at(now_ms(), policy)
    }

    /// Dry-run warm-back: select the tiered slabs, price the retrieval
    /// with the existing cost estimate, and mutate nothing.
    pub fn warm_back_plan(&self, select: &WarmBackSelect) -> Result<WarmBackReport> {
        let slabs = self.tier_slabs(None, 0);
        let state = TierState::load(&self.dir)?;
        let plan = tierpolicy::plan_warm_back(&state, &slabs, select, &PriceTable::indicative())?;
        let tierpolicy::WarmBackPlan {
            entries,
            estimated_retrieval_cost_usd,
        } = plan;
        Ok(WarmBackReport {
            restored: 0,
            planned: entries.len(),
            dry_run: true,
            complete: true,
            slabs: entries,
            failures: Vec::new(),
            warnings: Vec::new(),
            estimated_retrieval_cost_usd,
        })
    }

    /// Restore selected tiered slabs to the class they had before
    /// tiering: fetch each slab from its current placement, verify the
    /// hash, write and verify the local sidecar, update placement and
    /// tier state, then remove the remote copy after the local copy is
    /// durable unless `keep_remote_copy` is set.
    #[allow(clippy::too_many_lines)]
    pub fn warm_back_execute(
        &mut self,
        select: &WarmBackSelect,
        keep_remote_copy: bool,
    ) -> Result<WarmBackReport> {
        let slabs = self.tier_slabs(None, 0);
        let before = TierState::load(&self.dir)?;
        let plan = tierpolicy::plan_warm_back(&before, &slabs, select, &PriceTable::indicative())?;
        let tierpolicy::WarmBackPlan {
            entries,
            estimated_retrieval_cost_usd,
        } = plan;
        let planned = entries.len();
        let mut state = before.clone();
        let mut restored: Vec<WarmBackEntry> = Vec::new();
        let mut failures: Vec<WarmBackFailure> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let mut cleanup_locators: Vec<(SlabId, Vec<String>)> = Vec::new();
        let slabs_by_key: std::collections::BTreeMap<String, SlabId> = self
            .store
            .index
            .slab_ids()
            .into_iter()
            .map(|id| (tierpolicy::slab_key(&id), id))
            .collect();
        for entry in entries {
            let Some(slab_id) = slabs_by_key.get(&entry.slab).copied() else {
                failures.push(WarmBackFailure {
                    slab: entry.slab,
                    label: entry.label,
                    from: entry.from,
                    to: entry.to,
                    error: "slab is no longer present in the vault index".to_string(),
                });
                continue;
            };
            let Some(record) = self.store.index.slab_record(&slab_id).cloned() else {
                failures.push(WarmBackFailure {
                    slab: entry.slab,
                    label: entry.label,
                    from: entry.from,
                    to: entry.to,
                    error: "slab record missing from the vault index".to_string(),
                });
                continue;
            };
            match execute_warm_back(self, &slab_id, &record.locators, &entry, keep_remote_copy) {
                Ok(()) => {
                    // The plan restores the class the slab had before
                    // tiering (`override.previous`); the placement update
                    // above already set the slab record's storage class to
                    // that class, so the override is removed.
                    if state
                        .overrides
                        .get(&entry.slab)
                        .is_some_and(|existing| existing.previous == entry.to)
                    {
                        state.overrides.remove(&entry.slab);
                    } else if let Some(slab) = slabs.iter().find(|slab| slab.key == entry.slab) {
                        state.record_warm_back(slab, entry.to);
                    }
                    cleanup_locators.push((slab_id, record.locators.clone()));
                    restored.push(entry);
                }
                Err(error) => failures.push(WarmBackFailure {
                    slab: entry.slab,
                    label: entry.label,
                    from: entry.from,
                    to: entry.to,
                    error: error.to_string(),
                }),
            }
        }
        if matches!(select, WarmBackSelect::All) {
            state
                .overrides
                .retain(|key, _| slabs.iter().any(|slab| &slab.key == key));
        }
        if state != before {
            state.save(&self.dir)?;
        }
        if !keep_remote_copy {
            for (slab_id, old_locators) in &cleanup_locators {
                for uri in old_locators {
                    if limnifs_core::locator::local_sidecar_name(uri).is_ok() {
                        continue;
                    }
                    if let Err(error) = self.registry.delete(uri) {
                        warnings.push(format!(
                            "slab {}: failed to remove remote copy `{uri}`: {error}",
                            tierpolicy::slab_key(slab_id)
                        ));
                    }
                }
            }
        }
        if !restored.is_empty() {
            self.sync_provider_ledger();
            self.checkpoint()?;
        }
        let restored_count = restored.len();
        Ok(WarmBackReport {
            restored: restored_count,
            planned,
            dry_run: false,
            complete: failures.is_empty() && restored_count == planned,
            slabs: restored,
            failures,
            warnings,
            estimated_retrieval_cost_usd,
        })
    }

    /// Restore selected tiered slabs to the class they had before
    /// tiering (executes the inverse fetch, removing the remote copy
    /// once the local copy is durable).
    pub fn warm_back(&mut self, select: &WarmBackSelect) -> Result<WarmBackReport> {
        self.warm_back_execute(select, false)
    }

    /// Read the bytes of a slab for a tier transition or warm-back:
    /// local sidecar first, then provider replicas directly (explicit
    /// transitions do not apply the archive read gate), then remaining
    /// locator schemes.
    fn read_slab_transfer_bytes(&self, locators: &[String]) -> Result<Vec<u8>> {
        for uri in locators {
            if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
                let path = self.dir.join(name);
                if path.is_file() {
                    return Ok(fs::read(path)?);
                }
            }
        }
        let mut provider_errors = Vec::new();
        let mut scheme_locators = Vec::new();
        for uri in locators {
            if let Some((provider, name)) = crate::provider_route::parse_provider_locator(uri) {
                match self.registry.read_provider_object(provider, name) {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) => provider_errors.push(format!("{uri}: {error}")),
                }
            } else {
                scheme_locators.push(uri.clone());
            }
        }
        if !scheme_locators.is_empty() {
            let (bytes, _) = self
                .registry
                .fetch_locators(&scheme_locators)
                .map_err(|error| VaultError::Locator(error.to_string()))?;
            return Ok(bytes);
        }
        if !provider_errors.is_empty() {
            return Err(VaultError::Locator(format!(
                "slab read failed: {}",
                provider_errors.join("; ")
            )));
        }
        Err(VaultError::Corrupt("slab has no locators".to_string()))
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
        self.ensure_catalog_unlocked()?;
        let config = CostConfig::load(&self.dir)?;
        let Some(entry) = self.latest() else {
            return Ok(CostsReport::default());
        };
        let manifest = self.manifest_bytes(entry.seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        let slab_index = self.engine_slab_index();
        let mut slab_store = SlabStore::load_mmap_in(&self.dir, &slab_index)?;
        if let Some(ring) = self.drop_keyring.clone() {
            slab_store.set_drop_keyring(ring);
        } else if let Some(key) = self.master_key.clone() {
            slab_store.set_vault_key(key);
        }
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
        let shares = self.provider_cost_shares(&config, &blob, root_inode, &slab_store)?;
        let mut report = cost::build_costs_report_with_shares(
            Some(entry.seq),
            summary.stored_bytes,
            per_codec_bytes,
            &tier_bytes,
            &tier_slabs,
            &shares,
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

    /// Engine slab index built from the vault index's registered slabs
    /// (local sidecar locators only — remote-only slabs are resolved
    /// through the locator registry, not the mmap slab store).
    fn engine_slab_index(&self) -> SlabIndex {
        let mut entries = Vec::new();
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let Some(locator) = record
                .locators
                .iter()
                .find(|uri| limnifs_core::locator::local_sidecar_name(uri).is_ok())
            else {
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

    /// Split each storage class's referenced slabs across provider
    /// replicas for `Vault::costs()`: slabs with `provider:` locators
    /// bill on every holder; slabs without one fall back to the
    /// configured tier provider.
    fn provider_cost_shares(
        &self,
        config: &CostConfig,
        blob: &MetadataBlob,
        root_inode: u64,
        slab_store: &SlabStore,
    ) -> Result<Vec<cost::ClassProviderShares>> {
        let mut seen: std::collections::BTreeSet<limnifs_format::DropId> =
            std::collections::BTreeSet::new();
        let mut slab_bytes: std::collections::BTreeMap<
            StorageClass,
            std::collections::BTreeMap<SlabId, u64>,
        > = std::collections::BTreeMap::new();
        for (_, item) in query::path_map(blob, root_inode)? {
            let Some(inode) = blob.inode_by_number(item.inode_number) else {
                continue;
            };
            for drop_id in query::file_drops(inode) {
                if !seen.insert(drop_id) {
                    continue;
                }
                let Some((record, slab_id)) = slab_store.drop_record(drop_id.as_bytes()) else {
                    continue;
                };
                let raw = self
                    .store
                    .index
                    .slab_record(&slab_id)
                    .and_then(|record| record.storage_class);
                let class = StorageClass::from_engine(raw);
                *slab_bytes
                    .entry(class)
                    .or_default()
                    .entry(slab_id)
                    .or_insert(0) += u64::from(record.len_in_window);
            }
        }
        let mut out = Vec::new();
        for (class, slabs) in slab_bytes {
            let mut total_weight = 0u64;
            let mut rows: std::collections::BTreeMap<String, (u64, u64)> =
                std::collections::BTreeMap::new();
            for (slab_id, weight) in slabs {
                let weight = weight.max(1);
                total_weight += weight;
                let mut providers: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                if let Some(record) = self.store.index.slab_record(&slab_id) {
                    for uri in &record.locators {
                        if let Some((provider, _)) =
                            crate::provider_route::parse_provider_locator(uri)
                        {
                            providers.insert(provider.to_string());
                        }
                    }
                }
                if providers.is_empty() {
                    providers.insert(config.provider_for(class).to_string());
                }
                for provider in providers {
                    let entry = rows.entry(provider).or_insert((0, 0));
                    entry.0 += weight;
                    entry.1 += 1;
                }
            }
            let providers = rows
                .into_iter()
                .map(|(provider, (weight_bytes, slabs))| cost::ProviderShareRow {
                    provider,
                    weight_bytes,
                    slabs,
                })
                .collect();
            out.push(cost::ClassProviderShares {
                class,
                total_weight_bytes: total_weight,
                providers,
            });
        }
        Ok(out)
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
            for uri in &record.locators {
                if uri.starts_with("file:") {
                    let name = limnifs_core::locator::local_sidecar_name(uri)
                        .map_err(|e| VaultError::Corrupt(format!("slab locator: {e}")))?;
                    out.push((slab_id, self.dir.join(name)));
                    break;
                }
            }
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
        let report = crate::parity::repair(self.dir())?;
        // Repairs rewrite slab bytes in place; drop cached ranges so a
        // later verify/restore reads the repaired slab.
        let _ = self.hydration.clear();
        Ok(report)
    }

    /// Repair only the listed slabs against their `.ec` parity
    /// sidecars, through the engine `deep_verify_and_repair`
    /// orchestrator (slab classification and parity rebuild are the
    /// engine's; Limnium only selects the slabs and maps the report).
    pub fn repair_slabs(
        &self,
        slabs: &std::collections::BTreeSet<SlabId>,
    ) -> Result<crate::parity::RepairReport> {
        let entries = self.local_slab_entries(slabs);
        if entries.is_empty() {
            return Ok(crate::parity::RepairReport::default());
        }
        let manifest = crate::scrub::minimal_manifest(&entries)?;
        let temp = crate::scrub::TempManifest::write(&self.dir, &manifest)?;
        let deep = limnifs_core::deep_repair::deep_verify_and_repair(
            temp.path(),
            &limnifs_core::deep_repair::DeepVerifyOptions {
                sample: Some((0, 0)),
                repair: true,
            },
        )?;
        let _ = self.hydration.clear();
        Ok(crate::parity::RepairReport::from_deep(&deep))
    }

    /// Engine-format slab-index entries for `slabs` that have a local
    /// `file:` sidecar locator, in ascending slab-id order.
    fn local_slab_entries(
        &self,
        slabs: &std::collections::BTreeSet<SlabId>,
    ) -> Vec<SlabIndexEntry> {
        let mut entries = Vec::new();
        for slab_id in self.store.index.slab_ids() {
            if !slabs.contains(&slab_id) {
                continue;
            }
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            let Some(locator) = record
                .locators
                .iter()
                .find(|uri| limnifs_core::locator::local_sidecar_name(uri).is_ok())
            else {
                continue;
            };
            entries.push(SlabIndexEntry {
                slab_id,
                locators: vec![LocatorEntry {
                    uri: locator.clone(),
                }],
            });
        }
        entries
    }

    fn slab_sizes(&self) -> Result<std::collections::BTreeMap<SlabId, u64>> {
        let mut sizes = std::collections::BTreeMap::new();
        for (id, path) in self.slab_paths()? {
            let bytes = fs::metadata(&path).map_or(0, |m| m.len());
            sizes.insert(id, bytes);
        }
        Ok(sizes)
    }

    /// Frame-level (sub-drop, LMSK v2) audit (#58, #22): deterministic
    /// sample over a snapshot's drops, verifying sampled frames
    /// against the per-frame BLAKE3 commitments in each seekable
    /// container's LMSK v2 footer, read from the raw slab bytes.
    /// Containers without v2 commitments are counted as
    /// `not_auditable`, never silently skipped.
    pub fn verify_frames(
        &mut self,
        seq: Option<u64>,
        sample: Option<(u64, usize)>,
        frames_per_drop: usize,
    ) -> Result<VerifyFramesReport> {
        use limnifs_core::seekable::DROP_FLAG_SEEKABLE;
        self.ensure_catalog_unlocked()?;

        self.require_key_for_encrypted("verify frames")?;
        let seq = seq.or_else(|| self.latest().map(|e| e.seq)).unwrap_or(0);
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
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
        let ordered_selected: Vec<DropId> = selected.iter().copied().collect();
        self.ensure_drop_ceiling(&ordered_selected)?;
        let needed_slabs: std::collections::BTreeSet<SlabId> = ordered_selected
            .iter()
            .filter_map(|drop| self.store.index.slab_of(drop.as_bytes()))
            .collect();
        let frame_seed = sample.map_or(0, |(seed, _)| seed);
        let mut seen: std::collections::BTreeSet<DropId> = std::collections::BTreeSet::new();
        self.with_slab_source(|source| {
            for slab_id in &needed_slabs {
                let bytes = source.fetch_slab_full(slab_id)?;
                let view = limnifs_core::slab_reader::parse_slab(&bytes).map_err(|e| {
                    VaultError::Corrupt(format!("slab {}: {e}", encode_slab_id(slab_id)))
                })?;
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
            Ok(())
        })?;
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
    /// material for the accumulated coverage ledger (#54). Every run
    /// also stamps the verified-at journal (`verified.json`, #6).
    pub fn verify(
        &mut self,
        seq: Option<u64>,
        sample: Option<(u64, usize)>,
    ) -> Result<VerifyOutcome> {
        self.ensure_catalog_unlocked()?;
        self.require_key_for_encrypted("verify")?;
        if self.multi_host {
            self.refresh()?;
        }
        let seq = seq.or_else(|| self.latest().map(|e| e.seq)).unwrap_or(0);
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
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
        let plan = sample.map(|(seed, count)| verify::sample_plan(seed, universe, count));
        let selected: Vec<DropId> = match &plan {
            Some(indices) => indices.iter().map(|&i| ids[i]).collect(),
            None => ids.clone(),
        };
        self.ensure_drop_ceiling(&selected)?;
        let (report, reasons) =
            self.with_slab_source(|source| Ok(verify_with_reasons(source, &selected)))?;
        let mut drops: Vec<u64> = match &plan {
            Some(indices) => indices.iter().map(|&i| drop_prefix(&ids[i])).collect(),
            None => ids.iter().map(drop_prefix).collect(),
        };
        drops.sort_unstable();
        drops.dedup();
        crate::scrub::record_journal(
            &self.dir,
            &self.store.index,
            &selected,
            &report.failed,
            now_ms(),
        );
        let failed = report
            .failed
            .iter()
            .enumerate()
            .map(|(index, drop)| {
                let slab = DropRegistry::slab_of(&self.store.index, drop.as_bytes());
                format_verify_failure(drop, slab, reasons.get(index).map_or("", String::as_str))
            })
            .collect();
        Ok(VerifyOutcome {
            snapshot: seq,
            verified: report.verified,
            failed,
            plaintext_bytes: report.plaintext_bytes,
            drops,
            universe,
        })
    }

    /// Cost-aware scrub/verify (#6): tier-aware modes, deterministic
    /// seeded sampling that prefers never-/least-recently-verified
    /// drops, a hard retrieval budget, dry-run projection, and an
    /// optional EC-parity repair hook.
    pub fn scrub(
        &mut self,
        opts: &crate::scrub::ScrubOptions,
    ) -> Result<crate::scrub::ScrubReport> {
        use crate::scrub::ScrubMode;
        self.ensure_catalog_unlocked()?;
        if self.multi_host {
            self.refresh()?;
        }
        let seq = opts
            .seq
            .or_else(|| self.latest().map(|e| e.seq))
            .unwrap_or(0);
        let root = self.entry_owned(seq)?.root;
        let manifest = self.manifest_bytes(seq)?;
        if opts.mode == ScrubMode::Hashes {
            let check = crate::scrub::check_manifest_chain(
                &manifest,
                &root,
                seq,
                &self.store.index,
                &self.dir,
            );
            return Ok(crate::scrub::ScrubReport {
                snapshot: seq,
                mode: ScrubMode::Hashes.as_str().to_string(),
                verified: 0,
                failed: check.failed,
                plaintext_bytes: 0,
                drops: Vec::new(),
                universe: check.universe.len(),
                sampled: false,
                dry_run: opts.dry_run,
                retrieval_bytes: 0,
                retrieval_gb: 0.0,
                max_retrieval_gb: opts.max_retrieval_gb,
                deferred_budget: 0,
                projected_cost_usd: 0.0,
                local_only: true,
                slabs_read: 0,
                journal_updated: 0,
                repaired: None,
                deep: None,
                manifests_checked: 1,
                manifest_root: check.manifest_root,
            });
        }
        self.scrub_drops(seq, &manifest, opts)
    }

    fn scrub_drops(
        &mut self,
        seq: u64,
        manifest: &[u8],
        opts: &crate::scrub::ScrubOptions,
    ) -> Result<crate::scrub::ScrubReport> {
        use crate::scrub::ScrubMode;
        let (blob, root_inode) = parse_manifest_at(manifest, &self.dir)?;
        let mut ids = crate::restore::drop_universe(&blob, root_inode)?;
        ids.sort_unstable();
        ids.dedup();
        let universe = ids.len();
        let journal = crate::scrub::load_journal(&self.dir);
        let selected = match opts.mode {
            ScrubMode::Full => crate::scrub::preference_order(&ids, &journal),
            ScrubMode::Sample => {
                let count =
                    crate::scrub::resolve_sample_count(universe, opts.sample_count, opts.percent)?;
                crate::scrub::select_sample(&ids, count, opts.seed, &journal)
            }
            ScrubMode::Hashes => Vec::new(),
        };
        self.ensure_drop_ceiling(&selected)?;
        let plan = self.plan_budget(&selected, opts.max_retrieval_gb)?;
        let mut prefixes: Vec<u64> = plan.drops.iter().map(drop_prefix).collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        let mut report = crate::scrub::ScrubReport {
            snapshot: seq,
            mode: opts.mode.as_str().to_string(),
            verified: 0,
            failed: Vec::new(),
            plaintext_bytes: 0,
            drops: prefixes,
            universe,
            sampled: opts.mode == ScrubMode::Sample,
            dry_run: opts.dry_run,
            retrieval_bytes: plan.retrieval_bytes,
            retrieval_gb: plan.retrieval_bytes as f64 / crate::cost::BYTES_PER_GB,
            max_retrieval_gb: opts.max_retrieval_gb,
            deferred_budget: plan.deferred,
            projected_cost_usd: plan.volume.cost_usd(
                &opts
                    .pricing
                    .unwrap_or_else(crate::cost::PriceTable::indicative),
            ),
            local_only: plan.volume.local_only(),
            slabs_read: 0,
            journal_updated: 0,
            repaired: None,
            deep: None,
            manifests_checked: 0,
            manifest_root: None,
        };
        if opts.dry_run || plan.drops.is_empty() {
            return Ok(report);
        }
        self.require_key_for_encrypted("scrub")?;
        if self.scrub_via_deep(manifest, opts, selected.len(), &plan.drops, &mut report)? {
            return Ok(report);
        }
        let mut verify_ids = plan.drops;
        verify_ids.sort_unstable();
        let slabs_read: std::collections::BTreeSet<SlabId> = verify_ids
            .iter()
            .filter_map(|id| DropRegistry::slab_of(&self.store.index, id.as_bytes()))
            .collect();
        let (verify_report, reasons) =
            self.with_slab_source(|source| Ok(verify_with_reasons(source, &verify_ids)))?;
        report.verified = verify_report.verified;
        report.plaintext_bytes = verify_report.plaintext_bytes;
        report.failed = verify_report
            .failed
            .iter()
            .enumerate()
            .map(|(index, drop)| {
                let slab = DropRegistry::slab_of(&self.store.index, drop.as_bytes());
                format_verify_failure(drop, slab, reasons.get(index).map_or("", String::as_str))
            })
            .collect();
        report.slabs_read = slabs_read.len();
        report.journal_updated = crate::scrub::record_journal(
            &self.dir,
            &self.store.index,
            &verify_ids,
            &verify_report.failed,
            now_ms(),
        );
        if opts.repair && !verify_report.failed.is_empty() {
            let mut slabs = std::collections::BTreeSet::new();
            for id in &verify_report.failed {
                if let Some(slab) = DropRegistry::slab_of(&self.store.index, id.as_bytes()) {
                    slabs.insert(slab);
                }
            }
            if !slabs.is_empty() {
                report.repaired = Some(self.repair_slabs(&slabs)?);
            }
        }
        Ok(report)
    }

    /// Route a full/sample scrub through the engine
    /// `deep_verify_and_repair` orchestrator when the vault is
    /// unencrypted and every planned slab has a local `file:` sidecar
    /// (the orchestrator is local-only). Encrypted vaults and
    /// remote-only slabs return `Ok(false)` so the locator-backed
    /// per-drop path keeps the tier-aware retrieval gate and key
    /// handling intact.
    fn scrub_via_deep(
        &self,
        manifest: &[u8],
        opts: &crate::scrub::ScrubOptions,
        sample_count: usize,
        plan_drops: &[DropId],
        report: &mut crate::scrub::ScrubReport,
    ) -> Result<bool> {
        use crate::scrub::ScrubMode;
        if self.has_encryption_keys() || self.master_key.is_some() {
            return Ok(false);
        }
        let mut needed_slabs: std::collections::BTreeSet<SlabId> =
            std::collections::BTreeSet::new();
        for id in plan_drops {
            let Some(slab) = DropRegistry::slab_of(&self.store.index, id.as_bytes()) else {
                return Ok(false);
            };
            needed_slabs.insert(slab);
        }
        if needed_slabs.is_empty() {
            return Ok(false);
        }
        let entries = self.local_slab_entries(&needed_slabs);
        if entries.len() != needed_slabs.len() {
            return Ok(false);
        }
        let standalone = crate::scrub::standalone_manifest(manifest, &entries)?;
        let temp = crate::scrub::TempManifest::write(&self.dir, &standalone)?;
        let sample = match opts.mode {
            ScrubMode::Sample => Some((opts.seed, sample_count)),
            _ => None,
        };
        let deep = limnifs_core::deep_repair::deep_verify_and_repair(
            temp.path(),
            &limnifs_core::deep_repair::DeepVerifyOptions {
                sample,
                repair: opts.repair,
            },
        )?;
        let outcome = crate::scrub::derive_deep_outcome(&self.dir, &entries, &deep, sample)?;
        report.verified = deep.drops_verified;
        report.plaintext_bytes = outcome.plaintext_bytes;
        report.failed = crate::scrub::format_deep_failures(&entries, &deep);
        report.drops = outcome.prefixes;
        report.slabs_read = entries.len();
        report.journal_updated = crate::scrub::record_journal(
            &self.dir,
            &self.store.index,
            &outcome.verified,
            &outcome.failed,
            now_ms(),
        );
        if opts.repair && !deep.issues.is_empty() {
            report.repaired = Some(crate::parity::RepairReport::from_deep(&deep));
        }
        if deep.slabs_repaired > 0 {
            let _ = self.hydration.clear();
        }
        report.deep = Some(deep);
        Ok(true)
    }

    fn plan_budget(&self, ordered: &[DropId], max_retrieval_gb: Option<f64>) -> Result<BudgetPlan> {
        let cap_bytes = match max_retrieval_gb {
            Some(gb) => {
                if !gb.is_finite() || gb < 0.0 {
                    return Err(VaultError::Corrupt(format!(
                        "max-retrieval-gb must be a finite non-negative number, got {gb}"
                    )));
                }
                Some((gb * crate::cost::BYTES_PER_GB).floor() as u64)
            }
            None => None,
        };
        let sizes = self.slab_sizes()?;
        let mut seen: std::collections::BTreeSet<SlabId> = std::collections::BTreeSet::new();
        let mut drops = Vec::new();
        let mut retrieval_bytes = 0u64;
        let mut volume = crate::scrub::RetrievalVolume::default();
        let mut deferred = 0usize;
        for id in ordered {
            if let Some(slab) = DropRegistry::slab_of(&self.store.index, id.as_bytes()) {
                if !seen.contains(&slab) {
                    let size = sizes.get(&slab).copied().unwrap_or(0);
                    if cap_bytes.is_some_and(|cap| retrieval_bytes.saturating_add(size) > cap) {
                        deferred += 1;
                        continue;
                    }
                    retrieval_bytes = retrieval_bytes.saturating_add(size);
                    seen.insert(slab);
                    let class = self
                        .store
                        .index
                        .slab_record(&slab)
                        .and_then(|r| r.storage_class);
                    match class {
                        Some(limnifs_core::STORAGE_CLASS_WARM) => {
                            volume.warm_bytes = volume.warm_bytes.saturating_add(size);
                            volume.warm_requests += 1;
                        }
                        Some(limnifs_core::STORAGE_CLASS_COLD) => {
                            volume.cold_bytes = volume.cold_bytes.saturating_add(size);
                            volume.cold_requests += 1;
                        }
                        _ => {
                            volume.hot_bytes = volume.hot_bytes.saturating_add(size);
                            volume.hot_requests += 1;
                        }
                    }
                }
            }
            drops.push(*id);
        }
        Ok(BudgetPlan {
            drops,
            retrieval_bytes,
            volume,
            deferred,
        })
    }

    /// Reject a restore/verify that would need a slab above the
    /// retrieval ceiling, before fetching a single byte.
    fn ensure_drop_ceiling(&self, drops: &[DropId]) -> Result<()> {
        let Some(ceiling) = self.effective_max_retrieval_tier() else {
            return Ok(());
        };
        let mut checked = std::collections::BTreeSet::new();
        for drop in drops {
            let Some(slab_id) = self.store.index.slab_of(drop.as_bytes()) else {
                continue;
            };
            if !checked.insert(slab_id) {
                continue;
            }
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            if let Some((uri, tier)) = self.registry.pick_locator(&record.locators) {
                if tier > ceiling {
                    return Err(VaultError::TierCeiling {
                        uri,
                        required: tier,
                        ceiling,
                    });
                }
            }
        }
        Ok(())
    }

    /// Ceiling check for one slab; returns its cheapest `(uri, tier)`.
    fn ensure_slab_ceiling(
        &self,
        slab_id: &SlabId,
        record: &VaultSlabRecord,
    ) -> Result<(String, RetrievalTier)> {
        let (uri, tier) = self
            .registry
            .pick_locator(&record.locators)
            .ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "slab {} has no locator with a registered backend",
                    encode_slab_id(slab_id)
                ))
            })?;
        if let Some(ceiling) = self.effective_max_retrieval_tier() {
            if tier > ceiling {
                return Err(VaultError::TierCeiling {
                    uri,
                    required: tier,
                    ceiling,
                });
            }
        }
        Ok((uri, tier))
    }

    /// Prefixes (first 8 drop-id bytes) of the snapshot's full drop
    /// universe — the denominator for accumulated coverage (#54).
    pub fn drop_prefix_universe(
        &mut self,
        seq: Option<u64>,
    ) -> Result<std::collections::BTreeSet<u64>> {
        self.ensure_catalog_unlocked()?;
        let seq = seq.or_else(|| self.latest().map(|e| e.seq)).unwrap_or(0);
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        Ok(crate::restore::drop_universe(&blob, root_inode)?
            .into_iter()
            .map(|d| drop_prefix(&d))
            .collect())
    }

    fn restore_prefix(
        paths: &std::collections::BTreeMap<PathBuf, query::PathEntry>,
        subpath: Option<&str>,
    ) -> Result<PathBuf> {
        match subpath {
            Some(sub) => {
                let sub_path = Path::new(sub);
                if !paths.contains_key(sub_path) {
                    return Err(VaultError::PathNotFound(sub.to_string()));
                }
                Ok(sub_path.to_path_buf())
            }
            None => Ok(PathBuf::new()),
        }
    }

    /// Restore a snapshot (or its subtree under `subpath`) into `dest`.
    pub fn restore(
        &mut self,
        seq: u64,
        subpath: Option<&str>,
        dest: &Path,
        overwrite: bool,
    ) -> Result<RestoreReport> {
        self.restore_with(
            seq,
            subpath,
            dest,
            &RestoreOptions {
                overwrite,
                ..RestoreOptions::default()
            },
        )
    }

    /// Restore with explicit options: overwrite policy and fidelity
    /// handling (`--fidelity report|strict`, #19/#23).
    pub fn restore_with(
        &mut self,
        seq: u64,
        subpath: Option<&str>,
        dest: &Path,
        opts: &RestoreOptions,
    ) -> Result<RestoreReport> {
        self.ensure_catalog_unlocked()?;
        self.require_key_for_encrypted("restore")?;
        if self.multi_host {
            self.refresh()?;
        }
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        let paths = query::path_map(&blob, root_inode)?;
        let prefix = Self::restore_prefix(&paths, subpath)?;
        let drops = crate::restore::selected_drops(&blob, &paths, &prefix)?;
        self.ensure_drop_ceiling(&drops)?;
        self.with_slab_source(|source| {
            materialize(&blob, &paths, &prefix, source, dest, opts, |_, _| {})
        })
    }

    /// List one level of a snapshot's tree (or a single file), reusing
    /// the restore listing (#19).
    pub fn ls(&self, seq: u64, path: Option<&str>) -> Result<crate::pit::LsReport> {
        self.ensure_catalog_unlocked()?;
        let listing = self.restore_listing(seq)?;
        crate::pit::filter_listing(&listing, path)
    }

    /// Stream one file's bytes from a snapshot to `out` without
    /// materializing anything (`limnium cat`, #19).
    pub fn cat<W: Write>(&mut self, seq: u64, path: &str, out: &mut W) -> Result<u64> {
        self.require_key_for_encrypted("cat")?;
        if self.multi_host {
            self.refresh()?;
        }
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        let paths = query::path_map(&blob, root_inode)?;
        let key = PathBuf::from(crate::pit::normalize_snapshot_path(path));
        let Some(entry) = paths.get(&key) else {
            return Err(VaultError::PathNotFound(path.to_string()));
        };
        if query::is_directory(entry.mode) {
            return Err(VaultError::NotARegularFile(path.to_string()));
        }
        let inode = blob.inode_by_number(entry.inode_number).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "inode {} missing from metadata",
                entry.inode_number
            ))
        })?;
        self.with_slab_source(|source| crate::restore::write_inode_bytes(inode, source, out, path))
    }

    /// Manifest-only tree diff between two snapshots (#19).
    pub fn diff(
        &self,
        from: u64,
        to: u64,
        subpath: Option<&str>,
    ) -> Result<crate::pit::DiffReport> {
        self.ensure_catalog_unlocked()?;
        let from_manifest = self.manifest_bytes(from)?;
        let (from_blob, from_root) = parse_manifest_at(&from_manifest, &self.dir)?;
        let from_paths = query::path_map(&from_blob, from_root)?;
        let to_manifest = self.manifest_bytes(to)?;
        let (to_blob, to_root) = parse_manifest_at(&to_manifest, &self.dir)?;
        let to_paths = query::path_map(&to_blob, to_root)?;
        crate::pit::diff_maps(
            &from_blob,
            &from_paths,
            &to_blob,
            &to_paths,
            subpath,
            from,
            to,
        )
    }

    /// Delta restore: overlay snapshot `to` onto a destination that
    /// represents snapshot `from` (#19). See [`crate::pit`] for the
    /// exact semantics (unchanged files untouched, removed paths left
    /// in place unless `delete` is set).
    ///
    /// Read-side remote controls come from `vault.toml` `[remote]`
    /// (#271); override them per invocation with [`Self::sync_with_remote`].
    pub fn sync(
        &mut self,
        from: u64,
        to: u64,
        dest: &Path,
        delete: bool,
    ) -> Result<crate::pit::SyncReport> {
        let config = VaultConfig::load_or_default(&self.dir)?.remote;
        self.sync_with_remote(from, to, dest, delete, &config)
    }

    /// [`Self::sync`] with explicit read-side remote controls (#271).
    /// Slabs without a local sidecar are read through the engine's
    /// manifest-only remote locator transport (provider replicas with
    /// failover, bounded retry, prefetch, and the persistent disk
    /// cache); the returned report records locator attempts and
    /// [`crate::remote_read::RemoteErrorClass`] counts.
    pub fn sync_with_remote(
        &mut self,
        from: u64,
        to: u64,
        dest: &Path,
        delete: bool,
        config: &crate::remote_read::RemoteReadConfig,
    ) -> Result<crate::pit::SyncReport> {
        crate::remote_read::RemoteReader::new(config.clone()).sync(self, from, to, dest, delete)
    }

    /// Project the retrieval cost of restoring `seq` (or its subtree)
    /// before any bytes are fetched. Manifests and the vault index are
    /// hot-tier and never contribute cost.
    pub fn restore_estimate(&self, seq: u64, subpath: Option<&str>) -> Result<RestoreCostPlan> {
        self.ensure_catalog_unlocked()?;
        let manifest = self.manifest_bytes(seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
        let paths = query::path_map(&blob, root_inode)?;
        let prefix = Self::restore_prefix(&paths, subpath)?;
        let drops = crate::restore::selected_drops(&blob, &paths, &prefix)?;
        let mut slab_ids: std::collections::BTreeSet<SlabId> = std::collections::BTreeSet::new();
        for drop in &drops {
            if let Some(slab_id) = self.store.index.slab_of(drop.as_bytes()) {
                slab_ids.insert(slab_id);
            }
        }
        let mut usage: Vec<crate::tier::TierUsage> = Vec::new();
        for slab_id in &slab_ids {
            let Some(record) = self.store.index.slab_record(slab_id) else {
                continue;
            };
            let (tier, bytes) = match self.registry.pick_locator(&record.locators) {
                Some((uri, tier)) => {
                    let bytes = self.registry.length(&uri).ok().flatten().unwrap_or(0);
                    (tier, bytes)
                }
                None => (RetrievalTier::from_storage_class(record.storage_class), 0),
            };
            usage.push((tier, bytes, 1));
        }
        let estimate = self.registry.cost_model().estimate(&usage);
        Ok(RestoreCostPlan {
            snapshot: seq,
            slabs: slab_ids.len() as u64,
            drops: drops.len() as u64,
            estimate,
        })
    }

    /// Read one raw window `[offset, offset + length)` from a slab
    /// through the locator layer, returning the projected cost (from
    /// the retrieval cost model), the tier used, and per-tier stats.
    ///
    /// Enforces the retrieval ceiling before fetching anything.
    pub fn restore_window(
        &mut self,
        slab_id: &SlabId,
        offset: u64,
        length: u64,
    ) -> Result<SlabWindowReport> {
        self.ensure_catalog_unlocked()?;
        let record = self
            .store
            .index
            .slab_record(slab_id)
            .cloned()
            .ok_or_else(|| {
                VaultError::Corrupt(format!("unknown slab {}", encode_slab_id(slab_id)))
            })?;
        let (_uri, tier) = self.ensure_slab_ceiling(slab_id, &record)?;
        let requests = u64::from(length > 0);
        let cost = self
            .registry
            .cost_model()
            .estimate(&[(tier, length, requests)]);
        let data = self.with_slab_source(|source| {
            source
                .read_window(slab_id, offset, length)
                .map_err(VaultError::Core)
        })?;
        Ok(SlabWindowReport {
            slab_id: encode_slab_id(slab_id),
            offset,
            length: data.len() as u64,
            tier,
            data,
            cost,
            stats: self.locator_stats(),
        })
    }

    /// Prune to the newest `keep` snapshots: decrements refcounts over
    /// parsed manifests only (zero slab reads), removes dead drops and
    /// slabs from the index, deletes dead slab files and manifests.
    /// Prune to the newest `keep` snapshots (retention-free prune).
    pub fn prune_keep_latest(&mut self, keep: usize) -> Result<PruneReport> {
        self.ensure_catalog_unlocked()?;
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
        self.ensure_catalog_unlocked()?;
        if policy.is_empty() {
            return Ok(PruneReport::default());
        }
        let keep = keep_set(&self.catalog.snapshots, policy, self.clock_ms());
        self.prune_keep(&keep)
    }

    /// The exact deletion set a policy would produce — nothing is
    /// touched. Refcounts walk parsed manifests only (zero slab reads).
    pub fn prune_preview(&self, policy: &RetentionPolicy) -> Result<PrunePreview> {
        self.ensure_catalog_unlocked()?;
        let keep = keep_set(&self.catalog.snapshots, policy, self.clock_ms());
        let mut rev = VaultReverseIndex::default();
        let mut keep_roots: Vec<[u8; 32]> = Vec::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
            let root = entry.root_bytes()?;
            if keep.contains(&entry.seq) {
                keep_roots.push(root);
            }
            rev.add_snapshot(root, &blob, root_inode)?;
        }
        let plan = rev.prune_plan(&self.store.index, &keep_roots);
        let mut reclaimed = 0u64;
        let mut pending = 0u64;
        let mut tombstoned = 0u64;
        for slab in &plan.dead_slabs {
            let record = self.store.index.slab_record(slab);
            let class = effective_class(record.and_then(|r| r.storage_class));
            let horizon = self.tier.horizons.ms_for_class(class);
            let size = self.slab_size_bytes(slab, record);
            if horizon == 0 {
                reclaimed += size;
            } else {
                pending += size;
                tombstoned += 1;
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
            tombstoned_slabs: tombstoned,
            pending_reclaim_bytes: pending,
        })
    }

    /// Prune everything outside `keep` (internal; the public entry
    /// points compute the keep set from a count or a policy).
    ///
    /// Hot slabs delete immediately. Cold slabs with a billable
    /// horizon become tombstones (files stay in place) and report as
    /// `pending_reclaim_bytes` until `gc_execute` after their
    /// `eligible_at_ms`.
    #[allow(clippy::too_many_lines)] // prune/GC orchestration kept in one place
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
            let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
            let root = entry.root_bytes()?;
            if keep.contains(&entry.seq) {
                keep_roots.push(root);
            }
            rev.add_snapshot(root, &blob, root_inode)?;
        }

        let plan = rev.prune_plan(&self.store.index, &keep_roots);
        let now = self.clock_ms();
        // WORM / Object Lock refusal path (#115): never remove a locked
        // manifest or slab before its write-once window expires.
        let mut worm_ledger = crate::worm::WormLedger::load(&self.dir)?;
        check_worm_delete_guards(&dead, &plan.dead_slabs, &worm_ledger, now)?;
        let mut reclaimed = 0u64;
        let mut immediate: Vec<(Vec<String>, Vec<PathBuf>)> = Vec::new();
        let mut deferred: Vec<Tombstone> = Vec::new();
        for slab in &plan.dead_slabs {
            let Some(record) = self.store.index.slab_record(slab) else {
                continue;
            };
            let class = effective_class(record.storage_class);
            let horizon = self.tier.horizons.ms_for_class(class);
            let size = self.slab_size_bytes(slab, Some(record));
            if horizon == 0 {
                let mut paths = Vec::new();
                for uri in &record.locators {
                    if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
                        let path = self.dir.join(name);
                        if path.exists() {
                            paths.push(path);
                        }
                    }
                }
                reclaimed += size;
                immediate.push((record.locators.clone(), paths));
            } else {
                deferred.push(Tombstone {
                    slab_id: encode_slab_id(slab),
                    storage_class: class,
                    eligible_at_ms: now.saturating_add(horizon),
                    size_bytes: size,
                    created_ms: now,
                    locators: record.locators.clone(),
                });
            }
        }
        let tombstoned = deferred.len() as u64;
        let pending: u64 = deferred.iter().map(|t| t.size_bytes).sum();
        if !deferred.is_empty() {
            let mut manifest = TombstoneManifest::load(&self.dir)?;
            for tombstone in deferred {
                manifest.insert(tombstone);
            }
            manifest.save(&self.dir)?;
        }
        let pruned_slabs: Vec<SlabId> = plan.dead_slabs.clone();
        self.store.apply_prune(&plan.dead_drops, &pruned_slabs)?;
        for (locators, paths) in &immediate {
            for path in paths {
                let _ = fs::remove_file(path);
            }
            for uri in locators {
                if limnifs_core::locator::local_sidecar_name(uri).is_err() {
                    let _ = self.registry.delete(uri);
                }
            }
        }
        let mut pruned_manifests = 0u64;
        for entry in &dead {
            if fs::remove_file(self.dir.join(SNAPSHOTS_DIR).join(&entry.manifest)).is_ok() {
                pruned_manifests += 1;
            }
            if let Some(sig_name) = &entry.signature {
                let _ = fs::remove_file(self.dir.join(SNAPSHOTS_DIR).join(sig_name));
            }
        }
        self.catalog.snapshots.retain(|e| keep.contains(&e.seq));
        self.write_catalog()?;
        let signer = crate::worm::vault_audit_signer(&self.dir);
        if let Some(identity) = signer.as_ref() {
            if crate::catalog_anchor::load_catalog_anchor(&self.dir)?.is_some() {
                crate::catalog_anchor::sign_catalog_anchor_with_key(
                    &self.dir,
                    identity,
                    now,
                    self.metadata_key.as_ref(),
                )?;
            }
        }
        self.store.checkpoint()?;
        if worm_ledger.purge_expired_with_signer(now, signer.as_ref())? > 0 {
            worm_ledger.save(&self.dir)?;
        }
        // Keep an existing persistent search index in sync (#255):
        // pruned snapshot references and unreferenced root tables drop
        // out incrementally. Best-effort (the next query falls back to
        // streaming if the index is stale).
        let _ = crate::search_index::update_index_after_change(self);
        Ok(PruneReport {
            pruned_snapshots: dead.len() as u64,
            pruned_manifests,
            dead_drops: plan.dead_drops.len() as u64,
            dead_slabs: plan.dead_slabs.len() as u64,
            reclaimed_bytes: reclaimed,
            tombstoned_slabs: tombstoned,
            pending_reclaim_bytes: pending,
        })
    }

    /// Tombstone GC dry-run: due and pending slabs, byte totals.
    pub fn gc_preview(&self) -> Result<GcPreview> {
        let manifest = TombstoneManifest::load(&self.dir)?;
        let now = self.clock_ms();
        let due = manifest.due(now);
        let pending = manifest.pending(now);
        let due_bytes = due.iter().map(|t| t.size_bytes).sum();
        let pending_reclaim_bytes = pending.iter().map(|t| t.size_bytes).sum();
        Ok(GcPreview {
            due,
            pending,
            due_bytes,
            pending_reclaim_bytes,
        })
    }

    /// Execute due tombstones: delete only slabs whose billable
    /// horizon has passed; failed deletions stay journaled.
    pub fn gc_execute(&mut self) -> Result<GcReport> {
        let mut manifest = TombstoneManifest::load(&self.dir)?;
        let now = self.clock_ms();
        let due = manifest.due(now);
        let due_slabs = due.len() as u64;
        let mut reclaimed_slabs = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut failed: Vec<String> = Vec::new();
        let mut worm_ledger = crate::worm::WormLedger::load(&self.dir)?;
        for tombstone in &due {
            if let Ok(slab_id) = tombstone.slab_id() {
                let key = crate::tierpolicy::slab_key(&slab_id);
                if let Err(refusal) =
                    worm_ledger.check_delete(crate::worm::WormObjectKind::Slab, &key, now)
                {
                    failed.push(format!("{}: {refusal}", tombstone.slab_id));
                    continue;
                }
            }
            let mut all_ok = true;
            for uri in &tombstone.locators {
                if let Err(error) = self.registry.delete(uri) {
                    all_ok = false;
                    failed.push(format!("{}: {error}", tombstone.slab_id));
                }
            }
            if all_ok {
                manifest.remove(&tombstone.slab_id);
                reclaimed_slabs += 1;
                reclaimed_bytes += tombstone.size_bytes;
            }
        }
        manifest.save(&self.dir)?;
        let signer = crate::worm::vault_audit_signer(&self.dir);
        if worm_ledger.purge_expired_with_signer(now, signer.as_ref())? > 0 {
            worm_ledger.save(&self.dir)?;
        }
        Ok(GcReport {
            executed: true,
            due_slabs,
            reclaimed_slabs,
            reclaimed_bytes,
            remaining_tombstones: manifest.tombstones.len() as u64,
            pending_reclaim_bytes: manifest.pending_bytes(),
            failed,
        })
    }

    /// Preview unreferenced local slab/parity/temp files left behind by
    /// an interrupted snapshot write (no files are deleted).
    pub fn orphan_sweep_preview(&self) -> Result<OrphanSweepReport> {
        self.orphan_sweep_inner(false)
    }

    /// Delete unreferenced local slab/parity/temp files left behind by
    /// an interrupted snapshot write. A file is considered live only
    /// when its sidecar name is registered in the vault index; files
    /// referenced by live slabs (including their `.ec` parity) are
    /// never touched.
    pub fn orphan_sweep(&mut self) -> Result<OrphanSweepReport> {
        self.orphan_sweep_inner(true)
    }

    #[allow(clippy::too_many_lines)]
    fn orphan_sweep_inner(&self, execute: bool) -> Result<OrphanSweepReport> {
        let mut live: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for slab_id in self.store.index.slab_ids() {
            let Some(record) = self.store.index.slab_record(&slab_id) else {
                continue;
            };
            for locator in &record.locators {
                if let Ok(name) = limnifs_core::locator::local_sidecar_name(locator) {
                    live.insert(name.to_string());
                }
            }
        }
        // Tombstoned cold slabs are intentionally kept on disk until
        // `gc --execute` deletes them at their billable horizon; they
        // leave the live index when pruned, so consult the tombstone
        // manifest too and never treat them as orphans.
        if let Ok(tombstones) = crate::tombstone::TombstoneManifest::load(&self.dir) {
            for tombstone in &tombstones.tombstones {
                for locator in &tombstone.locators {
                    if let Ok(name) = limnifs_core::locator::local_sidecar_name(locator) {
                        live.insert(name.to_string());
                    }
                }
            }
        }
        let mut report = OrphanSweepReport {
            executed: execute,
            ..OrphanSweepReport::default()
        };
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let bytes = entry.metadata().map_or(0, |meta| meta.len());
            let kind = if is_atomic_temp_file_name(&name) {
                Some(OrphanKind::Temp)
            } else if let Some((base, parity)) = slab_sidecar_base(&name) {
                if live.contains(base) {
                    None
                } else if parity {
                    Some(OrphanKind::Parity)
                } else {
                    Some(OrphanKind::Slab)
                }
            } else {
                None
            };
            let Some(kind) = kind else {
                continue;
            };
            match kind {
                OrphanKind::Slab => {
                    report.orphan_slabs = report.orphan_slabs.saturating_add(1);
                    report.orphan_slab_bytes = report.orphan_slab_bytes.saturating_add(bytes);
                }
                OrphanKind::Parity => {
                    report.orphan_parity_files = report.orphan_parity_files.saturating_add(1);
                    report.orphan_parity_bytes = report.orphan_parity_bytes.saturating_add(bytes);
                }
                OrphanKind::Temp => {
                    report.temp_files = report.temp_files.saturating_add(1);
                    report.temp_bytes = report.temp_bytes.saturating_add(bytes);
                }
            }
            if report.samples.len() < 32 {
                report.samples.push(name.clone());
            }
            if execute {
                match fs::remove_file(entry.path()) {
                    Ok(()) => {
                        report.reclaimed_files = report.reclaimed_files.saturating_add(1);
                        report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                    }
                    Err(error) => report.failed.push(format!("{name}: {error}")),
                }
            }
        }
        report.samples.sort();
        Ok(report)
    }

    /// Dry-run slab compaction (#247): report partially-live slabs,
    /// projected reclaimed bytes, and the tier/retrieval cost of
    /// hydrating them, without mutating the vault.
    pub fn compact_dry_run(&mut self) -> Result<CompactReport> {
        self.compact_inner(true)
    }

    /// Alias for [`Vault::compact_dry_run`] (mirrors `prune_preview` /
    /// `gc_preview` naming).
    pub fn compact_preview(&mut self) -> Result<CompactReport> {
        self.compact_inner(true)
    }

    /// Compact partially-live slabs (#247): rewrite surviving drops of
    /// every partially-live slab into a fresh slab, swap the drop
    /// mappings in the index, and delete (or horizon-tombstone) the
    /// old slab. Crash-safe and resumable.
    pub fn compact(&mut self) -> Result<CompactReport> {
        self.compact_inner(false)
    }

    #[allow(clippy::too_many_lines)] // plan/rewrite/finalize orchestration kept together
    fn compact_inner(&mut self, dry_run: bool) -> Result<CompactReport> {
        if self.multi_host {
            // Shared multi-host mode expects quiescent writers for
            // destructive maintenance (same as prune/gc): refresh so
            // the live set and index reflect the committed catalog.
            self.refresh()?;
        }
        let now = self.clock_ms();
        let mut report = CompactReport {
            dry_run,
            ..CompactReport::default()
        };
        let mut usage: Vec<(RetrievalTier, u64, u64)> = Vec::new();
        if dry_run {
            report.resume_pending = crate::compact::load_journal(&self.dir)?.is_some();
        } else {
            self.store.refresh()?;
            self.recover_compaction(now, &mut report, &mut usage)?;
            self.store.refresh()?;
        }
        let live = self.compact_live_drops()?;
        let mut mapped: std::collections::BTreeMap<SlabId, Vec<[u8; 32]>> =
            std::collections::BTreeMap::new();
        self.store.index.for_each_drop(&mut |drop_id, slab_id| {
            mapped.entry(slab_id).or_default().push(*drop_id);
        });
        let worm_ledger = crate::worm::WormLedger::load(&self.dir)?;
        let slab_ids = self.store.index.slab_ids();
        let mut next_ordinal = self.next_slab_ordinal()?;
        for slab_id in slab_ids {
            let Some(record) = self.store.index.slab_record(&slab_id).cloned() else {
                continue;
            };
            let Some(slab_drops) = mapped.get(&slab_id) else {
                continue;
            };
            let live_here: std::collections::BTreeSet<[u8; 32]> = slab_drops
                .iter()
                .copied()
                .filter(|drop_id| live.contains(drop_id))
                .collect();
            if live_here.is_empty() {
                continue;
            }
            let old_text = encode_slab_id(&slab_id);
            let local_path = self.local_slab_path(&record.locators);
            let (old_bytes, local) = if let Some(path) = local_path {
                match fs::read(&path) {
                    Ok(bytes) => (bytes, true),
                    Err(error) => {
                        report.record_skip(old_text, format!("unreadable local slab: {error}"));
                        continue;
                    }
                }
            } else {
                if let Some(reason) = compact_worm_refusal(&worm_ledger, &slab_id, now) {
                    report.record_skip(old_text, reason);
                    continue;
                }
                if dry_run {
                    let size = self.slab_size_bytes(&slab_id, Some(&record));
                    let tier = self.compact_slab_tier(&record.locators, record.storage_class);
                    usage.push((tier, size, 1));
                    report.record_skip(
                        old_text,
                        format!(
                            "remote-only slab (no local copy): dry-run does not hydrate; \
                             projected retrieval tier {tier} for {size} byte(s)"
                        ),
                    );
                    continue;
                }
                let fetched = self.with_slab_source(|source| {
                    Ok(source
                        .fetch_slab_full(&slab_id)
                        .map_err(|error| error.to_string()))
                })?;
                match fetched {
                    Ok(bytes) => (bytes, false),
                    Err(reason) => {
                        report.record_skip(old_text, format!("hydrate failed: {reason}"));
                        continue;
                    }
                }
            };
            let plan = match crate::compact::rebuild_slab(&old_bytes, &live_here, next_ordinal) {
                Ok(RebuildOutcome::NoDeadDrops) => continue,
                Ok(RebuildOutcome::Built(plan)) => plan,
                Err(reason) => {
                    report.record_skip(old_text, reason);
                    continue;
                }
            };
            if local {
                if let Some(reason) = compact_worm_refusal(&worm_ledger, &slab_id, now) {
                    report.record_skip(old_text, reason);
                    continue;
                }
            }
            next_ordinal = next_ordinal.saturating_add(1);
            report.candidate_slabs += 1;
            let old_size = u64::try_from(old_bytes.len()).unwrap_or(u64::MAX);
            let new_size = u64::try_from(plan.bytes.len()).unwrap_or(u64::MAX);
            let tier = self.compact_slab_tier(&record.locators, record.storage_class);
            usage.push((tier, old_size, 1));
            let tombstoned = self.tier.horizon_ms(record.storage_class) > 0;
            let slab_report = CompactSlab {
                old_slab_id: old_text,
                new_slab_id: encode_slab_id(&plan.new_slab_id),
                old_bytes: old_size,
                new_bytes: new_size,
                reclaimed_bytes: old_size.saturating_sub(new_size),
                live_drops: u64::try_from(plan.live_drop_ids.len()).unwrap_or(u64::MAX),
                dead_drops: plan.dead_drops,
                tier,
                tombstoned,
            };
            if dry_run {
                report.record_slab(slab_report);
                continue;
            }
            let entry = CompactJournalEntry {
                old_slab_id: encode_slab_id(&slab_id),
                old_locators: record.locators.clone(),
                old_storage_class: record.storage_class,
                old_size_bytes: old_size,
                new_slab_id: encode_slab_id(&plan.new_slab_id),
                new_locator: plan.new_locator.clone(),
                new_size_bytes: new_size,
                live_drop_ids: plan.live_drop_ids.iter().map(encode_drop_id).collect(),
                old_drop_ids: plan.old_drop_ids.iter().map(encode_drop_id).collect(),
            };
            crate::compact::save_journal(&self.dir, &CompactJournal::with_entry(entry))?;
            let new_name = limnifs_core::locator::local_sidecar_name(&plan.new_locator)
                .map_err(|error| VaultError::Corrupt(format!("new slab locator: {error}")))?;
            write_content_addressed(&self.dir.join(new_name), &plan.bytes)?;
            self.compact_swap_index(
                &slab_id,
                &plan.new_slab_id,
                &plan.new_locator,
                record.storage_class,
                &plan.live_drop_ids,
            )?;
            let removal = self.compact_finish_old(
                &slab_id,
                &record.locators,
                record.storage_class,
                old_size,
                now,
            )?;
            crate::compact::remove_journal(&self.dir)?;
            match removal {
                OldSlabRemoval::ProtectedWorm => {
                    report.candidate_slabs -= 1;
                    report.record_skip(
                        slab_report.old_slab_id,
                        "old slab is WORM-protected; replacement committed, old bytes left in place"
                            .to_string(),
                    );
                }
                OldSlabRemoval::Deleted | OldSlabRemoval::Tombstoned => {
                    let mut slab_report = slab_report;
                    slab_report.tombstoned = removal == OldSlabRemoval::Tombstoned;
                    report.record_slab(slab_report);
                }
            }
        }
        report.skipped_slabs = u64::try_from(report.skipped.len()).unwrap_or(u64::MAX);
        report.retrieval = self.registry.cost_model().estimate(&usage);
        Ok(report)
    }

    /// Drop ids referenced by at least one surviving catalog snapshot
    /// manifest.
    fn compact_live_drops(&self) -> Result<std::collections::BTreeSet<[u8; 32]>> {
        let mut live = std::collections::BTreeSet::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
            for drop in crate::restore::drop_universe(&blob, root_inode)? {
                live.insert(*drop.as_bytes());
            }
        }
        Ok(live)
    }

    /// Local slab file path for a slab's locators, when a `file:`
    /// locator resolves to an existing file in the vault directory.
    fn local_slab_path(&self, locators: &[String]) -> Option<PathBuf> {
        for uri in locators {
            if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
                let path = self.dir.join(name);
                if path.is_file() {
                    return Some(path);
                }
            }
        }
        None
    }

    /// Retrieval tier for a slab: the cheapest registered locator, or
    /// the storage class when no locator scheme is registered.
    fn compact_slab_tier(&self, locators: &[String], storage_class: Option<u8>) -> RetrievalTier {
        self.registry.pick_locator(locators).map_or_else(
            || RetrievalTier::from_storage_class(storage_class),
            |(_, tier)| tier,
        )
    }

    /// Next free slab ordinal, above every indexed slab and every
    /// `slab-<ordinal>-*.bin` file already in the vault directory
    /// (including tombstoned and orphaned slabs).
    fn next_slab_ordinal(&self) -> Result<u64> {
        let mut max_ordinal = 0u64;
        let mut any = false;
        for slab_id in self.store.index.slab_ids() {
            max_ordinal = max_ordinal.max(slab_id.ordinal);
            any = true;
        }
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(rest) = name.strip_prefix("slab-") else {
                continue;
            };
            let Some((ordinal_text, _)) = rest.split_once('-') else {
                continue;
            };
            let Ok(ordinal) = ordinal_text.parse::<u64>() else {
                continue;
            };
            max_ordinal = max_ordinal.max(ordinal);
            any = true;
        }
        Ok(if any {
            max_ordinal.saturating_add(1)
        } else {
            0
        })
    }

    /// Swap one slab's drop mappings in the in-memory index and commit
    /// the index atomically through the engine checkpoint: live drops
    /// move from `old_id` to `new_id`, dead drops and the old slab
    /// record are removed.
    fn compact_swap_index(
        &mut self,
        old_id: &SlabId,
        new_id: &SlabId,
        new_locator: &str,
        storage_class: Option<u8>,
        live_drops: &[[u8; 32]],
    ) -> Result<()> {
        self.store.refresh()?;
        let mut remove: Vec<[u8; 32]> = Vec::new();
        self.store.index.for_each_drop(&mut |drop_id, owner| {
            if owner == *old_id {
                remove.push(*drop_id);
            }
        });
        for drop_id in live_drops {
            match self.store.index.slab_of(drop_id) {
                Some(owner) if owner == *new_id => {}
                Some(_) => remove.push(*drop_id),
                None => {}
            }
        }
        remove.sort_unstable();
        remove.dedup();
        let old_registered = self.store.index.slab_record(old_id).is_some();
        if !remove.is_empty() || old_registered {
            self.store.index.apply_prune(&remove, &[*old_id]);
        }
        self.store.index.register_slab(
            *new_id,
            VaultSlabRecord {
                locators: vec![new_locator.to_string()],
                storage_class,
            },
            live_drops,
        );
        self.store.checkpoint()?;
        Ok(())
    }

    /// Retire an old slab after its replacement index commit: delete
    /// it immediately when there is no billable horizon, or stage a
    /// tombstone when the storage class still carries one. WORM locks
    /// refuse deletion.
    fn compact_finish_old(
        &mut self,
        old_id: &SlabId,
        old_locators: &[String],
        storage_class: Option<u8>,
        old_size: u64,
        now: u64,
    ) -> Result<OldSlabRemoval> {
        let worm_ledger = crate::worm::WormLedger::load(&self.dir)?;
        if worm_ledger
            .check_delete(
                crate::worm::WormObjectKind::Slab,
                &crate::tierpolicy::slab_key(old_id),
                now,
            )
            .is_err()
        {
            return Ok(OldSlabRemoval::ProtectedWorm);
        }
        let horizon = self.tier.horizon_ms(storage_class);
        if horizon == 0 {
            self.delete_old_slab_artifacts(old_locators)?;
            return Ok(OldSlabRemoval::Deleted);
        }
        let mut manifest = TombstoneManifest::load(&self.dir)?;
        let slab_text = encode_slab_id(old_id);
        if !manifest
            .tombstones
            .iter()
            .any(|tombstone| tombstone.slab_id == slab_text)
        {
            manifest.insert(Tombstone {
                slab_id: slab_text,
                storage_class: effective_class(storage_class),
                eligible_at_ms: now.saturating_add(horizon),
                size_bytes: old_size,
                created_ms: now,
                locators: old_locators.to_vec(),
            });
            manifest.save(&self.dir)?;
        }
        Ok(OldSlabRemoval::Tombstoned)
    }

    /// Delete an old slab's local file (and parity sidecar) and ask the
    /// locator registry to delete any remote copies.
    fn delete_old_slab_artifacts(&mut self, locators: &[String]) -> Result<()> {
        for uri in locators {
            if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
                let path = self.dir.join(name);
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                let sidecar = self.dir.join(format!("{name}.ec"));
                let _ = fs::remove_file(sidecar);
            } else {
                let _ = self.registry.delete(uri);
            }
        }
        Ok(())
    }

    /// Roll any interrupted compaction journal forward (or roll back a
    /// staging entry whose replacement file never landed), folding the
    /// completed rewrites into `report` and `usage`.
    fn recover_compaction(
        &mut self,
        now: u64,
        report: &mut CompactReport,
        usage: &mut Vec<(RetrievalTier, u64, u64)>,
    ) -> Result<()> {
        let Some(journal) = crate::compact::load_journal(&self.dir)? else {
            return Ok(());
        };
        report.resume_pending = true;
        let mut processed = 0u64;
        for entry in &journal.entries {
            processed += 1;
            if let Some(slab) = self.recover_compaction_entry(entry, now)? {
                usage.push((slab.tier, slab.old_bytes, 1));
                report.candidate_slabs += 1;
                report.record_slab(slab);
            }
        }
        report.recovered_entries = processed;
        crate::compact::remove_journal(&self.dir)?;
        Ok(())
    }

    /// Resolve one compact journal entry against the on-disk slab and
    /// index state.
    fn recover_compaction_entry(
        &mut self,
        entry: &CompactJournalEntry,
        now: u64,
    ) -> Result<Option<CompactSlab>> {
        let old_id = crate::tombstone::decode_slab_id(&entry.old_slab_id)?;
        let new_id = crate::tombstone::decode_slab_id(&entry.new_slab_id)?;
        let live_drops: Vec<[u8; 32]> = entry
            .live_drop_ids
            .iter()
            .map(|text| crate::compact::decode_drop_id(text))
            .collect::<Result<Vec<_>>>()?;
        let new_name = limnifs_core::locator::local_sidecar_name(&entry.new_locator)
            .map_err(|error| VaultError::Corrupt(format!("compact journal locator: {error}")))?;
        let new_path = self.dir.join(new_name);
        let new_valid = crate::compact::validate_replacement_slab(&new_path, &new_id, &live_drops);
        let new_registered = self.store.index.slab_record(&new_id).is_some();
        let new_mapped = live_drops
            .iter()
            .all(|drop_id| self.store.index.slab_of(drop_id) == Some(new_id));
        let old_registered = self.store.index.slab_record(&old_id).is_some();
        let mut any_mapped_old = false;
        self.store.index.for_each_drop(&mut |_, owner| {
            if owner == old_id {
                any_mapped_old = true;
            }
        });
        if !new_valid {
            if new_registered || new_mapped {
                return Err(VaultError::Corrupt(format!(
                    "compact journal: replacement slab {new_name} is missing or invalid \
                     while the index references it"
                )));
            }
            match fs::remove_file(&new_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            return Ok(None);
        }
        if !(new_registered && new_mapped) || old_registered || any_mapped_old {
            self.compact_swap_index(
                &old_id,
                &new_id,
                &entry.new_locator,
                entry.old_storage_class,
                &live_drops,
            )?;
        }
        let removal = self.compact_finish_old(
            &old_id,
            &entry.old_locators,
            entry.old_storage_class,
            entry.old_size_bytes,
            now,
        )?;
        if removal == OldSlabRemoval::ProtectedWorm {
            return Ok(None);
        }
        let tier = self.compact_slab_tier(&entry.old_locators, entry.old_storage_class);
        let dead_drops = entry
            .old_drop_ids
            .len()
            .saturating_sub(entry.live_drop_ids.len());
        Ok(Some(CompactSlab {
            old_slab_id: entry.old_slab_id.clone(),
            new_slab_id: entry.new_slab_id.clone(),
            old_bytes: entry.old_size_bytes,
            new_bytes: entry.new_size_bytes,
            reclaimed_bytes: entry.old_size_bytes.saturating_sub(entry.new_size_bytes),
            live_drops: u64::try_from(entry.live_drop_ids.len()).unwrap_or(u64::MAX),
            dead_drops: u64::try_from(dead_drops).unwrap_or(u64::MAX),
            tier,
            tombstoned: removal == OldSlabRemoval::Tombstoned,
        }))
    }

    /// The current tombstone manifest (read-only view).
    pub fn tombstones(&self) -> Result<TombstoneManifest> {
        TombstoneManifest::load(&self.dir)
    }
    /// Flush the engine index and provider usage ledger to disk.
    pub fn checkpoint(&mut self) -> Result<()> {
        self.store.checkpoint()?;
        self.registry.save_provider_usage(&self.dir)?;
        Ok(())
    }

    /// Run `f` with an O(1) slab source over the vault, then restore
    /// the index into the store (the engine's own take/unwrap dance —
    /// never leaves the store empty, even on error paths propagate).
    pub(crate) fn with_slab_source<T>(
        &mut self,
        f: impl FnOnce(&LocatorSlabSource) -> Result<T>,
    ) -> Result<T> {
        let owned = std::mem::take(&mut self.store.index);
        let shared = Arc::new(owned);
        let mut registry = self.registry.clone();
        registry.set_ceiling(self.effective_max_retrieval_tier());
        // The source (and every Arc clone it holds) must be dropped
        // before the index is unwrapped back into the store — the
        // engine's own take/drop/unwrap pattern.
        let result = {
            let mut source = LocatorSlabSource::new(
                Arc::clone(&shared),
                Arc::new(registry),
                Arc::clone(&self.hydration),
            );
            if let Some(key) = self.master_key.clone() {
                source = source.with_master_key(key);
            }
            if let Some(ring) = self.drop_keyring.clone() {
                source = source.with_drop_keyring(ring);
            }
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
        self.ensure_catalog_unlocked()?;
        multihost::save_catalog_with_key(&self.dir, &self.catalog, self.metadata_key.as_ref())
    }
}

/// Result of applying a retrieval budget to a scrub plan.
struct BudgetPlan {
    drops: Vec<DropId>,
    retrieval_bytes: u64,
    volume: crate::scrub::RetrievalVolume,
    deferred: usize,
}

/// What a retention policy would delete — computed, not executed.
#[derive(Clone, Debug, Serialize)]
pub struct PrunePreview {
    pub keep: Vec<SnapshotEntry>,
    pub delete: Vec<SnapshotEntry>,
    pub dead_drops: u64,
    pub dead_slabs: u64,
    /// Bytes reclaimable immediately (hot slabs).
    pub reclaimed_bytes: u64,
    /// Cold slabs deferred into tombstones.
    pub tombstoned_slabs: u64,
    /// Bytes left in place behind tombstones.
    pub pending_reclaim_bytes: u64,
}

/// Prune outcome.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct PruneReport {
    pub pruned_snapshots: u64,
    pub pruned_manifests: u64,
    pub dead_drops: u64,
    pub dead_slabs: u64,
    pub reclaimed_bytes: u64,
    pub tombstoned_slabs: u64,
    pub pending_reclaim_bytes: u64,
}

/// Projected retrieval cost of a restore (manifests/index are hot and
/// cost nothing).
#[derive(Clone, Debug, Serialize)]
pub struct RestoreCostPlan {
    pub snapshot: u64,
    pub slabs: u64,
    pub drops: u64,
    pub estimate: CostEstimate,
}

/// Outcome of reading one raw slab window through the locator layer.
#[derive(Clone, Debug, Serialize)]
pub struct SlabWindowReport {
    pub slab_id: String,
    pub offset: u64,
    pub length: u64,
    pub tier: RetrievalTier,
    pub data: Vec<u8>,
    pub cost: CostEstimate,
    /// Per-tier locator access counters at the time of the read.
    pub stats: LocatorStatsSnapshot,
}

/// Dry-run view of tombstone GC.
#[derive(Clone, Debug, Serialize)]
pub struct GcPreview {
    pub due: Vec<Tombstone>,
    pub pending: Vec<Tombstone>,
    pub due_bytes: u64,
    pub pending_reclaim_bytes: u64,
}

/// Outcome of `gc_execute` (or a dry run with `executed = false`).
#[derive(Clone, Debug, Default, Serialize)]
pub struct GcReport {
    pub executed: bool,
    pub due_slabs: u64,
    pub reclaimed_slabs: u64,
    pub reclaimed_bytes: u64,
    pub remaining_tombstones: u64,
    pub pending_reclaim_bytes: u64,
    pub failed: Vec<String>,
}

/// Outcome of an orphan sweep: unreferenced local slab sidecars and
/// leftover atomic-write temp files from interrupted snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct OrphanSweepReport {
    /// Whether the sweep deleted files (`false` = preview only).
    pub executed: bool,
    /// Unreferenced `slab-*.bin` sidecars found.
    pub orphan_slabs: u64,
    pub orphan_slab_bytes: u64,
    /// Unreferenced parity sidecars (`slab-*.bin.ec`) found.
    pub orphan_parity_files: u64,
    pub orphan_parity_bytes: u64,
    /// Leftover atomic-write temp files (`.*.tmp`) found.
    pub temp_files: u64,
    pub temp_bytes: u64,
    /// Files actually deleted (`0` on preview).
    pub reclaimed_files: u64,
    pub reclaimed_bytes: u64,
    /// Bounded sample of the candidate file names.
    pub samples: Vec<String>,
    /// Files that could not be removed.
    pub failed: Vec<String>,
}

/// Parse a thin (or standalone) manifest with inline metadata into its
/// metadata blob and root inode number.
pub fn parse_manifest(bytes: &[u8]) -> Result<(MetadataBlob, u64)> {
    parse_manifest_inner(bytes, None)
}

/// Parse a manifest whose metadata may be externalized to a sidecar
/// file stored in `vault_dir` (metadata-heavy snapshots above the
/// engine's 1 MiB inline ceiling — e.g. 100k+ file trees; engine
/// `read_external_metadata` path, #304).
pub fn parse_manifest_at(bytes: &[u8], vault_dir: &Path) -> Result<(MetadataBlob, u64)> {
    parse_manifest_inner(bytes, Some(vault_dir))
}

fn parse_manifest_inner(bytes: &[u8], vault_dir: Option<&Path>) -> Result<(MetadataBlob, u64)> {
    let mut cursor = ManifestCursor::new(bytes);
    limnifs_core::parse_manifest_header(&mut cursor)?;
    limnifs_core::parse_feature_flags_section(&mut cursor)?;
    let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor)?;
    let raw = if let Some(raw) = meta_ref.inline_metadata {
        Vec::from(&*raw)
    } else {
        let dir = vault_dir.ok_or_else(|| {
            VaultError::Corrupt(
                "manifest carries external metadata and no vault directory was provided"
                    .to_string(),
            )
        })?;
        limnifs_core::metadata_reference::read_external_metadata(
            &meta_ref,
            &dir.join("vault-manifest"),
        )?
    };
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw))?;
    let root = blob
        .root_inode_number()
        .ok_or_else(|| VaultError::Corrupt("manifest metadata has no root inode".to_string()))?;
    Ok((blob, root))
}

/// Approximate the engine progress totals for `source`: regular files
/// larger than the inline threshold, and their byte sum (the files the
/// parallel compression pass reports on).
fn scan_snapshot_totals(path: &Path, inline_threshold: u64) -> (u64, u64, u64, u64) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0, 0, 0);
    };
    if meta.file_type().is_file() {
        let len = meta.len();
        return if len > inline_threshold {
            (1, len, len, 1)
        } else {
            (0, 0, len, 1)
        };
    }
    if !meta.file_type().is_dir() {
        return (0, 0, 0, 0);
    }
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut logical = 0u64;
    let mut regular = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let (child_files, child_bytes, child_logical, child_regular) =
                scan_snapshot_totals(&entry.path(), inline_threshold);
            files += child_files;
            bytes += child_bytes;
            logical += child_logical;
            regular += child_regular;
        }
    }
    (files, bytes, logical, regular)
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

enum OrphanKind {
    Slab,
    Parity,
    Temp,
}

fn has_file_extension(name: &str, expected: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

fn is_atomic_temp_file_name(name: &str) -> bool {
    name.starts_with('.') && has_file_extension(name, "tmp")
}

fn slab_sidecar_base(name: &str) -> Option<(&str, bool)> {
    let parity = has_file_extension(name, "ec");
    let base = if parity {
        name.strip_suffix(".ec").unwrap_or(name)
    } else {
        name
    };
    if base.starts_with("slab-")
        && has_file_extension(base, "bin")
        && base.len() > "slab-.bin".len()
    {
        Some((base, parity))
    } else {
        None
    }
}

/// Engine-owned and Limnium-owned files that are not content slabs.
fn is_vault_metadata(name: &str) -> bool {
    if matches!(
        name,
        "vault.idx"
            | "vault.wal"
            | "vault.lock"
            | "limnium.lock"
            | "catalog.lock"
            | "vault.sock"
            | "vault.toml"
    ) {
        return true;
    }
    let ext = Path::new(name)
        .extension()
        .map_or(String::new(), |e| e.to_string_lossy().to_lowercase());
    matches!(ext.as_str(), "json" | "lim" | "log" | "sock" | "tmp" | "ec")
}

/// WORM refusal message for one slab, if an active lock covers it.
fn compact_worm_refusal(
    ledger: &crate::worm::WormLedger,
    slab_id: &SlabId,
    now: u64,
) -> Option<String> {
    ledger
        .check_delete(
            crate::worm::WormObjectKind::Slab,
            &crate::tierpolicy::slab_key(slab_id),
            now,
        )
        .err()
        .map(|error| error.to_string())
}

/// WORM / Object Lock refusal path (#115): a locked manifest or slab
/// may not be deleted before its write-once window expires.
fn check_worm_delete_guards(
    dead: &[SnapshotEntry],
    dead_slabs: &[SlabId],
    ledger: &crate::worm::WormLedger,
    now: u64,
) -> Result<()> {
    for entry in dead {
        ledger.check_delete(crate::worm::WormObjectKind::Manifest, &entry.manifest, now)?;
    }
    for slab in dead_slabs {
        ledger.check_delete(
            crate::worm::WormObjectKind::Slab,
            &crate::tierpolicy::slab_key(slab),
            now,
        )?;
    }
    Ok(())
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

/// Atomic file replace: write a unique sibling temp file, fsync, rename.
/// The unique temp name makes concurrent multi-host writers safe (they
/// never share a temp path; the rename is atomic).
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = unique_temp_sibling(path);
    {
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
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

fn unique_temp_sibling(path: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let name = path
        .file_name()
        .map_or_else(|| "tmp".to_string(), |v| v.to_string_lossy().to_string());
    path.with_file_name(format!(".{name}.{}-{n}-{nanos}.tmp", std::process::id()))
}

/// Write a content-addressed file (slab / metadata sidecar) atomically
/// and idempotently: an existing file is left alone; a racing writer
/// writes a unique temp and renames it into place (identical bytes).
fn write_content_addressed(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    let tmp = unique_temp_sibling(path);
    {
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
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

/// Write `bytes` to a unique temp file inside `staging_dir`, fsync,
/// and atomically rename it onto `final_path`. Cross-vault copy uses
/// this so an interrupted run leaves only files in its own staging
/// directory (cleaned on the next run), never a partial manifest or
/// slab at a vault path.
pub(crate) fn write_staged(staging_dir: &Path, final_path: &Path, bytes: &[u8]) -> Result<()> {
    fs::create_dir_all(staging_dir)?;
    let tmp = unique_temp_sibling(&staging_dir.join("staged"));
    {
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, final_path)?;
    if let Some(parent) = final_path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Build the engine write config from snapshot options and the vault's
/// tier policy.
///
/// An explicit `profile` always wins. Without one, the snapshot takes
/// the tier default (#273): `balanced` on the active tier, `archive`
/// (the engine's ratio-tier preset with bounded 4 MiB decode frames)
/// for archive-tier / cold snapshots.
fn snapshot_config(opts: &SnapshotOptions, tier: &TierConfig) -> Result<WriteConfig> {
    let name = opts
        .profile
        .as_deref()
        .unwrap_or_else(|| crate::profile::default_for_snapshot(opts.slab_storage_class, tier));
    let mut config = WriteConfig::from_profile(name).ok_or_else(|| {
        VaultError::InvalidInput(format!(
            "unknown profile `{name}` (supported: {})",
            crate::profile::supported_list()
        ))
    })?;
    // LMSK v2 frame commitments are opt-in in limnifs-write 0.4 (#457):
    // the built-in profiles emit LMSK v1; vault snapshots stay v2 so
    // PoR-lite frame audits have per-frame commitments (the same choice
    // as the engine's own vault snapshot writer).
    config.defaults.seekable_v2 = true;
    config.carry_forward = opts.carry_forward;
    config.capture_extended_metadata = opts.capture_extended_metadata;
    if let Some(avg) = opts.avg_chunk_size {
        config.chunking.avg_chunk_size = avg;
        config.chunking.min_chunk_size = avg / 4;
        config.chunking.max_chunk_size = avg.saturating_mul(4);
    }
    Ok(config)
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
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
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
                    .and_then(|bytes| parse_manifest_at(&bytes, &self.dir).ok())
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

    /// Snapshot-wide search (#113): filenames, paths, metadata, and
    /// opt-in file content across snapshots. See [`crate::search`] for
    /// filters, ranking, bounds, redaction, and the (stateless) index
    /// lifecycle.
    pub fn search(
        &mut self,
        query: &crate::search::SearchQuery,
    ) -> Result<crate::search::SearchReport> {
        self.ensure_catalog_unlocked()?;
        crate::search::search_vault(self, query)
    }

    /// Content-aware version history of `path` (#113): consecutive
    /// unchanged snapshots are grouped into one version run. See
    /// [`crate::search::path_history`].
    pub fn path_history(&self, path: &str) -> Result<crate::search::PathHistoryReport> {
        crate::search::path_history(self, path, &crate::search::HistoryOptions::default())
    }

    /// [`Vault::path_history`] restricted by source prefix/glob and/or
    /// exact snapshot tag (#113).
    pub fn path_history_with(
        &self,
        path: &str,
        options: &crate::search::HistoryOptions,
    ) -> Result<crate::search::PathHistoryReport> {
        self.ensure_catalog_unlocked()?;
        crate::search::path_history(self, path, options)
    }

    /// Every revision of `path` across all snapshots, oldest first.
    pub fn file_versions(&self, path: &str) -> Result<Vec<FileVersion>> {
        self.ensure_catalog_unlocked()?;
        let target = Path::new(path);
        let mut versions: Vec<FileVersion> = Vec::new();
        for entry in &self.catalog.snapshots {
            let manifest = self.manifest_bytes(entry.seq)?;
            let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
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
        self.ensure_catalog_unlocked()?;
        self.require_key_for_encrypted("list snapshot contents")?;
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
            let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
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
        let (blob, root_inode) = parse_manifest_at(&manifest, &self.dir)?;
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
fn verify_slab_bytes(slab_id: &SlabId, bytes: &[u8]) -> Result<()> {
    let view = limnifs_core::parse_slab(bytes).map_err(|error| {
        VaultError::Corrupt(format!(
            "slab {} is not a valid slab: {error}",
            tierpolicy::slab_key(slab_id)
        ))
    })?;
    if view.header().slab_id.hash != slab_id.hash {
        return Err(VaultError::Corrupt(format!(
            "slab {} header hash mismatch (expected {}, got {})",
            tierpolicy::slab_key(slab_id),
            hex(&slab_id.hash),
            hex(&view.header().slab_id.hash)
        )));
    }
    // The engine `SlabId` hash is BLAKE3(slab_content): the slab file
    // minus its fixed 56-byte header.
    let content = bytes.get(limnifs_core::SLAB_HEADER_LEN..).unwrap_or(&[]);
    let actual = limnifs_core::hash_section(content);
    if actual != slab_id.hash {
        return Err(VaultError::Corrupt(format!(
            "slab {} content hash mismatch (expected {}, got {})",
            tierpolicy::slab_key(slab_id),
            hex(&slab_id.hash),
            hex(&actual)
        )));
    }
    Ok(())
}

fn local_sidecar_name_for(slab_id: &SlabId, locators: &[String]) -> String {
    for uri in locators {
        if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
            return name.to_string();
        }
    }
    let candidate = crate::provider_route::slab_object_name(slab_id, locators);
    if limnifs_core::locator::local_sidecar_name(&format!("file:{candidate}")).is_ok() {
        candidate
    } else {
        format!("{}.bin", tierpolicy::slab_locator_stem(slab_id))
    }
}

/// Copy one slab to its resolved target provider, verify the
/// read-back hash, and re-point the slab placement. Any failure after
/// the target write removes the unverified target object and leaves
/// the prior placement intact.
fn execute_tier_transfer(
    vault: &mut Vault,
    slab_id: &SlabId,
    old_locators: &[String],
    transition: &TierTransition,
    transfer: &TierTransferPlan,
    provider_id: &str,
    policy: HotCopyPolicy,
) -> Result<()> {
    let target_uri = crate::provider_route::provider_locator(provider_id, &transfer.object)?;
    let bytes = vault.read_slab_transfer_bytes(old_locators)?;
    verify_slab_bytes(slab_id, &bytes)?;
    vault
        .registry
        .write_provider_object(provider_id, &transfer.object, &bytes)
        .map_err(|error| {
            VaultError::Locator(format!("write to provider `{provider_id}` failed: {error}"))
        })?;
    let outcome = (|| -> Result<()> {
        let readback = vault
            .registry
            .read_provider_object(provider_id, &transfer.object)
            .map_err(|error| {
                VaultError::Locator(format!(
                    "read-back from provider `{provider_id}` failed: {error}"
                ))
            })?;
        if readback != bytes {
            return Err(VaultError::Corrupt(format!(
                "read-back hash mismatch from provider `{provider_id}` for {}",
                transfer.label
            )));
        }
        verify_slab_bytes(slab_id, &readback)?;
        let new_locators = match policy {
            HotCopyPolicy::Remove => vec![target_uri.clone()],
            HotCopyPolicy::Retain => {
                let mut locators = old_locators.to_vec();
                if !locators.contains(&target_uri) {
                    locators.push(target_uri.clone());
                }
                locators
            }
        };
        let storage_class = if transition.to == TierClass::Hot {
            None
        } else {
            Some(transition.to.storage_class())
        };
        vault.set_slab_placement(slab_id, new_locators, storage_class)
    })();
    if outcome.is_err() {
        let _ = vault.registry.delete(&target_uri);
    }
    outcome
}

/// Fetch one slab back to a verified local sidecar and re-point its
/// placement. A failure removes a newly written local copy and leaves
/// the prior placement intact.
fn execute_warm_back(
    vault: &mut Vault,
    slab_id: &SlabId,
    old_locators: &[String],
    entry: &WarmBackEntry,
    keep_remote_copy: bool,
) -> Result<()> {
    let bytes = vault.read_slab_transfer_bytes(old_locators)?;
    verify_slab_bytes(slab_id, &bytes)?;
    let name = local_sidecar_name_for(slab_id, old_locators);
    let path = vault.dir.join(&name);
    let existed = path.exists();
    atomic_write(&path, &bytes)?;
    let readback = fs::read(&path)?;
    if readback != bytes {
        if !existed {
            let _ = fs::remove_file(&path);
        }
        return Err(VaultError::Corrupt(format!(
            "local copy read-back mismatch for `{name}`"
        )));
    }
    let local_uri = format!("file:{name}");
    let new_locators = if keep_remote_copy {
        let mut locators = old_locators.to_vec();
        if !locators.contains(&local_uri) {
            locators.push(local_uri);
        }
        locators
    } else {
        vec![local_uri]
    };
    let storage_class = if entry.to == TierClass::Hot {
        None
    } else {
        Some(entry.to.storage_class())
    };
    if let Err(error) = vault.set_slab_placement(slab_id, new_locators, storage_class) {
        if !existed {
            let _ = fs::remove_file(&path);
        }
        return Err(error);
    }
    Ok(())
}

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
        assert!(is_vault_metadata("vault.wal"), "WAL is metadata");
        assert!(
            is_vault_metadata("vault.lock"),
            "engine CAS lock is metadata"
        );
        assert!(
            is_vault_metadata("limnium.lock"),
            "product writer lock is metadata"
        );
        assert!(
            is_vault_metadata("catalog.lock"),
            "product catalog lock is metadata"
        );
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

#[cfg(test)]
mod compact_crash_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn workdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "limnium-compact-crash-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            for byte in z.to_le_bytes() {
                if out.len() == len {
                    break;
                }
                out.push(byte);
            }
        }
        out
    }

    struct Partial {
        work: PathBuf,
        vault_dir: PathBuf,
        vault: Vault,
        old_slab: SlabId,
        old_bytes: Vec<u8>,
        keep: Vec<u8>,
    }

    fn partial(name: &str) -> Partial {
        let work = workdir(name);
        let vault_dir = work.join("vault");
        let src = work.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("a.bin"), noise(400_000, 5)).expect("a");
        let keep = noise(200_000, 9);
        fs::write(src.join("b.bin"), &keep).expect("b");
        let opts = SnapshotOptions {
            avg_chunk_size: Some(131_072),
            ..SnapshotOptions::default()
        };
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault.snapshot(&src, "s1", &opts).expect("s1");
        let slabs = vault.slab_ids();
        assert_eq!(slabs.len(), 1, "fixture expects one slab");
        let old_slab = slabs[0];
        let old_bytes = fs::read(
            vault
                .slab_paths()
                .expect("paths")
                .into_iter()
                .find(|(id, _)| *id == old_slab)
                .map(|(_, path)| path)
                .expect("path"),
        )
        .expect("read slab");
        fs::remove_file(src.join("a.bin")).expect("delete a");
        vault.snapshot(&src, "s2", &opts).expect("s2");
        vault.snapshot(&src, "s3", &opts).expect("s3");
        let prune = vault.prune_keep_latest(2).expect("prune");
        assert_eq!(prune.dead_slabs, 0);
        assert!(prune.dead_drops > 0);
        Partial {
            work,
            vault_dir,
            vault,
            old_slab,
            old_bytes,
            keep,
        }
    }

    fn stage(fx: &mut Partial, ordinal: u64) -> (CompactJournalEntry, Vec<u8>, String) {
        let live = fx.vault.compact_live_drops().expect("live");
        let record = fx
            .vault
            .store
            .index
            .slab_record(&fx.old_slab)
            .cloned()
            .expect("record");
        let mut mapped = Vec::new();
        fx.vault.store.index.for_each_drop(&mut |drop_id, slab| {
            if slab == fx.old_slab {
                mapped.push(*drop_id);
            }
        });
        let live_here: BTreeSet<[u8; 32]> = mapped
            .into_iter()
            .filter(|drop_id| live.contains(drop_id))
            .collect();
        let RebuildOutcome::Built(plan) =
            crate::compact::rebuild_slab(&fx.old_bytes, &live_here, ordinal).expect("plan")
        else {
            panic!("expected a partially-live slab");
        };
        let entry = CompactJournalEntry {
            old_slab_id: encode_slab_id(&fx.old_slab),
            old_locators: record.locators.clone(),
            old_storage_class: record.storage_class,
            old_size_bytes: fx.old_bytes.len() as u64,
            new_slab_id: encode_slab_id(&plan.new_slab_id),
            new_locator: plan.new_locator.clone(),
            new_size_bytes: plan.bytes.len() as u64,
            live_drop_ids: plan.live_drop_ids.iter().map(encode_drop_id).collect(),
            old_drop_ids: plan.old_drop_ids.iter().map(encode_drop_id).collect(),
        };
        let name = limnifs_core::locator::local_sidecar_name(&plan.new_locator)
            .expect("local")
            .to_string();
        (entry, plan.bytes, name)
    }

    fn assert_restores_keep(vault: &mut Vault, work: &Path, keep: &[u8]) {
        let dest = work.join(format!("restore-{}", now_ms()));
        vault.restore(2, None, &dest, false).expect("restore");
        assert_eq!(fs::read(dest.join("b.bin")).expect("b"), keep);
    }

    #[test]
    fn crash_before_replacement_file_rolls_back_and_resumes() {
        let mut fx = partial("before-file");
        let projected = fx.vault.compact_dry_run().expect("dry");
        let (entry, _new_bytes, new_name) = stage(&mut fx, 1);
        let new_id = crate::tombstone::decode_slab_id(&entry.new_slab_id).expect("id");
        crate::compact::save_journal(&fx.vault_dir, &CompactJournal::with_entry(entry.clone()))
            .expect("journal");
        // No replacement file was written before the crash.
        drop(fx.vault);
        let mut vault = Vault::open(&fx.vault_dir).expect("reopen");
        assert_restores_keep(&mut vault, &fx.work, &fx.keep);
        let report = vault.compact().expect("resume compact");
        assert!(report.resume_pending || report.recovered_entries == 1);
        assert_eq!(report.compacted_slabs, 1);
        assert_eq!(report.reclaimed_bytes, projected.reclaimed_bytes);
        assert!(!vault.slab_ids().contains(&fx.old_slab));
        assert!(vault.slab_ids().contains(&new_id));
        assert!(fx.vault_dir.join(&new_name).exists());
        assert!(!fx
            .vault_dir
            .join(crate::compact::COMPACT_JOURNAL_FILE)
            .exists());
        assert_restores_keep(&mut vault, &fx.work, &fx.keep);
        let outcome = vault.verify(None, None).expect("verify");
        assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        let _ = fs::remove_dir_all(&fx.work);
    }

    #[test]
    fn crash_after_index_swap_resumes_old_slab_cleanup() {
        let mut fx = partial("after-swap");
        let projected = fx.vault.compact_dry_run().expect("dry");
        let (entry, new_bytes, new_name) = stage(&mut fx, 1);
        let new_id = crate::tombstone::decode_slab_id(&entry.new_slab_id).expect("id");
        let live_ids: Vec<[u8; 32]> = entry
            .live_drop_ids
            .iter()
            .map(|text| crate::compact::decode_drop_id(text).expect("drop"))
            .collect();
        crate::compact::save_journal(&fx.vault_dir, &CompactJournal::with_entry(entry.clone()))
            .expect("journal");
        write_content_addressed(&fx.vault_dir.join(&new_name), &new_bytes).expect("write new");
        fx.vault
            .compact_swap_index(
                &fx.old_slab,
                &new_id,
                &entry.new_locator,
                entry.old_storage_class,
                &live_ids,
            )
            .expect("swap");
        // Crash before the old slab is deleted and the journal removed.
        let old_path = fx
            .vault_dir
            .join(limnifs_core::locator::local_sidecar_name(&entry.old_locators[0]).expect("old"));
        assert!(old_path.exists(), "old slab still present at crash point");
        drop(fx.vault);

        // Reopen: the committed index points at the complete new slab,
        // so the vault is readable before recovery runs.
        let mut vault = Vault::open(&fx.vault_dir).expect("reopen");
        assert_restores_keep(&mut vault, &fx.work, &fx.keep);
        let report = vault.compact().expect("resume compact");
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.compacted_slabs, 1);
        assert_eq!(report.reclaimed_bytes, projected.reclaimed_bytes);
        assert!(!old_path.exists(), "old slab deleted by recovery");
        assert!(!fx
            .vault_dir
            .join(crate::compact::COMPACT_JOURNAL_FILE)
            .exists());
        assert_eq!(vault.slab_ids(), vec![new_id]);
        assert_restores_keep(&mut vault, &fx.work, &fx.keep);
        let _ = fs::remove_dir_all(&fx.work);
    }

    #[test]
    fn corrupted_replacement_file_rolls_back_and_compacts_fresh() {
        let mut fx = partial("corrupt-new");
        let (entry, new_bytes, new_name) = stage(&mut fx, 1);
        crate::compact::save_journal(&fx.vault_dir, &CompactJournal::with_entry(entry.clone()))
            .expect("journal");
        fs::write(
            fx.vault_dir.join(&new_name),
            &new_bytes[..new_bytes.len() / 2],
        )
        .expect("truncated new slab");
        let old_path = fx
            .vault_dir
            .join(limnifs_core::locator::local_sidecar_name(&entry.old_locators[0]).expect("old"));
        drop(fx.vault);
        let mut vault = Vault::open(&fx.vault_dir).expect("reopen");
        assert_restores_keep(&mut vault, &fx.work, &fx.keep);
        let report = vault.compact().expect("compact after corrupt stage");
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.compacted_slabs, 1);
        assert!(!vault.slab_ids().contains(&fx.old_slab));
        assert!(!old_path.exists());
        assert!(fx.vault_dir.join(&new_name).exists());
        assert_restores_keep(&mut vault, &fx.work, &fx.keep);
        let _ = fs::remove_dir_all(&fx.work);
    }
}

#[cfg(test)]
mod sealed_metadata_tests {
    use super::*;
    use crate::vaultkeys::{RecipientIdentity, SigningIdentity, VaultKeyStore};

    fn workdir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("limnium-sealed-meta-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    fn init_encrypted(vault_dir: &Path) -> RecipientIdentity {
        let identity = RecipientIdentity::generate().expect("identity");
        VaultKeyStore::new(vault_dir)
            .init(&[identity.public_key()], 1_700_000_000_000)
            .expect("init keys");
        identity
    }

    fn snapshot_dir_bytes(vault_dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let snapshots = vault_dir.join(SNAPSHOTS_DIR);
        if let Ok(entries) = fs::read_dir(&snapshots) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
                {
                    out.push((
                        format!("snapshots/{name}"),
                        fs::read(entry.path()).expect("manifest bytes"),
                    ));
                }
            }
        }
        let catalog = vault_dir.join(CATALOG_FILE);
        if catalog.exists() {
            out.push((
                "catalog.json".to_string(),
                fs::read(&catalog).expect("catalog bytes"),
            ));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn contains_bytes(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sealed_metadata_hides_paths_and_round_trips_reads_and_restore() {
        let work = workdir("roundtrip");
        let vault_dir = work.join("vault");
        let src = work.join("secret-project");
        fs::create_dir_all(src.join("private")).expect("src dirs");
        let secret_content = b"top secret document contents\n".repeat(20);
        fs::write(src.join("passwords.txt"), &secret_content).expect("file 1");
        fs::write(src.join("private").join("notes.txt"), b"notes").expect("file 2");

        let identity = init_encrypted(&vault_dir);
        let signing = SigningIdentity::generate().expect("signing identity");
        let plaintext_manifest;
        {
            let mut vault = Vault::open(&vault_dir).expect("open");
            vault.unlock_with_identity(&identity).expect("unlock");
            let opts = SnapshotOptions {
                signing: Some(signing.clone()),
                ..SnapshotOptions::default()
            };
            vault.snapshot(&src, "s1", &opts).expect("snapshot 1");
            plaintext_manifest = vault.manifest_bytes(1).expect("manifest plaintext");
            drop(vault);
        }

        let report =
            crate::sealmeta::seal_vault_metadata(&vault_dir, Some(&identity), false, 2_000)
                .expect("seal metadata");
        assert_eq!(report.manifests_changed, 1);
        assert!(report.catalog_changed);
        assert!(report.state_changed);
        assert!(report.sealed_after);
        assert!(crate::vaultkeys::vault_metadata_sealed(&vault_dir).expect("state"));

        // No plaintext path or file name appears in product-owned metadata.
        for (rel, bytes) in snapshot_dir_bytes(&vault_dir) {
            for needle in ["secret-project", "passwords.txt", "notes.txt", "private"] {
                assert!(
                    !contains_bytes(&bytes, needle),
                    "{rel} leaks plaintext `{needle}`"
                );
            }
            if Path::new(&rel)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
            {
                assert_eq!(bytes.len() % crate::sealmeta::PAD_BLOCK, 0);
            }
        }

        // Reopen without the identity: sealed catalog must fail closed.
        {
            let vault = Vault::open(&vault_dir).expect("open sealed");
            assert!(vault.is_catalog_locked());
            let err = vault.manifest_bytes(1).unwrap_err();
            assert!(
                format!("{err}").contains("provide a recipient identity"),
                "{err}"
            );
            let err = vault.status().unwrap_err();
            assert!(format!("{err}").contains("sealed"), "{err}");
        }

        // Reopen with the identity: reads, signature verification, restore.
        let mut vault = Vault::open(&vault_dir).expect("reopen sealed");
        vault
            .unlock_with_identity(&identity)
            .expect("unlock sealed");
        assert!(!vault.is_catalog_locked());
        assert!(vault.metadata_sealed());
        assert_eq!(
            vault.manifest_bytes(1).expect("manifest 1"),
            plaintext_manifest
        );
        let restore_dir = work.join("restored");
        vault
            .restore(1, None, &restore_dir, false)
            .expect("restore sealed");
        assert_eq!(
            fs::read(restore_dir.join("passwords.txt")).expect("restored file"),
            secret_content
        );
        assert_eq!(
            fs::read(restore_dir.join("private").join("notes.txt")).expect("restored nested"),
            b"notes".as_slice()
        );

        // Wrong metadata key is rejected clearly, then the right key restores reads.
        let good_key = VaultKeyStore::new(&vault_dir)
            .derive_metadata_key(&identity)
            .expect("metadata key");
        vault.set_metadata_key(Some(MetadataKey::derive_from_master(&[0xAA; 32])));
        let err = vault.manifest_bytes(1).unwrap_err();
        assert!(
            format!("{err}").contains("wrong key or tampered envelope"),
            "{err}"
        );
        vault.set_metadata_key(Some(good_key));
        assert_eq!(
            vault.manifest_bytes(1).expect("manifest with good key"),
            plaintext_manifest
        );

        // New snapshots in a sealed vault store sealed manifests and do
        // not leak the new path through the rewritten catalog.
        fs::write(src.join("post-seal-secret.txt"), b"new").expect("post-seal file");
        let opts = SnapshotOptions {
            signing: Some(signing),
            ..SnapshotOptions::default()
        };
        vault.snapshot(&src, "s2", &opts).expect("snapshot 2");
        let manifest2 = vault.manifest_bytes(2).expect("manifest 2");
        let (blob, root) = parse_manifest_at(&manifest2, vault.dir()).expect("parse manifest 2");
        assert!(query::size_summary(&blob, root).is_ok());
        drop(vault);
        for (rel, bytes) in snapshot_dir_bytes(&vault_dir) {
            assert!(
                !contains_bytes(&bytes, "post-seal-secret.txt"),
                "{rel} leaks post-seal path"
            );
        }

        // Tampered sealed manifest is rejected with a clear error.
        let snapshots_dir = vault_dir.join(SNAPSHOTS_DIR);
        let manifest_path = fs::read_dir(&snapshots_dir)
            .expect("snapshots dir")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.starts_with("00000001-")
                            && Path::new(name)
                                .extension()
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
                    })
            })
            .expect("manifest 1 file");
        let mut raw = fs::read(&manifest_path).expect("manifest 1 raw");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&manifest_path, &raw).expect("tamper manifest");

        let mut vault = Vault::open(&vault_dir).expect("reopen after tamper");
        vault.unlock_with_identity(&identity).expect("unlock");
        let err = vault.manifest_bytes(1).unwrap_err();
        assert!(
            format!("{err}").contains("wrong key or tampered envelope"),
            "{err}"
        );
    }

    #[test]
    fn legacy_unsealed_vault_opens_unchanged() {
        let work = workdir("legacy");
        let vault_dir = work.join("vault");
        let src = work.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("plain.txt"), b"legacy data").expect("file");
        let identity = init_encrypted(&vault_dir);
        {
            let mut vault = Vault::open(&vault_dir).expect("open");
            vault.unlock_with_identity(&identity).expect("unlock");
            vault
                .snapshot(&src, "legacy", &SnapshotOptions::default())
                .expect("snapshot");
        }
        assert!(!crate::vaultkeys::vault_metadata_sealed(&vault_dir).expect("state"));
        let mut vault = Vault::open(&vault_dir).expect("reopen");
        assert!(!vault.is_catalog_locked());
        vault.unlock_with_identity(&identity).expect("unlock");
        assert!(!vault.metadata_sealed());
        let manifest = vault.manifest_bytes(1).expect("plaintext manifest");
        let (blob, root) = parse_manifest_at(&manifest, vault.dir()).expect("parse");
        assert!(query::size_summary(&blob, root).is_ok());
    }

    #[test]
    fn seal_migration_dry_run_resume_and_rollback() {
        let work = workdir("migration");
        let vault_dir = work.join("vault");
        let src = work.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("a.txt"), b"one").expect("a");
        let identity = init_encrypted(&vault_dir);
        {
            let mut vault = Vault::open(&vault_dir).expect("open");
            vault.unlock_with_identity(&identity).expect("unlock");
            vault
                .snapshot(&src, "s1", &SnapshotOptions::default())
                .expect("snap 1");
            fs::write(src.join("b.txt"), b"two").expect("b");
            vault
                .snapshot(&src, "s2", &SnapshotOptions::default())
                .expect("snap 2");
        }
        let before = snapshot_dir_bytes(&vault_dir);

        let dry = crate::sealmeta::seal_vault_metadata(&vault_dir, Some(&identity), true, 10)
            .expect("dry seal");
        assert!(dry.dry_run);
        assert_eq!(dry.manifests_changed, 2);
        assert!(dry.catalog_changed);
        assert!(dry.state_changed);
        assert!(!dry.sealed_after);
        assert_eq!(snapshot_dir_bytes(&vault_dir), before);

        let sealed = crate::sealmeta::seal_vault_metadata(&vault_dir, Some(&identity), false, 11)
            .expect("seal");
        assert_eq!(sealed.manifests_changed, 2);
        assert!(sealed.sealed_after);
        assert!(crate::vaultkeys::vault_metadata_sealed(&vault_dir).expect("state"));
        assert_ne!(snapshot_dir_bytes(&vault_dir), before);

        // Resume is a no-op once complete.
        let again = crate::sealmeta::seal_vault_metadata(&vault_dir, Some(&identity), false, 12)
            .expect("resume seal");
        assert_eq!(again.manifests_changed, 0);
        assert_eq!(again.manifests_skipped, 2);
        assert!(!again.catalog_changed);
        assert!(!again.state_changed);

        let sealed_bytes = snapshot_dir_bytes(&vault_dir);
        let dry_rollback =
            crate::sealmeta::rollback_vault_metadata(&vault_dir, Some(&identity), true, 13)
                .expect("dry rollback");
        assert!(dry_rollback.rollback);
        assert_eq!(dry_rollback.manifests_changed, 2);
        assert!(dry_rollback.catalog_changed);
        assert!(dry_rollback.state_changed);
        assert_eq!(snapshot_dir_bytes(&vault_dir), sealed_bytes);

        let rolled =
            crate::sealmeta::rollback_vault_metadata(&vault_dir, Some(&identity), false, 14)
                .expect("rollback");
        assert!(!rolled.sealed_after);
        assert_eq!(rolled.manifests_changed, 2);
        assert!(rolled.catalog_changed);
        assert!(rolled.state_changed);
        assert!(!crate::vaultkeys::vault_metadata_sealed(&vault_dir).expect("state"));
        assert_eq!(snapshot_dir_bytes(&vault_dir), before);

        // Rolled back metadata reads without the identity (legacy path).
        let vault = Vault::open(&vault_dir).expect("reopen rolled back");
        assert!(!vault.is_catalog_locked());
        assert_eq!(vault.snapshots().len(), 2);
        let manifest = vault.manifest_bytes(1).expect("manifest 1");
        let (blob, root) = parse_manifest_at(&manifest, vault.dir()).expect("parse manifest 1");
        assert!(query::size_summary(&blob, root).is_ok());
    }
}

#[cfg(test)]
mod recovery_safety_tests {
    use super::*;

    fn workdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "limnium-vault-safety-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    #[test]
    fn snapshot_refuses_when_worst_case_exceeds_memory_budget() {
        let work = workdir("memory-budget");
        let vault_dir = work.join("vault");
        let src = work.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("big.bin"), vec![7u8; 8192]).expect("write");
        let mut vault = Vault::open(&vault_dir).expect("open");
        let opts = SnapshotOptions {
            memory_budget_bytes: Some(1024),
            ..SnapshotOptions::default()
        };
        let error = vault
            .snapshot(&src, "too-big", &opts)
            .expect_err("memory guard refuses");
        assert!(
            matches!(
                error,
                VaultError::MemoryBudgetExceeded {
                    budget_bytes: 1024,
                    ..
                }
            ),
            "{error}"
        );
        assert!(vault.snapshots().is_empty(), "refusal writes no snapshot");
        let opts = SnapshotOptions {
            memory_budget_bytes: Some(1024 * 1024 * 1024),
            ..SnapshotOptions::default()
        };
        let entry = vault
            .snapshot(&src, "ok", &opts)
            .expect("explicit override allows the snapshot");
        assert_eq!(entry.seq, 1);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn orphan_sweep_reclaims_unregistered_slab_parity_and_temp_only() {
        let work = workdir("orphan-sweep");
        let vault_dir = work.join("vault");
        let src = work.join("src");
        fs::create_dir_all(&src).expect("src");
        let payload: Vec<u8> = (0..8192u32)
            .map(|i| u8::try_from(i % 251).expect("byte"))
            .collect();
        fs::write(src.join("data.bin"), &payload).expect("write");
        let mut vault = Vault::open(&vault_dir).expect("open");
        let opts = SnapshotOptions {
            memory_budget_bytes: Some(1024 * 1024 * 1024),
            ..SnapshotOptions::default()
        };
        vault.snapshot(&src, "s1", &opts).expect("snapshot");
        let live_slabs: Vec<String> = fs::read_dir(&vault_dir)
            .expect("read vault")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| {
                name.starts_with("slab-")
                    && Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
            })
            .collect();
        assert!(!live_slabs.is_empty(), "snapshot wrote a slab");
        let orphan_slab = "slab-9999-deadbeef.bin";
        let orphan_parity = "slab-9999-deadbeef.bin.ec";
        let temp_name = ".slab-9999-deadbeef.bin.123-0-456.tmp";
        fs::write(vault_dir.join(orphan_slab), b"orphan slab").expect("orphan slab");
        fs::write(vault_dir.join(orphan_parity), b"orphan parity").expect("orphan parity");
        fs::write(vault_dir.join(temp_name), b"partial temp").expect("temp");
        let tombstoned_slab = "slab-7777-feedface.bin";
        fs::write(vault_dir.join(tombstoned_slab), b"tombstoned cold slab")
            .expect("tombstoned slab");
        let mut tombstones =
            crate::tombstone::TombstoneManifest::load(&vault_dir).expect("tombstones");
        tombstones.insert(crate::tombstone::Tombstone {
            slab_id: "00".repeat(40),
            storage_class: 2,
            eligible_at_ms: u64::MAX,
            size_bytes: 20,
            created_ms: 1,
            locators: vec![format!("file:{tombstoned_slab}")],
        });
        tombstones.save(&vault_dir).expect("save tombstones");

        let preview = vault.orphan_sweep_preview().expect("preview");
        assert!(!preview.executed);
        assert_eq!(preview.orphan_slabs, 1);
        assert_eq!(preview.orphan_parity_files, 1);
        assert_eq!(preview.temp_files, 1);
        assert_eq!(preview.reclaimed_files, 0);
        assert!(vault_dir.join(orphan_slab).exists());
        assert!(vault_dir.join(temp_name).exists());

        let report = vault.orphan_sweep().expect("sweep");
        assert!(report.executed);
        assert_eq!(report.reclaimed_files, 3);
        assert_eq!(
            report.reclaimed_bytes,
            report.temp_bytes + report.orphan_slab_bytes + report.orphan_parity_bytes
        );
        assert!(!vault_dir.join(orphan_slab).exists());
        assert!(!vault_dir.join(orphan_parity).exists());
        assert!(!vault_dir.join(temp_name).exists());
        assert!(
            vault_dir.join(tombstoned_slab).exists(),
            "tombstoned cold slab must be kept for gc"
        );
        for slab in &live_slabs {
            assert!(vault_dir.join(slab).exists(), "live slab kept: {slab}");
        }
        let restored = work.join("restored");
        vault.restore(1, None, &restored, false).expect("restore");
        assert_eq!(
            fs::read(restored.join("data.bin")).expect("restored"),
            payload
        );
        let _ = fs::remove_dir_all(&work);
    }
}
