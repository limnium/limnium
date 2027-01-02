//! Cross-vault snapshot copy / replication (`limnium copy`, #245).
//!
//! Copy selected snapshots from a source Limnium vault into a target
//! Limnium vault without a restore + backup round trip:
//!
//! * source snapshots are enumerated from the source catalog (sequence
//!   number, `latest`, root hex/prefix, manifest name, or tag) and
//!   their manifests are parsed read-only to find the referenced drops;
//! * drops map to source slabs through the source `vault.idx`
//!   (`VaultIndex`); only slabs whose drops are missing in the target
//!   index are read and copied, content-addressed, into the target;
//! * target manifests preserve the source manifest bytes (so the
//!   snapshot root is stable across vaults and re-copy is idempotent),
//!   are re-sequenced under the target vault's numbering, and are
//!   signed with the target vault's configured signer when one exists;
//! * target WORM / legal holds / tombstones are checked before any
//!   target mutation (dry-run reports conflicts; apply refuses);
//! * slab bytes are staged inside the target vault and atomically
//!   renamed into place, so an interrupted copy resumes from the
//!   content-addressed files and idempotent index registrations already
//!   written and completes byte-identically.
//!
//! Source vaults are only read: the source index, catalog, manifests,
//! and slabs are never rewritten by this module.
//!
//! Limits (documented in `docs/replication.md`): local unencrypted
//! vaults only; encrypted source/target vaults fail with a clear error
//! (no decryption/re-sealing yet); encrypted drop payloads are never
//! copied silently; remote-only locators are not fetched.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::{
    VaultIndex, VaultSlabRecord, VaultStore, VAULT_INDEX_FILE, VAULT_WAL_FILE,
};
use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::multihost;
use crate::restore::drop_universe;
use crate::vault::{parse_manifest_at, write_staged, SnapshotEntry, Vault};
use crate::vaultkeys::{self, SigningIdentity};

/// Staging directory inside the target vault for interrupted copies.
/// Only this directory is created and cleaned by `copy`; a crashed run
/// leaves at most its own temp files here, never a partial slab or
/// manifest at a vault path.
pub const COPY_STAGING_DIR: &str = ".limnium-copy-staging";

/// Knobs for a cross-vault copy.
#[derive(Clone, Debug, Default)]
pub struct CopyOptions {
    /// Snapshot selectors: sequence number, `latest`, manifest root hex
    /// (or unique prefix), manifest file name (with or without `.lim`),
    /// or a unique tag. Empty selects every source snapshot in
    /// sequence order.
    pub snapshots: Vec<String>,
    /// Plan only: report projected bytes and target cost without
    /// opening the target for writing or copying any bytes.
    pub dry_run: bool,
    /// Target manifest signing identity override. When `None`, the
    /// target vault's configured signing key (`daemon.json`
    /// `signing_key`, else `policy.json` `encryption.signing_key`) is
    /// used when present; otherwise copied manifests stay unsigned.
    pub signing: Option<SigningIdentity>,
}

/// What a copy did (or would do) for one selected source snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CopyAction {
    /// The snapshot was written to the target catalog.
    Copied,
    /// Dry-run only: the snapshot would be written to the target.
    WouldCopy,
    /// The target already holds a snapshot with the same manifest root
    /// and bytes; nothing was written.
    AlreadyPresent,
}

/// One reason apply refuses (or dry-run reports) a copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyConflict {
    /// Conflict class: `tombstone` (target deferred-deletion tombstone
    /// covers a referenced slab) or `hold` (a target legal hold covers
    /// the sequence number a copied snapshot would occupy).
    pub kind: String,
    /// Deterministic subject: slab id hex or `#<seq>`.
    pub subject: String,
    /// Human-readable explanation.
    pub message: String,
}

impl CopyConflict {
    fn new(kind: &str, subject: String, message: String) -> Self {
        Self {
            kind: kind.to_string(),
            subject,
            message,
        }
    }
}

/// Per-snapshot copy outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopySnapshotReport {
    /// Source snapshot sequence number.
    pub source_seq: u64,
    /// Snapshot root hex (identical on source and target: manifest
    /// bytes are preserved).
    pub root: String,
    pub tag: String,
    /// Target sequence number: the existing target row for
    /// `already-present`, the committed row for `copied`, or the
    /// projected row for `would-copy`.
    pub target_seq: Option<u64>,
    pub action: CopyAction,
    /// Distinct source slabs referenced by this snapshot.
    pub slabs_referenced: u64,
    /// Slabs this copy transfers/registers on the target (missing from
    /// the target index before this copy; attributed to the first
    /// selected snapshot that needs each slab).
    pub slabs_transferred: u64,
    /// Bytes of `slabs_transferred` (source slab file lengths).
    pub bytes_transferred: u64,
    /// Target manifest file name (`NNNNNNNN-<root>.lim`).
    pub manifest: Option<String>,
    /// Target manifest signature sidecar name, when signed.
    pub signature: Option<String>,
    /// True when the existing target snapshot is under a legal hold
    /// (reported, never modified).
    pub held: bool,
}

/// Deterministic summary of one copy (or dry-run) operation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CopyReport {
    pub source_vault: String,
    pub target_vault: String,
    pub dry_run: bool,
    /// Selected snapshots in source sequence order.
    pub snapshots: Vec<CopySnapshotReport>,
    pub snapshots_total: u64,
    /// Snapshots copied (dry-run: projected to be copied).
    pub snapshots_copied: u64,
    /// Snapshots already present in the target (no duplicate row).
    pub snapshots_skipped: u64,
    /// Distinct slabs transferred (dry-run: projected).
    pub slabs_transferred: u64,
    /// Bytes transferred (dry-run: projected).
    pub bytes_transferred: u64,
    /// Projected monthly storage cost increase on the target (USD):
    /// target `cost.json` prices when configured, else the indicative
    /// tier price table (`$0.023/GB-month` hot by default).
    pub target_monthly_usd: f64,
    /// Target WORM / Object Lock mode observed (`none`, `governance`,
    /// `compliance`). Copy is append-only and refuses overwrites of
    /// WORM-locked objects named in the target ledger.
    pub target_worm: String,
    /// Target snapshot sequence numbers under legal hold (sorted,
    /// unique; copy never modifies them).
    pub target_holds: Vec<u64>,
    /// Blocking conflicts reported by dry-run and refused by apply.
    pub conflicts: Vec<CopyConflict>,
}

/// Resolve the target vault's configured manifest signing identity
/// without mutating the vault. Reads `daemon.json` `signing_key`, then
/// `policy.json` `encryption.signing_key`.
///
/// # Errors
///
/// Returns [`VaultError`] when the configuration is malformed or the
/// configured signing key file cannot be loaded.
pub fn target_signing_identity(target_dir: &Path) -> Result<Option<SigningIdentity>> {
    let daemon = target_dir.join("daemon.json");
    if daemon.exists() {
        let text = fs::read_to_string(&daemon)?;
        let doc: serde_json::Value = serde_json::from_str(&text)?;
        if let Some(path) = doc.get("signing_key").and_then(serde_json::Value::as_str) {
            return SigningIdentity::load(Path::new(path)).map(Some);
        }
    }
    let policy = crate::policy::Policy::load(target_dir)?;
    if let Some(path) = policy.and_then(|policy| policy.encryption.signing_key) {
        return SigningIdentity::load(&path).map(Some);
    }
    Ok(None)
}

/// Copy `options.snapshots` from the source vault at `source` into the
/// target vault at `target_dir`. Opens the target exclusively
/// (`Vault::open`), so the target must not be owned by a running
/// `limniumd`; use [`copy_snapshots_into_vault`] with the daemon's
/// existing vault handle for that case.
///
/// # Errors
///
/// Returns [`VaultError`] for an invalid vault, encrypted source or
/// target, unknown/ambiguous selector, corrupt source manifest/slab,
/// target WORM/tombstone/hold refusal, or I/O failure. The source vault
/// is never modified.
pub fn copy_snapshots(
    source: &Path,
    target_dir: &Path,
    options: &CopyOptions,
) -> Result<CopyReport> {
    let plan = build_plan(source, target_dir, options)?;
    let signing = resolve_signing(target_dir, options)?;
    if options.dry_run {
        return Ok(plan.report(true, signing.is_some()));
    }
    refuse_conflicts(&plan)?;
    let mut target = Vault::open(target_dir)?;
    apply_plan(&plan, &mut target, signing.as_ref())
}

/// Like [`copy_snapshots`], but applies into an already-open target
/// vault handle (the daemon's resident vault, which owns the exclusive
/// lock). The target vault is never re-opened here.
///
/// # Errors
///
/// Same as [`copy_snapshots`], plus [`VaultError::Locked`] is never
/// produced for the target because no second lock is taken.
pub fn copy_snapshots_into_vault(
    source: &Path,
    target: &mut Vault,
    options: &CopyOptions,
) -> Result<CopyReport> {
    let target_dir = target.dir().to_path_buf();
    let plan = build_plan(source, &target_dir, options)?;
    let signing = resolve_signing(&target_dir, options)?;
    if options.dry_run {
        return Ok(plan.report(true, signing.is_some()));
    }
    refuse_conflicts(&plan)?;
    apply_plan(&plan, target, signing.as_ref())
}

fn resolve_signing(target_dir: &Path, options: &CopyOptions) -> Result<Option<SigningIdentity>> {
    let identity = match options.signing.as_ref() {
        Some(identity) => Some(identity.clone()),
        None => target_signing_identity(target_dir)?,
    };
    if let Some(identity) = &identity {
        // Opt-in ML-DSA manifest profile (#218): the target vault's
        // `signing.mldsa` must agree with the signer's scheme.
        let mldsa_enabled = crate::vault_config::VaultConfig::load_or_default(target_dir)?
            .signing
            .mldsa;
        vaultkeys::validate_signing_profile(identity, mldsa_enabled)?;
    }
    Ok(identity)
}

fn refuse_conflicts(plan: &CopyPlan) -> Result<()> {
    if plan.conflicts.is_empty() {
        return Ok(());
    }
    let messages: Vec<&str> = plan
        .conflicts
        .iter()
        .map(|conflict| conflict.message.as_str())
        .collect();
    Err(VaultError::PolicyRefused(format!(
        "cross-vault copy blocked: {}",
        messages.join("; ")
    )))
}

struct SlabPlan {
    id: SlabId,
    /// Source index record (locators + advisory storage class).
    record: VaultSlabRecord,
    /// Every drop the slab owns in the source index, sorted.
    drops: Vec<[u8; 32]>,
    /// Flat sidecar file name inside the source vault.
    source_name: String,
    /// Flat sidecar file name inside the target vault.
    target_name: String,
    /// Source slab file length (0 when the slab is already present).
    size_bytes: u64,
}

struct TargetSnapshot {
    seq: u64,
    manifest: String,
    signature: Option<String>,
}

struct PlannedSnapshot {
    source: SnapshotEntry,
    manifest: Vec<u8>,
    referenced: Vec<SlabId>,
    new_slabs: Vec<SlabId>,
    existing: Option<TargetSnapshot>,
    projected_seq: Option<u64>,
    bytes_transferred: u64,
}

struct CopyPlan {
    source_dir: PathBuf,
    target_dir: PathBuf,
    snapshots: Vec<PlannedSnapshot>,
    slabs: BTreeMap<SlabId, SlabPlan>,
    missing: BTreeSet<SlabId>,
    conflicts: Vec<CopyConflict>,
    target_worm: String,
    target_holds: Vec<u64>,
    target_monthly_usd: f64,
}

impl CopyPlan {
    fn report(&self, dry_run: bool, signed: bool) -> CopyReport {
        let mut snapshots = Vec::with_capacity(self.snapshots.len());
        let mut copied = 0u64;
        let mut skipped = 0u64;
        for planned in &self.snapshots {
            let root = planned.source.root.to_ascii_lowercase();
            let (action, target_seq, manifest, signature, held) =
                if let Some(existing) = &planned.existing {
                    skipped += 1;
                    (
                        CopyAction::AlreadyPresent,
                        Some(existing.seq),
                        Some(existing.manifest.clone()),
                        existing.signature.clone(),
                        self.target_holds.contains(&existing.seq),
                    )
                } else {
                    copied += 1;
                    let manifest = planned
                        .projected_seq
                        .map(|seq| format!("{seq:08}-{root}.lim"));
                    let signature = if signed {
                        manifest.as_ref().map(|name| format!("{name}.sig"))
                    } else {
                        None
                    };
                    (
                        if dry_run {
                            CopyAction::WouldCopy
                        } else {
                            CopyAction::Copied
                        },
                        planned.projected_seq,
                        manifest,
                        signature,
                        false,
                    )
                };
            snapshots.push(CopySnapshotReport {
                source_seq: planned.source.seq,
                root,
                tag: planned.source.tag.clone(),
                target_seq,
                action,
                slabs_referenced: planned.referenced.len() as u64,
                slabs_transferred: planned.new_slabs.len() as u64,
                bytes_transferred: planned.bytes_transferred,
                manifest,
                signature,
                held,
            });
        }
        let slabs_transferred = snapshots.iter().map(|s| s.slabs_transferred).sum();
        let bytes_transferred = snapshots.iter().map(|s| s.bytes_transferred).sum();
        CopyReport {
            source_vault: self.source_dir.to_string_lossy().to_string(),
            target_vault: self.target_dir.to_string_lossy().to_string(),
            dry_run,
            snapshots,
            snapshots_total: self.snapshots.len() as u64,
            snapshots_copied: copied,
            snapshots_skipped: skipped,
            slabs_transferred,
            bytes_transferred,
            target_monthly_usd: self.target_monthly_usd,
            target_worm: self.target_worm.clone(),
            target_holds: self.target_holds.clone(),
            conflicts: self.conflicts.clone(),
        }
    }
}

#[allow(clippy::too_many_lines)]
fn build_plan(source_dir: &Path, target_dir: &Path, options: &CopyOptions) -> Result<CopyPlan> {
    ensure_vault(source_dir, "source")?;
    ensure_vault(target_dir, "target")?;
    if same_directory(source_dir, target_dir) {
        return Err(VaultError::InvalidInput(
            "source and target vaults are the same directory".to_string(),
        ));
    }
    if has_encryption_keys(source_dir) || has_encryption_keys(target_dir) {
        return Err(VaultError::Unavailable(
            "cross-vault copy does not support encrypted vaults yet: source or target carries \
             vault encryption keys (decryption/re-sealing is not implemented); copy between \
             unencrypted local vaults"
                .to_string(),
        ));
    }
    let source_catalog = multihost::load_catalog(source_dir)?;
    let source_index = read_vault_index(source_dir)?;
    let mut source_entries = source_catalog.snapshots;
    source_entries.sort_by(|a, b| (a.seq, a.manifest.as_str()).cmp(&(b.seq, b.manifest.as_str())));
    let selected = select_snapshots(&source_entries, &options.snapshots)?;

    let target_catalog = multihost::load_catalog(target_dir)?;
    let target_index = read_vault_index(target_dir)?;
    let tombstones = crate::tombstone::TombstoneManifest::load(target_dir)?;
    let tombstone_by_slab: BTreeMap<String, crate::tombstone::Tombstone> = tombstones
        .tombstones
        .iter()
        .map(|tombstone| (tombstone.slab_id.to_ascii_lowercase(), tombstone.clone()))
        .collect();
    let target_holds = crate::anomaly::list_holds(target_dir)?;
    let target_worm = target_worm_mode(target_dir)?;
    let source_trusted = vaultkeys::trusted_signers(source_dir)?;

    let mut slab_drops: BTreeMap<SlabId, Vec<[u8; 32]>> = BTreeMap::new();
    source_index.for_each_drop(&mut |drop_id, slab_id| {
        slab_drops.entry(slab_id).or_default().push(*drop_id);
    });
    for drops in slab_drops.values_mut() {
        drops.sort_unstable();
        drops.dedup();
    }

    let mut target_by_root: BTreeMap<String, SnapshotEntry> = BTreeMap::new();
    let mut target_sorted: Vec<&SnapshotEntry> = target_catalog.snapshots.iter().collect();
    target_sorted.sort_by(|a, b| (a.seq, a.manifest.as_str()).cmp(&(b.seq, b.manifest.as_str())));
    for entry in target_sorted {
        target_by_root
            .entry(entry.root.to_ascii_lowercase())
            .or_insert_with(|| entry.clone());
    }

    let mut next_seq = multihost::next_seq(target_dir, &target_catalog);
    let mut plan = CopyPlan {
        source_dir: source_dir.to_path_buf(),
        target_dir: target_dir.to_path_buf(),
        snapshots: Vec::new(),
        slabs: BTreeMap::new(),
        missing: BTreeSet::new(),
        conflicts: Vec::new(),
        target_worm,
        target_holds,
        target_monthly_usd: 0.0,
    };
    let mut assigned: BTreeSet<SlabId> = BTreeSet::new();
    let mut slab_refs: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();

    for entry in selected {
        let manifest = read_source_manifest(source_dir, &entry, &source_trusted)?;
        let root_report = limnifs_core::verify::manifest_root(&manifest)?;
        let root_hex = vaultkeys::hex_encode(root_report.root.as_bytes());
        if !entry.root.eq_ignore_ascii_case(&root_hex) {
            return Err(VaultError::Corrupt(format!(
                "source snapshot #{} catalog root {} does not match manifest root {root_hex}",
                entry.seq, entry.root
            )));
        }
        let (blob, root_inode) = parse_manifest_at(&manifest, source_dir)?;
        let drops = drop_universe(&blob, root_inode)?;
        let mut referenced: BTreeSet<SlabId> = BTreeSet::new();
        for drop in &drops {
            let Some(slab_id) = source_index.slab_of(drop.as_bytes()) else {
                return Err(VaultError::Corrupt(format!(
                    "source snapshot #{} references drop {} missing from the source vault index",
                    entry.seq,
                    drop.to_text()
                )));
            };
            referenced.insert(slab_id);
        }
        for slab_id in &referenced {
            slab_refs
                .entry(crate::tombstone::encode_slab_id(slab_id))
                .or_default()
                .insert(entry.seq);
            if plan.slabs.contains_key(slab_id) {
                continue;
            }
            let record = source_index.slab_record(slab_id).cloned().ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "source vault index has no record for slab {}",
                    crate::tombstone::encode_slab_id(slab_id)
                ))
            })?;
            let source_name = source_local_name(&record, slab_id)?;
            let drops_all = slab_drops.get(slab_id).cloned().unwrap_or_default();
            let (needs_copy, target_name) =
                target_slab_state(&target_index, slab_id, &drops_all, &source_name);
            let size_bytes = if needs_copy {
                fs::metadata(source_dir.join(&source_name))
                    .map_err(|e| {
                        VaultError::Corrupt(format!(
                            "source slab {source_name} for {}: {e}",
                            crate::tombstone::encode_slab_id(slab_id)
                        ))
                    })?
                    .len()
            } else {
                0
            };
            if needs_copy {
                plan.missing.insert(*slab_id);
            }
            plan.slabs.insert(
                *slab_id,
                SlabPlan {
                    id: *slab_id,
                    record,
                    drops: drops_all,
                    source_name,
                    target_name,
                    size_bytes,
                },
            );
        }
        let new_slabs: Vec<SlabId> = referenced
            .iter()
            .filter(|id| plan.missing.contains(*id) && !assigned.contains(*id))
            .copied()
            .collect();
        assigned.extend(new_slabs.iter().copied());
        let bytes_transferred = new_slabs
            .iter()
            .filter_map(|id| plan.slabs.get(id))
            .map(|slab| slab.size_bytes)
            .sum();
        let existing = match target_by_root.get(&root_hex) {
            Some(existing) => {
                let path = target_dir.join("snapshots").join(&existing.manifest);
                let bytes = fs::read(&path).map_err(|e| {
                    VaultError::Corrupt(format!(
                        "target snapshot #{} manifest {}: {e}",
                        existing.seq, existing.manifest
                    ))
                })?;
                if bytes != manifest {
                    return Err(VaultError::Corrupt(format!(
                        "target snapshot #{} has root {root_hex} but different manifest bytes",
                        existing.seq
                    )));
                }
                Some(TargetSnapshot {
                    seq: existing.seq,
                    manifest: existing.manifest.clone(),
                    signature: existing.signature.clone(),
                })
            }
            None => None,
        };
        let projected_seq = if existing.is_some() {
            None
        } else {
            let seq = next_seq;
            next_seq = next_seq.saturating_add(1);
            if plan.target_holds.contains(&seq) {
                plan.conflicts.push(CopyConflict::new(
                    "hold",
                    format!("#{seq}"),
                    format!(
                        "target legal hold covers sequence #{seq}, which a copied snapshot \
                         would occupy"
                    ),
                ));
            }
            Some(seq)
        };
        plan.snapshots.push(PlannedSnapshot {
            source: entry,
            manifest,
            referenced: referenced.into_iter().collect(),
            new_slabs,
            existing,
            projected_seq,
            bytes_transferred,
        });
    }

    for (slab_hex, seqs) in &slab_refs {
        if let Some(tombstone) = tombstone_by_slab.get(slab_hex) {
            let list: Vec<String> = seqs.iter().map(|seq| format!("#{seq}")).collect();
            plan.conflicts.push(CopyConflict::new(
                "tombstone",
                slab_hex.clone(),
                format!(
                    "target tombstone for slab {slab_hex} (eligible at {} ms) blocks copying \
                     source snapshot(s) {}",
                    tombstone.eligible_at_ms,
                    list.join(", ")
                ),
            ));
        }
    }
    plan.conflicts.sort_by(|a, b| {
        (a.kind.as_str(), a.subject.as_str(), a.message.as_str()).cmp(&(
            b.kind.as_str(),
            b.subject.as_str(),
            b.message.as_str(),
        ))
    });
    plan.conflicts.dedup();
    plan.target_monthly_usd = project_target_monthly_usd(&plan)?;
    Ok(plan)
}

fn apply_plan(
    plan: &CopyPlan,
    target: &mut Vault,
    signing: Option<&SigningIdentity>,
) -> Result<CopyReport> {
    let staging = StagingGuard::create(&plan.target_dir)?;
    copy_missing_slabs(plan, staging.path())?;
    let mut report = plan.report(false, signing.is_some());
    let mut copied = 0u64;
    let mut skipped = 0u64;
    for (planned, snapshot_report) in plan.snapshots.iter().zip(report.snapshots.iter_mut()) {
        for slab_id in &planned.new_slabs {
            if let Some(slab) = plan.slabs.get(slab_id) {
                let record = VaultSlabRecord {
                    locators: vec![format!("file:{}", slab.target_name)],
                    storage_class: slab.record.storage_class,
                };
                target.register_replicated_slab(slab.id, record, &slab.drops)?;
            }
        }
        let (entry, already_present) = target.record_copied_snapshot(
            &planned.source,
            &planned.manifest,
            signing,
            staging.path(),
        )?;
        snapshot_report.target_seq = Some(entry.seq);
        snapshot_report.held = plan.target_holds.contains(&entry.seq);
        snapshot_report.manifest = Some(entry.manifest);
        snapshot_report.signature = entry.signature;
        snapshot_report.action = if already_present {
            skipped += 1;
            CopyAction::AlreadyPresent
        } else {
            copied += 1;
            CopyAction::Copied
        };
    }
    report.dry_run = false;
    report.snapshots_copied = copied;
    report.snapshots_skipped = skipped;
    target.checkpoint()?;
    drop(staging);
    Ok(report)
}

/// Owns the target staging directory; removes it on every exit path.
/// A crashed run leaves the directory behind and the next run's
/// [`StagingGuard::create`] clears it before copying resumes.
struct StagingGuard {
    path: PathBuf,
}

impl StagingGuard {
    fn create(target_dir: &Path) -> Result<Self> {
        let path = target_dir.join(COPY_STAGING_DIR);
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn copy_missing_slabs(plan: &CopyPlan, staging_dir: &Path) -> Result<()> {
    let jobs: Vec<&SlabPlan> = plan
        .missing
        .iter()
        .filter_map(|id| plan.slabs.get(id))
        .collect();
    if jobs.is_empty() {
        return Ok(());
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 4)
        .min(jobs.len());
    if workers <= 1 {
        for slab in &jobs {
            copy_one_slab(plan, slab, staging_dir)?;
        }
        return Ok(());
    }
    // Parallel slab copies run in independent workers; results are
    // re-sequenced by the deterministic job order before the first
    // error is reported (and index registration is always sequential
    // in slab order, so the target bytes do not depend on scheduling).
    let next = AtomicUsize::new(0);
    let results = std::thread::scope(|scope| -> Result<Vec<(usize, Result<()>)>> {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let jobs = &jobs;
                let next = &next;
                scope.spawn(move || {
                    let mut out: Vec<(usize, Result<()>)> = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= jobs.len() {
                            break;
                        }
                        out.push((index, copy_one_slab(plan, jobs[index], staging_dir)));
                    }
                    out
                })
            })
            .collect();
        let mut collected = Vec::new();
        for handle in handles {
            let part = handle
                .join()
                .map_err(|_| VaultError::Corrupt("slab copy worker panicked".to_string()))?;
            collected.extend(part);
        }
        Ok(collected)
    })?;
    let mut results = results;
    results.sort_by_key(|(index, _)| *index);
    for (_, result) in results {
        result?;
    }
    Ok(())
}

fn copy_one_slab(plan: &CopyPlan, slab: &SlabPlan, staging_dir: &Path) -> Result<()> {
    let source_path = plan.source_dir.join(&slab.source_name);
    let bytes = fs::read(&source_path)
        .map_err(|e| VaultError::Corrupt(format!("source slab {}: {e}", slab.source_name)))?;
    let view = limnifs_core::slab_reader::parse_slab(&bytes)
        .map_err(|e| VaultError::Corrupt(format!("source slab {}: {e}", slab.source_name)))?;
    if let Some(missing) = slab
        .drops
        .iter()
        .find(|drop_id| view.find_record(drop_id).is_none())
    {
        return Err(VaultError::Corrupt(format!(
            "source slab {} lacks drop {}",
            slab.source_name,
            vaultkeys::hex_encode(missing)
        )));
    }
    let dest = plan.target_dir.join(&slab.target_name);
    if dest.exists() {
        if let Ok(existing) = fs::read(&dest) {
            if existing == bytes {
                return Ok(());
            }
        }
        let ledger = crate::worm::WormLedger::load(&plan.target_dir)?;
        ledger.check_delete(
            crate::worm::WormObjectKind::Slab,
            &crate::tierpolicy::slab_key(&slab.id),
            crate::now_ms(),
        )?;
    }
    write_staged(staging_dir, &dest, &bytes)
}

fn ensure_vault(dir: &Path, role: &str) -> Result<()> {
    if !dir.join(VAULT_INDEX_FILE).exists() {
        return Err(VaultError::NotAVault(format!(
            "{role} vault {} (no vault.idx; run `limnium init` first)",
            dir.display()
        )));
    }
    Ok(())
}

fn same_directory(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn has_encryption_keys(dir: &Path) -> bool {
    dir.join(limnifs_core::vault_crypto::VAULT_KEY_FILE)
        .exists()
        || crate::vaultkeys::VaultKeyStore::new(dir)
            .state_path()
            .exists()
}

fn read_vault_index(dir: &Path) -> Result<VaultIndex> {
    let index_path = dir.join(VAULT_INDEX_FILE);
    if !index_path.exists() {
        return Err(VaultError::NotAVault(dir.display().to_string()));
    }
    if dir.join(VAULT_WAL_FILE).exists() {
        // Replays committed WAL frames into the index without
        // checkpointing (a clean, complete WAL is never rewritten).
        Ok(VaultStore::open(dir)?.index)
    } else {
        Ok(VaultIndex::deserialize(&fs::read(&index_path)?)?)
    }
}

fn target_worm_mode(target_dir: &Path) -> Result<String> {
    let mode = crate::policy::Policy::load(target_dir)?
        .map_or(crate::redundancy::ObjectLockMode::None, |policy| {
            policy.worm.mode
        });
    Ok(match mode {
        crate::redundancy::ObjectLockMode::None => "none",
        crate::redundancy::ObjectLockMode::Governance => "governance",
        crate::redundancy::ObjectLockMode::Compliance => "compliance",
    }
    .to_string())
}

fn select_snapshots(entries: &[SnapshotEntry], selectors: &[String]) -> Result<Vec<SnapshotEntry>> {
    if selectors.is_empty() {
        return Ok(entries.to_vec());
    }
    let mut chosen: BTreeMap<u64, SnapshotEntry> = BTreeMap::new();
    for raw in selectors {
        let selector = raw.trim();
        if selector.is_empty() {
            return Err(VaultError::InvalidInput(
                "empty snapshot selector".to_string(),
            ));
        }
        let entry = select_one(entries, selector)?;
        chosen.entry(entry.seq).or_insert(entry);
    }
    Ok(chosen.into_values().collect())
}

fn select_one(entries: &[SnapshotEntry], selector: &str) -> Result<SnapshotEntry> {
    if selector.eq_ignore_ascii_case("latest") {
        return entries
            .last()
            .cloned()
            .ok_or_else(|| VaultError::InvalidInput("source vault has no snapshots".to_string()));
    }
    let numeric_seq = selector.parse::<u64>().ok();
    if let Some(entry) = numeric_seq.and_then(|seq| entries.iter().find(|e| e.seq == seq)) {
        return Ok(entry.clone());
    }
    let lower = selector.to_ascii_lowercase();
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.manifest.eq_ignore_ascii_case(&lower))
    {
        return Ok(entry.clone());
    }
    if let Some(entry) = entries.iter().find(|entry| {
        entry
            .manifest
            .strip_suffix(".lim")
            .is_some_and(|stem| stem.eq_ignore_ascii_case(&lower))
    }) {
        return Ok(entry.clone());
    }
    if lower.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let matches: Vec<&SnapshotEntry> = entries
            .iter()
            .filter(|entry| entry.root.to_ascii_lowercase().starts_with(&lower))
            .collect();
        match matches.as_slice() {
            [only] => return Ok((*only).clone()),
            [] => {}
            many => {
                let seqs: Vec<String> =
                    many.iter().map(|entry| format!("#{}", entry.seq)).collect();
                return Err(VaultError::InvalidInput(format!(
                    "ambiguous snapshot selector `{selector}` matches {}",
                    seqs.join(", ")
                )));
            }
        }
    }
    let tagged: Vec<&SnapshotEntry> = entries
        .iter()
        .filter(|entry| entry.tag == selector)
        .collect();
    match tagged.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err(match numeric_seq {
            Some(seq) => VaultError::SnapshotNotFound(seq),
            None => VaultError::InvalidInput(format!(
                "snapshot selector `{selector}` matched no source snapshot"
            )),
        }),
        many => {
            let seqs: Vec<String> = many.iter().map(|entry| format!("#{}", entry.seq)).collect();
            Err(VaultError::InvalidInput(format!(
                "snapshot tag `{selector}` is ambiguous ({}); use a sequence number",
                seqs.join(", ")
            )))
        }
    }
}

fn read_source_manifest(
    source_dir: &Path,
    entry: &SnapshotEntry,
    trusted: &[vaultkeys::SignerKey],
) -> Result<Vec<u8>> {
    let snapshots_dir = source_dir.join("snapshots");
    let bytes = fs::read(snapshots_dir.join(&entry.manifest)).map_err(|e| {
        VaultError::Corrupt(format!(
            "source snapshot #{} manifest {}: {e}",
            entry.seq, entry.manifest
        ))
    })?;
    if let Some(sig_name) = &entry.signature {
        let sig = fs::read(snapshots_dir.join(sig_name)).map_err(|e| {
            VaultError::Corrupt(format!(
                "source snapshot #{} signature {sig_name}: {e}",
                entry.seq
            ))
        })?;
        vaultkeys::verify_manifest_signature(&bytes, &sig, trusted)
            .map_err(|e| VaultError::Corrupt(format!("source snapshot #{}: {e}", entry.seq)))?;
    }
    Ok(bytes)
}

fn source_local_name(record: &VaultSlabRecord, slab_id: &SlabId) -> Result<String> {
    for uri in &record.locators {
        if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
            return Ok(name.to_string());
        }
    }
    Err(VaultError::Unavailable(format!(
        "source slab {} has no local file: locator (cross-vault copy supports local source \
         vaults only)",
        crate::tombstone::encode_slab_id(slab_id)
    )))
}

/// Does the target need this slab's bytes? A slab is needed only when
/// at least one of its drops is missing from the target index — if
/// every drop already resolves there (possibly through a different,
/// overlapping slab), no bytes transfer. Returns `(needs_copy,
/// target_name)`, where `target_name` is the flat sidecar name the
/// target registry expects (the existing record's local locator when
/// the slab id is already registered, else the source name).
fn target_slab_state(
    index: &VaultIndex,
    slab_id: &SlabId,
    drops: &[[u8; 32]],
    source_name: &str,
) -> (bool, String) {
    let needs_copy = drops.iter().any(|drop_id| index.slab_of(drop_id).is_none());
    let existing_name = index.slab_record(slab_id).and_then(|record| {
        record
            .locators
            .iter()
            .find_map(|uri| limnifs_core::locator::local_sidecar_name(uri).ok())
    });
    let target_name = existing_name.map_or_else(|| source_name.to_string(), str::to_string);
    (needs_copy, target_name)
}

fn project_target_monthly_usd(plan: &CopyPlan) -> Result<f64> {
    if plan.missing.is_empty() {
        return Ok(0.0);
    }
    let config = crate::cost::CostConfig::load(&plan.target_dir)?;
    let book = config.price_book();
    let prices = crate::cost::PriceTable::indicative();
    let mut per_provider: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut indicative = 0.0f64;
    let mut all_local = true;
    for slab_id in &plan.missing {
        let Some(slab) = plan.slabs.get(slab_id) else {
            continue;
        };
        let class = crate::cost::StorageClass::from_engine(slab.record.storage_class);
        let provider = config.provider_for(class);
        if provider != crate::cost::LOCAL_PROVIDER {
            all_local = false;
        }
        let slot = per_provider.entry(provider.to_string()).or_insert((0, 0));
        slot.0 += slab.size_bytes;
        slot.1 += 1;
        let tier = crate::tierpolicy::TierClass::from_storage_class(class.to_engine());
        indicative += prices.monthly_storage_usd(tier, slab.size_bytes);
    }
    if all_local {
        return Ok(indicative);
    }
    let mut usd = 0.0f64;
    for (provider, (bytes, objects)) in &per_provider {
        if let Some(pricing) = book.provider(provider) {
            usd += pricing.line(*bytes, 0, 0, *objects).total_usd;
        }
    }
    Ok(usd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_matching_is_deterministic_and_rejects_ambiguity() {
        let entries = vec![
            SnapshotEntry {
                seq: 1,
                root: "aabbccdd".to_string(),
                created_ms: 1,
                tag: "shared".to_string(),
                source: String::new(),
                manifest: "00000001-aabbccdd.lim".to_string(),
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
            },
            SnapshotEntry {
                seq: 2,
                root: "aabbeeff".to_string(),
                created_ms: 2,
                tag: "shared".to_string(),
                source: String::new(),
                manifest: "00000002-aabbeeff.lim".to_string(),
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
            },
        ];
        assert_eq!(
            select_snapshots(&entries, &["latest".to_string()])
                .expect("latest")
                .iter()
                .map(|entry| entry.seq)
                .collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(
            select_snapshots(
                &entries,
                &["2".to_string(), "00000001-aabbccdd".to_string()]
            )
            .expect("seq + manifest stem")
            .iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(
            select_snapshots(&entries, &["aabb".to_string()]).is_err(),
            "ambiguous root prefix must fail"
        );
        assert!(
            select_snapshots(&entries, &["shared".to_string()]).is_err(),
            "ambiguous tag must fail"
        );
        assert_eq!(
            select_snapshots(&entries, &["aabbee".to_string()])
                .expect("unique prefix")
                .iter()
                .map(|entry| entry.seq)
                .collect::<Vec<_>>(),
            vec![2]
        );
    }

    #[test]
    fn numeric_root_prefix_is_not_misread_as_sequence() {
        let entry = SnapshotEntry {
            seq: 2,
            root: "93481274deadbeef".to_string(),
            created_ms: 2,
            tag: "digits".to_string(),
            source: String::new(),
            manifest: "00000002-93481274deadbeef.lim".to_string(),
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
        };
        let entries = vec![entry];
        let selected = select_snapshots(&entries, &["93481274".to_string()]).expect("prefix");
        assert_eq!(selected[0].seq, 2);
        assert!(matches!(
            select_snapshots(&entries, &["999".to_string()]),
            Err(VaultError::SnapshotNotFound(999))
        ));
    }
}
