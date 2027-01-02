//! Multi-host shared-vault semantics (#7): catalog reconciliation and
//! the short cross-process critical section around snapshot commits.
//!
//! Two hosts snapshotting into one vault share:
//!
//! * the engine content-addressed slab namespace and its CAS-protected
//!   index (`vault.idx` / `vault.wal`, engine `vault.lock` held only
//!   around the short CAS section), and
//! * the product snapshot catalog (`catalog.json`).
//!
//! The engine serializes index mutations through its own CAS token
//! (commit generation) and short `vault.lock`; this module adds the
//! product-side counterpart for the catalog and for the ordering of
//! `(index CAS, manifest write, catalog write)`. `catalog.lock` is an
//! advisory OS lock (released automatically on process exit/SIGKILL),
//! unlike a create-new lock file, and is held only for that critical
//! section — never across the slab-write/compression phase.
//!
//! Catalog merge semantics:
//!
//! * snapshot entries are keyed by their manifest file name (unique
//!   under the catalog lock; an entry whose manifest file is gone is a
//!   stale in-memory row and is dropped on refresh);
//! * the on-disk catalog is authoritative when the same manifest row
//!   appears in two writers' views;
//! * sequence numbers are assigned under the catalog lock (`max + 1`),
//!   and any legacy/raced sequential collision is reconciled by
//!   renumbering the later entry and renaming its manifest (and
//!   signature sidecar) to the new `NNNNNNNN-<root>.lim` name.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::vault::SnapshotEntry;

pub(crate) const CATALOG_FILE: &str = "catalog.json";
/// Short-lived product catalog lock (never held across slab writes).
pub(crate) const CATALOG_LOCK_FILE: &str = "catalog.lock";
pub(crate) const CATALOG_VERSION: u32 = 1;
pub(crate) const SNAPSHOTS_DIR: &str = "snapshots";

/// The snapshot catalog persisted at `<vault>/catalog.json`.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Catalog {
    pub(crate) version: u32,
    pub(crate) snapshots: Vec<SnapshotEntry>,
}

impl Catalog {
    pub(crate) fn empty() -> Self {
        Self {
            version: CATALOG_VERSION,
            snapshots: Vec::new(),
        }
    }
}

/// Cross-process exclusive lock for the short catalog/index-commit
/// critical section. Advisory (`flock` / `LockFileEx`), so a crashed
/// host never leaves a stale lock file behind; additionally serialized
/// in-process because the product tests run two hosts as threads.
pub(crate) struct CatalogLock {
    file: File,
    _proc: MutexGuard<'static, ()>,
}

impl CatalogLock {
    pub(crate) fn acquire(vault_dir: &Path) -> Result<Self> {
        let proc_guard = catalog_process_mutex()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let path = vault_dir.join(CATALOG_LOCK_FILE);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)?;
            match FileExt::try_lock_exclusive(&file) {
                Ok(()) => {
                    return Ok(Self {
                        file,
                        _proc: proc_guard,
                    });
                }
                Err(e) if is_lock_contended(&e) => {
                    drop(file);
                    if Instant::now() >= deadline {
                        return Err(VaultError::Contention(
                            "timed out waiting for catalog.lock".to_string(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Drop for CatalogLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

/// Is this error the OS lock-contention error? Windows reports
/// `ERROR_LOCK_VIOLATION`, which does not always map to
/// `ErrorKind::WouldBlock`, so compare the platform contention code too.
fn is_lock_contended(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::WouldBlock
        || (error.raw_os_error().is_some()
            && error.raw_os_error() == fs2::lock_contended_error().raw_os_error())
}

fn catalog_process_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Load `<vault>/catalog.json`; an absent catalog is an empty catalog.
/// Sealed catalogs require a metadata key — use
/// [`load_catalog_with_key`] on sealed vaults.
pub(crate) fn load_catalog(vault_dir: &Path) -> Result<Catalog> {
    load_catalog_with_key(vault_dir, None)
}

/// Load `<vault>/catalog.json`, transparently unwrapping a sealed
/// metadata envelope (#253) with `key`. Plaintext catalogs pass through
/// unchanged while the vault is unsealed, and are rejected once the
/// key state records sealed metadata (downgrade guard).
pub(crate) fn load_catalog_with_key(
    vault_dir: &Path,
    key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<Catalog> {
    let path = vault_dir.join(CATALOG_FILE);
    if !path.exists() {
        return Ok(Catalog::empty());
    }
    let bytes = fs::read(&path)?;
    let sealed_state = crate::vaultkeys::vault_metadata_sealed(vault_dir)?;
    let plaintext = crate::sealmeta::open_catalog(key, &bytes, sealed_state)?;
    let mut catalog: Catalog = serde_json::from_slice(&plaintext)?;
    catalog.version = CATALOG_VERSION;
    Ok(catalog)
}

/// Whether the on-disk `catalog.json` is a sealed metadata envelope.
pub(crate) fn catalog_is_sealed(vault_dir: &Path) -> Result<bool> {
    let path = vault_dir.join(CATALOG_FILE);
    if !path.exists() {
        return Ok(false);
    }
    let bytes = fs::read(&path)?;
    Ok(crate::sealmeta::is_sealed_catalog(&bytes))
}

/// Persist the catalog via the vault's unique-temp atomic replace
/// (seals it when the vault's key state has sealed metadata).
pub(crate) fn save_catalog(vault_dir: &Path, catalog: &Catalog) -> Result<()> {
    save_catalog_with_key(vault_dir, catalog, None)
}

/// Persist the catalog, sealing it with `key` when the vault's key
/// state records sealed metadata (#253). A sealed vault without a key
/// fails closed.
pub(crate) fn save_catalog_with_key(
    vault_dir: &Path,
    catalog: &Catalog,
    key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<()> {
    let text = serde_json::to_string_pretty(catalog)?;
    let sealed_state = crate::vaultkeys::vault_metadata_sealed(vault_dir)?;
    let bytes = crate::sealmeta::encode_catalog_for_write(key, text.as_bytes(), sealed_state)?;
    crate::vault::atomic_write(&vault_dir.join(CATALOG_FILE), &bytes)
}

/// Merge `incoming` rows into `base` (the on-disk view) without losing
/// either writer's entries. Rows are keyed by manifest file name;
/// `base` wins on a duplicate key. An incoming row whose manifest file
/// no longer exists on disk (renamed by collision reconciliation or
/// removed by prune) is stale and skipped. Result is deterministically
/// ordered by `(seq, manifest)`.
pub(crate) fn merge_catalog(vault_dir: &Path, base: &mut Catalog, incoming: &Catalog) {
    let snapshots_dir = vault_dir.join(SNAPSHOTS_DIR);
    let mut seen: BTreeSet<String> = base.snapshots.iter().map(|e| e.manifest.clone()).collect();
    for entry in &incoming.snapshots {
        if seen.contains(&entry.manifest) {
            continue;
        }
        if !snapshots_dir.join(&entry.manifest).exists() {
            continue;
        }
        seen.insert(entry.manifest.clone());
        base.snapshots.push(entry.clone());
    }
    base.version = CATALOG_VERSION;
    sort_catalog(base);
}

/// Refresh a writer's in-memory catalog from disk, merging any rows
/// another host committed since its last refresh. A no-op when the
/// on-disk catalog does not exist (fresh vault, not yet created).
/// Like [`refresh_catalog`], unwrapping a sealed catalog with `key`.
pub(crate) fn refresh_catalog_with_key(
    vault_dir: &Path,
    local: &mut Catalog,
    key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<()> {
    if !vault_dir.join(CATALOG_FILE).exists() {
        return Ok(());
    }
    let mut disk = load_catalog_with_key(vault_dir, key)?;
    let incoming = std::mem::replace(local, Catalog::empty());
    merge_catalog(vault_dir, &mut disk, &incoming);
    *local = disk;
    Ok(())
}

/// Resolve duplicate sequence numbers (e.g. two writers racing on a
/// legacy catalog, or a hand-edited catalog): the earliest entry by
/// `(created_ms, manifest)` keeps its sequence number, later colliding
/// entries get fresh numbers above the current maximum and their
/// manifest/signature files are renamed to the new
/// `NNNNNNNN-<root>.lim` names. Idempotent.
pub(crate) fn reconcile_collisions(vault_dir: &Path, catalog: &mut Catalog) -> Result<()> {
    catalog.snapshots.sort_by(|a, b| {
        (a.seq, a.created_ms, a.manifest.as_str()).cmp(&(b.seq, b.created_ms, b.manifest.as_str()))
    });
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut max_seq = catalog.snapshots.iter().map(|e| e.seq).max().unwrap_or(0);
    let snapshots_dir = vault_dir.join(SNAPSHOTS_DIR);
    for entry in &mut catalog.snapshots {
        if seen.insert(entry.seq) {
            continue;
        }
        max_seq = max_seq.saturating_add(1);
        let new_seq = max_seq;
        let old_manifest = std::mem::take(&mut entry.manifest);
        let new_manifest = format!("{new_seq:08}-{}.lim", entry.root);
        if !old_manifest.is_empty() && old_manifest != new_manifest {
            rename_if_present(
                &snapshots_dir.join(&old_manifest),
                &snapshots_dir.join(&new_manifest),
            )?;
        }
        if let Some(sig) = entry.signature.clone() {
            let new_sig = format!("{new_manifest}.sig");
            if sig != new_sig {
                rename_if_present(&snapshots_dir.join(&sig), &snapshots_dir.join(&new_sig))?;
            }
            entry.signature = Some(new_sig);
        }
        entry.seq = new_seq;
        entry.manifest = new_manifest;
        seen.insert(new_seq);
    }
    sort_catalog(catalog);
    Ok(())
}

fn rename_if_present(from: &Path, to: &Path) -> std::io::Result<()> {
    if from.exists() && !to.exists() {
        fs::rename(from, to)?;
    }
    Ok(())
}

/// Next free snapshot sequence number: one past the catalog maximum,
/// skipping any number already claimed by a manifest filename on disk
/// (e.g. an uncommitted manifest left by a crashed writer).
pub(crate) fn next_seq(vault_dir: &Path, catalog: &Catalog) -> u64 {
    let mut seq = catalog
        .snapshots
        .iter()
        .map(|e| e.seq)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let snapshots_dir = vault_dir.join(SNAPSHOTS_DIR);
    loop {
        let prefix = format!("{seq:08}-");
        let taken = fs::read_dir(&snapshots_dir).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        });
        if !taken || seq == u64::MAX {
            return seq;
        }
        seq = seq.saturating_add(1);
    }
}

fn sort_catalog(catalog: &mut Catalog) {
    catalog
        .snapshots
        .sort_by(|a, b| (a.seq, a.manifest.as_str()).cmp(&(b.seq, b.manifest.as_str())));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn entry(seq: u64, root: &str, manifest: &str, created_ms: u64) -> SnapshotEntry {
        SnapshotEntry {
            seq,
            root: root.to_string(),
            created_ms,
            tag: "t".to_string(),
            source: String::new(),
            manifest: manifest.to_string(),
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
        }
    }

    fn workdir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-multihost-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(SNAPSHOTS_DIR)).expect("workdir");
        dir
    }

    #[test]
    fn reconcile_renumbers_colliding_seq_and_renames_manifest_and_signature() {
        let dir = workdir("reconcile");
        let snapshots = dir.join(SNAPSHOTS_DIR);
        let first = entry(1, "aaaa", "00000001-aaaa.lim", 10);
        let second = entry(1, "bbbb", "00000001-bbbb.lim", 20);
        fs::write(snapshots.join("00000001-aaaa.lim"), b"a").expect("manifest a");
        fs::write(snapshots.join("00000001-bbbb.lim"), b"b").expect("manifest b");
        fs::write(snapshots.join("00000001-bbbb.lim.sig"), b"sig").expect("sig b");
        let mut second_signed = second;
        second_signed.signature = Some("00000001-bbbb.lim.sig".to_string());
        let mut catalog = Catalog {
            version: CATALOG_VERSION,
            snapshots: vec![first.clone(), second_signed],
        };
        reconcile_collisions(&dir, &mut catalog).expect("reconcile");
        assert_eq!(
            catalog.snapshots.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let moved = &catalog.snapshots[1];
        assert_eq!(moved.manifest, "00000002-bbbb.lim");
        assert_eq!(moved.signature.as_deref(), Some("00000002-bbbb.lim.sig"));
        assert!(snapshots.join("00000002-bbbb.lim").exists());
        assert!(snapshots.join("00000002-bbbb.lim.sig").exists());
        assert!(!snapshots.join("00000001-bbbb.lim").exists());
        // Idempotent on a second pass.
        reconcile_collisions(&dir, &mut catalog).expect("reconcile again");
        assert_eq!(
            catalog.snapshots.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_keeps_disk_row_and_drops_stale_local_row() {
        let dir = workdir("merge");
        let snapshots = dir.join(SNAPSHOTS_DIR);
        fs::write(snapshots.join("00000001-aaaa.lim"), b"a").expect("manifest");
        let mut disk = Catalog {
            version: CATALOG_VERSION,
            snapshots: vec![entry(1, "aaaa", "00000001-aaaa.lim", 10)],
        };
        let local = Catalog {
            version: CATALOG_VERSION,
            snapshots: vec![
                // Same manifest: disk row wins.
                entry(9, "aaaa", "00000001-aaaa.lim", 10),
                // Manifest no longer on disk: stale, dropped.
                entry(2, "cccc", "00000002-cccc.lim", 20),
            ],
        };
        merge_catalog(&dir, &mut disk, &local);
        assert_eq!(disk.snapshots.len(), 1);
        assert_eq!(disk.snapshots[0].seq, 1);
        assert_eq!(
            next_seq(&dir, &disk),
            2,
            "next seq skips nothing when no manifest claims it"
        );
        fs::write(snapshots.join("00000002-cccc.lim"), b"c").expect("manifest 2");
        assert_eq!(
            next_seq(&dir, &disk),
            3,
            "a manifest on disk reserves its seq prefix"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
