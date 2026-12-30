//! Acceptance tests for #247: slab compaction (repack) of
//! partially-live slabs — mixed live/dead slabs, dry-run projection,
//! encrypted vaults, WORM protection, and cold/remote locators.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnifs_core::slab_hints::STORAGE_CLASS_COLD;
use limnifs_format::SlabId;
use limnium_core::redundancy::ObjectLockMode;
use limnium_core::vaultkeys::{RecipientIdentity, VaultKeyStore};
use limnium_core::worm::{WormLedger, WormObjectKind, WormPolicy};
use limnium_core::{
    encode_slab_id, now_ms, MockDeepArchiveLocator, RetrievalTier, SnapshotOptions, Vault,
};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-compact-test-{}-{name}-{n}",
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

fn snapshot_opts() -> SnapshotOptions {
    SnapshotOptions {
        avg_chunk_size: Some(1_048_576),
        ..SnapshotOptions::default()
    }
}

/// Recursively fingerprint every file under `dir` (relative path +
/// bytes) to prove dry-run mutates nothing.
fn dir_fingerprint(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry"))
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            if entry.file_type().expect("file type").is_dir() {
                walk(base, &path, out);
            } else {
                // The open vault holds a byte-range lock on its lock files;
                // Windows refuses reads of locked files by other handles.
                if matches!(
                    entry.file_name().to_str(),
                    Some("limnium.lock" | "catalog.lock")
                ) {
                    continue;
                }
                let rel = path.strip_prefix(base).expect("relative").to_path_buf();
                out.push((rel, fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out
}

fn restore_tree(vault: &mut Vault, seq: u64, dest: &Path) -> Vec<(String, Vec<u8>)> {
    vault.restore(seq, None, dest, false).expect("restore");
    let mut files = Vec::new();
    for entry in fs::read_dir(dest).expect("restored dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.is_file() {
            files.push((
                entry.file_name().to_string_lossy().to_string(),
                fs::read(&path).expect("read restored"),
            ));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

struct PartialFixture {
    work: PathBuf,
    vault_dir: PathBuf,
    vault: Vault,
    old_slab: SlabId,
    old_slab_path: PathBuf,
    old_slab_bytes: Vec<u8>,
    keep_bytes: Vec<u8>,
    identity: Option<RecipientIdentity>,
}

/// Snapshot `a.bin` + `b.bin` (one slab), delete `a.bin`, snapshot
/// twice more, prune the oldest snapshot: the one slab now holds
/// surviving `b` drops and dead `a` drop bytes.
fn partial_fixture(name: &str, encrypt: bool) -> PartialFixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    let dead_bytes = noise(2_200_000, 11);
    let keep_bytes = noise(1_600_000, 22);
    fs::write(src.join("a.bin"), &dead_bytes).expect("write a");
    fs::write(src.join("b.bin"), &keep_bytes).expect("write b");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let identity = if encrypt {
        let alice = RecipientIdentity::generate().expect("alice");
        VaultKeyStore::new(&vault_dir)
            .init(&[alice.public_key()], 1_000)
            .expect("init keys");
        vault.unlock_with_identity(&alice).expect("unlock");
        Some(alice)
    } else {
        None
    };
    let opts = snapshot_opts();
    vault.snapshot(&src, "s1", &opts).expect("snapshot 1");
    let slabs_after_s1 = vault.slab_ids();
    assert_eq!(
        slabs_after_s1.len(),
        1,
        "fixture expects one slab holding both files"
    );
    let old_slab = slabs_after_s1[0];
    let old_slab_path = vault
        .slab_paths()
        .expect("slab paths")
        .into_iter()
        .find(|(id, _)| *id == old_slab)
        .map(|(_, path)| path)
        .expect("old slab path");
    fs::remove_file(src.join("a.bin")).expect("delete a");
    vault.snapshot(&src, "s2", &opts).expect("snapshot 2");
    vault.snapshot(&src, "s3", &opts).expect("snapshot 3");
    assert_eq!(
        vault.slab_ids(),
        vec![old_slab],
        "no new slabs after delete"
    );
    let prune = vault.prune_keep_latest(2).expect("prune");
    assert_eq!(prune.pruned_snapshots, 1);
    assert_eq!(prune.dead_slabs, 0, "the shared slab stays live");
    assert!(prune.dead_drops > 0, "dead drops were unindexed");
    let old_slab_bytes = fs::read(&old_slab_path).expect("read old slab");
    assert!(old_slab_bytes.len() >= 3_000_000);
    PartialFixture {
        work,
        vault_dir,
        vault,
        old_slab,
        old_slab_path,
        old_slab_bytes,
        keep_bytes,
        identity,
    }
}

fn assert_restores_match(fx: &mut PartialFixture, expected: &[(String, Vec<u8>)]) {
    let seqs: Vec<u64> = fx.vault.snapshots().iter().map(|entry| entry.seq).collect();
    assert_eq!(seqs.len(), 2, "two surviving snapshots");
    for seq in seqs {
        let dest = fx.work.join(format!("restore-{seq}-{}", now_ms()));
        let restored = restore_tree(&mut fx.vault, seq, &dest);
        assert_eq!(restored, expected, "snapshot {seq} restores identically");
        assert!(!dest.join("a.bin").exists(), "dead file stays deleted");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn compact_mixed_live_dead_slab_matches_dry_run_and_restores() {
    let mut fx = partial_fixture("mixed", false);
    let before_fingerprint = dir_fingerprint(&fx.vault_dir);
    let before_status = fx.vault.status().expect("status before");
    let before_manifests: Vec<(u64, Vec<u8>)> = fx
        .vault
        .snapshots()
        .iter()
        .map(|entry| {
            (
                entry.seq,
                fx.vault.manifest_bytes(entry.seq).expect("manifest"),
            )
        })
        .collect();
    let expected = restore_tree(&mut fx.vault, 2, &fx.work.join("before-2"));
    assert_eq!(expected, vec![("b.bin".to_string(), fx.keep_bytes.clone())]);

    // Dry-run mutates nothing and projects a real reclaim.
    let projected = fx.vault.compact_dry_run().expect("dry-run");
    assert!(projected.dry_run);
    assert_eq!(projected.compacted_slabs, 1);
    assert_eq!(projected.candidate_slabs, 1);
    assert!(projected.skipped.is_empty(), "{:?}", projected.skipped);
    assert!(projected.reclaimed_bytes > 0);
    assert_eq!(
        projected.reclaimed_bytes,
        projected.before_bytes - projected.after_bytes
    );
    assert_eq!(projected.before_bytes, fx.old_slab_bytes.len() as u64);
    assert_eq!(dir_fingerprint(&fx.vault_dir), before_fingerprint);
    assert!(fx.old_slab_path.exists());
    assert_eq!(fx.vault.slab_ids(), vec![fx.old_slab]);
    assert_eq!(
        fx.vault.status().expect("status after dry").slab_bytes,
        before_status.slab_bytes
    );

    // Actual compact matches the projection exactly.
    let report = fx.vault.compact().expect("compact");
    assert!(!report.dry_run);
    assert_eq!(report.compacted_slabs, projected.compacted_slabs);
    assert_eq!(report.candidate_slabs, projected.candidate_slabs);
    assert_eq!(report.before_bytes, projected.before_bytes);
    assert_eq!(report.after_bytes, projected.after_bytes);
    assert_eq!(report.reclaimed_bytes, projected.reclaimed_bytes);
    assert_eq!(report.retrieval.total_usd, projected.retrieval.total_usd);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(report.tombstoned_slabs, 0);
    assert_eq!(report.slabs.len(), 1);
    assert!(report.slabs[0].dead_drops > 0);

    // Old slab gone, new slab present, disk bytes match the projection.
    assert!(!fx.old_slab_path.exists(), "old slab file deleted");
    assert!(!fx.vault.slab_ids().contains(&fx.old_slab));
    let new_slab = *fx.vault.slab_ids().first().expect("replacement slab");
    assert_ne!(new_slab, fx.old_slab);
    let new_path = fx
        .vault
        .slab_paths()
        .expect("slab paths")
        .into_iter()
        .find(|(id, _)| *id == new_slab)
        .map(|(_, path)| path)
        .expect("new slab path");
    assert_eq!(
        fs::metadata(&new_path).expect("new slab metadata").len(),
        report.after_bytes
    );
    let after_status = fx.vault.status().expect("status after");
    assert_eq!(
        before_status.slab_bytes - after_status.slab_bytes,
        report.reclaimed_bytes,
        "on-disk slab bytes drop by the projected reclaim"
    );
    assert_eq!(
        after_status.slab_bytes,
        before_status.slab_bytes - report.reclaimed_bytes
    );

    // Manifests unchanged; every snapshot restores byte-identically.
    for (seq, manifest) in &before_manifests {
        assert_eq!(&fx.vault.manifest_bytes(*seq).expect("manifest"), manifest);
    }
    assert_restores_match(&mut fx, &expected);
    let outcome = fx.vault.verify(None, None).expect("verify");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);

    // Second run is an idempotent no-op.
    let again = fx.vault.compact().expect("compact again");
    assert_eq!(again.compacted_slabs, 0);
    assert_eq!(again.reclaimed_bytes, 0);
    assert!(again.skipped.is_empty(), "{:?}", again.skipped);
    assert_eq!(fx.vault.slab_ids(), vec![new_slab]);
    assert_eq!(
        fx.vault
            .compact_dry_run()
            .expect("dry again")
            .compacted_slabs,
        0
    );

    let _ = fs::remove_dir_all(&fx.work);
}

#[test]
fn worm_protected_slab_is_skipped_with_explicit_report() {
    let mut fx = partial_fixture("worm", false);
    let policy = WormPolicy {
        mode: ObjectLockMode::Governance,
        retention_days: 30,
        lock_manifests: false,
        lock_slabs: true,
        providers: Vec::new(),
        local_append_only: true,
    };
    let mut ledger = WormLedger::load(&fx.vault_dir).expect("worm load");
    ledger
        .lock(
            &policy,
            WormObjectKind::Slab,
            &limnium_core::tierpolicy::slab_key(&fx.old_slab),
            "local",
            now_ms(),
        )
        .expect("lock slab");
    ledger.save(&fx.vault_dir).expect("save ledger");

    let projected = fx.vault.compact_dry_run().expect("dry-run worm");
    assert_eq!(projected.compacted_slabs, 0);
    assert_eq!(projected.skipped_slabs, 1);
    assert_eq!(projected.skipped.len(), 1);
    assert_eq!(projected.skipped[0].slab_id, encode_slab_id(&fx.old_slab));
    assert!(
        projected.skipped[0].reason.contains("object lock")
            || projected.skipped[0].reason.contains("immutable"),
        "explicit WORM reason: {}",
        projected.skipped[0].reason
    );

    let report = fx.vault.compact().expect("compact worm");
    assert_eq!(report.compacted_slabs, 0);
    assert_eq!(report.reclaimed_bytes, 0);
    assert_eq!(report.skipped.len(), 1);
    assert!(
        report.skipped[0].reason.contains("immutable")
            || report.skipped[0].reason.contains("object lock")
    );
    assert!(fx.old_slab_path.exists(), "WORM slab left untouched");
    assert_eq!(fx.vault.slab_ids(), vec![fx.old_slab]);
    let expected = vec![("b.bin".to_string(), fx.keep_bytes.clone())];
    assert_restores_match(&mut fx, &expected);
    let _ = fs::remove_dir_all(&fx.work);
}

#[test]
fn encrypted_vault_compacts_sealed_drops_without_plaintext() {
    let fx = partial_fixture("sealed", true);
    let PartialFixture {
        work,
        vault_dir,
        mut vault,
        old_slab,
        old_slab_path,
        keep_bytes,
        identity,
        ..
    } = fx;
    let expected = restore_tree(&mut vault, 2, &work.join("before-2"));
    let projected = vault.compact_dry_run().expect("dry-run sealed");
    assert_eq!(projected.compacted_slabs, 1);
    assert!(projected.reclaimed_bytes > 0);
    let old_slab_raw = fs::read(&old_slab_path).expect("old slab");
    let old_view = limnifs_core::parse_slab(&old_slab_raw).expect("old slab parses");
    assert!(old_view.header().is_sealed());
    assert!(old_view
        .drop_records()
        .iter()
        .all(|record| record.representation.aead == 0x01));

    // Reopen without an identity: the rewrite copies ciphertext
    // verbatim and needs no key.
    drop(vault);
    let mut vault = Vault::open(&vault_dir).expect("reopen without key");
    assert!(vault.master_key().is_none());
    let report = vault.compact().expect("compact sealed");
    assert_eq!(report.compacted_slabs, 1);
    assert_eq!(report.reclaimed_bytes, projected.reclaimed_bytes);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert!(!old_slab_path.exists(), "old sealed slab deleted");
    let new_slab = *vault.slab_ids().first().expect("new slab id");
    assert_ne!(new_slab, old_slab);
    let new_path = vault
        .slab_paths()
        .expect("slab paths")
        .into_iter()
        .find(|(id, _)| *id == new_slab)
        .map(|(_, path)| path)
        .expect("new slab path");
    let new_slab_raw = fs::read(&new_path).expect("new slab");
    let new_view = limnifs_core::parse_slab(&new_slab_raw).expect("parses");
    assert!(new_view.header().is_sealed(), "crypto hint preserved");
    assert!(
        !new_view.drop_records().is_empty(),
        "replacement slab carries drops"
    );
    assert!(new_view
        .drop_records()
        .iter()
        .all(|record| record.representation.aead == 0x01));

    // Still fails closed without the key, then restores byte-exact.
    let denied = work.join("denied");
    assert!(
        vault.restore(2, None, &denied, false).is_err(),
        "sealed restore must fail closed without key"
    );
    let alice = identity.expect("identity");
    vault.unlock_with_identity(&alice).expect("unlock");
    let restored = restore_tree(&mut vault, 2, &work.join("after-2"));
    assert_eq!(restored, expected);
    assert_eq!(restored[0].1, keep_bytes);
    let outcome = vault.verify(None, None).expect("verify");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn cold_remote_locator_hydrates_and_rewrites() {
    let mut fx = partial_fixture("cold", false);
    let slab_bytes = fx.old_slab_bytes.clone();
    let mock = MockDeepArchiveLocator::new();
    let uri = "glacier:slab-0-cold.bin".to_string();
    mock.put_object(&uri, slab_bytes);
    fx.vault
        .register_locator(Arc::new(mock.clone()), RetrievalTier::Deep);
    fx.vault
        .set_slab_placement(&fx.old_slab, vec![uri.clone()], Some(STORAGE_CLASS_COLD))
        .expect("place deep");
    fs::remove_file(&fx.old_slab_path).expect("remove local slab");
    let expected = vec![("b.bin".to_string(), fx.keep_bytes.clone())];

    // Dry-run reports the remote slab without hydrating it.
    let projected = fx.vault.compact_dry_run().expect("dry-run cold");
    assert_eq!(projected.compacted_slabs, 0);
    assert_eq!(projected.skipped.len(), 1);
    assert!(
        projected.skipped[0].reason.contains("remote-only")
            || projected.skipped[0]
                .reason
                .contains("dry-run does not hydrate"),
        "{}",
        projected.skipped[0].reason
    );
    assert!(projected.retrieval.bytes > 0);
    assert_eq!(
        mock.stats().restore_requests,
        0,
        "dry-run must not trigger a remote restore"
    );

    // Actual run hydrates through the registry and rewrites locally.
    let report = fx.vault.compact().expect("compact cold");
    assert_eq!(report.compacted_slabs, 1);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(report.slabs[0].tier, RetrievalTier::Deep);
    assert!(report.retrieval.bytes > 0);
    assert!(report.retrieval.total_usd > 0.0);
    assert!(mock.stats().restore_requests >= 1, "slab was hydrated");
    assert_eq!(
        report.reclaimed_bytes,
        report.before_bytes - report.after_bytes
    );
    assert!(
        report.tombstoned_slabs == 1,
        "cold-class slab deletion deferred behind a billable-horizon tombstone"
    );
    assert_eq!(report.pending_reclaim_bytes, report.before_bytes);
    assert!(!fx.vault.slab_ids().contains(&fx.old_slab));
    let new_slab = *fx.vault.slab_ids().first().expect("new slab");
    assert_ne!(new_slab, fx.old_slab);
    let new_path = fx
        .vault
        .slab_paths()
        .expect("slab paths")
        .into_iter()
        .find(|(id, _)| *id == new_slab)
        .map(|(_, path)| path)
        .expect("new local slab path");
    assert!(new_path.is_file());

    // Restore now reads the fresh local slab, not the remote copy.
    let requests_before_restore = mock.stats().restore_requests;
    let restored = restore_tree(&mut fx.vault, 2, &fx.work.join("after-cold"));
    assert_eq!(restored, expected);
    assert_eq!(
        mock.stats().restore_requests,
        requests_before_restore,
        "restore after compaction uses the local replacement slab"
    );
    let outcome = fx.vault.verify(None, None).expect("verify");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let _ = fs::remove_dir_all(&fx.work);
}
