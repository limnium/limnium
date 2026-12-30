//! Cross-vault snapshot copy acceptance (#245): partial overlap dedup,
//! idempotent re-copy, interrupted resume, manifest/signer verification,
//! byte-identical restore, and source immutability.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::{VaultIndex, VaultSlabRecord, VaultStore};
use limnium_core::replicate::{copy_snapshots, target_signing_identity, CopyAction, CopyOptions};
use limnium_core::restore::drop_universe;
use limnium_core::tombstone::{encode_slab_id, Tombstone, TombstoneManifest};
use limnium_core::vaultkeys::{trusted_signers, SigningIdentity};
use limnium_core::{parse_manifest, SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-copy-acceptance-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn chunk_opts() -> SnapshotOptions {
    SnapshotOptions {
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    }
}

/// Recursively capture every file under `dir` (relative path → bytes).
fn tree_files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .expect("strip prefix")
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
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
                out.insert(rel, fs::read(&path).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    if dir.exists() {
        walk(dir, dir, &mut out);
    }
    out
}

fn restore_tree(vault_dir: &Path, seq: u64, dest: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut vault = Vault::open(vault_dir).expect("open vault for restore");
    vault.restore(seq, None, dest, false).expect("restore");
    tree_files(dest)
}

fn read_index(vault_dir: &Path) -> VaultIndex {
    let bytes = fs::read(vault_dir.join("vault.idx")).expect("vault.idx");
    VaultIndex::deserialize(&bytes).expect("deserialize index")
}

fn slab_drops(index: &VaultIndex) -> BTreeMap<limnifs_format::SlabId, Vec<[u8; 32]>> {
    let mut out: BTreeMap<limnifs_format::SlabId, Vec<[u8; 32]>> = BTreeMap::new();
    index.for_each_drop(&mut |drop_id, slab_id| {
        out.entry(slab_id).or_default().push(*drop_id);
    });
    for drops in out.values_mut() {
        drops.sort_unstable();
    }
    out
}

/// Source vault with two snapshots that share most content: snapshot 2
/// reuses snapshot 1's drops for the unchanged file and edits/adds
/// enough to produce at least one fresh slab.
fn build_source(work: &Path, name: &str) -> (PathBuf, PathBuf) {
    let src = work.join(format!("{name}-src"));
    let vault_dir = work.join(format!("{name}-vault"));
    fs::create_dir_all(&src).expect("src dir");
    fs::write(src.join("shared.bin"), pattern(180_000, 11)).expect("shared");
    fs::write(src.join("edit.bin"), pattern(140_000, 17)).expect("edit");
    let mut vault = Vault::open(&vault_dir).expect("open source vault");
    let s1 = vault
        .snapshot(&src, "day1", &chunk_opts())
        .expect("source snapshot 1");
    assert!(s1.new_slabs >= 1, "first snapshot writes slabs");
    let mut edited = fs::read(src.join("edit.bin")).expect("edit read");
    let tail = edited.len() - 4096;
    edited[tail..].copy_from_slice(&pattern(4096, 23));
    fs::write(src.join("edit.bin"), &edited).expect("edit write");
    fs::write(src.join("extra.bin"), pattern(120_000, 29)).expect("extra");
    let s2 = vault
        .snapshot(&src, "day2", &chunk_opts())
        .expect("source snapshot 2");
    assert_eq!(s2.seq, 2);
    assert!(
        s2.new_slabs >= 1,
        "second snapshot writes at least one slab"
    );
    vault.checkpoint().expect("source checkpoint");
    (vault_dir, src)
}

fn empty_vault(dir: &Path) {
    let vault = Vault::open(dir).expect("init empty target vault");
    drop(vault);
}

/// Clone a vault directory file-for-file so two copies share the same
/// `vault.idx` identity (vault id) and can be compared byte-for-byte.
fn clone_vault(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("clone dir");
    for entry in fs::read_dir(from).expect("clone read dir") {
        let entry = entry.expect("clone entry");
        let path = entry.path();
        if path.is_dir() {
            clone_vault(&path, &to.join(entry.file_name()));
        } else {
            fs::copy(&path, to.join(entry.file_name())).expect("clone file");
        }
    }
}

#[test]
fn partial_overlap_transfers_only_missing_slabs_and_repeat_is_idempotent() {
    let work = workdir("overlap");
    let (source, _src) = build_source(&work, "overlap");

    // Target A: copy snapshot 1, then snapshot 2 (partially overlapping).
    let target_a = work.join("target-a");
    empty_vault(&target_a);
    let first = copy_snapshots(
        &source,
        &target_a,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("copy snapshot 1");
    assert_eq!(first.snapshots.len(), 1);
    assert_eq!(first.snapshots[0].action, CopyAction::Copied);
    assert_eq!(first.snapshots[0].target_seq, Some(1));
    assert!(first.slabs_transferred >= 1);
    assert!(first.bytes_transferred > 0);
    assert!(first.target_monthly_usd > 0.0);

    let second = copy_snapshots(
        &source,
        &target_a,
        &CopyOptions {
            snapshots: vec!["2".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("copy snapshot 2");
    assert_eq!(second.snapshots[0].action, CopyAction::Copied);
    assert_eq!(second.snapshots[0].target_seq, Some(2));
    let referenced = second.snapshots[0].slabs_referenced;
    let transferred = second.snapshots[0].slabs_transferred;
    assert!(
        transferred < referenced,
        "overlapping snapshot must reuse target slabs: transferred {transferred}, referenced {referenced}"
    );
    assert!(
        second.bytes_transferred > 0,
        "new content still transfers bytes"
    );
    let catalog_after_second = fs::read(target_a.join("catalog.json")).expect("catalog");
    let manifests_after_second = tree_files(&target_a.join("snapshots"));

    // Copying the same snapshots again transfers 0 new-slab bytes and
    // creates no duplicate catalog rows.
    let repeat = copy_snapshots(&source, &target_a, &CopyOptions::default()).expect("repeat copy");
    assert_eq!(repeat.snapshots_total, 2);
    assert_eq!(repeat.snapshots_copied, 0);
    assert_eq!(repeat.snapshots_skipped, 2);
    assert_eq!(repeat.slabs_transferred, 0);
    assert_eq!(repeat.bytes_transferred, 0);
    assert_eq!(repeat.target_monthly_usd, 0.0);
    assert!(repeat
        .snapshots
        .iter()
        .all(|snapshot| snapshot.action == CopyAction::AlreadyPresent));
    assert_eq!(
        fs::read(target_a.join("catalog.json")).expect("catalog"),
        catalog_after_second
    );
    assert_eq!(
        tree_files(&target_a.join("snapshots")),
        manifests_after_second,
        "idempotent repeat must not rewrite target manifests"
    );

    // Target B: copy snapshot 2 first (it references all of snapshot
    // 1's slabs plus its own new slab), then copy snapshot 1 — the
    // overlapping snapshot needs 0 slab bytes.
    let target_b = work.join("target-b");
    empty_vault(&target_b);
    let all_of_two = copy_snapshots(
        &source,
        &target_b,
        &CopyOptions {
            snapshots: vec!["2".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("copy snapshot 2 into fresh target");
    assert!(all_of_two.bytes_transferred > 0);
    let subset = copy_snapshots(
        &source,
        &target_b,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("copy overlapping snapshot 1");
    assert_eq!(subset.snapshots[0].action, CopyAction::Copied);
    assert_eq!(subset.snapshots[0].slabs_transferred, 0);
    assert_eq!(subset.bytes_transferred, 0);
    assert!(subset.snapshots[0].slabs_referenced >= 1);
    let target_b_vault = Vault::open(&target_b).expect("open target b");
    assert_eq!(target_b_vault.snapshots().len(), 2);

    let _ = fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn copy_is_idempotent_restores_byte_identically_and_never_mutates_source() {
    let work = workdir("idempotent");
    let (source, src) = build_source(&work, "idem");
    let source_before = tree_files(&source);

    let target = work.join("target");
    empty_vault(&target);

    // Dry-run writes nothing and is deterministic: identical JSON bytes
    // on repeated runs, with projected bytes and target cost.
    let target_before = tree_files(&target);
    let dry_a = copy_snapshots(
        &source,
        &target,
        &CopyOptions {
            dry_run: true,
            ..CopyOptions::default()
        },
    )
    .expect("dry run a");
    let dry_b = copy_snapshots(
        &source,
        &target,
        &CopyOptions {
            dry_run: true,
            ..CopyOptions::default()
        },
    )
    .expect("dry run b");
    assert!(dry_a.dry_run);
    assert_eq!(dry_a.snapshots_total, 2);
    assert_eq!(dry_a.snapshots_copied, 2);
    assert_eq!(dry_a.snapshots_skipped, 0);
    assert!(dry_a
        .snapshots
        .iter()
        .all(|snapshot| snapshot.action == CopyAction::WouldCopy));
    assert!(dry_a.slabs_transferred >= 1);
    assert!(dry_a.bytes_transferred > 0);
    assert!(dry_a.target_monthly_usd > 0.0);
    assert_eq!(
        serde_json::to_string(&dry_a).expect("json a"),
        serde_json::to_string(&dry_b).expect("json b"),
        "dry-run JSON must be deterministic"
    );
    assert_eq!(
        tree_files(&target),
        target_before,
        "dry-run must not mutate the target vault"
    );

    // Apply: sequence order follows the source sequence.
    let applied = copy_snapshots(&source, &target, &CopyOptions::default()).expect("copy");
    assert!(!applied.dry_run);
    assert_eq!(applied.snapshots_total, 2);
    assert_eq!(applied.snapshots_copied, 2);
    assert_eq!(applied.snapshots_skipped, 0);
    assert_eq!(applied.bytes_transferred, dry_a.bytes_transferred);
    assert_eq!(applied.target_monthly_usd, dry_a.target_monthly_usd);
    assert_eq!(applied.snapshots[0].target_seq, Some(1));
    assert_eq!(applied.snapshots[1].target_seq, Some(2));
    assert!(applied
        .snapshots
        .iter()
        .all(|snapshot| snapshot.action == CopyAction::Copied));

    // Target manifests preserve the source manifest bytes and verify
    // through the target vault's manifest reader.
    let source_vault = Vault::open(&source).expect("open source");
    let target_vault = Vault::open(&target).expect("open target");
    assert_eq!(target_vault.snapshots().len(), 2);
    for (source_entry, snapshot_report) in source_vault
        .snapshots()
        .iter()
        .zip(applied.snapshots.iter())
    {
        let target_seq = snapshot_report.target_seq.expect("target seq");
        let target_entry = target_vault
            .snapshots()
            .iter()
            .find(|entry| entry.seq == target_seq)
            .expect("target entry");
        assert_eq!(target_entry.root, source_entry.root);
        assert_eq!(target_entry.created_ms, source_entry.created_ms);
        assert_eq!(target_entry.tag, source_entry.tag);
        assert_eq!(
            target_vault
                .manifest_bytes(target_seq)
                .expect("verify target manifest"),
            source_vault
                .manifest_bytes(source_entry.seq)
                .expect("source manifest")
        );
    }
    drop(target_vault);

    // Restore from the target is byte-identical to the source tree.
    let restored_1 = restore_tree(&target, 1, &work.join("restore-target-1"));
    let restored_2 = restore_tree(&target, 2, &work.join("restore-target-2"));
    assert_eq!(restored_2, tree_files(&src));
    assert_eq!(
        restored_1.get("shared.bin"),
        Some(&fs::read(src.join("shared.bin")).expect("shared"))
    );
    assert_ne!(
        restored_1.get("edit.bin"),
        restored_2.get("edit.bin"),
        "the two snapshots hold different edit.bin contents"
    );

    // Copying again is a no-op: same catalog bytes, same manifests,
    // same index bytes, no duplicate snapshot rows.
    let catalog_before = fs::read(target.join("catalog.json")).expect("catalog");
    let manifests_before = tree_files(&target.join("snapshots"));
    let index_before = fs::read(target.join("vault.idx")).expect("index");
    let repeat = copy_snapshots(&source, &target, &CopyOptions::default()).expect("repeat");
    assert_eq!(repeat.snapshots_copied, 0);
    assert_eq!(repeat.snapshots_skipped, 2);
    assert_eq!(repeat.slabs_transferred, 0);
    assert_eq!(repeat.bytes_transferred, 0);
    assert_eq!(
        fs::read(target.join("catalog.json")).expect("catalog"),
        catalog_before
    );
    assert_eq!(tree_files(&target.join("snapshots")), manifests_before);
    assert_eq!(
        fs::read(target.join("vault.idx")).expect("index"),
        index_before
    );
    let target_vault = Vault::open(&target).expect("reopen target");
    assert_eq!(
        target_vault.snapshots().len(),
        2,
        "no duplicate target snapshot"
    );

    // The source vault is completely unchanged (bytes and file set).
    assert_eq!(
        tree_files(&source),
        source_before,
        "source vault was mutated"
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn interrupted_copy_resumes_and_completes_byte_identically() {
    let work = workdir("resume");
    let (source, _src) = build_source(&work, "resume");

    // Clean baseline and resumed target are clones of one empty vault
    // (so they share the same vault id and index bytes are comparable).
    let base_target = work.join("base-target");
    empty_vault(&base_target);
    let clean_target = work.join("clean-target");
    let resumed_target = work.join("resumed-target");
    clone_vault(&base_target, &clean_target);
    clone_vault(&base_target, &resumed_target);
    copy_snapshots(&source, &clean_target, &CopyOptions::default()).expect("clean copy");
    let clean_files = tree_files(&clean_target);
    let clean_catalog = fs::read(clean_target.join("catalog.json")).expect("clean catalog");
    let clean_index = fs::read(clean_target.join("vault.idx")).expect("clean index");

    // Simulated interruption: snapshot 1 committed, then a crash
    // mid-way through snapshot 2 — one of its missing slabs is already
    // copied and written to the WAL (uncheckpointed), the staging
    // directory holds a partial temp file, and an unreferenced
    // manifest is left behind.
    let first = copy_snapshots(
        &source,
        &resumed_target,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("first snapshot before interruption");
    assert_eq!(first.snapshots_copied, 1);

    let source_index = read_index(&source);
    let source_slabs = slab_drops(&source_index);
    let target_index = read_index(&resumed_target);
    let source_snapshot2 = {
        let vault = Vault::open(&source).expect("open source");
        let manifest = vault.manifest_bytes(2).expect("source manifest 2");
        let (blob, root) = parse_manifest(&manifest).expect("parse manifest 2");
        drop_universe(&blob, root).expect("drop universe 2")
    };
    let mut missing_slab = None;
    for drop in &source_snapshot2 {
        let Some(slab_id) = source_index.slab_of(drop.as_bytes()) else {
            continue;
        };
        let drops: &Vec<[u8; 32]> = source_slabs.get(&slab_id).expect("slab drops");
        if drops.iter().any(|id| target_index.slab_of(id).is_none()) {
            missing_slab = Some(slab_id);
            break;
        }
    }
    let missing_slab = missing_slab.expect("snapshot 2 has a slab missing from target");
    let record = source_index
        .slab_record(&missing_slab)
        .expect("source record");
    let local_name = record
        .locators
        .iter()
        .find_map(|uri| {
            limnifs_core::locator::local_sidecar_name(uri)
                .ok()
                .map(str::to_string)
        })
        .expect("local locator");
    let drops = source_slabs.get(&missing_slab).expect("slab drops").clone();
    fs::write(
        resumed_target.join(&local_name),
        fs::read(source.join(&local_name)).expect("source slab file"),
    )
    .expect("partial slab file copy");
    {
        let mut store = VaultStore::open(&resumed_target).expect("engine store");
        store
            .register_slab(
                missing_slab,
                VaultSlabRecord {
                    locators: vec![format!("file:{local_name}")],
                    storage_class: record.storage_class,
                },
                &drops,
            )
            .expect("partial slab registration");
    }
    let staging = resumed_target.join(limnium_core::replicate::COPY_STAGING_DIR);
    fs::create_dir_all(&staging).expect("stale staging dir");
    fs::write(staging.join("partial.tmp"), b"torn slab bytes").expect("stale staging file");
    fs::write(
        resumed_target
            .join("snapshots")
            .join("99999999-deadbeef.lim"),
        b"uncommitted manifest",
    )
    .expect("stale manifest");

    let resumed =
        copy_snapshots(&source, &resumed_target, &CopyOptions::default()).expect("resumed copy");
    assert_eq!(resumed.snapshots_total, 2);
    assert_eq!(resumed.snapshots_copied, 1, "only snapshot 2 remains");
    assert_eq!(
        resumed.snapshots_skipped, 1,
        "snapshot 1 was already committed"
    );
    let resumed_files = tree_files(&resumed_target);
    assert_eq!(
        resumed_files, clean_files,
        "resumed target must be byte-identical to the clean copy"
    );
    assert_eq!(
        fs::read(resumed_target.join("catalog.json")).expect("catalog"),
        clean_catalog
    );
    assert_eq!(
        fs::read(resumed_target.join("vault.idx")).expect("index"),
        clean_index
    );
    assert!(
        !resumed_target
            .join(limnium_core::replicate::COPY_STAGING_DIR)
            .exists(),
        "staging directory must be cleaned up"
    );

    // Restoring the resumed summary snapshot is byte-identical to the
    // clean target restoration.
    let resumed_restore = restore_tree(&resumed_target, 2, &work.join("resumed-restore"));
    let clean_restore = restore_tree(&clean_target, 2, &work.join("clean-restore"));
    assert_eq!(resumed_restore, clean_restore);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn target_signer_signs_copied_manifests_and_verifies() {
    let work = workdir("signing");
    let (source, src) = build_source(&work, "signed");
    let target = work.join("target");
    empty_vault(&target);

    let signer = SigningIdentity::generate().expect("generate signer");
    let key_path = work.join("target-signing.pem");
    signer.save_pem(&key_path).expect("save signing key");
    fs::write(
        target.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "signing_key": key_path.to_string_lossy()
        }))
        .expect("daemon json"),
    )
    .expect("write daemon.json");

    let configured = target_signing_identity(&target)
        .expect("resolve target signer")
        .expect("signer configured");
    assert_eq!(configured.public_key(), signer.public_key());

    let report = copy_snapshots(&source, &target, &CopyOptions::default()).expect("signed copy");
    assert_eq!(report.snapshots_copied, 2);
    for snapshot in &report.snapshots {
        let manifest = snapshot.manifest.as_deref().expect("manifest name");
        assert_eq!(
            snapshot.signature.clone(),
            Some(format!("{manifest}.sig")),
            "target signature sidecar name"
        );
    }

    let target_vault = Vault::open(&target).expect("open signed target");
    let trusted = trusted_signers(&target).expect("trusted signers");
    assert!(
        trusted.contains(&signer.public_key()),
        "target signer must be pinned"
    );
    for snapshot in &report.snapshots {
        let seq = snapshot.target_seq.expect("target seq");
        let entry = target_vault
            .snapshots()
            .iter()
            .find(|entry| entry.seq == seq)
            .expect("entry");
        assert!(
            entry.signature.is_some(),
            "copied entry records the signature sidecar"
        );
        let bytes = target_vault
            .manifest_bytes(seq)
            .expect("target manifest verifies under the target signer");
        assert_eq!(
            bytes,
            target_vault.manifest_bytes(seq).expect("stable bytes")
        );
    }
    drop(target_vault);
    let restored = restore_tree(
        &target,
        report.snapshots[1].target_seq.expect("seq"),
        &work.join("r"),
    );
    assert_eq!(restored, tree_files(&src));

    // A signed source copied into an unsigned target stays unsigned in
    // the target and still copies manifest bytes verbatim.
    let source_signer = SigningIdentity::generate().expect("source signer");
    let signed_source_dir = work.join("signed-source-vault");
    let mut signed_source = Vault::open(&signed_source_dir).expect("open signed source");
    let opts = SnapshotOptions {
        signing: Some(source_signer),
        ..chunk_opts()
    };
    let entry = signed_source
        .snapshot(&src, "signed-day", &opts)
        .expect("signed source snapshot");
    assert!(entry.signature.is_some());
    signed_source.checkpoint().expect("checkpoint");
    let unsigned_target = work.join("unsigned-target");
    empty_vault(&unsigned_target);
    let report = copy_snapshots(
        &signed_source_dir,
        &unsigned_target,
        &CopyOptions::default(),
    )
    .expect("signed source to unsigned target");
    assert_eq!(report.snapshots[0].signature, None);
    let unsigned_vault = Vault::open(&unsigned_target).expect("open unsigned target");
    assert!(unsigned_vault.snapshots()[0].signature.is_none());
    assert_eq!(
        unsigned_vault.manifest_bytes(1).expect("unsigned manifest"),
        signed_source
            .manifest_bytes(entry.seq)
            .expect("signed manifest")
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn encrypted_vaults_fail_clearly_without_copying_bytes() {
    let work = workdir("encrypted");
    let (source, _src) = build_source(&work, "enc");
    let target = work.join("target");
    empty_vault(&target);
    fs::write(target.join("vault.key"), b"not-a-real-envelope").expect("mark target encrypted");
    let target_before = tree_files(&target);

    let error = copy_snapshots(&source, &target, &CopyOptions::default())
        .expect_err("encrypted target must fail");
    let text = error.to_string();
    assert!(text.contains("encrypted"), "{text}");
    assert!(text.contains("does not support encrypted vaults"), "{text}");
    assert_eq!(
        tree_files(&target),
        target_before,
        "target must not be mutated"
    );

    let error = copy_snapshots(
        &source,
        &target,
        &CopyOptions {
            dry_run: true,
            ..CopyOptions::default()
        },
    )
    .expect_err("dry-run must also refuse encrypted vaults");
    assert!(error.to_string().contains("encrypted"));

    // Encrypted source is refused the same way.
    let clean_target = work.join("clean-target");
    empty_vault(&clean_target);
    fs::write(source.join("vault.key"), b"fake-source-key").expect("mark source encrypted");
    let error = copy_snapshots(&source, &clean_target, &CopyOptions::default())
        .expect_err("encrypted source must fail");
    assert!(error.to_string().contains("encrypted"), "{error}");
    let target_vault = Vault::open(&clean_target).expect("target still opens");
    assert!(target_vault.snapshots().is_empty());

    let _ = fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn target_tombstones_and_holds_are_reported_and_refused() {
    let work = workdir("guard");
    let (source, _src) = build_source(&work, "guard");
    let source_index = read_index(&source);
    let source_manifest = {
        let vault = Vault::open(&source).expect("open source");
        vault.manifest_bytes(1).expect("manifest 1")
    };
    let (blob, root) = parse_manifest(&source_manifest).expect("parse manifest");
    let drops = drop_universe(&blob, root).expect("drops");
    let tombstoned_slab = drops
        .iter()
        .find_map(|drop| source_index.slab_of(drop.as_bytes()))
        .expect("slab for first drop");
    let slab_hex = encode_slab_id(&tombstoned_slab);

    let target = work.join("target");
    empty_vault(&target);
    let mut tombstones = TombstoneManifest::default();
    tombstones.insert(Tombstone {
        slab_id: slab_hex.clone(),
        storage_class: 0,
        eligible_at_ms: u64::MAX,
        size_bytes: 0,
        created_ms: 0,
        locators: Vec::new(),
    });
    tombstones.save(&target).expect("save tombstones");
    let tombstones_before = fs::read(target.join("tombstones.json")).expect("tombstones");
    let target_before = tree_files(&target);

    let dry = copy_snapshots(
        &source,
        &target,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            dry_run: true,
            ..CopyOptions::default()
        },
    )
    .expect("dry run with tombstone");
    assert_eq!(dry.conflicts.len(), 1);
    assert_eq!(dry.conflicts[0].kind, "tombstone");
    assert_eq!(dry.conflicts[0].subject, slab_hex);
    assert!(dry.conflicts[0].message.contains(&slab_hex));

    let error = copy_snapshots(
        &source,
        &target,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect_err("tombstoned slab must refuse apply");
    assert!(matches!(error, limnium_core::VaultError::PolicyRefused(_)));
    assert!(error.to_string().contains("tombstone"));
    assert_eq!(
        fs::read(target.join("tombstones.json")).expect("tombstones"),
        tombstones_before
    );
    assert_eq!(
        tree_files(&target),
        target_before,
        "refused copy must not mutate target"
    );

    // A target legal hold covering the next sequence number is
    // reported by dry-run and refused by apply.
    let held_target = work.join("held-target");
    empty_vault(&held_target);
    fs::write(
        held_target.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "retention": { "hold": [1] }
        }))
        .expect("daemon json"),
    )
    .expect("daemon.json");
    let dry = copy_snapshots(
        &source,
        &held_target,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            dry_run: true,
            ..CopyOptions::default()
        },
    )
    .expect("dry run with hold");
    assert_eq!(dry.target_holds, vec![1]);
    assert!(dry
        .conflicts
        .iter()
        .any(|conflict| conflict.kind == "hold" && conflict.subject == "#1"));
    let error = copy_snapshots(
        &source,
        &held_target,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect_err("held sequence must refuse apply");
    assert!(matches!(error, limnium_core::VaultError::PolicyRefused(_)));
    assert_eq!(
        Vault::open(&held_target)
            .expect("open held target")
            .snapshots()
            .len(),
        0
    );

    // An existing target snapshot under hold is reported as held and
    // never modified by a repeat copy.
    let copy_target = work.join("copy-target");
    empty_vault(&copy_target);
    copy_snapshots(
        &source,
        &copy_target,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("copy before hold");
    fs::write(
        copy_target.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "retention": { "hold": [1] }
        }))
        .expect("daemon json"),
    )
    .expect("daemon.json");
    let report = copy_snapshots(
        &source,
        &copy_target,
        &CopyOptions {
            snapshots: vec!["1".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("repeat under hold");
    assert_eq!(report.conflicts.len(), 0);
    assert_eq!(report.target_holds, vec![1]);
    assert!(report.snapshots[0].held);
    assert_eq!(report.snapshots[0].action, CopyAction::AlreadyPresent);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn selectors_cover_seq_latest_root_prefix_manifest_and_tag() {
    let work = workdir("selectors");
    let (source, _src) = build_source(&work, "sel");
    let source_vault = Vault::open(&source).expect("open source");
    let entries: Vec<_> = source_vault.snapshots().to_vec();
    let root2 = entries[1].root.clone();
    let manifest1 = entries[0].manifest.clone();

    for selector in [
        "1".to_string(),
        entries[0].root.clone(),
        root2.get(..8).expect("root prefix").to_string(),
        manifest1.clone(),
        manifest1.trim_end_matches(".lim").to_string(),
        "day1".to_string(),
    ] {
        let target = work.join(format!("target-{}", selector.replace(['/', ':'], "_")));
        empty_vault(&target);
        let report = copy_snapshots(
            &source,
            &target,
            &CopyOptions {
                snapshots: vec![selector.clone()],
                ..CopyOptions::default()
            },
        )
        .unwrap_or_else(|error| panic!("selector `{selector}`: {error}"));
        assert_eq!(report.snapshots_total, 1, "selector `{selector}`");
        assert_eq!(report.snapshots_copied, 1, "selector `{selector}`");
        let _ = fs::remove_dir_all(&target);
    }

    let target = work.join("target-latest");
    empty_vault(&target);
    let latest = copy_snapshots(
        &source,
        &target,
        &CopyOptions {
            snapshots: vec!["latest".to_string()],
            ..CopyOptions::default()
        },
    )
    .expect("latest selector");
    assert_eq!(latest.snapshots[0].source_seq, 2);

    let unknown_target = work.join("target-unknown");
    empty_vault(&unknown_target);
    assert!(copy_snapshots(
        &source,
        &unknown_target,
        &CopyOptions {
            snapshots: vec!["no-such-snapshot".to_string()],
            ..CopyOptions::default()
        },
    )
    .is_err());
    assert!(copy_snapshots(
        &source,
        &unknown_target,
        &CopyOptions {
            snapshots: vec!["99".to_string()],
            ..CopyOptions::default()
        },
    )
    .is_err());

    let _ = fs::remove_dir_all(&work);
}
