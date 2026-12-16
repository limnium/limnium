//! End-to-end vault behavior: incremental snapshots with carry-forward,
//! restore fidelity, prune, verify, and the single-writer lock.

use std::path::{Path, PathBuf};

use limnium_core::{SnapshotOptions, SnapshotProgress, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-test-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    // Incompressible-enough varying bytes so the content chunks.
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

fn mtime_secs(path: &Path) -> i64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64)
}

fn slab_files(vault_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(vault_dir)
        .expect("read vault dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("slab")
                })
        })
        .collect()
}

#[test]
fn incremental_roundtrip_restore_verify_and_lock() {
    let work = workdir("roundtrip");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("sub")).expect("tree");

    let big = pattern(300_000, 1);
    let small = b"small file\n";
    std::fs::write(src.join("big.bin"), &big).expect("big");
    std::fs::write(src.join("sub/small.txt"), small).expect("small");
    let small_mtime = mtime_secs(&src.join("sub/small.txt"));

    let mut vault = Vault::open(&vault_dir).expect("open vault");
    // Fine chunks so a 2 KB edit is a 2 KB cost (the TM-killer story).
    let opts = SnapshotOptions {
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    };

    // First snapshot: everything is new.
    let s1 = vault.snapshot(&src, "first", &opts).expect("snap 1");
    assert_eq!(s1.seq, 1);
    assert_eq!(s1.regular_files, 2);
    assert_eq!(s1.logical_bytes, (big.len() + small.len()) as u64);
    assert!(s1.new_drops >= 1, "chunked file must produce drops");

    // Unchanged tree: carry-forward references everything — zero new
    // drops, zero new slabs (the #16 acceptance in miniature).
    let s2 = vault.snapshot(&src, "unchanged", &opts).expect("snap 2");
    assert_eq!(s2.new_drops, 0, "unchanged tree must add no drops");
    assert_eq!(s2.new_slabs, 0, "unchanged tree must add no slabs");

    // Change one file slightly near its END (boundary ripple only
    // runs forward), add one file: only changed chunks are new.
    let bytes_before_change = vault.status().expect("status").slab_bytes;
    let mut big2 = big.clone();
    let edit_at = big2.len() - 2048;
    big2[edit_at..].copy_from_slice(&[0xAB; 2048]);
    std::fs::write(src.join("big.bin"), &big2).expect("big2");
    std::fs::write(src.join("added.txt"), b"added later").expect("added");
    let s3 = vault.snapshot(&src, "changed", &opts).expect("snap 3");
    assert_eq!(s3.regular_files, 3);
    assert!(
        s3.new_drops <= 3,
        "a 2 KB change must cost a few chunks, got {} new drops",
        s3.new_drops
    );
    let bytes_after_change = vault.status().expect("status").slab_bytes;
    let growth = bytes_after_change - bytes_before_change;
    assert!(
        growth < big.len() as u64,
        "incremental must not rewrite the file: {growth} new slab bytes for a 2 KB change"
    );

    // Restore snapshot 1 — byte-identical to the original tree.
    let r1 = work.join("r1");
    let report = vault.restore(1, None, &r1, false).expect("restore 1");
    assert_eq!(report.files, 2);
    assert_eq!(std::fs::read(r1.join("big.bin")).expect("r1 big"), big);
    assert_eq!(
        std::fs::read(r1.join("sub/small.txt")).expect("r1 small"),
        small
    );
    // NTFS rounds mtimes; assert within filesystem granularity.
    let restored_mtime = mtime_secs(&r1.join("sub/small.txt"));
    assert!(
        (restored_mtime - small_mtime).abs() <= 2,
        "mtime must be restored (±2 s): {restored_mtime} vs {small_mtime}"
    );

    // Restore snapshot 3.
    let r3 = work.join("r3");
    vault.restore(3, None, &r3, false).expect("restore 3");
    assert_eq!(std::fs::read(r3.join("big.bin")).expect("r3 big"), big2);
    assert_eq!(
        std::fs::read(r3.join("added.txt")).expect("r3 added"),
        b"added later"
    );

    // Subtree restore.
    let rsub = work.join("rsub");
    vault
        .restore(3, Some("sub"), &rsub, false)
        .expect("restore sub");
    assert_eq!(
        std::fs::read(rsub.join("small.txt")).expect("sub small"),
        small
    );
    assert!(
        vault.restore(3, Some("missing"), &rsub, false).is_err(),
        "unknown subtree must fail"
    );

    // Overwrite semantics.
    let report = vault.restore(1, None, &r3, false).expect("restore again");
    assert_eq!(
        report.skipped.len(),
        2,
        "existing files are skipped without overwrite"
    );

    // Verify all drops of the latest snapshot.
    let outcome = vault.verify(None, None).expect("verify");
    assert!(outcome.failed.is_empty(), "fresh vault must verify clean");
    assert!(outcome.verified >= 1);
    assert!(outcome.plaintext_bytes > 0);
    assert_eq!(outcome.drops.len(), outcome.universe);

    // Sampled verify is deterministic and returns exactly the sample.
    let a = vault.verify(Some(3), Some((7, 1))).expect("sample a");
    let b = vault.verify(Some(3), Some((7, 1))).expect("sample b");
    assert_eq!(a.verified, b.verified);
    assert_eq!(a.drops, b.drops);
    assert_eq!(a.drops.len(), 1);

    let status = vault.status().expect("status");
    assert_eq!(status.snapshots, 3);
    assert!(status.slab_bytes > 0);

    // Catalog persists across reopen; the lock is exclusive.
    drop(vault);
    let vault = Vault::open(&vault_dir).expect("reopen");
    assert_eq!(vault.snapshots().len(), 3);
    assert!(matches!(Vault::open(&vault_dir), Err(VaultError::Locked)));
}

#[test]
fn prune_keeps_latest_and_reclaims_slabs() {
    let work = workdir("prune");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");

    let a = pattern(150_000, 2);
    let b = pattern(150_000, 3);
    let c = pattern(150_000, 4);

    let mut vault = Vault::open(&vault_dir).expect("open");

    std::fs::write(src.join("data.bin"), &a).expect("a");
    vault
        .snapshot(&src, "a", &SnapshotOptions::default())
        .expect("snap a");
    std::fs::write(src.join("data.bin"), &b).expect("b");
    vault
        .snapshot(&src, "b", &SnapshotOptions::default())
        .expect("snap b");
    std::fs::write(src.join("data.bin"), &c).expect("c");
    vault
        .snapshot(&src, "c", &SnapshotOptions::default())
        .expect("snap c");

    let before = slab_files(&vault_dir).len();
    assert!(before >= 2, "three distinct files must span slabs");

    let report = vault.prune_keep_latest(1).expect("prune");
    assert_eq!(report.pruned_snapshots, 2);
    assert_eq!(report.pruned_manifests, 2);
    assert!(
        report.dead_drops >= 2,
        "drops only in dead snapshots must die"
    );
    assert!(report.reclaimed_bytes > 0);

    assert_eq!(vault.snapshots().len(), 1);
    assert_eq!(vault.latest().map(|e| e.tag.as_str()), Some("c"));
    let after = slab_files(&vault_dir).len();
    assert!(after < before, "prune must delete dead slab files");

    // The kept snapshot still restores byte-exact.
    let r = work.join("r");
    vault.restore(3, None, &r, false).expect("restore kept");
    assert_eq!(std::fs::read(r.join("data.bin")).expect("kept"), c);

    // Dead snapshots are gone.
    assert!(matches!(
        vault.restore(1, None, &r, false),
        Err(VaultError::SnapshotNotFound(1))
    ));

    let outcome = vault.verify(None, None).expect("verify after prune");
    let (verified, failed) = (outcome.verified, outcome.failed);
    assert_eq!(failed, Vec::<String>::new());
    assert!(verified >= 1);

    // Prune below the keep count is a no-op.
    let again = vault.prune_keep_latest(5).expect("noop prune");
    assert_eq!(again.pruned_snapshots, 0);
    assert_eq!(vault.snapshots().len(), 1);
}

#[test]
fn verify_detects_bitrot() {
    let work = workdir("bitrot");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("data.bin"), pattern(200_000, 5)).expect("data");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "clean", &SnapshotOptions::default())
        .expect("snap");
    let outcome = vault.verify(None, None).expect("clean verify");
    let (verified, failed) = (outcome.verified, outcome.failed);
    assert!(verified >= 1);
    assert_eq!(failed, Vec::<String>::new());

    // Flip a byte in the middle of a slab payload.
    let slabs = slab_files(&vault_dir);
    assert!(!slabs.is_empty(), "expected at least one slab file");
    let target = &slabs[0];
    let mut bytes = std::fs::read(target).expect("read slab");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(target, &bytes).expect("corrupt");

    let outcome = vault.verify(None, None);
    match outcome {
        Ok(o) => assert!(!o.failed.is_empty(), "bitrot must be detected"),
        Err(e) => assert!(e.to_string().contains("corrupt") || e.to_string().contains("absent")),
    }
}

#[test]
fn journal_records_and_drains() {
    use limnium_core::ChangeJournal;
    let work = workdir("journal");
    let path = work.join("journal.log");
    let mut journal = ChangeJournal::open(&path).expect("open");
    assert_eq!(journal.pending(), 0);
    journal
        .record(&[PathBuf::from("/a/b"), PathBuf::from("/c")])
        .expect("record");
    assert_eq!(journal.pending(), 2);
    let drained = journal.drain().expect("drain");
    assert_eq!(drained, vec![PathBuf::from("/a/b"), PathBuf::from("/c")]);
    assert_eq!(journal.pending(), 0);

    // A restart sees leftovers.
    journal.record(&[PathBuf::from("/d")]).expect("record");
    drop(journal);
    let reopened = ChangeJournal::open(&path).expect("reopen");
    assert_eq!(reopened.pending(), 1);
}

#[test]
fn snapshot_tree_and_file_versions() {
    let work = workdir("tree");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("docs")).expect("tree");

    let a_v1 = pattern(100_000, 7);
    let a_v2 = pattern(150_000, 8);
    std::fs::write(src.join("docs/a.txt"), &a_v1).expect("a");
    std::fs::write(src.join("docs/c.txt"), b"unchanged").expect("c");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(32_000),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "v1", &opts).expect("snap 1");
    std::fs::write(src.join("docs/a.txt"), &a_v2).expect("a v2");
    std::fs::write(src.join("b.txt"), b"new at root").expect("b");
    vault.snapshot(&src, "v2", &opts).expect("snap 2");

    let tree = vault.snapshot_tree(2).expect("tree");
    // Root: one dir + one new file.
    assert_eq!(tree.children.len(), 2, "docs dir + b.txt");
    let docs = tree
        .children
        .iter()
        .find(|c| c.label == "docs")
        .expect("docs node");
    assert_eq!(docs.kind, limnium_core::NodeKind::Dir);
    assert_eq!(docs.children.len(), 2);
    let a = docs
        .children
        .iter()
        .find(|c| c.label == "a.txt")
        .expect("a.txt");
    assert_eq!(a.size, 150_000);
    assert!(a.carried_ratio < 0.5, "a.txt changed, so it is not carried");
    let c = docs
        .children
        .iter()
        .find(|c| c.label == "c.txt")
        .expect("c.txt");
    assert!(c.carried_ratio > 0.5, "c.txt unchanged: carried forward");
    let b = tree
        .children
        .iter()
        .find(|c| c.label == "b.txt")
        .expect("b");
    assert_eq!(b.kind, limnium_core::NodeKind::File);
    // Directory sizes are summed bottom-up.
    assert_eq!(docs.size, a_v2.len() as u64 + 9);
    assert_eq!(tree.size, docs.size + b.size);

    // Every revision of one path, oldest first, with size deltas.
    let versions = vault.file_versions("docs/a.txt").expect("versions");
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].seq, 1);
    assert_eq!(versions[0].size, 100_000);
    assert_eq!(versions[0].delta_bytes, 0);
    assert_eq!(versions[1].seq, 2);
    assert_eq!(versions[1].size, 150_000);
    assert_eq!(versions[1].delta_bytes, 50_000);
    assert!(
        vault
            .file_versions("nope.txt")
            .expect("versions")
            .is_empty(),
        "unknown paths have no revisions"
    );

    // Snapshot 1's tree still reflects v1.
    let tree1 = vault.snapshot_tree(1).expect("tree 1");
    let a1 = tree1
        .children
        .iter()
        .find(|c| c.label == "docs")
        .expect("docs")
        .children
        .iter()
        .find(|c| c.label == "a.txt")
        .expect("a.txt");
    assert_eq!(a1.size, 100_000);
    assert!(a1.carried_ratio < 0.5, "first snapshot has no carried base");
}

#[test]
fn retention_preview_and_policy_prune() {
    use limnium_core::RetentionPolicy;
    let work = workdir("retention");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let contents: Vec<Vec<u8>> = (0u8..4).map(|i| pattern(120_000, i)).collect();
    for (i, data) in contents.iter().enumerate() {
        std::fs::write(src.join("data.bin"), data).expect("write");
        vault
            .snapshot(&src, &format!("s{}", i + 1), &SnapshotOptions::default())
            .expect("snap");
    }
    assert_eq!(vault.snapshots().len(), 4);

    // Policy: keep the latest, hold seq 2 legally; 1 and 3 expire.
    let policy = RetentionPolicy {
        keep_latest: Some(1),
        hold: vec![2],
        ..RetentionPolicy::default()
    };
    let preview = vault.prune_preview(&policy).expect("preview");
    let delete: Vec<u64> = preview.delete.iter().map(|e| e.seq).collect();
    assert_eq!(delete, vec![1, 3], "preview names the exact deletion set");
    let keep: Vec<u64> = preview.keep.iter().map(|e| e.seq).collect();
    assert_eq!(keep, vec![2, 4]);
    assert!(
        preview.reclaimed_bytes > 0,
        "preview estimates reclaimed bytes"
    );

    // Preview touched nothing.
    assert_eq!(vault.snapshots().len(), 4, "preview must not prune");
    let r = work.join("r");
    vault
        .restore(1, None, &r, false)
        .expect("snapshot 1 still restorable");

    // Apply: exactly the previewed set goes.
    let report = vault.prune_with_policy(&policy).expect("prune");
    assert_eq!(report.pruned_snapshots, 2);
    let remaining: Vec<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
    assert_eq!(remaining, vec![2, 4]);

    // The held snapshot and the latest both restore byte-exact.
    let rh = work.join("rh");
    vault.restore(2, None, &rh, false).expect("held restores");
    assert_eq!(
        std::fs::read(rh.join("data.bin")).expect("held bytes"),
        contents[1]
    );
    let rl = work.join("rl");
    vault.restore(4, None, &rl, false).expect("latest restores");
    assert_eq!(
        std::fs::read(rl.join("data.bin")).expect("latest bytes"),
        contents[3]
    );
    assert!(
        vault.restore(1, None, &r, false).is_err(),
        "expired snapshot is gone"
    );
    assert!(
        vault.restore(3, None, &r, false).is_err(),
        "expired snapshot is gone"
    );

    // An empty policy is a no-op, never a wipe.
    let noop = vault
        .prune_with_policy(&RetentionPolicy::default())
        .expect("noop prune");
    assert_eq!(noop.pruned_snapshots, 0);
    assert_eq!(vault.snapshots().len(), 2);
}

#[test]
fn consolidate_analyze_finds_exact_and_near_duplicates() {
    let work = workdir("consolidate");
    let vault_dir = work.join("vault");
    let mac_a = work.join("macA");
    let mac_b = work.join("macB-recovered");
    std::fs::create_dir_all(mac_a.join("Documents/Tax")).expect("macA");
    std::fs::create_dir_all(&mac_b).expect("macB");

    // 400 KiB file: exact copy on macB with recovery filename.
    let exact_bytes = pattern(400_000, 11);
    std::fs::write(mac_a.join("Documents/Tax/2022.pdf"), &exact_bytes).expect("write A");
    std::fs::write(mac_b.join("f012345.pdf"), &exact_bytes).expect("write B");

    // 400 KiB file: near-duplicate on macB (only tail edited).
    let base_doc = pattern(400_000, 29);
    let mut variant_doc = base_doc.clone();
    let tail = variant_doc.len() - 4_096;
    variant_doc[tail..].fill(0xAB);
    std::fs::write(mac_a.join("Documents/report.bin"), &base_doc).expect("write A2");
    std::fs::write(mac_b.join("f099999.bin"), &variant_doc).expect("write B2");

    // Unique file on macA.
    std::fs::write(mac_a.join("Documents/unique.bin"), pattern(200_000, 77)).expect("unique");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(64 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&mac_a, "macA", &opts).expect("snap A");
    vault
        .snapshot(&mac_b, "macB-recovered", &opts)
        .expect("snap B");

    let report = limnium_core::analyze(&vault, &[], 0.25).expect("analyze");
    assert_eq!(report.snapshots_scanned, 2);
    assert_eq!(report.files_scanned, 5);
    assert_eq!(report.exact_groups.len(), 1, "one exact-dup group");
    let exact_paths: Vec<&str> = report.exact_groups[0]
        .members
        .iter()
        .map(|m| m.path.as_str())
        .collect();
    assert_eq!(exact_paths, vec!["Documents/Tax/2022.pdf", "f012345.pdf"]);
    assert_eq!(report.reclaimable_exact_bytes, 400_000);

    assert_eq!(report.near_clusters.len(), 1, "one near-dup cluster");
    let near_paths: Vec<&str> = report.near_clusters[0]
        .members
        .iter()
        .map(|m| m.path.as_str())
        .collect();
    assert_eq!(near_paths, vec!["Documents/report.bin", "f099999.bin"]);
    assert!(report.near_clusters[0].max_jaccard >= 0.25);
    assert!(report.near_clusters[0].shared_drops >= 1);
}

#[test]
fn restore_listing_reports_versions_and_last_change() {
    let work = workdir("listing");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("docs")).expect("tree");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let stable = pattern(64_000, 5);
    std::fs::write(src.join("docs/stable.txt"), &stable).expect("write");
    std::fs::write(src.join("changing.txt"), b"v1").expect("write");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snap 1");

    std::fs::write(src.join("changing.txt"), b"version two now").expect("write");
    vault
        .snapshot(&src, "s2", &SnapshotOptions::default())
        .expect("snap 2");

    let listing = vault.restore_listing(2).expect("listing");
    assert_eq!(listing.seq, 2);
    let stable_row = listing
        .rows
        .iter()
        .find(|r| r.path == "docs/stable.txt")
        .expect("stable row");
    assert_eq!(stable_row.versions, 2);
    assert_eq!(stable_row.kind, limnium_core::NodeKind::File);
    // Unchanged since snapshot 1: last change is snapshot 1's time.
    let snap1_ms = vault.snapshots()[0].created_ms;
    assert_eq!(stable_row.last_change_ms, snap1_ms);

    let changed_row = listing
        .rows
        .iter()
        .find(|r| r.path == "changing.txt")
        .expect("changed row");
    assert_eq!(changed_row.versions, 2);
    assert_eq!(changed_row.size, 15);
    assert_eq!(changed_row.last_change_ms, vault.snapshots()[1].created_ms);

    let listing1 = vault.restore_listing(1).expect("listing 1");
    let changed1 = listing1
        .rows
        .iter()
        .find(|r| r.path == "changing.txt")
        .expect("v1 row");
    assert_eq!(changed1.size, 2);

    assert!(vault.restore_listing(99).is_err(), "unknown seq fails");
}

#[test]
fn consolidate_reconstruct_and_merge_roundtrip() {
    use limnium_core::{merge, reconstruct, MergePolicy, Provenance};

    let work = workdir("reconstruct-merge");
    let vault_dir = work.join("vault");
    let oracle = work.join("macA");
    let recovered = work.join("macB-recovered");
    std::fs::create_dir_all(oracle.join("Documents/Tax")).expect("oracle");
    std::fs::create_dir_all(&recovered).expect("recovered");

    let exact = pattern(350_000, 17);
    std::fs::write(oracle.join("Documents/Tax/2022.pdf"), &exact).expect("write");
    std::fs::write(recovered.join("f012345.pdf"), &exact).expect("write");

    let base = pattern(350_000, 23);
    let mut larger = base.clone();
    larger.extend_from_slice(&[0xEE; 16_384]);
    std::fs::write(oracle.join("Documents/report.bin"), &base).expect("write");
    std::fs::write(recovered.join("f099999.bin"), &larger).expect("write");

    std::fs::write(recovered.join("f000001.bin"), pattern(100_000, 99)).expect("unmatched");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(64 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&oracle, "macA", &opts).expect("snap oracle");
    vault
        .snapshot(&recovered, "macB-recovered", &opts)
        .expect("snap recovered");

    let plan = reconstruct(&vault, 2, &[1], 0.25).expect("reconstruct");
    assert_eq!(plan.matched_exact, 1);
    assert_eq!(plan.matched_near, 1);
    assert_eq!(plan.unmatched, 1);
    let exact_entry = plan
        .entries
        .iter()
        .find(|e| e.recovered_path == "f012345.pdf")
        .expect("exact");
    assert_eq!(exact_entry.target_path, "Documents/Tax/2022.pdf");
    assert_eq!(exact_entry.provenance, Provenance::Known);
    let near_entry = plan
        .entries
        .iter()
        .find(|e| e.recovered_path == "f099999.bin")
        .expect("near");
    assert_eq!(near_entry.target_path, "Documents/report.bin");
    assert_eq!(near_entry.provenance, Provenance::Inferred);
    let unmatched_entry = plan
        .entries
        .iter()
        .find(|e| e.recovered_path == "f000001.bin")
        .expect("unmatched");
    assert_eq!(unmatched_entry.provenance, Provenance::Untrusted);

    // Merge with LargestWins: exact collapses, near picks larger variant,
    // unique file is kept, and decision report is written.
    let staged = work.join("merged");
    let report = merge(&mut vault, &[], MergePolicy::LargestWins, &staged, 0.25).expect("merge");
    assert_eq!(report.materialized_files, 3);
    assert_eq!(report.decisions.len(), 2);
    assert!(staged.join(".limnium-merge-report.json").is_file());
    assert_eq!(
        std::fs::read(staged.join("f099999.bin")).expect("larger winner"),
        larger
    );
    // Loser stays in the vault and still restores byte-exact.
    let loser_dest = work.join("loser");
    vault
        .restore(1, Some("Documents/report.bin"), &loser_dest, false)
        .expect("loser restores");
    assert_eq!(
        std::fs::read(loser_dest.join("report.bin")).expect("loser bytes"),
        base
    );
}

#[test]
fn parity_create_and_repair_recovers_bitrot() {
    let work = workdir("parity");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    let original = pattern(400_000, 9);
    std::fs::write(src.join("data.bin"), &original).expect("data");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snap");

    // Create parity sidecars for every slab.
    let created = vault.parity_create(4, 2, false).expect("parity create");
    assert!(created.slabs >= 1);
    assert_eq!(created.created, created.slabs);
    assert_eq!(created.skipped, 0);

    // Running again without --force skips everything.
    let again = vault
        .parity_create(4, 2, false)
        .expect("parity create again");
    assert_eq!(again.created, 0);
    assert_eq!(again.skipped, again.slabs);

    // Corrupt a byte inside a slab file; verify detects it.
    let slabs = slab_files(&vault_dir);
    assert_ne!(slabs.len(), 0);
    let target = &slabs[0];
    let mut bytes = std::fs::read(target).expect("read slab");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(target, &bytes).expect("corrupt");
    let bad = vault.verify(None, None);
    assert!(
        matches!(&bad, Ok(o) if !o.failed.is_empty())
            || matches!(&bad, Err(e) if e.to_string().contains("corrupt") || e.to_string().contains("absent")),
        "bitrot must be detected before repair: {bad:?}"
    );

    // Repair reconstructs the damaged shard(s) from the parity sidecar.
    let report = vault.repair().expect("repair");
    assert!(report.sidecars >= 1);
    assert!(
        report.repaired >= 1,
        "at least one slab repaired: {report:?}"
    );
    assert!(report.shards_reconstructed >= 1);
    assert!(report.failed.is_empty(), "no repair failures: {report:?}");

    // Vault is clean again and restores byte-exact.
    let clean = vault.verify(None, None).expect("verify after repair");
    assert!(clean.failed.is_empty(), "repair must restore integrity");
    let restored = work.join("restored");
    vault.restore(1, None, &restored, true).expect("restore");
    assert_eq!(
        std::fs::read(restored.join("data.bin")).expect("restored bytes"),
        original
    );

    // A second repair pass finds everything healthy.
    let stable = vault.repair().expect("repair again");
    assert_eq!(stable.repaired, 0);
    assert_eq!(stable.healthy, stable.sidecars);
}

#[test]
fn frame_level_verify_reports_seekable_drops_and_is_deterministic() {
    use limnifs_core::seekable::DROP_FLAG_SEEKABLE;

    let work = workdir("frames");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    // Compressible >1 MiB text -> the writer emits one seekable
    // container drop (DROP_FLAG_SEEKABLE in its drop record).
    let text = "The quick brown fox jumps over the lazy limnium lake. ".repeat(60_000);
    std::fs::write(src.join("big.txt"), text).expect("data");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(2 * 1024 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "big", &opts).expect("snap");

    // The vault really contains a seekable-flagged drop.
    let mut seekable = 0usize;
    for slab in slab_files(&vault_dir) {
        let bytes = std::fs::read(&slab).expect("read slab");
        let view = limnifs_core::slab_reader::parse_slab(&bytes).expect("slab view");
        seekable += view
            .drop_records()
            .iter()
            .filter(|r| r.flags & DROP_FLAG_SEEKABLE != 0)
            .count();
    }
    assert!(seekable >= 1, "expected a seekable container drop");

    let report = vault.verify_frames(None, None, 8).expect("frame audit");
    assert_eq!(report.snapshot, 1);
    assert!(report.failed_frames.is_empty(), "{report:?}");
    // limnifs-write 0.3.67 emits LMSK v2 containers with per-frame
    // BLAKE3 commitments — the seekable drop is really audited.
    assert!(
        report.drops_audited >= 1,
        "expected audited LMSK v2 drops: {report:?}"
    );
    assert!(report.frames_verified >= 1, "{report:?}");
    assert!(report.plaintext_bytes > 0, "{report:?}");

    // Deterministic per seed: the same sample yields the same report.
    let a = vault
        .verify_frames(None, Some((9, 1)), 4)
        .expect("sample a");
    let b = vault
        .verify_frames(None, Some((9, 1)), 4)
        .expect("sample b");
    assert_eq!(a.drops_audited, b.drops_audited);
    assert_eq!(a.frames_verified, b.frames_verified);
    assert_eq!(a.not_auditable, b.not_auditable);
    assert_eq!(a.failed_frames, b.failed_frames);

    // Unknown snapshot is an error, not an empty audit.
    assert!(vault.verify_frames(Some(99), None, 8).is_err());
}

#[test]
fn frame_level_verify_reports_corrupted_v2_frame() {
    use limnifs_core::seekable::{parse_seek_footer, DROP_FLAG_SEEKABLE, SEEKABLE_VERSION_V2};

    let work = workdir("frame-corrupt");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    let text = "The quick brown fox jumps over the lazy limnium lake. ".repeat(60_000);
    std::fs::write(src.join("big.txt"), text).expect("data");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(2 * 1024 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "big", &opts).expect("snap");

    // Clean baseline: the v2 container audits with no failures.
    let clean = vault.verify_frames(None, None, 8).expect("clean audit");
    assert!(clean.drops_audited >= 1, "{clean:?}");
    assert!(clean.failed_frames.is_empty(), "{clean:?}");

    // Corrupt one byte inside a real LMSK v2 seekable drop container:
    // the container start is frame 0's body.
    let mut damaged_drop = None;
    for slab in slab_files(&vault_dir) {
        let mut bytes = std::fs::read(&slab).expect("read slab");
        let view = limnifs_core::slab_reader::parse_slab(&bytes).expect("slab view");
        let solid = view.solid_window_offset();
        let target = view
            .drop_records()
            .iter()
            .filter(|r| r.flags & DROP_FLAG_SEEKABLE != 0)
            .find_map(|r| {
                let start = solid + r.offset_in_window as usize;
                let end = start + r.len_in_window as usize;
                let container = bytes.get(start..end)?;
                let footer = parse_seek_footer(container).ok()?;
                (footer.version >= SEEKABLE_VERSION_V2).then(|| (r.drop_id.to_text(), start))
            });
        if let Some((drop_text, start)) = target {
            bytes[start] ^= 0xFF;
            std::fs::write(&slab, &bytes).expect("write damaged slab");
            damaged_drop = Some(drop_text);
            break;
        }
    }
    let damaged_drop = damaged_drop.expect("expected a v2 seekable drop container");

    // The frame audit catches the corruption: the failed frame names
    // the drop id and frame index without auditing unreadable state.
    let report = vault
        .verify_frames(None, None, 4_096)
        .expect("damaged audit");
    assert!(report.drops_audited >= 1, "{report:?}");
    assert!(
        report
            .failed_frames
            .iter()
            .any(|f| f.contains(&damaged_drop) && f.contains(": frame ")),
        "expected a failed frame for {damaged_drop}: {report:?}"
    );
}

#[test]
fn snapshot_progress_is_monotonic_and_cancel_leaves_vault_usable() {
    let work = workdir("progress");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    // More files than one engine progress batch (64), so the callback
    // reports batch boundaries as well as start and completion.
    let mut expected_bytes = 0u64;
    for i in 0..70u64 {
        let bytes = pattern(8192, (i % 200) as u8);
        expected_bytes += bytes.len() as u64;
        std::fs::write(src.join(format!("f{i}.bin")), bytes).expect("write");
    }

    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let opts = SnapshotOptions::default();

    let mut seen: Vec<SnapshotProgress> = Vec::new();
    let entry = vault
        .snapshot_with_progress(&src, "first", &opts, &mut |progress| {
            seen.push(progress);
            true
        })
        .expect("progress snapshot");
    assert_eq!(entry.seq, 1);
    assert!(!seen.is_empty(), "progress callback must fire");
    assert_eq!(seen[0].files_done, 0);
    assert_eq!(seen[0].files_total, 70);
    assert_eq!(seen[0].bytes_total, expected_bytes);
    let last = seen.last().expect("progress report");
    assert_eq!(last.files_done, 70);
    assert_eq!(last.bytes_done, expected_bytes);
    for pair in seen.windows(2) {
        assert!(
            pair[1].files_done >= pair[0].files_done,
            "files_done must be monotonic: {seen:?}"
        );
        assert!(
            pair[1].bytes_done >= pair[0].bytes_done,
            "bytes_done must be monotonic: {seen:?}"
        );
        assert_eq!(pair[1].files_total, pair[0].files_total, "{seen:?}");
        assert_eq!(pair[1].bytes_total, pair[0].bytes_total, "{seen:?}");
    }

    // Serializable for IPC with the exact status-reply field names.
    let json = serde_json::to_value(seen[0]).expect("progress serializes");
    assert_eq!(json["files_done"], 0);
    assert_eq!(json["files_total"], 70);
    assert!(json["bytes_done"].is_u64(), "{json}");
    assert!(json["bytes_total"].is_u64(), "{json}");

    // New work, then cancel from the progress callback at the first
    // callback reporting completed files.
    for i in 0..70u64 {
        std::fs::write(
            src.join(format!("new{i}.bin")),
            pattern(8192, (i + 90) as u8),
        )
        .expect("write new");
    }
    let mut calls = 0usize;
    let err = vault
        .snapshot_with_progress(&src, "cancel-me", &opts, &mut |progress| {
            calls += 1;
            progress.files_done == 0
        })
        .expect_err("cancelled snapshot must error");
    assert!(matches!(err, VaultError::Cancelled), "{err:?}");
    assert!(calls >= 2, "callback saw start and a completed-file report");

    // Nothing was committed: catalog, manifests and snapshot count intact.
    assert_eq!(vault.snapshots().len(), 1);
    assert_eq!(vault.latest().map(|e| e.seq), Some(1));
    let manifest_files = std::fs::read_dir(vault_dir.join("snapshots"))
        .expect("snapshots dir")
        .filter_map(Result::ok)
        .count();
    assert_eq!(manifest_files, 1, "no manifest written for a cancelled run");

    // Prior snapshot stays intact and restorable.
    let restored = work.join("restored");
    vault.restore(1, None, &restored, false).expect("restore 1");
    for i in 0..70u64 {
        assert_eq!(
            std::fs::read(restored.join(format!("f{i}.bin"))).expect("restored"),
            pattern(8192, (i % 200) as u8)
        );
    }

    // The vault stays usable: a fresh snapshot succeeds as seq 2.
    let next = vault
        .snapshot(&src, "after-cancel", &opts)
        .expect("snapshot after cancel");
    assert_eq!(next.seq, 2);
    assert_eq!(next.regular_files, 140);
    let verify = vault.verify(None, None).expect("verify after cancel");
    assert!(verify.failed.is_empty(), "{verify:?}");
}
