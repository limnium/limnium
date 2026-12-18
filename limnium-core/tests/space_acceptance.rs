//! Deterministic synthetic fixtures for the space explorer and reclaim
//! foundation (#95, #110). Every test builds its own unique temp
//! directory and only ever cleans up that directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use limnium_core::libraries::{
    discover_media_libraries, discover_media_libraries_report, MediaLibraryKind,
};
use limnium_core::space::{
    build_cleanup_plan, execute_cleanup_plan, plan_cleanup_with_backup, restore_cleanup_backup,
    scan_directory, scan_snapshot, simulate_reclaim, snapshot_history, time_travel_diff,
    CleanupCandidate, ReclaimOptions, ScanOptions,
};
use limnium_core::tierpolicy::TierPolicy;
use limnium_core::{RetentionPolicy, SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-space-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn doc_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
}

struct Fixture {
    _work: PathBuf,
    root: PathBuf,
    big_size: u64,
}

fn build_live_fixture(name: &str) -> Fixture {
    let work = workdir(name);
    let root = work.join("live");
    write(&root.join("big.bin"), &doc_bytes(1, 300_000));
    write(&root.join("empty.dat"), b"");
    write(&root.join("small.txt"), b"hello space");
    write(&root.join("notes/keep.txt"), b"nested keep");
    write(&root.join("notes/deep/inner.bin"), &doc_bytes(2, 1_000));
    fs::create_dir_all(root.join("links")).expect("links dir");
    #[cfg(unix)]
    fs::hard_link(root.join("big.bin"), root.join("links/hard_big.bin")).expect("hardlink");
    let outside = work.join("outside.bin");
    write(&outside, &doc_bytes(3, 500_000));
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside, root.join("link_file.out")).expect("symlink file");
        symlink(root.join("notes"), root.join("link_dir")).expect("symlink dir");
    }
    let _ = outside;
    Fixture {
        _work: work,
        root,
        big_size: 300_000,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn live_scan_accounts_hardlinks_skips_symlinks_and_is_deterministic() {
    let fixture = build_live_fixture("live-scan");
    let opts = ScanOptions {
        summary_depth: 2,
        top: 10,
        ..ScanOptions::default()
    };
    let report = scan_directory(&fixture.root, &opts).expect("scan");
    // Regular files: big.bin, empty.dat, small.txt, notes/keep.txt,
    // notes/deep/inner.bin, links/hard_big.bin.
    let expected_files = if cfg!(unix) { 6 } else { 5 };
    assert_eq!(
        report.files, expected_files,
        "regular-file occurrences: {}",
        report.files
    );
    assert_eq!(report.dirs, 3, "notes, notes/deep, links");
    #[cfg(unix)]
    {
        assert_eq!(report.hardlink_duplicates, 1);
        assert_eq!(report.hardlink_saved_bytes, fixture.big_size);
    }
    let big_links = if cfg!(unix) { 2 } else { 1 };
    let expected_logical = fixture.big_size * big_links + 11 + 11 + 1_000;
    assert_eq!(report.logical_bytes, expected_logical);
    let hardlink_saved = if cfg!(unix) { fixture.big_size } else { 0 };
    assert_eq!(
        report.unique_bytes,
        expected_logical - hardlink_saved,
        "unique bytes attribute the hardlinked inode once where supported"
    );
    #[cfg(unix)]
    {
        assert_eq!(report.symlinks, 2, "symlink file + symlink dir");
        // Symlinks are never followed: no symlink entry is traversed or
        // counted (the exact logical total above excludes the 500 KB target).
        assert!(
            report
                .largest_files
                .iter()
                .all(|file| !file.path.contains("link_")),
            "no symlink entry in largest_files: {:?}",
            report.largest_files
        );
    }
    // Deterministic ordering: largest first, ties by path.
    let child_paths: Vec<&str> = report
        .tree
        .children
        .iter()
        .map(|child| child.path.as_str())
        .collect();
    assert_eq!(child_paths.first().copied(), Some("big.bin"));
    let top_dirs: Vec<&str> = report
        .top_directories
        .iter()
        .map(|dir| dir.path.as_str())
        .collect();
    let expected_dirs = if cfg!(unix) {
        vec!["links", "notes"]
    } else {
        vec!["notes", "links"]
    };
    assert_eq!(top_dirs, expected_dirs);
    assert_eq!(report.largest_files[0].path, "big.bin");
    assert!(!report.largest_files[0].hardlink_duplicate);
    #[cfg(unix)]
    {
        let hardlink_entry = report
            .largest_files
            .iter()
            .find(|file| file.path == "links/hard_big.bin")
            .expect("hardlink entry in largest files");
        assert!(hardlink_entry.hardlink_duplicate);
        assert_eq!(hardlink_entry.allocated_bytes, 0);
    }

    // Identical inputs produce an identical report (deterministic ordering).
    let again = scan_directory(&fixture.root, &opts).expect("rescan");
    assert_eq!(report, again);

    // max_depth stops descending below the limit.
    let shallow = scan_directory(
        &fixture.root,
        &ScanOptions {
            max_depth: Some(1),
            ..opts.clone()
        },
    )
    .expect("shallow scan");
    assert!(shallow.depth_limited);
    assert!(
        shallow.logical_bytes < report.logical_bytes,
        "deep/inner.bin must be skipped at max_depth=1"
    );

    // max_entries bounds the walk and marks the report truncated.
    let bounded = scan_directory(
        &fixture.root,
        &ScanOptions {
            max_entries: Some(2),
            ..opts.clone()
        },
    )
    .expect("bounded scan");
    assert!(bounded.truncated);
    assert!(bounded.logical_bytes <= report.logical_bytes);

    // summary_depth = 0 keeps aggregates but no child nodes/rollups.
    let flat = scan_directory(
        &fixture.root,
        &ScanOptions {
            summary_depth: 0,
            top: 10,
            ..ScanOptions::default()
        },
    )
    .expect("flat scan");
    assert!(flat.tree.children.is_empty(), "expected empty");
    assert!(flat.top_directories.is_empty(), "expected empty");
    assert_eq!(flat.logical_bytes, report.logical_bytes);
}

#[test]
fn live_scan_rejects_symlink_roots() {
    #[cfg(unix)]
    {
        let work = workdir("symlink-root");
        let real = work.join("real");
        fs::create_dir_all(&real).expect("real");
        fs::write(real.join("a.txt"), b"a").expect("a");
        let link = work.join("alias");
        std::os::unix::fs::symlink(&real, &link).expect("symlink root");
        let error = scan_directory(&link, &ScanOptions::default()).expect_err("symlink root");
        assert!(matches!(error, VaultError::InvalidInput(_)));
    }
}

struct VaultFixture {
    _work: PathBuf,
    vault: Vault,
}

const T1: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;

fn build_time_vault(name: &str) -> VaultFixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/keep.txt"), b"keep me");
    write(&src.join("docs/grow.bin"), &doc_bytes(5, 100_000));
    write(&src.join("gone.txt"), b"temporary file");
    let clock = Arc::new(AtomicU64::new(T1));
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let captured = Arc::clone(&clock);
    vault.set_clock(move || captured.load(Ordering::SeqCst));
    let opts = SnapshotOptions {
        avg_chunk_size: Some(16_384),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "t1", &opts).expect("snapshot 1");
    clock.store(T1 + DAY, Ordering::SeqCst);
    let mut grown = doc_bytes(5, 100_000);
    grown.extend_from_slice(&doc_bytes(6, 20_000));
    write(&src.join("docs/grow.bin"), &grown);
    fs::remove_file(src.join("gone.txt")).expect("remove gone");
    write(&src.join("new/added.txt"), b"a brand new file");
    write(&src.join("docs/sub/nested.bin"), &doc_bytes(7, 40_000));
    vault.snapshot(&src, "t2", &opts).expect("snapshot 2");
    let _ = (clock, src);
    VaultFixture { _work: work, vault }
}

#[test]
fn snapshot_scan_history_and_time_travel_diff() {
    let fixture = build_time_vault("history-diff");
    let opts = ScanOptions {
        summary_depth: 2,
        top: 10,
        ..ScanOptions::default()
    };
    let snap1 = scan_snapshot(&fixture.vault, 1, &opts).expect("snap 1");
    let snap2 = scan_snapshot(&fixture.vault, 2, &opts).expect("snap 2");
    assert_eq!(snap1.snapshot_seq, Some(1));
    assert_eq!(snap1.logical_bytes, 100_000 + 7 + 14);
    assert_eq!(snap1.files, 3);
    assert_eq!(snap2.logical_bytes, 7 + 120_000 + 16 + 40_000);
    assert_eq!(snap2.files, 4);
    assert_eq!(
        snap2.allocated_bytes, 0,
        "snapshots carry logical sizes only"
    );
    assert_eq!(snap2.tree.children[0].path, "docs");
    assert_eq!(snap2.tree.children[0].logical_bytes, 7 + 120_000 + 40_000);
    assert!(scan_snapshot(&fixture.vault, 99, &opts).is_err());
    assert_eq!(
        snap1,
        scan_snapshot(&fixture.vault, 1, &opts).expect("rescan")
    );

    let history = snapshot_history(&fixture.vault, None, None).expect("history");
    assert_eq!(history.snapshots.len(), 2);
    assert_eq!(history.snapshots[0].seq, 1);
    assert_eq!(history.snapshots[0].delta_logical_bytes, 100_021);
    assert_eq!(history.snapshots[0].delta_files, 3);
    assert_eq!(history.snapshots[1].seq, 2);
    assert_eq!(
        history.snapshots[1].delta_logical_bytes,
        (7 + 120_000 + 16 + 40_000) - 100_021
    );
    assert_eq!(history.snapshots[1].delta_files, 1);
    assert_eq!(history.sources.len(), 1);
    assert_eq!(history.sources[0].snapshots, 2);
    assert_eq!(
        history.sources[0].growth_bytes,
        (7 + 120_000 + 16 + 40_000) - 100_021
    );

    let filtered =
        snapshot_history(&fixture.vault, Some("no-such-source"), None).expect("filtered history");
    assert!(filtered.snapshots.is_empty(), "expected empty");
    assert!(filtered.sources.is_empty(), "expected empty");
    let limited = snapshot_history(&fixture.vault, None, Some(1)).expect("limited");
    assert_eq!(limited.snapshots.len(), 1);
    assert_eq!(limited.snapshots[0].seq, 2);

    let diff = time_travel_diff(&fixture.vault, 1, 2, None, 10).expect("diff");
    assert_eq!(diff.from, 1);
    assert_eq!(diff.to, 2);
    assert!(diff.added >= 2);
    assert_eq!(diff.removed, 1);
    assert!(diff.changed >= 1);
    assert_eq!(
        diff.top_removed[0].path, "gone.txt",
        "largest removed path first: {:?}",
        diff.top_removed
    );
    assert_eq!(diff.top_removed[0].old_size, Some(14));
    let grow = diff
        .top_growth
        .iter()
        .find(|entry| entry.path == "docs/grow.bin")
        .expect("grow.bin in top growth");
    assert_eq!(grow.delta_bytes, 20_000);
    let added = diff
        .top_growth
        .iter()
        .find(|entry| entry.path == "docs/sub/nested.bin")
        .expect("nested.bin added");
    assert_eq!(added.delta_bytes, 40_000);
    assert!(diff.top_growth[0].delta_bytes >= diff.top_growth[1].delta_bytes);
    let docs_folder = diff
        .top_folders
        .iter()
        .find(|folder| folder.path == "docs")
        .expect("docs folder delta");
    assert_eq!(docs_folder.delta_bytes, 60_000);
    assert_eq!(docs_folder.added_bytes, 60_000);
    let sub_folder = diff
        .top_folders
        .iter()
        .find(|folder| folder.path == "docs/sub")
        .expect("docs/sub folder delta");
    assert_eq!(sub_folder.delta_bytes, 40_000);
    assert_eq!(diff.largest_files[0].path, "docs/grow.bin");
    assert_eq!(diff.largest_files[0].size, 120_000);

    // Subtree-restricted diff stays inside the subtree.
    let scoped = time_travel_diff(&fixture.vault, 1, 2, Some("docs"), 10).expect("scoped diff");
    assert!(scoped
        .entries
        .iter()
        .all(|entry| entry.path.starts_with("docs")));
    assert_eq!(scoped.removed, 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn reclaim_simulator_projects_retention_cleanup_tier_cost_and_fill() {
    let work = workdir("reclaim-sim");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let cleanup_root = work.join("cleanup");
    let outside = work.join("outside.txt");
    write(&cleanup_root.join("one.bin"), &doc_bytes(20, 100));
    write(&cleanup_root.join("two.bin"), &doc_bytes(21, 200));
    #[cfg(unix)]
    fs::hard_link(cleanup_root.join("one.bin"), cleanup_root.join("alias.bin")).expect("hardlink");
    write(&outside, &doc_bytes(22, 400));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, cleanup_root.join("link.out")).expect("symlink");
    }

    let clock = Arc::new(AtomicU64::new(T1));
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let captured = Arc::clone(&clock);
    vault.set_clock(move || captured.load(Ordering::SeqCst));
    let opts = SnapshotOptions {
        avg_chunk_size: Some(16_384),
        ..SnapshotOptions::default()
    };
    for (i, size) in [100_000usize, 200_000, 300_000].iter().enumerate() {
        write(&src.join("data.bin"), &doc_bytes(30 + i as u64, *size));
        vault
            .snapshot(&src, &format!("s{}", i + 1), &opts)
            .expect("snapshot");
        if i < 2 {
            clock.store(T1 + (i as u64 + 1) * DAY, Ordering::SeqCst);
        }
    }
    let now = T1 + 2 * DAY;
    #[allow(unused_mut)]
    let mut candidates = vec![
        CleanupCandidate::new("one.bin", "candidate"),
        CleanupCandidate::new("two.bin", "candidate"),
        CleanupCandidate::new("missing.bin", "gone"),
        CleanupCandidate::new(outside.display().to_string(), "outside"),
    ];
    #[cfg(unix)]
    {
        candidates.push(CleanupCandidate::new("alias.bin", "hardlink alias"));
        candidates.push(CleanupCandidate::new("link.out", "symlink"));
    }
    let options = ReclaimOptions {
        retention: RetentionPolicy {
            keep_latest: Some(1),
            ..RetentionPolicy::default()
        },
        cleanup_source: Some(cleanup_root.clone()),
        cleanup_candidates: candidates,
        tier_policy: Some(TierPolicy {
            hot_days: 0,
            warm_days: 0,
        }),
        now_ms: now,
        free_bytes: Some(1_000_000),
        capacity_bytes: Some(10_000_000),
        growth_window: Some(3),
    };
    let report = simulate_reclaim(&vault, &options).expect("simulate");
    assert_eq!(report.now_ms, now);

    assert!(report.retention.policy_applied);
    assert_eq!(report.retention.snapshots_total, 3);
    assert_eq!(report.retention.snapshots_kept, 1);
    assert_eq!(report.retention.snapshots_deleted, 2);
    assert_eq!(report.retention.kept_seqs, vec![3]);
    assert_eq!(report.retention.deleted_seqs, vec![1, 2]);
    assert!(report.retention.reclaimed_bytes_now > 0);
    assert_eq!(report.restore_epochs_affected, 2);
    assert_eq!(report.restore_epochs_remaining, 1);

    assert_eq!(
        report.cleanup.total_candidates,
        if cfg!(unix) { 6 } else { 4 }
    );
    assert_eq!(
        report.cleanup.eligible_count,
        if cfg!(unix) { 3 } else { 2 }
    );
    assert_eq!(report.cleanup.eligible_bytes, 300, "hardlink alias adds 0");
    assert_eq!(report.cleanup.missing_count, 1);
    assert_eq!(
        report.cleanup.rejected_count,
        if cfg!(unix) { 2 } else { 1 }
    );
    #[cfg(unix)]
    {
        let alias = report
            .cleanup
            .candidates
            .iter()
            .find(|candidate| candidate.path == "alias.bin")
            .expect("alias candidate");
        assert!(alias.hardlink_duplicate);
        assert_eq!(alias.reclaimable_bytes, 0);
    }
    assert!(report
        .cleanup
        .candidates
        .iter()
        .any(|candidate| candidate.path == "missing.bin" && candidate.status == "missing"));
    assert!(report
        .cleanup
        .candidates
        .iter()
        .any(|candidate| candidate.status == "outside_source"));
    #[cfg(unix)]
    assert!(report
        .cleanup
        .candidates
        .iter()
        .any(|candidate| candidate.status == "symlink"));

    let tier = report.tier.as_ref().expect("tier projection");
    assert!(tier.transitions > 0, "aged hot slabs move to the cold tier");
    assert!(tier.moved_bytes > 0);
    assert!(tier.after_monthly_usd <= tier.before_monthly_usd);

    assert_eq!(report.live_bytes_reclaimable_now, 300);
    assert_eq!(
        report.vault_bytes_reclaimable_now,
        report.retention.reclaimed_bytes_now
    );
    assert_eq!(
        report.total_bytes_reclaimable_now,
        300 + report.retention.reclaimed_bytes_now
    );
    assert_eq!(
        report.vault_bytes_reclaimable_deferred,
        report.retention.pending_reclaim_bytes
    );
    assert!(report.costs.monthly_savings_usd >= 0.0);
    assert!(report.costs.projected_monthly_usd <= report.costs.current_monthly_usd);

    assert_eq!(report.growth.len(), 1);
    let growth = &report.growth[0];
    assert_eq!(growth.first_seq, 1);
    assert_eq!(growth.last_seq, 3);
    assert_eq!(growth.snapshots, 3);
    assert_eq!(growth.bytes_grown, 200_000);
    assert_eq!(growth.elapsed_ms, 2 * DAY);
    assert!((growth.bytes_per_day - 100_000.0).abs() < 1e-6);
    assert_eq!(report.fill.free_bytes, Some(1_000_000));
    assert_eq!(report.fill.capacity_bytes, Some(10_000_000));
    assert!((report.fill.observed_bytes_per_day - 100_000.0).abs() < 1e-6);
    let days = report.fill.days_to_full.expect("days to full");
    assert!((days - 10.0).abs() < 1e-9, "days to full: {days}");

    // The simulation is read-only: no prune, no tier state, no move.
    assert_eq!(vault.snapshots().len(), 3);
    assert!(cleanup_root.join("one.bin").is_file());
    assert!(cleanup_root.join("two.bin").is_file());
    assert!(
        !vault_dir.join("tiers.json").exists(),
        "no tier overrides written"
    );

    // An empty retention policy keeps everything (never a wipe).
    let empty = simulate_reclaim(
        &vault,
        &ReclaimOptions {
            now_ms: now,
            ..ReclaimOptions::default()
        },
    )
    .expect("empty policy simulation");
    assert!(!empty.retention.policy_applied);
    assert_eq!(empty.retention.snapshots_kept, 3);
    assert_eq!(empty.retention.snapshots_deleted, 0);
    assert!(empty.retention.deleted_seqs.is_empty(), "expected empty");
    assert!(empty.tier.is_none());
}

#[test]
#[allow(clippy::too_many_lines)]
fn cleanup_plan_is_safe_and_requires_confirmed_execution() {
    let work = workdir("cleanup-safety");
    let source = work.join("source");
    let outside = work.join("outside.bin");
    write(&source.join("keep.txt"), b"keep");
    write(&source.join("victim.txt"), b"victim bytes");
    write(&source.join("sub/nested.txt"), b"nested victim bytes");
    write(&outside, &doc_bytes(40, 500));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, source.join("escape.link")).expect("symlink");
    fs::create_dir_all(source.join("adir")).expect("dir");

    let candidates = vec![
        CleanupCandidate::new("victim.txt", "test victim"),
        CleanupCandidate::new("sub/nested.txt", "nested victim"),
    ];
    let plan = build_cleanup_plan(&source, &candidates, "manual", None, None).expect("plan");
    assert_eq!(
        plan.files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        vec!["sub/nested.txt", "victim.txt"],
        "plan files sorted by relative path"
    );
    assert_eq!(plan.total_bytes, 12 + 19);
    assert!(!plan.plan_id.is_empty(), "expected empty");
    assert!(plan.backup_seq.is_none());
    assert_eq!(plan.selector, "manual");
    // Building the plan never touches files.
    assert_eq!(
        fs::read(source.join("victim.txt")).expect("read"),
        b"victim bytes"
    );
    assert!(source.join("sub/nested.txt").is_file());
    let again = build_cleanup_plan(&source, &candidates, "manual", None, None).expect("plan 2");
    assert_eq!(plan, again, "deterministic plan and plan_id");
    assert!(plan.files.iter().all(|file| !file.fingerprint.is_empty()));

    // Unsafe candidates are refused at plan-build time.
    let symlink_error = build_cleanup_plan(
        &source,
        &[CleanupCandidate::new("escape.link", "escape")],
        "manual",
        None,
        None,
    );
    #[cfg(unix)]
    assert!(matches!(symlink_error, Err(VaultError::InvalidInput(_))));
    #[cfg(not(unix))]
    let _ = symlink_error;
    assert!(matches!(
        build_cleanup_plan(
            &source,
            &[CleanupCandidate::new(
                outside.display().to_string(),
                "outside"
            )],
            "manual",
            None,
            None,
        ),
        Err(VaultError::InvalidInput(_))
    ));
    assert!(matches!(
        build_cleanup_plan(
            &source,
            &[CleanupCandidate::new("adir", "directory")],
            "manual",
            None,
            None,
        ),
        Err(VaultError::InvalidInput(_))
    ));
    assert!(matches!(
        build_cleanup_plan(
            &source,
            &[CleanupCandidate::new("nope.txt", "missing")],
            "manual",
            None,
            None,
        ),
        Err(VaultError::InvalidInput(_))
    ));

    let trash = work.join("trash");
    // No confirmation: refused, nothing moves, trash dir not created.
    let error = execute_cleanup_plan(&plan, None, Some(&trash), false).expect_err("no confirm");
    assert!(matches!(error, VaultError::InvalidInput(_)));
    assert!(source.join("victim.txt").is_file());
    assert!(!trash.exists());
    // Wrong confirmation: refused.
    let error =
        execute_cleanup_plan(&plan, Some("wrong"), Some(&trash), false).expect_err("wrong confirm");
    assert!(matches!(error, VaultError::InvalidInput(_)));
    assert!(source.join("victim.txt").is_file());
    // Tampered plan: integrity check fails before moving anything.
    let mut tampered = plan.clone();
    tampered.files[0].size += 1;
    let error = execute_cleanup_plan(&tampered, Some(&plan.plan_id), Some(&trash), false)
        .expect_err("tampered plan");
    assert!(matches!(error, VaultError::InvalidInput(_)));
    assert!(source.join("victim.txt").is_file());

    // Dry run validates and reports but touches nothing.
    let dry =
        execute_cleanup_plan(&plan, Some(&plan.plan_id), Some(&trash), true).expect("dry run");
    assert!(dry.dry_run);
    assert!(!dry.executed);
    assert_eq!(dry.moved.len(), 2);
    assert_eq!(dry.total_bytes, plan.total_bytes);
    assert!(!trash.exists());
    assert!(source.join("victim.txt").is_file());
    assert!(source.join("sub/nested.txt").is_file());

    // Explicit confirmation moves files to the trash directory (no deletion).
    let executed =
        execute_cleanup_plan(&plan, Some(&plan.plan_id), Some(&trash), false).expect("execute");
    assert!(executed.executed);
    assert!(!executed.dry_run);
    assert_eq!(executed.moved.len(), 2);
    assert_eq!(executed.total_bytes, plan.total_bytes);
    assert!(!source.join("victim.txt").exists());
    assert!(!source.join("sub/nested.txt").exists());
    assert!(source.join("keep.txt").is_file());
    assert_eq!(
        fs::read(trash.join("victim.txt")).expect("trashed"),
        b"victim bytes"
    );
    assert_eq!(
        fs::read(trash.join("nested.txt")).expect("trashed nested"),
        b"nested victim bytes"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cleanup_plan_rejects_changed_content_and_backs_up_before_trash() {
    let work = workdir("cleanup-backup");
    let vault_dir = work.join("vault");
    let source = work.join("source");
    write(&source.join("keep.txt"), b"keep");
    write(&source.join("victim.txt"), b"original victim");
    write(&source.join("second.txt"), b"second victim");

    // Backup-before-listing requires a vault; creating it leaves files alone.
    assert!(matches!(
        plan_cleanup_with_backup(
            None,
            &source,
            &[CleanupCandidate::new("victim.txt", "victim")],
            "manual",
            Some("pre-cleanup"),
        ),
        Err(VaultError::InvalidInput(_))
    ));

    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let candidates = vec![
        CleanupCandidate::new("victim.txt", "victim"),
        CleanupCandidate::new("second.txt", "second"),
    ];
    let plan = plan_cleanup_with_backup(
        Some(&mut vault),
        &source,
        &candidates,
        "manual",
        Some("pre-cleanup"),
    )
    .expect("plan with backup");
    assert_eq!(plan.backup_seq, Some(1));
    assert_eq!(plan.backup_tag.as_deref(), Some("pre-cleanup"));
    assert_eq!(vault.snapshots().len(), 1);
    assert!(source.join("victim.txt").is_file());
    assert!(source.join("second.txt").is_file());
    assert!(plan.notes.iter().any(|note| note.contains("snapshot #1")));

    // If a planned file changes after the plan is built, execution refuses
    // it and leaves every file in place (size mismatch path).
    let changed = plan.clone();
    write(&source.join("second.txt"), b"second victim CHANGED");
    let error = execute_cleanup_plan(
        &changed,
        Some(&plan.plan_id),
        Some(&work.join("trash")),
        false,
    )
    .expect_err("changed file");
    assert!(matches!(error, VaultError::InvalidInput(_)));
    assert!(source.join("victim.txt").is_file());
    assert!(source.join("second.txt").is_file());

    // Same-size, same-mtime content change is caught by the fingerprint.
    write(&source.join("second.txt"), b"second victim");
    let original_mtime = plan
        .files
        .iter()
        .find(|file| file.path == "second.txt")
        .expect("second")
        .mtime_ms;
    let same_len = plan
        .files
        .iter()
        .find(|file| file.path == "second.txt")
        .expect("second")
        .size as usize;
    let replacement = vec![b'Z'; same_len];
    write(&source.join("second.txt"), &replacement);
    {
        use std::fs::FileTimes;
        let file = fs::File::options()
            .write(true)
            .open(source.join("second.txt"))
            .expect("open for mtime");
        let time = std::time::UNIX_EPOCH + Duration::from_millis(original_mtime);
        file.set_times(FileTimes::new().set_modified(time))
            .expect("set mtime");
    }
    let error = execute_cleanup_plan(
        &changed,
        Some(&plan.plan_id),
        Some(&work.join("trash")),
        false,
    )
    .expect_err("changed fingerprint");
    assert!(matches!(error, VaultError::InvalidInput(_)));
    assert_eq!(
        fs::read(source.join("victim.txt")).expect("read"),
        b"original victim"
    );

    // Restore the original bytes, rebuild the plan, execute, then undo from
    // the vault backup snapshot.
    write(&source.join("second.txt"), b"second victim");
    let plan = plan_cleanup_with_backup(
        Some(&mut vault),
        &source,
        &candidates,
        "manual",
        Some("pre-cleanup-2"),
    )
    .expect("fresh plan with backup");
    let backup_seq = plan.backup_seq.expect("backup seq");
    assert_eq!(vault.snapshots().len(), 2);
    let trash = work.join("trash");
    let executed = execute_cleanup_plan(&plan, Some(&plan.plan_id), Some(&trash), false)
        .expect("execute confirmed");
    assert!(executed.executed);
    assert!(!source.join("victim.txt").exists());
    assert!(!source.join("second.txt").exists());
    assert!(trash.join("victim.txt").is_file());

    let restored_dir = work.join("restored");
    let restored =
        restore_cleanup_backup(&mut vault, &plan, &restored_dir, None, false).expect("vault undo");
    assert!(restored.files >= 3, "backup restored keep + two victims");
    assert_eq!(
        fs::read(restored_dir.join("victim.txt")).expect("restored victim"),
        b"original victim"
    );
    assert_eq!(
        fs::read(restored_dir.join("second.txt")).expect("restored second"),
        b"second victim"
    );
    assert_eq!(
        fs::read(restored_dir.join("keep.txt")).expect("restored keep"),
        b"keep"
    );
    assert_eq!(backup_seq, 2);

    // A plan without a backup cannot be undone from the vault.
    drop(vault);
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    let no_backup = build_cleanup_plan(
        &source,
        &[CleanupCandidate::new("keep.txt", "test")],
        "manual",
        None,
        None,
    )
    .expect("no-backup plan");
    let error =
        restore_cleanup_backup(&mut vault, &no_backup, &work.join("restored2"), None, false)
            .expect_err("no backup");
    assert!(matches!(error, VaultError::InvalidInput(_)));
}

#[test]
fn discovered_media_libraries_are_existing_and_scannable() {
    let work = workdir("media-libraries");
    let home = work.join("home");
    write(
        &home.join("Pictures/Photos Library.photoslibrary/originals/a.jpg"),
        b"jpg bytes",
    );
    write(&home.join("Music/Music/Media/track.bin"), b"music bytes");
    fs::create_dir_all(home.join("Music/Library")).expect("music folder");

    let libraries = discover_media_libraries(&home);
    let paths: Vec<&str> = libraries.iter().map(|lib| lib.path.as_str()).collect();
    let expected: Vec<String> = [
        home.join("Music"),
        home.join("Music/Music/Media"),
        home.join("Pictures"),
        home.join("Pictures/Photos Library.photoslibrary"),
    ]
    .iter()
    .map(|path| path.display().to_string())
    .collect();
    assert_eq!(
        paths,
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    assert_eq!(
        libraries.iter().map(|lib| lib.kind).collect::<Vec<_>>(),
        vec![
            MediaLibraryKind::Music,
            MediaLibraryKind::Music,
            MediaLibraryKind::Photos,
            MediaLibraryKind::Photos,
        ]
    );
    assert!(libraries.iter().all(|lib| lib.exists));
    assert_eq!(discover_media_libraries(&home), libraries);

    let report = discover_media_libraries_report(&home);
    assert_eq!(report.home, home.display().to_string());
    assert_eq!(report.libraries, libraries);

    // Each discovered library path feeds straight into `space scan`.
    let opts = ScanOptions {
        summary_depth: 1,
        top: 5,
        ..ScanOptions::default()
    };
    for library in &libraries {
        let scan = scan_directory(Path::new(&library.path), &opts).expect("scan library");
        assert!(
            scan.files >= 1 || scan.dirs >= 1,
            "scanned {}",
            library.path
        );
    }
    let _ = fs::remove_dir_all(&work);
}
