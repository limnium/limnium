//! Bounded-memory batch backup orchestration (#344): calibrated plan,
//! cumulative staged snapshots with carry-forward into one complete final
//! snapshot, exact-path restoration, exclusions, crash-safe manifest
//! persistence, orphan cleanup and resume.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::batching::{
    execute_batch_backup, find_resumable_batch_manifest, plan_batch_backup, save_batch_manifest,
    BatchBackupOptions, BatchRunStatus, BatchStatus,
};
use limnium_core::exclusions::ExclusionRules;
use limnium_core::policy::SNAPSHOT_MEMORY_OVERHEAD_BYTES;
use limnium_core::{SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-bounded-backup-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn payload(seed: u64, len: usize) -> Vec<u8> {
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    let mut state = mix(seed ^ 0xD1B5_4A32_D192_ED03);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_B1C5);
        out.extend_from_slice(&mix(state).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn collect_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                walk(root, &path, out);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).expect("read"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn staging_dirs(parent: &Path) -> Vec<PathBuf> {
    fs::read_dir(parent)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.is_dir()
                        && path
                            .file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.starts_with(limnium_core::STAGING_DIR_PREFIX))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn multi_batch_options(budget: u64) -> BatchBackupOptions {
    BatchBackupOptions {
        memory_budget_bytes: Some(budget),
        target_batch_bytes: None,
        exclusions: ExclusionRules::default(),
        max_entries: 100_000,
    }
}

#[test]
fn plan_executes_batches_preserving_exact_paths_and_manifest_roundtrip() {
    let work = workdir("plan-execute");
    let _guard = Guard(work.clone());
    let source = work.join("source");
    for (dir, count) in [("A", 4u64), ("B", 4u64), ("C", 4u64)] {
        for i in 0..count {
            write(
                &source.join(dir).join(format!("file{i}.bin")),
                &payload(i + 100 * dir.len() as u64, 4096),
            );
        }
    }
    fs::create_dir_all(source.join("EmptyDir")).expect("empty dir");

    // Each 4-file directory's calibrated worst case is
    // 2*16384 + 4*8192 = 65536 bytes above the fixed overhead; the
    // budget allows one directory per batch (plus EmptyDir with C).
    let budget = SNAPSHOT_MEMORY_OVERHEAD_BYTES + 80_000;
    let options = multi_batch_options(budget);
    let mut manifest = plan_batch_backup(&source, "movies", &options).expect("plan");
    assert_eq!(manifest.batches.len(), 3, "{manifest:#?}");
    assert_eq!(manifest.total_files, 12);
    assert_eq!(manifest.total_logical_bytes, 12 * 4096);
    for entry in &manifest.batches {
        assert_eq!(entry.status, BatchStatus::Pending);
        assert!(entry.seq.is_none());
        assert!(entry.worst_case_memory_bytes <= budget, "{entry:#?}");
        assert!(entry.logical_bytes <= 16_384, "{entry:#?}");
        assert!(!entry.roots.is_empty(), "{entry:#?}");
    }
    assert_eq!(manifest.batches[0].tag, "movies-part1");
    assert_eq!(manifest.batches[1].tag, "movies-part2");
    assert_eq!(manifest.batches[2].tag, "movies");
    assert!(manifest.batches[0].roots.contains(&"A".to_string()));
    assert!(manifest.batches[1].roots.contains(&"B".to_string()));
    assert!(manifest.batches[2].roots.contains(&"EmptyDir".to_string()));

    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    let snapshot_options = SnapshotOptions {
        memory_budget_bytes: Some(budget),
        ..SnapshotOptions::default()
    };
    let mut events = Vec::new();
    let snapshots = execute_batch_backup(
        &mut vault,
        &source,
        &mut manifest,
        &snapshot_options,
        &mut |_| true,
        &mut |event| events.push(event.clone()),
    )
    .expect("execute batches");
    assert_eq!(snapshots.len(), 3);
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|event| !event.skipped_resume));
    assert_eq!(manifest.status, BatchRunStatus::Complete);
    assert_eq!(manifest.final_seq, snapshots.last().map(|entry| entry.seq));
    assert!(manifest
        .batches
        .iter()
        .all(|entry| entry.status == BatchStatus::Committed && entry.seq.is_some()));
    assert!(
        manifest.staging_root.is_none(),
        "staging cleaned after final"
    );
    assert!(
        staging_dirs(&work).is_empty(),
        "no staging mirror left behind"
    );

    let manifest_path = limnium_core::batch_manifest_path(vault.dir(), &manifest.batch_id);
    assert!(manifest_path.is_file(), "manifest persisted");
    let persisted: limnium_core::BatchBackupManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_path).expect("read manifest"))
            .expect("manifest json");
    assert_eq!(persisted, manifest);
    let roundtrip: limnium_core::BatchBackupManifest =
        serde_json::from_str(&serde_json::to_string(&manifest).expect("serialize"))
            .expect("deserialize");
    assert_eq!(roundtrip, manifest);
    assert!(
        find_resumable_batch_manifest(vault.dir(), &source, "movies", &options)
            .expect("find resumable")
            .is_none(),
        "completed manifest is not resumable"
    );

    // The final snapshot is complete: carry-forward from the earlier
    // batches restored every file at its full source-relative path.
    let final_seq = manifest.final_seq.expect("final seq");
    let out = work.join("restored-final");
    vault
        .restore(final_seq, None, &out, false)
        .expect("restore final");
    assert_eq!(collect_files(&out), collect_files(&source));
    assert!(out.join("EmptyDir").is_dir());

    // Intermediate checkpoints contain only their batch prefix.
    let first_out = work.join("restored-first");
    vault
        .restore(
            manifest.batches[0].seq.expect("seq"),
            None,
            &first_out,
            false,
        )
        .expect("restore first");
    let first_files = collect_files(&first_out);
    assert_eq!(first_files.len(), 4);
    assert!(first_files.keys().all(|path| path.starts_with("A/")));
}

#[test]
fn user_exclusions_are_applied_before_staging() {
    let work = workdir("exclusions");
    let _guard = Guard(work.clone());
    let source = work.join("source");
    for dir in ["A", "B", "C"] {
        write(
            &source.join(dir).join("data.bin"),
            &payload(u64::from(dir.as_bytes()[0]), 8192),
        );
    }
    write(&source.join("skip.tmp"), b"excluded by glob");
    let budget = SNAPSHOT_MEMORY_OVERHEAD_BYTES + 60_000;
    let options = BatchBackupOptions {
        exclusions: ExclusionRules::from_patterns(["*.tmp", "B"]),
        ..multi_batch_options(budget)
    };
    let mut manifest = plan_batch_backup(&source, "exc", &options).expect("plan");
    assert!(!manifest.batches.iter().any(|batch| batch
        .roots
        .iter()
        .any(|root| root == "B" || root == "skip.tmp")));
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    execute_batch_backup(
        &mut vault,
        &source,
        &mut manifest,
        &SnapshotOptions {
            memory_budget_bytes: Some(budget),
            ..SnapshotOptions::default()
        },
        &mut |_| true,
        &mut |_| {},
    )
    .expect("execute");
    let out = work.join("restored");
    vault
        .restore(manifest.final_seq.expect("final"), None, &out, false)
        .expect("restore");
    let restored = collect_files(&out);
    assert_eq!(
        restored.keys().cloned().collect::<Vec<_>>(),
        vec!["A/data.bin".to_string(), "C/data.bin".to_string()]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn batch_failure_cleans_orphans_and_resumes_to_completion() {
    let work = workdir("resume-abort");
    let _guard = Guard(work.clone());
    let source = work.join("source");
    for dir in ["A", "B", "C"] {
        write(
            &source.join(dir).join("data.bin"),
            &payload(u64::from(dir.as_bytes()[0]), 4096),
        );
    }
    let budget = SNAPSHOT_MEMORY_OVERHEAD_BYTES + 24_000;
    let options = multi_batch_options(budget);
    let mut manifest = plan_batch_backup(&source, "resume", &options).expect("plan");
    assert_eq!(manifest.batches.len(), 3, "{manifest:#?}");

    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    // Simulate leftovers from an interrupted engine write (an
    // unregistered slab and atomic temp file).
    let fake_slab = vault_dir.join("slab-9999-deadbeef.bin");
    let fake_temp = vault_dir.join(".slab-9999-deadbeef.bin.77-0-1.tmp");
    fs::write(&fake_slab, b"unregistered orphan slab").expect("fake slab");
    fs::write(&fake_temp, b"interrupted temp").expect("fake temp");

    // Simulate a batch whose staging fails because a file vanished
    // after planning. The failure path cleans orphans and persists a
    // resumable failed manifest with the staging mirror kept.
    let original_roots = manifest.batches[0].roots.clone();
    manifest.batches[0].roots = vec!["missing-after-plan.bin".to_string()];
    let good_options = SnapshotOptions {
        memory_budget_bytes: Some(budget),
        ..SnapshotOptions::default()
    };
    let error = execute_batch_backup(
        &mut vault,
        &source,
        &mut manifest,
        &good_options,
        &mut |_| true,
        &mut |_| {},
    )
    .expect_err("missing staged root must fail the batch");
    assert!(
        matches!(error, VaultError::Io(_) | VaultError::InvalidInput(_)),
        "{error}"
    );
    assert_eq!(manifest.status, BatchRunStatus::Failed);
    assert_eq!(manifest.batches[0].status, BatchStatus::Failed);
    assert!(manifest.batches[0].error.is_some());
    assert!(manifest.staging_root.is_some(), "staging kept for resume");
    assert!(!fake_slab.exists(), "orphan slab swept before the run");
    assert!(!fake_temp.exists(), "orphan temp swept before the run");
    assert!(manifest
        .warnings
        .iter()
        .any(|warning| warning.contains("cleaned")));

    // The failed manifest is resumable while its staging mirror
    // exists; fixing the planned root lets it complete.
    let resumable = find_resumable_batch_manifest(&vault_dir, &source, "resume", &options)
        .expect("find resumable")
        .expect("failed run is resumable");
    assert_eq!(resumable.batch_id, manifest.batch_id);
    let mut resumed = resumable;
    resumed.batches[0].roots = original_roots;
    let snapshots = execute_batch_backup(
        &mut vault,
        &source,
        &mut resumed,
        &good_options,
        &mut |_| true,
        &mut |_| {},
    )
    .expect("resume succeeds");
    assert_eq!(snapshots.len(), 3);
    assert_eq!(resumed.status, BatchRunStatus::Complete);
    assert_eq!(vault.snapshots().len(), 3);
    let out = work.join("restored");
    vault
        .restore(resumed.final_seq.expect("final"), None, &out, false)
        .expect("restore final");
    assert_eq!(collect_files(&out), collect_files(&source));

    // Re-executing a completed manifest is idempotent: every batch is
    // skipped as already committed and no duplicate snapshot appears.
    let mut events = Vec::new();
    let snapshots_again = execute_batch_backup(
        &mut vault,
        &source,
        &mut resumed,
        &good_options,
        &mut |_| true,
        &mut |event| events.push(event.clone()),
    )
    .expect("completed manifest replays skipped");
    assert_eq!(snapshots_again.len(), 3);
    assert!(events.iter().all(|event| event.skipped_resume));
    assert_eq!(vault.snapshots().len(), 3, "no duplicate snapshots");

    // A failed manifest whose staging mirror vanished is not resumed;
    // the next run starts fresh instead of risking a carry-forward
    // miss on a lost mirror.
    let work2 = workdir("resume-no-stage");
    let _guard2 = Guard(work2.clone());
    let source2 = work2.join("source");
    for dir in ["A", "B", "C"] {
        write(&source2.join(dir).join("data.bin"), &payload(7, 4096));
    }
    let vault_dir2 = work2.join("vault");
    let mut vault2 = Vault::open(&vault_dir2).expect("open vault 2");
    let mut manifest2 = plan_batch_backup(&source2, "gone", &options).expect("plan 2");
    manifest2.batches[0].roots = vec!["missing.bin".to_string()];
    let _ = execute_batch_backup(
        &mut vault2,
        &source2,
        &mut manifest2,
        &good_options,
        &mut |_| true,
        &mut |_| {},
    )
    .expect_err("fails");
    if let Some(staging) = manifest2.staging_root.as_deref() {
        fs::remove_dir_all(staging).expect("remove staging");
    }
    assert!(
        find_resumable_batch_manifest(&vault_dir2, &source2, "gone", &options)
            .expect("find")
            .is_none(),
        "missing staging mirror must not resume"
    );
}

#[test]
fn small_source_plans_a_single_whole_source_batch() {
    let work = workdir("small");
    let _guard = Guard(work.clone());
    let source = work.join("source");
    write(&source.join("docs/a.txt"), b"hello");
    let options = BatchBackupOptions {
        memory_budget_bytes: Some(8 * 1024 * 1024 * 1024),
        ..BatchBackupOptions::default()
    };
    let manifest = plan_batch_backup(&source, "small", &options).expect("plan");
    assert_eq!(manifest.batches.len(), 1);
    assert_eq!(manifest.batches[0].tag, "small");
    assert_eq!(manifest.batches[0].roots.len(), 0);
    assert_eq!(manifest.total_files, 1);
}

#[test]
fn oversized_single_file_is_refused_with_actionable_guidance() {
    let work = workdir("oversized-file");
    let _guard = Guard(work.clone());
    let source = work.join("source");
    // 8 KiB file vs a calibrated budget whose safe logical size is
    // below 8 KiB and whose per-file overhead leaves no room.
    write(&source.join("huge.bin"), &vec![1u8; 8192]);
    let budget = SNAPSHOT_MEMORY_OVERHEAD_BYTES + 8_000;
    let options = BatchBackupOptions {
        memory_budget_bytes: Some(budget),
        ..BatchBackupOptions::default()
    };
    let error = plan_batch_backup(&source, "oversized", &options).expect_err("file too large");
    let message = error.to_string();
    assert!(message.contains("huge.bin"), "{message}");
    assert!(message.contains("--memory-budget"), "{message}");
    // Saving a manifest helper stays usable for external callers.
    let mut manifest = plan_batch_backup(&source, "oversized", &BatchBackupOptions::default())
        .expect("default budget fits");
    manifest.status = BatchRunStatus::InProgress;
    let vault_dir = work.join("vault");
    fs::create_dir_all(&vault_dir).expect("vault dir");
    let path = save_batch_manifest(&vault_dir, &manifest).expect("save manifest");
    assert!(path.is_file());
}
