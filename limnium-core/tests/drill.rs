//! Automated restore fire drills (#112): deterministic selection,
//! isolated scratch restore, manifest content + metadata verification,
//! RPO/RTO reporting, cleanup, and corrupted/missing-slab detection.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::{run_drill, DrillOptions, SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-drill-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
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

fn scratch_entries(parent: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn drill_restores_samples_verifies_and_cleans_scratch() {
    let work = workdir("happy");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("docs")).expect("tree");
    let alpha_v1 = noise(48_000, 1);
    let beta = b"beta text document with enough bytes\n".repeat(400);
    std::fs::write(src.join("docs/alpha.bin"), &alpha_v1).expect("alpha");
    std::fs::write(src.join("beta.txt"), &beta).expect("beta");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(16 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "s1", &opts).expect("snapshot 1");

    // Second snapshot: alpha changes near the end and a new file appears.
    let mut alpha_v2 = alpha_v1.clone();
    let tail = alpha_v2.len() - 1024;
    alpha_v2[tail..].fill(0xAB);
    std::fs::write(src.join("docs/alpha.bin"), &alpha_v2).expect("alpha v2");
    std::fs::write(src.join("gamma.bin"), noise(20_000, 2)).expect("gamma");
    vault.snapshot(&src, "s2", &opts).expect("snapshot 2");

    let before_snapshots: Vec<u64> = vault.snapshots().iter().map(|s| s.seq).collect();
    let before_slabs: Vec<_> = vault.slab_ids();
    let before_status = vault.status().expect("status before");

    let scratch_parent = work.join("scratch");
    let options = DrillOptions {
        seq: Some(1),
        seed: 7,
        sample_count: 10,
        scratch_parent: Some(scratch_parent.clone()),
        ..DrillOptions::default()
    };
    let report = run_drill(&mut vault, &options).expect("drill 1");
    assert!(report.passed, "clean drill must pass: {report:?}");
    assert_eq!(report.snapshot, 1);
    assert_eq!(report.files_total, 2);
    assert_eq!(report.files_selected, 2);
    assert_eq!(report.files_passed, 2);
    assert_eq!(report.files_failed, 0);
    assert!(report.bytes_restored > 0);
    assert!(report.bytes_verified > 0);
    assert_eq!(report.drops_verified, report.drops_total);
    assert!(report.drops_total > 0);
    assert!(
        report.erofs_verification.verified,
        "EROFS export must self-verify: {report:?}"
    );
    assert!(report.erofs_verification.error.is_none(), "{report:?}");
    assert!(report.erofs_verification.entries >= 3, "{report:?}");
    assert_eq!(
        report.erofs_verification.sha256.as_deref().map(str::len),
        Some(64),
        "{report:?}"
    );
    assert!(report.scratch_cleaned);
    assert!(report.scratch_path.is_none());
    assert!(report.error.is_none());
    assert_eq!(report.rto_ms, report.duration_ms);
    assert!(report.rpo_compliant, "no RPO target → compliant");
    assert!(report.rto_ok, "no RTO target → ok");
    let paths: Vec<&str> = report.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"docs/alpha.bin"), "{paths:?}");
    assert!(paths.contains(&"beta.txt"), "{paths:?}");
    for file in &report.files {
        assert!(file.passed, "{file:?}");
        assert!(file.restored, "{file:?}");
        assert!(file.content_verified, "{file:?}");
        assert!(file.metadata_verified, "{file:?}");
        assert!(file.blake3.is_some(), "{file:?}");
        assert_eq!(file.blake3, file.expected_blake3, "{file:?}");
        assert!(file.errors.is_empty(), "{file:?}");
    }
    assert!(
        scratch_entries(&scratch_parent).is_empty(),
        "the scratch directory must be removed after the drill"
    );

    // Deterministic selection: same seed and sample count → same paths.
    let a = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(2),
            seed: 11,
            sample_count: 2,
            scratch_parent: Some(scratch_parent.clone()),
            ..DrillOptions::default()
        },
    )
    .expect("drill a");
    let b = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(2),
            seed: 11,
            sample_count: 2,
            scratch_parent: Some(scratch_parent.clone()),
            ..DrillOptions::default()
        },
    )
    .expect("drill b");
    assert_eq!(
        a.files.iter().map(|f| &f.path).collect::<Vec<_>>(),
        b.files.iter().map(|f| &f.path).collect::<Vec<_>>(),
        "same seed selects the same files"
    );
    assert!(a.passed && b.passed, "{a:?} {b:?}");
    assert_eq!(
        a.erofs_verification.sha256, b.erofs_verification.sha256,
        "EROFS export checksum must be deterministic"
    );

    // Drill never mutates vault state or the source tree.
    let after_snapshots: Vec<u64> = vault.snapshots().iter().map(|s| s.seq).collect();
    assert_eq!(before_snapshots, after_snapshots);
    assert_eq!(before_slabs, vault.slab_ids());
    let after_status = vault.status().expect("status after");
    assert_eq!(before_status.snapshots, after_status.snapshots);
    assert_eq!(before_status.slabs, after_status.slabs);
    assert_eq!(before_status.slab_bytes, after_status.slab_bytes);
    assert_eq!(
        std::fs::read(src.join("docs/alpha.bin")).expect("alpha"),
        alpha_v2
    );
    assert_eq!(std::fs::read(src.join("beta.txt")).expect("beta"), beta);
    assert!(
        scratch_entries(&scratch_parent).is_empty(),
        "no scratch left behind by repeated drills"
    );
    // Reports are serializable JSON evidence.
    let json = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(json["passed"], true);
    assert!(json["rpo_age_ms"].is_u64(), "{json}");
    assert!(json["rto_ms"].is_u64(), "{json}");
    assert!(json["files"].is_array(), "{json}");
    assert!(json["scratch_cleaned"].is_boolean(), "{json}");
    assert_eq!(json["erofs_verification"]["verified"], true, "{json}");
    assert_eq!(json["erofs_verified"], true, "{json}");
    assert_eq!(
        json["erofs_verification"]["sha256"].as_str().map(str::len),
        Some(64),
        "{json}"
    );
    assert!(
        json["erofs_verification"]["bytes"].as_u64().unwrap_or(0) > 0,
        "{json}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn drill_detects_corrupted_and_missing_slabs() {
    let work = workdir("corrupt");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("alpha.bin"), noise(40_000, 3)).expect("alpha");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions::default();
    vault.snapshot(&src, "s1", &opts).expect("snapshot 1");
    let alpha_slab = vault.slab_paths().expect("slab paths");
    assert!(!alpha_slab.is_empty(), "snapshot 1 must write a slab");
    let alpha_path = alpha_slab[0].1.clone();
    let alpha_bytes = std::fs::read(&alpha_path).expect("read alpha slab");

    // Snapshot 2 contains only a new file (alpha removed), backed by a
    // different slab so corruption of snapshot 1's slab cannot affect it.
    std::fs::remove_file(src.join("alpha.bin")).expect("remove alpha");
    std::fs::write(src.join("beta.bin"), noise(40_000, 4)).expect("beta");
    vault.snapshot(&src, "s2", &opts).expect("snapshot 2");

    let scratch_parent = work.join("scratch");
    let options = |seq: u64| DrillOptions {
        seq: Some(seq),
        seed: 5,
        sample_count: 10,
        scratch_parent: Some(scratch_parent.clone()),
        ..DrillOptions::default()
    };

    let clean1 = run_drill(&mut vault, &options(1)).expect("clean drill 1");
    assert!(clean1.passed, "{clean1:?}");
    let clean2 = run_drill(&mut vault, &options(2)).expect("clean drill 2");
    assert!(clean2.passed, "{clean2:?}");

    // Corrupt a byte in the middle of snapshot 1's slab.
    let mut damaged = alpha_bytes.clone();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0xFF;
    std::fs::write(&alpha_path, &damaged).expect("corrupt slab");

    let failed = run_drill(&mut vault, &options(1)).expect("corrupt drill report");
    assert!(
        !failed.passed,
        "corrupted slab must fail the drill: {failed:?}"
    );
    assert!(failed.files_failed >= 1, "{failed:?}");
    assert!(
        !failed.files[0].content_verified || !failed.files[0].errors.is_empty(),
        "expected empty"
    );
    assert!(
        failed.files.iter().any(|file| !file.errors.is_empty()),
        "failure must name the error: {failed:?}"
    );
    assert!(failed.scratch_cleaned, "scratch cleanup holds on failure");
    assert!(
        scratch_entries(&scratch_parent).is_empty(),
        "expected empty"
    );

    // Snapshot 2's slab was untouched: its drill still passes.
    let still_clean = run_drill(&mut vault, &options(2)).expect("drill 2 after corruption");
    assert!(still_clean.passed, "{still_clean:?}");

    // Missing slab: delete snapshot 1's slab file entirely.
    std::fs::write(&alpha_path, &alpha_bytes).expect("restore slab bytes");
    std::fs::remove_file(&alpha_path).expect("remove slab");
    let missing = run_drill(&mut vault, &options(1)).expect("missing drill report");
    assert!(
        !missing.passed,
        "missing slab must fail the drill: {missing:?}"
    );
    assert!(missing.files_failed >= 1, "{missing:?}");
    assert!(
        missing
            .files
            .iter()
            .any(|file| file.errors.iter().any(|error| {
                let lower = error.to_ascii_lowercase();
                lower.contains("absent")
                    || lower.contains("no such file")
                    || lower.contains("corrupt")
                    || lower.contains("not found")
            })),
        "missing slab error must be explicit: {missing:?}"
    );
    assert!(missing.scratch_cleaned);
    assert!(
        !missing.erofs_verification.verified,
        "EROFS self-verification must also fail on the missing slab: {missing:?}"
    );
    assert!(missing.erofs_verification.error.is_some(), "{missing:?}");
    assert!(
        scratch_entries(&scratch_parent).is_empty(),
        "expected empty"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(unix)]
#[test]
fn drill_erofs_verification_covers_nested_symlinks_and_hardlinks() {
    let work = workdir("erofs-links");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("nested/deep")).expect("tree");
    std::fs::write(src.join("nested/deep/file.bin"), noise(24_000, 21)).expect("file");
    std::os::unix::fs::symlink("deep/file.bin", src.join("nested/link.bin")).expect("symlink");
    std::fs::hard_link(
        src.join("nested/deep/file.bin"),
        src.join("nested/hard.bin"),
    )
    .expect("hardlink");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "links", &SnapshotOptions::default())
        .expect("snapshot");
    let scratch_parent = work.join("scratch");
    let options = DrillOptions {
        seq: Some(1),
        seed: 3,
        sample_count: 10,
        scratch_parent: Some(scratch_parent),
        ..DrillOptions::default()
    };
    let first = run_drill(&mut vault, &options).expect("drill");
    assert!(first.passed, "{first:?}");
    let erofs = &first.erofs_verification;
    assert!(erofs.verified, "{erofs:?}");
    assert!(erofs.error.is_none(), "{erofs:?}");
    assert_eq!(erofs.entries, 6, "{erofs:?}");
    assert_eq!(erofs.inodes, 5, "the hard link shares one inode: {erofs:?}");
    assert_eq!(erofs.sha256.as_deref().map(str::len), Some(64));
    let json = serde_json::to_value(&first).expect("serialize report");
    assert_eq!(json["erofs_verification"]["verified"], true, "{json}");
    assert_eq!(json["erofs_verified"], true, "{json}");
    assert_eq!(json["erofs_verification"]["entries"], 6, "{json}");

    // Re-running the drill produces the same EROFS image checksum.
    let second = run_drill(&mut vault, &options).expect("drill again");
    assert!(second.passed, "{second:?}");
    assert_eq!(second.erofs_verification.sha256, erofs.sha256);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn drill_reports_rpo_rto_targets_and_refuses_scratch_inside_vault() {
    let work = workdir("rpo");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("data.bin"), noise(16_000, 9)).expect("data");

    let now = Arc::new(AtomicU64::new(1_800_000_000_000));
    let clock = Arc::clone(&now);
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.set_clock(move || clock.load(Ordering::Relaxed));
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    now.fetch_add(10_000, Ordering::Relaxed);

    let scratch_parent = work.join("scratch");
    let report = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(1),
            seed: 1,
            sample_count: 1,
            scratch_parent: Some(scratch_parent.clone()),
            rpo_target_ms: Some(5_000),
            rto_target_ms: Some(u64::MAX),
            ..DrillOptions::default()
        },
    )
    .expect("drill rpo target");
    assert_eq!(report.rpo_age_ms, 10_000);
    assert_eq!(report.rpo_target_ms, Some(5_000));
    assert!(!report.rpo_compliant, "snapshot older than RPO target");
    assert!(report.rto_ok);
    assert!(!report.passed, "RPO breach must fail the drill");
    assert_eq!(report.files_passed, 1, "file restore itself is clean");
    assert!(report.scratch_cleaned);

    let within = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(1),
            seed: 1,
            sample_count: 1,
            scratch_parent: Some(scratch_parent.clone()),
            rpo_target_ms: Some(20_000),
            ..DrillOptions::default()
        },
    )
    .expect("drill within rpo");
    assert!(within.rpo_compliant);
    assert!(within.passed, "{within:?}");

    let err = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(1),
            seed: 1,
            sample_count: 1,
            scratch_parent: Some(vault_dir.join("scratch")),
            ..DrillOptions::default()
        },
    )
    .expect_err("scratch inside the vault must be refused");
    assert!(
        matches!(&err, VaultError::Corrupt(message) if message.contains("outside the vault")),
        "{err:?}"
    );
    assert!(!vault_dir.join("scratch").exists(), "no directory created");

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn drill_keeps_scratch_only_when_requested() {
    let work = workdir("keep");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("data.bin"), noise(16_000, 10)).expect("data");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");

    let scratch_parent = work.join("scratch");
    let report = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(1),
            seed: 1,
            sample_count: 1,
            scratch_parent: Some(scratch_parent.clone()),
            keep_scratch: true,
            ..DrillOptions::default()
        },
    )
    .expect("drill keep");
    assert!(report.passed, "{report:?}");
    assert!(!report.scratch_cleaned);
    let kept = report.scratch_path.expect("kept scratch path");
    let restored = Path::new(&kept).join("data.bin");
    assert_eq!(
        std::fs::read(&restored).expect("kept restored file"),
        noise(16_000, 10)
    );
    let _ = std::fs::remove_dir_all(&work);
}
