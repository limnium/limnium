#![allow(clippy::too_many_lines)]

//! Fresh-machine migration planner and verifier tests (#342).

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::{
    plan_migration, verify_migration_plan, MigrationPlanOptions, MigrationVerifyOptions, Vault,
};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-migration-planner-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

#[test]
fn migration_plan_separates_data_cruft_secrets_and_verifies_target() {
    let work = workdir("plan-verify");
    let source = work.join("source");
    write(&source.join("Documents/report.txt"), b"report data");
    write(&source.join("Documents/empty.txt"), b"");
    write(&source.join("Desktop/note.txt"), b"desktop note");
    write(&source.join("Documents/secret.pdf.icloud"), b"placeholder");
    write(&source.join("project/node_modules/pkg.js"), b"module");
    write(&source.join("project/src/main.rs"), b"fn main() {}");
    write(&source.join("Library/Mail/Inbox.mbox"), b"mail bytes");
    write(&source.join("Library/Caches/cache.bin"), b"cache");
    write(&source.join(".ssh/id_ed25519"), b"private key bytes");
    write(&source.join("Documents/.env"), b"TOKEN=secret");
    write(&source.join("certs/dev.p12"), b"certificate bytes");
    #[cfg(unix)]
    std::os::unix::fs::symlink("report.txt", source.join("Documents/link.txt")).expect("symlink");

    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(
            &source,
            "mac2021",
            &limnium_core::SnapshotOptions::default(),
        )
        .expect("snapshot");

    let plan = plan_migration(
        &vault,
        &MigrationPlanOptions {
            snapshot_seqs: vec![1],
            ..MigrationPlanOptions::default()
        },
    )
    .expect("plan");
    assert_eq!(plan.version, limnium_core::MIGRATION_PLAN_VERSION);
    assert_eq!(plan.sources.len(), 1);
    assert_eq!(plan.sources[0].seq, 1);
    assert!(!plan.sources[0].recovered);
    assert!(!plan.truncated);

    let restore_paths: Vec<&str> = plan.restore.iter().map(|e| e.path.as_str()).collect();
    assert!(restore_paths.contains(&"Documents/report.txt"));
    assert!(restore_paths.contains(&"Documents/empty.txt"));
    assert!(restore_paths.contains(&"Desktop/note.txt"));
    assert!(restore_paths.contains(&"project/src/main.rs"));
    #[cfg(unix)]
    assert!(restore_paths.contains(&"Documents/link.txt"));
    assert!(!restore_paths.iter().any(|p| p.starts_with("Library/")));
    assert!(!restore_paths.iter().any(|p| p.contains("node_modules")));
    assert!(!restore_paths.iter().any(|p| p.ends_with(".icloud")));
    assert!(!restore_paths.iter().any(|p| p.starts_with(".ssh/")));
    assert!(!restore_paths.contains(&"Documents/.env"));

    let secret_paths: Vec<&str> = plan.secrets.iter().map(|e| e.path.as_str()).collect();
    assert!(secret_paths.contains(&".ssh/id_ed25519"));
    assert!(secret_paths.contains(&"Documents/.env"));
    assert!(secret_paths.contains(&"certs/dev.p12"));
    assert_eq!(plan.secret_categories.get("ssh"), Some(&1));
    assert_eq!(plan.secret_categories.get("credentials"), Some(&1));
    assert_eq!(plan.secret_categories.get("certificate-key"), Some(&1));

    assert_eq!(
        plan.exclusions.by_reason.get("icloud-placeholder"),
        Some(&1)
    );
    assert!(plan
        .exclusions
        .by_reason
        .get("cache-build")
        .is_some_and(|count| *count >= 1));
    assert!(plan
        .exclusions
        .by_reason
        .get("app-library")
        .is_some_and(|count| *count >= 2));
    assert!(plan
        .exclusions
        .native_data
        .iter()
        .any(|path| path.as_str() == "Library/Mail"));
    assert!(plan
        .warnings
        .iter()
        .any(|warning| warning.contains("native app-managed")));
    assert!(plan
        .warnings
        .iter()
        .any(|warning| warning.contains("secret/credential")));
    assert_ne!(plan.checklists.secrets.len(), 0);
    assert_ne!(plan.checklists.restore.len(), 0);

    let json = serde_json::to_string(&plan).expect("serialize plan");
    let parsed: limnium_core::MigrationPlan = serde_json::from_str(&json).expect("parse plan");
    assert_eq!(parsed, plan);

    // Build a target containing a copy of every restore entry.
    let target = work.join("target");
    fs::create_dir_all(&target).expect("target");
    for entry in &plan.restore {
        let src = source.join(&entry.path);
        let dst = target.join(&entry.path);
        match entry.kind.as_str() {
            "directory" => fs::create_dir_all(&dst).expect("dir"),
            "symlink" => {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent).expect("parent");
                }
                let link = fs::read_link(&src).expect("read link");
                #[cfg(unix)]
                std::os::unix::fs::symlink(link, &dst).expect("copy symlink");
                #[cfg(not(unix))]
                let _ = (link, &dst);
            }
            "file" => {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent).expect("parent");
                }
                fs::copy(&src, &dst).expect("copy");
            }
            other => panic!("unexpected kind {other}"),
        }
    }

    let report = verify_migration_plan(
        &mut vault,
        &plan,
        &target,
        &MigrationVerifyOptions {
            hash_sample: 64,
            full_hash: false,
        },
    )
    .expect("verify");
    assert!(report.ok, "verify report: {report:?}");
    assert_eq!(report.missing, Vec::<String>::new());
    assert_eq!(
        report.mismatches,
        Vec::<limnium_core::MigrationVerifyMismatch>::new()
    );
    assert!(report.files_ok >= 4);
    assert!(report.directories_ok >= 1);
    #[cfg(unix)]
    assert!(report.symlinks_ok >= 1);
    assert_eq!(report.hashed_files, report.files_ok);
    assert_eq!(report.secrets_present, Vec::<String>::new());

    // Same-size corruption is caught by full hashing.
    fs::write(target.join("Documents/report.txt"), b"REPORT DATA").expect("corrupt");
    let corrupt = verify_migration_plan(
        &mut vault,
        &plan,
        &target,
        &MigrationVerifyOptions {
            hash_sample: 64,
            full_hash: true,
        },
    )
    .expect("verify corrupt");
    assert!(!corrupt.ok);
    assert!(corrupt
        .mismatches
        .iter()
        .any(|mismatch| mismatch.path == "Documents/report.txt"));

    // Missing file and present secret are reported honestly.
    fs::remove_file(target.join("Desktop/note.txt")).expect("remove");
    write(&target.join(".ssh/id_ed25519"), b"restored secret");
    let partial = verify_migration_plan(
        &mut vault,
        &plan,
        &target,
        &MigrationVerifyOptions::default(),
    )
    .expect("verify partial");
    assert!(!partial.ok);
    assert!(partial
        .missing
        .iter()
        .any(|path| path == "Desktop/note.txt"));
    assert!(partial
        .secrets_present
        .iter()
        .any(|path| path == ".ssh/id_ed25519"));
}

#[test]
fn migration_plan_supports_include_exclude_overrides_and_truncation() {
    let work = workdir("overrides");
    let source = work.join("source");
    write(&source.join("project/build/out.txt"), b"artifact");
    write(&source.join("Documents/private/a.txt"), b"private");
    write(&source.join("Documents/public/b.txt"), b"public");
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(
            &source,
            "mac2021",
            &limnium_core::SnapshotOptions::default(),
        )
        .expect("snapshot");

    let plan = plan_migration(
        &vault,
        &MigrationPlanOptions {
            snapshot_seqs: vec![1],
            include_paths: vec!["project/build".to_string()],
            exclude_paths: vec!["Documents/private".to_string()],
            max_entries: 100,
        },
    )
    .expect("plan");
    let restore: Vec<&str> = plan.restore.iter().map(|e| e.path.as_str()).collect();
    assert!(restore.contains(&"project/build/out.txt"));
    assert!(restore.contains(&"Documents/public/b.txt"));
    assert!(!restore.iter().any(|p| p.starts_with("Documents/private")));
    assert!(plan
        .exclusions
        .by_reason
        .get("explicit")
        .is_some_and(|count| *count >= 1));

    let truncated = plan_migration(
        &vault,
        &MigrationPlanOptions {
            snapshot_seqs: vec![1],
            max_entries: 1,
            ..MigrationPlanOptions::default()
        },
    )
    .expect("truncated plan");
    assert!(truncated.truncated);
    assert!(truncated
        .warnings
        .iter()
        .any(|warning| warning.contains("truncated")));

    let missing = plan_migration(
        &vault,
        &MigrationPlanOptions {
            snapshot_seqs: vec![99],
            ..MigrationPlanOptions::default()
        },
    )
    .expect_err("unknown snapshot");
    assert!(missing.to_string().contains("99"));
}
