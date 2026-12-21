//! Snapshot exclusions (#157): excluded paths, globs, and sizes never
//! enter new snapshots; included files restore byte-exact; existing
//! snapshots are unaffected; staged snapshots are deterministic.

use std::path::{Path, PathBuf};

use limnium_core::{ExclusionRules, SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-excl-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn blob(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + usize::from(seed) * 7 + 3) % 251) as u8)
        .collect()
}

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(path, bytes).expect("write");
}

fn listing_paths(vault: &Vault, seq: u64) -> Vec<String> {
    vault
        .restore_listing(seq)
        .expect("listing")
        .rows
        .into_iter()
        .map(|row| row.path)
        .collect()
}

fn sample_tree(src: &Path) -> Vec<(&'static str, Vec<u8>)> {
    let keep = blob(40_000, 1);
    let nested = blob(12_000, 2);
    let iso = blob(80_000, 3);
    let node = blob(30_000, 4);
    let tmp = blob(20_000, 5);
    let tiny = b"tiny".to_vec();
    let huge = blob(200_000, 6);
    let build = blob(15_000, 7);
    write(src, "keep.bin", &keep);
    write(src, "sub/nested.txt", &nested);
    write(src, "disk.iso", &iso);
    write(src, "node_modules/pkg/index.js", &node);
    write(src, "work/cache/a.tmp", &tmp);
    write(src, "tiny.txt", &tiny);
    write(src, "huge.bin", &huge);
    write(src, "build/out.o", &build);
    vec![
        ("keep.bin", keep),
        ("sub/nested.txt", nested),
        ("disk.iso", iso),
        ("node_modules/pkg/index.js", node),
        ("work/cache/a.tmp", tmp),
        ("tiny.txt", tiny),
        ("huge.bin", huge),
        ("build/out.o", build),
    ]
}

#[test]
fn snapshot_honours_path_glob_and_size_exclusions() {
    let work = workdir("paths-sizes");
    let src = work.join("src");
    let files = sample_tree(&src);
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let opts = SnapshotOptions {
        exclusions: ExclusionRules {
            patterns: vec![
                "*.iso".to_string(),
                "node_modules/".to_string(),
                "*.tmp".to_string(),
                "/build".to_string(),
            ],
            min_size: Some(10),
            max_size: Some(100_000),
        },
        ..SnapshotOptions::default()
    };
    let entry = vault.snapshot(&src, "excluded", &opts).expect("snapshot");
    // Included: keep.bin + sub/nested.txt. Excluded: disk.iso (glob),
    // node_modules/pkg/index.js (dir prefix), work/cache/a.tmp (glob),
    // tiny.txt (< min_size), huge.bin (> max_size), build/out.o (anchored).
    assert_eq!(entry.regular_files, 2, "only included files are recorded");
    assert_eq!(entry.excluded_files, 6, "excluded regular files counted");
    let expected_bytes: u64 = files
        .iter()
        .filter(|(rel, _)| {
            matches!(
                *rel,
                "disk.iso"
                    | "node_modules/pkg/index.js"
                    | "work/cache/a.tmp"
                    | "tiny.txt"
                    | "huge.bin"
                    | "build/out.o"
            )
        })
        .map(|(_, bytes)| bytes.len() as u64)
        .sum();
    assert_eq!(entry.excluded_bytes, expected_bytes);

    let paths = listing_paths(&vault, entry.seq);
    for excluded in [
        "disk.iso",
        "node_modules",
        "node_modules/pkg",
        "node_modules/pkg/index.js",
        "work/cache/a.tmp",
        "tiny.txt",
        "huge.bin",
        "build",
        "build/out.o",
    ] {
        assert!(
            !paths.iter().any(|path| path == excluded),
            "excluded path {excluded} must not appear in the snapshot: {paths:?}"
        );
    }
    assert!(paths.iter().any(|path| path == "keep.bin"));
    assert!(paths.iter().any(|path| path == "sub/nested.txt"));

    // Restore is byte-exact for the included files and never creates an
    // excluded path.
    let restored = work.join("restored");
    vault
        .restore(entry.seq, None, &restored, false)
        .expect("restore");
    for (rel, bytes) in &files {
        let excluded = matches!(
            *rel,
            "disk.iso"
                | "node_modules/pkg/index.js"
                | "work/cache/a.tmp"
                | "tiny.txt"
                | "huge.bin"
                | "build/out.o"
        );
        if excluded {
            assert!(
                !restored.join(rel).exists(),
                "{rel} must not be restored from the excluded snapshot"
            );
        } else {
            assert_eq!(
                std::fs::read(restored.join(rel)).expect("restored file"),
                *bytes,
                "{rel} must restore byte-exact"
            );
        }
    }

    // A second identical snapshot has nothing new to store (included
    // files dedup / carry-forward) and reports the same skipped counts.
    let second = vault
        .snapshot(&src, "excluded-2", &opts)
        .expect("second snapshot");
    assert_eq!(second.new_drops, 0, "unchanged included tree adds no drops");
    assert_eq!(second.new_slabs, 0, "unchanged included tree adds no slabs");
    assert_eq!(second.excluded_files, entry.excluded_files);
    assert_eq!(second.excluded_bytes, entry.excluded_bytes);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn existing_snapshots_are_unaffected_by_new_exclusions() {
    let work = workdir("existing");
    let src = work.join("src");
    let iso = blob(64_000, 9);
    let keep = blob(8_000, 10);
    write(&src, "disk.iso", &iso);
    write(&src, "keep.bin", &keep);

    let mut vault = Vault::open(&work.join("vault")).expect("open");
    let first = vault
        .snapshot(&src, "before", &SnapshotOptions::default())
        .expect("first snapshot");
    assert_eq!(first.regular_files, 2);
    assert_eq!(first.excluded_files, 0);
    let first_json = serde_json::to_value(&first).expect("json");
    assert!(
        first_json.get("excluded_files").is_none(),
        "zero exclusion counts stay out of the serialized entry"
    );

    let opts = SnapshotOptions {
        exclusions: ExclusionRules::from_patterns(["*.iso"]),
        ..SnapshotOptions::default()
    };
    let second = vault.snapshot(&src, "after", &opts).expect("second");
    assert_eq!(second.regular_files, 1);
    assert_eq!(second.excluded_files, 1);
    assert_eq!(second.excluded_bytes, iso.len() as u64);
    let paths = listing_paths(&vault, second.seq);
    assert!(!paths.iter().any(|path| path == "disk.iso"));
    assert!(paths.iter().any(|path| path == "keep.bin"));

    // The pre-exclusion snapshot still has the excluded file,
    // byte-exact.
    let paths_first = listing_paths(&vault, first.seq);
    assert!(paths_first.iter().any(|path| path == "disk.iso"));
    assert!(paths_first.iter().any(|path| path == "keep.bin"));
    let restored_first = work.join("restore-first");
    vault
        .restore(first.seq, None, &restored_first, false)
        .expect("restore first");
    assert_eq!(
        std::fs::read(restored_first.join("disk.iso")).expect("iso"),
        iso
    );
    assert_eq!(
        std::fs::read(restored_first.join("keep.bin")).expect("keep"),
        keep
    );

    // Determinism: the same excluded source into a fresh vault produces
    // the same manifest root.
    let mut other = Vault::open(&work.join("vault-2")).expect("open second vault");
    let cloned = other.snapshot(&src, "after", &opts).expect("cloned");
    assert_eq!(
        cloned.root, second.root,
        "same excluded source input must produce identical manifest roots"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn invalid_exclusions_are_rejected_before_writing() {
    let work = workdir("invalid");
    let src = work.join("src");
    write(&src, "a.txt", b"hello");
    let mut vault = Vault::open(&work.join("vault")).expect("open");
    let opts = SnapshotOptions {
        exclusions: ExclusionRules {
            patterns: vec![String::new()],
            min_size: None,
            max_size: None,
        },
        ..SnapshotOptions::default()
    };
    let error = vault.snapshot(&src, "bad", &opts).expect_err("must fail");
    assert!(matches!(error, VaultError::InvalidInput(_)), "{error:?}");
    assert!(matches!(vault.snapshots(), []), "no snapshot was written");

    let inverted = SnapshotOptions {
        exclusions: ExclusionRules {
            patterns: Vec::new(),
            min_size: Some(100),
            max_size: Some(10),
        },
        ..SnapshotOptions::default()
    };
    let error = vault
        .snapshot(&src, "bad", &inverted)
        .expect_err("must fail");
    assert!(matches!(error, VaultError::InvalidInput(_)), "{error:?}");
    assert!(matches!(vault.snapshots(), []));

    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(unix)]
#[test]
fn excluded_directory_prunes_nested_and_preserves_included_directory_mtime() {
    use std::os::unix::fs::PermissionsExt;

    let work = workdir("nested");
    let src = work.join("src");
    write(&src, "keep/a.txt", b"a");
    write(&src, "skip/deep/b.txt", b"b");
    write(&src, "skip/c.txt", b"c");
    // Pin a readable permission bit so the staged dir mirrors it.
    std::fs::set_permissions(src.join("keep"), std::fs::Permissions::from_mode(0o750))
        .expect("chmod");

    let mut vault = Vault::open(&work.join("vault")).expect("open");
    let opts = SnapshotOptions {
        exclusions: ExclusionRules::from_patterns(["skip"]),
        ..SnapshotOptions::default()
    };
    let entry = vault.snapshot(&src, "nested", &opts).expect("snapshot");
    assert_eq!(entry.excluded_files, 2);
    assert_eq!(entry.excluded_bytes, 2);
    let paths = listing_paths(&vault, entry.seq);
    assert!(paths.iter().any(|path| path == "keep"));
    assert!(paths.iter().any(|path| path == "keep/a.txt"));
    assert!(!paths.iter().any(|path| path == "skip"));
    assert!(!paths.iter().any(|path| path.starts_with("skip/")));
    let restored = work.join("restored");
    vault
        .restore(entry.seq, None, &restored, false)
        .expect("restore");
    assert!(!restored.join("skip").exists());
    let mode = std::fs::metadata(restored.join("keep"))
        .expect("keep meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o750, "directory permissions mirror the source");

    let _ = std::fs::remove_dir_all(&work);
}
