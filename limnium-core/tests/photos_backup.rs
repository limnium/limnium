//! Photos library backup (#94): `.photoslibrary` inspection, snapshot
//! backup with a `photos` tag, full and originals-only export with
//! verification, incremental updates, and error cases.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::photos::{
    backup_photos_library, export_photos, export_photos_with, inspect_photos_library,
    PhotosBackupOptions, PhotosExportOptions, DEFAULT_PHOTOS_TAG, NO_EXTENSION,
};
use limnium_core::{SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-photos-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 41 + seed as usize * 13 + 7) % 251) as u8)
        .collect()
}

/// Synthetic `.photoslibrary` package; returns the total byte size of
/// the `originals/` assets.
fn make_library(package: &Path) -> u64 {
    fs::create_dir_all(package.join("originals/2024")).expect("originals");
    fs::create_dir_all(package.join("resources/derivatives")).expect("resources");
    fs::create_dir_all(package.join("database")).expect("database");
    let jpg = pattern(20_000, 1);
    let heic = pattern(12_000, 2);
    let mov = pattern(5_000, 3);
    let noext = pattern(900, 4);
    fs::write(package.join("originals/2024/IMG_0001.JPG"), &jpg).expect("jpg");
    fs::write(package.join("originals/2024/IMG_0002.HEIC"), &heic).expect("heic");
    fs::write(package.join("originals/2024/clip.MOV"), &mov).expect("mov");
    fs::write(package.join("originals/2024/README"), &noext).expect("noext");
    fs::write(
        package.join("resources/derivatives/thumb.jpg"),
        b"thumbnail",
    )
    .expect("thumb");
    fs::write(
        package.join("database/Photos.sqlite"),
        b"SQLite format 3\0fake photos database",
    )
    .expect("sqlite");
    fs::write(package.join("database/Photos.sqlite-wal"), b"wal").expect("wal");
    fs::write(
        package.join("Info.plist"),
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict></dict></plist>",
    )
    .expect("info");
    (jpg.len() + heic.len() + mov.len() + noext.len()) as u64
}

#[test]
fn inspect_counts_assets_and_database_without_parsing() {
    let work = workdir("inspect");
    let _guard = DirGuard(work.clone());
    let package = work.join("Family.photoslibrary");
    let asset_bytes = make_library(&package);

    let info = inspect_photos_library(&package).expect("inspect");
    assert_eq!(info.package_name, "Family.photoslibrary");
    assert!(info.has_originals);
    assert!(info.has_resources);
    assert!(info.has_database);
    assert_eq!(info.asset_files, 4);
    assert_eq!(info.asset_bytes, asset_bytes);
    assert_eq!(info.assets_by_extension.get("jpg").copied(), Some(1));
    assert_eq!(info.assets_by_extension.get("heic").copied(), Some(1));
    assert_eq!(info.assets_by_extension.get("mov").copied(), Some(1));
    assert_eq!(info.assets_by_extension.get(NO_EXTENSION).copied(), Some(1));
    assert_eq!(info.bytes_by_extension.get("jpg").copied(), Some(20_000));
    assert_eq!(info.resource_files, 1);
    assert_eq!(info.resource_bytes, 9);
    assert_eq!(
        info.database_files,
        vec!["database/Photos.sqlite", "database/Photos.sqlite-wal"]
    );
    assert_eq!(info.database_bytes, 36 + 3);
    assert_eq!(info.other_files, 1);
    assert_eq!(info.total_files, 8);

    // Non-library directory and missing path are refused.
    let stray = work.join("stray");
    fs::create_dir_all(&stray).expect("stray");
    let error = inspect_photos_library(&stray).expect_err("not a photos library");
    assert!(matches!(error, VaultError::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains("not a Photos library"));
    let error = inspect_photos_library(&work.join("missing")).expect_err("missing");
    assert!(error.to_string().contains("not a Photos library"));
}

#[test]
fn backup_and_export_full_and_originals_only() {
    let work = workdir("export");
    let _guard = DirGuard(work.clone());
    let package = work.join("Family.photoslibrary");
    let asset_bytes = make_library(&package);
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");

    let report = backup_photos_library(&mut vault, &package, &PhotosBackupOptions::default())
        .expect("backup");
    assert_eq!(report.tag, DEFAULT_PHOTOS_TAG);
    assert_eq!(report.snapshot.tag, "photos");
    assert_eq!(report.snapshot.seq, 1);
    assert_eq!(report.info.asset_files, 4);
    assert_eq!(report.info.total_files, 8);

    // Full export restores the whole package with verification.
    let dest = work.join("full-export");
    let export = export_photos(&mut vault, 1, &dest, false).expect("full export");
    assert!(!export.originals_only);
    assert!(export.verified, "{:?}", export.verification.errors);
    assert_eq!(export.verification.mode, "restored");
    assert_eq!(export.verification.files_total, 8);
    assert_eq!(export.verification.files_verified, 8);
    assert_eq!(export.restore.files, 8);
    assert_eq!(export.restore.directories, 6);
    assert_eq!(
        fs::read(dest.join("originals/2024/IMG_0001.JPG")).expect("jpg"),
        fs::read(package.join("originals/2024/IMG_0001.JPG")).expect("src jpg")
    );
    assert!(dest.join("database/Photos.sqlite").is_file());
    assert!(dest.join("resources/derivatives/thumb.jpg").is_file());

    // Originals-only export restores the `originals/` subtree contents
    // directly into the destination and verifies against the manifest.
    let originals_dest = work.join("originals-export");
    let export = export_photos(&mut vault, 1, &originals_dest, true).expect("originals export");
    assert!(export.originals_only);
    assert_eq!(export.subpath.as_deref(), Some("originals"));
    assert!(export.verified, "{:?}", export.verification.errors);
    assert_eq!(export.verification.files_total, 4);
    assert_eq!(export.verification.bytes_total, asset_bytes);
    assert!(originals_dest.join("2024/IMG_0001.JPG").is_file());
    assert!(!originals_dest.join("database").exists());
    assert!(!originals_dest.join("originals").exists());
    assert_eq!(
        fs::read(originals_dest.join("2024/clip.MOV")).expect("mov"),
        fs::read(package.join("originals/2024/clip.MOV")).expect("src mov")
    );

    // Exporting only originals from a snapshot without them fails clearly.
    let plain_src = work.join("plain");
    fs::create_dir_all(&plain_src).expect("plain");
    fs::write(plain_src.join("note.txt"), b"hello").expect("note");
    vault
        .snapshot(&plain_src, "plain", &SnapshotOptions::default())
        .expect("snapshot plain");
    let error =
        export_photos(&mut vault, 2, &work.join("nope"), true).expect_err("no originals subtree");
    assert!(matches!(error, VaultError::PathNotFound(_)), "{error:?}");
}

#[test]
fn backup_is_incremental_and_export_overwrite_is_explicit() {
    let work = workdir("incremental");
    let _guard = DirGuard(work.clone());
    let package = work.join("Library.photoslibrary");
    make_library(&package);
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    let opts = PhotosBackupOptions::default();
    let first = backup_photos_library(&mut vault, &package, &opts).expect("first");
    assert!(first.snapshot.new_drops > 0);

    // Unchanged re-backup carries forward without new drops.
    let second = backup_photos_library(&mut vault, &package, &opts).expect("second");
    assert_eq!(second.snapshot.seq, 2);
    assert_eq!(second.snapshot.new_drops, 0);
    assert_eq!(second.snapshot.new_slabs, 0);

    // Adding an asset produces new drops only for the new content.
    fs::write(
        package.join("originals/2024/IMG_0003.PNG"),
        pattern(7_000, 9),
    )
    .expect("new asset");
    let third = backup_photos_library(&mut vault, &package, &opts).expect("third");
    assert_eq!(third.snapshot.seq, 3);
    assert!(third.snapshot.new_drops > 0);
    assert_eq!(third.info.asset_files, 5);

    // Export into a directory with a conflicting file: default skip is
    // reported; overwrite replaces it and verifies.
    let dest = work.join("export");
    fs::create_dir_all(dest.join("originals/2024")).expect("dest tree");
    fs::write(dest.join("originals/2024/IMG_0001.JPG"), b"conflict").expect("conflict");
    let skip = export_photos_with(
        &mut vault,
        3,
        &dest,
        &PhotosExportOptions {
            originals_only: false,
            overwrite: false,
        },
    )
    .expect("skip export");
    assert!(!skip.restore.skipped.is_empty(), "existing file skipped");
    assert_eq!(
        fs::read(dest.join("originals/2024/IMG_0001.JPG")).expect("kept conflict"),
        b"conflict"
    );

    let overwrite = export_photos_with(
        &mut vault,
        3,
        &dest,
        &PhotosExportOptions {
            originals_only: false,
            overwrite: true,
        },
    )
    .expect("overwrite export");
    assert!(overwrite.verified, "{:?}", overwrite.verification.errors);
    assert_eq!(
        fs::read(dest.join("originals/2024/IMG_0001.JPG")).expect("replaced"),
        fs::read(package.join("originals/2024/IMG_0001.JPG")).expect("source")
    );
    assert!(dest.join("originals/2024/IMG_0003.PNG").is_file());
}
