//! iOS/iPadOS device backup ingestion (#94): local Finder/iTunes-style
//! backup inspection (XML + binary plists, hashed tree), vault snapshot
//! import, restore validation, encryption honesty, incremental updates,
//! and multi-device dedup.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::mobile_backup::{
    import_ios_backup, inspect_ios_backup, IosImportOptions, DEFAULT_IOS_BACKUP_TAG,
};
use limnium_core::{SnapshotOptions, Vault, VaultError, VerifyMode};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-ios-test-{}-{name}-{n}",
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
        .map(|i| ((i * 37 + seed as usize * 11 + 5) % 251) as u8)
        .collect()
}

fn info_plist(device_name: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Device Name</key>
    <string>{device_name}</string>
    <key>Display Name</key>
    <string>{device_name}</string>
    <key>Product Type</key>
    <string>iPhone15,2</string>
    <key>Product Version</key>
    <string>17.4</string>
    <key>Build Version</key>
    <string>21E219</string>
    <key>Unique Identifier</key>
    <string>00008110-001A2B3C4D5E6F70</string>
    <key>Serial Number</key>
    <string>F2LX1234ABCD</string>
</dict>
</plist>
"#
    )
}

fn manifest_plist(encrypted: bool) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Version</key>
    <string>10.0</string>
    <key>IsEncrypted</key>
    <{flag}/>
</dict>
</plist>
"#,
        flag = if encrypted { "true" } else { "false" }
    )
}

/// Create a synthetic Finder-style backup directory; returns the total
/// bytes of the two hashed files.
fn make_backup(root: &Path, encrypted: bool, seed: u8) -> u64 {
    fs::create_dir_all(root.join("00")).expect("00 dir");
    fs::create_dir_all(root.join("ab")).expect("ab dir");
    fs::write(root.join("Info.plist"), info_plist("Alice's iPhone")).expect("info");
    fs::write(root.join("Manifest.plist"), manifest_plist(encrypted)).expect("manifest");
    fs::write(
        root.join("Manifest.db"),
        b"SQLite format 3\0fake manifest database",
    )
    .expect("manifest db");
    fs::write(
        root.join("Status.plist"),
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Status</key><string>new</string></dict></plist>",
    )
    .expect("status");
    let a = pattern(20_000, seed);
    let b = pattern(3_000, seed.wrapping_add(1));
    fs::write(root.join("00/00aabbccddeeff00112233445566778899aabbcc"), &a).expect("hashed a");
    fs::write(root.join("ab/ab0123456789abcdef0123456789abcdef012345"), &b).expect("hashed b");
    (a.len() + b.len()) as u64
}

#[test]
fn inspect_parses_xml_plists_and_hashed_tree() {
    let work = workdir("inspect");
    let _guard = DirGuard(work.clone());
    let backup = work.join("Device");
    let hashed_bytes = make_backup(&backup, false, 1);

    let info = inspect_ios_backup(&backup).expect("inspect");
    assert_eq!(info.device_name.as_deref(), Some("Alice's iPhone"));
    assert_eq!(info.display_name.as_deref(), Some("Alice's iPhone"));
    assert_eq!(info.product_type.as_deref(), Some("iPhone15,2"));
    assert_eq!(info.product_version.as_deref(), Some("17.4"));
    assert_eq!(info.build_version.as_deref(), Some("21E219"));
    assert_eq!(
        info.unique_identifier.as_deref(),
        Some("00008110-001A2B3C4D5E6F70")
    );
    assert_eq!(info.serial_number.as_deref(), Some("F2LX1234ABCD"));
    assert_eq!(info.is_encrypted, Some(false));
    assert_eq!(info.info_plist_format, "xml");
    assert_eq!(info.manifest_plist_format, "xml");
    assert!(info.manifest_db_present);
    assert_eq!(info.hashed_files, 2);
    assert_eq!(info.hashed_bytes, hashed_bytes);
    assert_eq!(info.total_files, 6);
    assert!(
        info.warnings.is_empty(),
        "unexpected warnings: {:?}",
        info.warnings
    );

    // A non-backup directory and a plain file are refused clearly.
    let stray = work.join("stray");
    fs::create_dir_all(&stray).expect("stray");
    let error = inspect_ios_backup(&stray).expect_err("not a backup");
    assert!(matches!(error, VaultError::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains("not an iOS backup directory"));
    let plain = work.join("plain.txt");
    fs::write(&plain, b"x").expect("plain");
    let error = inspect_ios_backup(&plain).expect_err("file not dir");
    assert!(error.to_string().contains("not an iOS backup directory"));
}

#[test]
fn import_snapshots_validates_and_is_incremental() {
    let work = workdir("import");
    let _guard = DirGuard(work.clone());
    let backup = work.join("Device");
    let hashed_bytes = make_backup(&backup, false, 2);
    let vault_dir = work.join("vault");
    let scratch = work.join("scratch");
    let mut vault = Vault::open(&vault_dir).expect("open vault");

    let opts = IosImportOptions {
        verify: VerifyMode::Full,
        scratch_parent: Some(scratch.clone()),
        ..IosImportOptions::default()
    };
    let report = import_ios_backup(&mut vault, &backup, &opts).expect("import");
    assert_eq!(report.tag, DEFAULT_IOS_BACKUP_TAG);
    assert_eq!(report.snapshot.seq, 1);
    assert_eq!(report.snapshot.tag, "ios-backup");
    assert!(
        report.snapshot.source.contains("Device"),
        "{}",
        report.snapshot.source
    );
    assert_eq!(report.info.hashed_bytes, hashed_bytes);
    assert_eq!(report.verification.mode, "full");
    assert_eq!(report.verification.files_total, 6);
    assert_eq!(report.verification.files_checked, 6);
    assert_eq!(report.verification.files_verified, 6);
    assert_eq!(
        report.verification.bytes_verified,
        report.verification.bytes_total
    );
    assert!(report.verified, "{:?}", report.verification.errors);
    assert!(
        report.verification.errors.is_empty(),
        "{:?}",
        report.verification.errors
    );
    assert!(
        fs::read_dir(&scratch).map_or(true, |entries| entries.count() == 0),
        "verification scratch must be cleaned"
    );

    // The snapshot is restorable through the ordinary restore path.
    let restored = work.join("restored");
    vault
        .restore(1, None, &restored, true)
        .expect("restore snapshot");
    assert_eq!(
        fs::read(restored.join("00/00aabbccddeeff00112233445566778899aabbcc")).expect("restored"),
        fs::read(backup.join("00/00aabbccddeeff00112233445566778899aabbcc")).expect("source")
    );

    // Unchanged re-import: incremental carry-forward adds no new drops.
    let sample_opts = IosImportOptions {
        verify: VerifyMode::Sample(2),
        scratch_parent: Some(scratch.clone()),
        ..IosImportOptions::default()
    };
    let again = import_ios_backup(&mut vault, &backup, &sample_opts).expect("re-import");
    assert_eq!(again.snapshot.seq, 2);
    assert_eq!(again.snapshot.new_drops, 0);
    assert_eq!(again.snapshot.new_slabs, 0);
    assert_eq!(again.verification.mode, "sample");
    assert_eq!(again.verification.files_total, 6);
    assert_eq!(again.verification.files_checked, 2);
    assert_eq!(again.verification.files_verified, 2);
    assert!(again.verified, "{:?}", again.verification.errors);

    // Change one hashed file: only new content produces new drops.
    let changed = pattern(21_000, 9);
    fs::write(
        backup.join("ab/ab0123456789abcdef0123456789abcdef012345"),
        &changed,
    )
    .expect("changed");
    let third = import_ios_backup(&mut vault, &backup, &opts).expect("third");
    assert_eq!(third.snapshot.seq, 3);
    assert!(third.snapshot.new_drops > 0, "changed file adds drops");
    assert!(third.verified, "{:?}", third.verification.errors);

    // Verification mode `none` skips restore validation honestly.
    let none = IosImportOptions {
        verify: VerifyMode::None,
        ..IosImportOptions::default()
    };
    let skipped = import_ios_backup(&mut vault, &backup, &none).expect("no verify");
    assert_eq!(skipped.verification.mode, "none");
    assert!(!skipped.verified);
    assert_eq!(skipped.verification.files_checked, 0);
}

#[test]
fn binary_and_encrypted_backups_import_as_opaque_trees() {
    let work = workdir("opaque");
    let _guard = DirGuard(work.clone());

    // Binary plists: metadata is unsupported, tree still imports.
    let binary = work.join("BinaryBackup");
    fs::create_dir_all(binary.join("cd")).expect("dir");
    fs::write(binary.join("Info.plist"), b"bplist00\x00\x01binary").expect("info");
    fs::write(binary.join("Manifest.plist"), b"bplist00\x00\x02binary").expect("manifest");
    fs::write(
        binary.join("cd/cd00112233445566778899aabbccddeeff001122"),
        b"payload",
    )
    .expect("file");
    let info = inspect_ios_backup(&binary).expect("inspect binary");
    assert_eq!(info.info_plist_format, "binary");
    assert_eq!(info.manifest_plist_format, "binary");
    assert_eq!(info.device_name, None);
    assert_eq!(info.is_encrypted, None);
    assert_eq!(info.hashed_files, 1);
    assert_eq!(info.hashed_bytes, 7);
    assert!(
        info.warnings
            .iter()
            .any(|w| w.contains("binary plist unsupported for display metadata: Info.plist")),
        "{:?}",
        info.warnings
    );
    assert!(
        info.warnings
            .iter()
            .any(|w| w.contains("binary plist unsupported for display metadata: Manifest.plist")),
        "{:?}",
        info.warnings
    );

    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let opts = IosImportOptions {
        verify: VerifyMode::Sample(4),
        scratch_parent: Some(work.join("scratch")),
        ..IosImportOptions::default()
    };
    let report = import_ios_backup(&mut vault, &binary, &opts).expect("import binary");
    assert!(report.verified, "{:?}", report.verification.errors);
    assert_eq!(report.snapshot.seq, 1);
    assert!(report
        .info
        .warnings
        .iter()
        .any(|w| w.contains("binary plist")));

    // Encrypted backup: snapshot imports, metadata clearly reports that
    // content-level metadata needs an unencrypted backup.
    let encrypted = work.join("EncryptedBackup");
    make_backup(&encrypted, true, 4);
    let info = inspect_ios_backup(&encrypted).expect("inspect encrypted");
    assert_eq!(info.is_encrypted, Some(true));
    assert!(
        info.warnings.iter().any(|w| w
            .contains("encrypted backup: content-level metadata requires an unencrypted backup")),
        "{:?}",
        info.warnings
    );
    // No fake decryption: the hashed files stay exactly as stored.
    let report = import_ios_backup(&mut vault, &encrypted, &opts).expect("import encrypted");
    assert!(report.verified, "{:?}", report.verification.errors);
    assert_eq!(report.info.is_encrypted, Some(true));
    let restored = work.join("encrypted-restored");
    vault
        .restore(report.snapshot.seq, None, &restored, true)
        .expect("restore encrypted tree");
    assert_eq!(
        fs::read(restored.join("Info.plist")).expect("restored info"),
        fs::read(encrypted.join("Info.plist")).expect("source info")
    );
}

#[test]
fn identical_device_backups_dedup_across_sources() {
    let work = workdir("dedup");
    let _guard = DirGuard(work.clone());
    let device_a = work.join("DeviceA");
    let device_b = work.join("DeviceB");
    make_backup(&device_a, false, 7);
    make_backup(&device_b, false, 7);
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    let opts = IosImportOptions {
        snapshot: SnapshotOptions {
            avg_chunk_size: Some(8_192),
            ..SnapshotOptions::default()
        },
        verify: VerifyMode::Sample(3),
        scratch_parent: Some(work.join("scratch")),
        ..IosImportOptions::default()
    };
    let first = import_ios_backup(&mut vault, &device_a, &opts).expect("first device");
    assert!(first.snapshot.new_drops > 0);
    let second = import_ios_backup(&mut vault, &device_b, &opts).expect("second device");
    assert_eq!(
        second.snapshot.new_drops, 0,
        "identical device content dedups across sources"
    );
    assert_eq!(second.snapshot.new_slabs, 0);
    assert_eq!(second.snapshot.logical_bytes, first.snapshot.logical_bytes);
    assert!(second.verified, "{:?}", second.verification.errors);
    // Both snapshots remain independently restorable.
    assert_eq!(vault.snapshots().len(), 2);
}
