//! Point-in-time access (#19: ls / cat / diff / sync) and metadata
//! fidelity round-trips (#19, #23).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use limnium_core::{
    DiffChange, DiffEntry, FidelityMode, NodeKind, RestoreOptions, SnapshotOptions, Vault,
};

#[cfg(target_os = "macos")]
use limnium_core::RestoreReport;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-pit-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

fn set_mtime(path: &Path, secs: u64) {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open for mtime");
    file.set_modified(time).expect("set mtime");
}

fn options() -> SnapshotOptions {
    SnapshotOptions {
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    }
}

#[test]
fn point_in_time_ls_cat_and_diff() {
    let work = workdir("pit");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("sub/dir")).expect("tree");
    std::fs::write(src.join("alpha.txt"), b"hello").expect("alpha");
    let big = pattern(300_000, 1);
    std::fs::write(src.join("big.bin"), &big).expect("big");
    std::fs::write(src.join("sub/nested.txt"), b"nested").expect("nested");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.snapshot(&src, "one", &options()).expect("snap 1");

    // Snapshot 2: edit (size + content), same-size content edit, add,
    // remove; the new file also adds a second directory level.
    std::fs::write(src.join("alpha.txt"), b"hello v2").expect("alpha 2");
    let mut big2 = big.clone();
    big2[1000..2000].fill(0xEE);
    std::fs::write(src.join("big.bin"), &big2).expect("big 2");
    std::fs::remove_file(src.join("sub/nested.txt")).expect("remove nested");
    std::fs::write(src.join("added.txt"), b"added").expect("added");
    std::fs::write(src.join("sub/new.txt"), b"new").expect("new");
    vault.snapshot(&src, "two", &options()).expect("snap 2");

    // --- ls ---
    let root = vault.ls(1, None).expect("ls root");
    let paths: Vec<&str> = root.entries.iter().map(|row| row.path.as_str()).collect();
    assert_eq!(paths, vec!["alpha.txt", "big.bin", "sub"], "{paths:?}");
    assert_eq!(root.entries[2].kind, NodeKind::Dir);

    let sub = vault.ls(1, Some("/sub/")).expect("ls sub");
    assert_eq!(sub.path, "sub");
    let sub_paths: Vec<&str> = sub.entries.iter().map(|row| row.path.as_str()).collect();
    assert_eq!(
        sub_paths,
        vec!["sub/dir", "sub/nested.txt"],
        "{sub_paths:?}"
    );

    let single = vault.ls(1, Some("alpha.txt")).expect("ls file");
    assert_eq!(single.entries.len(), 1);
    assert_eq!(single.entries[0].kind, NodeKind::File);
    assert_eq!(single.entries[0].size, 5);
    assert!(vault.ls(1, Some("missing")).is_err());
    assert!(vault.ls(99, None).is_err());

    // --- cat (byte-exact, streams without materializing) ---
    let mut bytes = Vec::new();
    let written = vault.cat(1, "alpha.txt", &mut bytes).expect("cat alpha");
    assert_eq!((written, bytes.as_slice()), (5, b"hello".as_slice()));

    let mut big_out = Vec::new();
    let written = vault.cat(1, "big.bin", &mut big_out).expect("cat big");
    assert_eq!(written, big.len() as u64);
    assert_eq!(big_out, big, "sliced file cat must be byte-exact");

    let mut nested = Vec::new();
    vault
        .cat(1, "sub/nested.txt", &mut nested)
        .expect("cat nested");
    assert_eq!(nested, b"nested");
    assert!(vault.cat(2, "sub/nested.txt", &mut Vec::new()).is_err());
    let dir_err = vault
        .cat(1, "sub", &mut Vec::new())
        .expect_err("cat of a directory fails");
    assert!(
        matches!(dir_err, limnium_core::VaultError::NotARegularFile(_)),
        "{dir_err:?}"
    );

    // --- diff ---
    let diff = vault.diff(1, 2, None).expect("diff 1->2");
    let by_path: BTreeMap<&str, &DiffEntry> = diff
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    assert_eq!(by_path.len(), 5, "{:?}", diff.entries);
    let added = by_path["added.txt"];
    assert_eq!(added.change, DiffChange::Added);
    assert_eq!(added.new_size, Some(5));
    assert_eq!(added.delta_bytes, 5);
    let new_file = by_path["sub/new.txt"];
    assert_eq!(new_file.change, DiffChange::Added);
    assert_eq!(new_file.delta_bytes, 3);
    let removed = by_path["sub/nested.txt"];
    assert_eq!(removed.change, DiffChange::Removed);
    assert_eq!(removed.old_size, Some(6));
    assert_eq!(removed.delta_bytes, -6);
    let alpha = by_path["alpha.txt"];
    assert_eq!(alpha.change, DiffChange::Changed);
    assert!(alpha.content_changed);
    assert_eq!(alpha.old_size, Some(5));
    assert_eq!(alpha.new_size, Some(8));
    assert_eq!(alpha.delta_bytes, 3);
    let big_entry = by_path["big.bin"];
    assert_eq!(big_entry.change, DiffChange::Changed);
    assert!(big_entry.content_changed, "same size, different content");
    assert_eq!(big_entry.delta_bytes, 0);
    assert_eq!((diff.added, diff.removed, diff.changed), (2, 1, 2));
    assert_eq!(diff.delta_bytes, 5);

    let sub_diff = vault.diff(1, 2, Some("sub")).expect("diff sub");
    let names: Vec<&str> = sub_diff
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(names, vec!["sub/nested.txt", "sub/new.txt"], "{names:?}");
    assert!(vault.diff(1, 2, Some("missing")).is_err());
    let same = vault.diff(1, 1, None).expect("diff same");
    assert!(same.entries.is_empty(), "{:?}", same.entries);

    drop(vault);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn sync_writes_only_the_changed_bytes() {
    let work = workdir("sync");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let files = 100usize;
    let file_len = 32_768usize;
    for i in 0..files {
        std::fs::write(
            src.join(format!("f{i:03}.bin")),
            pattern(file_len, (i % 200) as u8 + 1),
        )
        .expect("write");
    }
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.snapshot(&src, "one", &options()).expect("snap 1");
    let dest = work.join("dest");
    vault.restore(1, None, &dest, false).expect("restore 1");

    let untouched = dest.join("f000.bin");
    let before_mtime = std::fs::metadata(&untouched)
        .expect("meta")
        .modified()
        .expect("mtime");

    // 1% change: one 32 KiB file out of 3.2 MiB.
    let changed = pattern(file_len, 222);
    std::fs::write(src.join("f050.bin"), &changed).expect("change one file");
    vault.snapshot(&src, "two", &options()).expect("snap 2");

    let report = vault.sync(1, 2, &dest, false).expect("sync 1->2");
    assert_eq!(report.files_written, 1, "{report:?}");
    assert_eq!(report.files_skipped, 99, "{report:?}");
    assert_eq!(report.bytes_written, file_len as u64, "{report:?}");
    assert_eq!(report.total_bytes, (files * file_len) as u64);
    assert_eq!(report.bytes_skipped, ((files - 1) * file_len) as u64);
    assert!(
        report.bytes_written * 100 <= report.total_bytes,
        "1% changed snapshot must write <= 1% of bytes: {} of {}",
        report.bytes_written,
        report.total_bytes
    );
    assert!(
        report.write_ratio <= 0.01 + 1e-9,
        "write_ratio {}",
        report.write_ratio
    );
    assert_eq!((report.added, report.changed), (0, 1));
    assert_eq!(report.unchanged, 99);
    assert_eq!(std::fs::read(dest.join("f050.bin")).expect("f050"), changed);
    for i in [0usize, 12, 50, 99] {
        let expected = if i == 50 {
            changed.clone()
        } else {
            pattern(file_len, (i % 200) as u8 + 1)
        };
        assert_eq!(
            std::fs::read(dest.join(format!("f{i:03}.bin"))).expect("restored"),
            expected,
            "file {i} matches snapshot 2"
        );
    }
    let after_mtime = std::fs::metadata(&untouched)
        .expect("meta")
        .modified()
        .expect("mtime");
    assert_eq!(
        before_mtime, after_mtime,
        "unchanged file must not be rewritten"
    );

    drop(vault);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn sync_removed_paths_need_delete_and_empty_dest_converges() {
    let work = workdir("sync-removed");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"aaa").expect("a");
    std::fs::write(src.join("b.txt"), b"bbb").expect("b");
    std::fs::write(src.join("c.txt"), b"ccc").expect("c");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.snapshot(&src, "one", &options()).expect("snap 1");
    let dest = work.join("dest");
    vault.restore(1, None, &dest, false).expect("restore 1");
    std::fs::write(dest.join("untracked.txt"), b"keep me").expect("untracked");

    // Snapshot 2: remove b.txt, add new.txt.
    std::fs::remove_file(src.join("b.txt")).expect("remove");
    std::fs::write(src.join("new.txt"), b"brand new").expect("new file");
    vault.snapshot(&src, "two", &options()).expect("snap 2");

    // Default sync leaves removed paths in place and reports them.
    let report = vault.sync(1, 2, &dest, false).expect("sync 1->2");
    assert_eq!(report.added, 1, "{report:?}");
    assert_eq!(report.removed_left, 1, "{report:?}");
    assert_eq!(
        report.removed_left_paths,
        vec!["b.txt".to_string()],
        "{report:?}"
    );
    assert_eq!(report.files_written, 1);
    assert_eq!(report.bytes_written, 9);
    assert!(dest.join("b.txt").exists(), "removed path left in place");
    assert_eq!(
        std::fs::read(dest.join("new.txt")).expect("new"),
        b"brand new"
    );

    // Explicit --delete removes tracked paths only; untracked files stay.
    let report = vault.sync(1, 2, &dest, true).expect("sync delete");
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_eq!(report.deleted_paths, vec!["b.txt".to_string()]);
    assert!(report.removed_left == 0, "{report:?}");
    assert!(!dest.join("b.txt").exists());
    assert_eq!(
        std::fs::read(dest.join("untracked.txt")).expect("untracked"),
        b"keep me"
    );
    assert_eq!(std::fs::read(dest.join("a.txt")).expect("a"), b"aaa");

    // Syncing into an empty destination converges to the full target
    // tree (missing unchanged files are materialized, not skipped).
    let fresh = work.join("fresh");
    let report = vault.sync(1, 2, &fresh, false).expect("sync fresh");
    assert_eq!(report.files_written, 3, "{report:?}");
    assert_eq!(report.files_skipped, 0, "{report:?}");
    assert_eq!(std::fs::read(fresh.join("a.txt")).expect("a"), b"aaa");
    assert_eq!(
        std::fs::read(fresh.join("new.txt")).expect("new"),
        b"brand new"
    );
    assert!(!fresh.join("b.txt").exists());

    drop(vault);
    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(unix)]
#[test]
fn sync_preserves_hardlink_identity_without_rewriting_both_paths() {
    let work = workdir("sync-links");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let body = pattern(40_000, 5);
    std::fs::write(src.join("a.bin"), &body).expect("a");
    std::fs::hard_link(src.join("a.bin"), src.join("b.bin")).expect("hardlink");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.snapshot(&src, "one", &options()).expect("snap 1");

    // Edit in place through the shared inode: both paths change.
    let mut edited = body.clone();
    edited[100..500].fill(0x99);
    std::fs::write(src.join("a.bin"), &edited).expect("edit");
    vault.snapshot(&src, "two", &options()).expect("snap 2");

    let dest = work.join("dest");
    vault.restore(1, None, &dest, false).expect("restore 1");
    let report = vault.sync(1, 2, &dest, false).expect("sync");
    assert_eq!(
        report.bytes_written, 40_000,
        "hardlinked payload written once: {report:?}"
    );
    assert_eq!(report.hardlinks_created, 1, "{report:?}");
    assert_eq!(report.files_written, 2, "{report:?}");
    let meta_a = std::fs::metadata(dest.join("a.bin")).expect("a meta");
    let meta_b = std::fs::metadata(dest.join("b.bin")).expect("b meta");
    assert_eq!(meta_a.ino(), meta_b.ino(), "sync must recreate hardlinks");
    assert_eq!(
        std::fs::read(dest.join("a.bin")).expect("a"),
        edited,
        "content updated"
    );

    drop(vault);
    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(unix)]
fn set_xattr(path: &Path, name: &str, value: &[u8]) {
    xattr::set(path, name, value).expect("set xattr");
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn set_bsd_flags(path: &Path, flags: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).expect("path");
    // SAFETY: c_path is a valid NUL-terminated path; chflags reads it.
    let rc = unsafe { libc::chflags(c_path.as_ptr(), flags) };
    assert_eq!(rc, 0, "chflags failed: {}", std::io::Error::last_os_error());
}

#[cfg(target_os = "macos")]
fn set_birthtime(path: &Path, secs: u64) {
    use std::os::darwin::fs::FileTimesExt;
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open for birthtime");
    file.set_times(std::fs::FileTimes::new().set_created(time))
        .expect("set birthtime");
}

/// Build the fidelity fixture tree; returns the payload and whether the
/// filesystem allowed creating the hardlink.
fn build_fidelity_fixture(src: &Path, fixed_secs: u64) -> (Vec<u8>, bool) {
    std::fs::create_dir_all(src.join("dir")).expect("tree");
    let content = b"fidelity fixture payload line\n".repeat(2000);
    let file_path = src.join("dir/file.txt");
    std::fs::write(&file_path, &content).expect("write");
    std::fs::write(src.join("dir/second.txt"), b"second").expect("second");

    #[cfg(unix)]
    {
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o640))
            .expect("chmod");
        std::os::unix::fs::symlink("dir/file.txt", src.join("link")).expect("symlink");
        set_xattr(&file_path, "user.limnium.test", b"portable-xattr");
    }
    let hardlink_made = std::fs::hard_link(&file_path, src.join("hard.txt")).is_ok();
    if !hardlink_made {
        eprintln!("skipping hardlink assertions: filesystem refused hard_link");
    }
    #[cfg(target_os = "macos")]
    {
        set_xattr(&file_path, "com.apple.ResourceFork", b"resource-fork-bytes");
        set_xattr(&file_path, "com.apple.FinderInfo", &[0x42u8; 32]);
        set_bsd_flags(&file_path, libc::UF_HIDDEN);
        set_birthtime(&file_path, fixed_secs);
        set_darwin_acl(&file_path, "everyone allow read").expect("chmod +a ACL fixture");
    }
    // Setting com.apple.* xattrs bumps mtime on APFS: pin mtime last.
    set_mtime(&file_path, fixed_secs);
    (content, hardlink_made)
}

fn assert_restored_content_and_links(
    dest: &Path,
    content: &[u8],
    fixed_secs: u64,
    hardlink_made: bool,
) {
    assert_eq!(
        std::fs::read(dest.join("dir/file.txt")).expect("restored"),
        content
    );
    assert_eq!(
        std::fs::read(dest.join("dir/second.txt")).expect("second"),
        b"second"
    );
    let meta = std::fs::metadata(dest.join("dir/file.txt")).expect("meta");
    let restored_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    assert!(
        (restored_mtime as i64 - fixed_secs as i64).abs() <= 1,
        "mtime {restored_mtime} vs {fixed_secs}"
    );
    #[cfg(unix)]
    {
        assert_eq!(meta.permissions().mode() & 0o777, 0o640, "mode");
        assert_eq!(
            std::fs::read_link(dest.join("link")).expect("symlink"),
            Path::new("dir/file.txt")
        );
        assert_eq!(
            xattr::get(dest.join("dir/file.txt"), "user.limnium.test").expect("get xattr"),
            Some(b"portable-xattr".to_vec()),
            "host xattr restored"
        );
    }
    if hardlink_made {
        #[cfg(unix)]
        {
            let a = std::fs::metadata(dest.join("dir/file.txt")).expect("meta");
            let b = std::fs::metadata(dest.join("hard.txt")).expect("hard meta");
            assert_eq!(a.ino(), b.ino(), "hardlink identity restored");
            assert!(b.nlink() >= 2, "nlink {}", b.nlink());
        }
        assert_eq!(
            std::fs::read(dest.join("hard.txt")).expect("hard content"),
            content
        );
    }
}

#[cfg(target_os = "macos")]
fn set_darwin_acl(path: &Path, entry: &str) -> std::io::Result<()> {
    let status = std::process::Command::new("chmod")
        .arg("+a")
        .arg(entry)
        .arg(path)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "chmod +a {entry} failed: {status}"
        )))
    }
}

#[cfg(target_os = "macos")]
fn assert_macos_fidelity(
    dest: &Path,
    work: &Path,
    fixed_secs: u64,
    report: &RestoreReport,
    vault: &mut Vault,
) {
    use std::os::macos::fs::MetadataExt as _;
    let meta = std::fs::metadata(dest.join("dir/file.txt")).expect("meta");
    assert_eq!(
        xattr::get(dest.join("dir/file.txt"), "com.apple.ResourceFork").expect("resource fork"),
        Some(b"resource-fork-bytes".to_vec()),
        "resource fork restored"
    );
    assert_eq!(
        xattr::get(dest.join("dir/file.txt"), "com.apple.FinderInfo").expect("finder info"),
        Some(vec![0x42u8; 32]),
        "FinderInfo restored"
    );
    assert_ne!(meta.st_flags() & libc::UF_HIDDEN, 0, "UF_HIDDEN restored");
    let restored_ext = limnifs_core::metadata_ext::capture_from_path(&dest.join("dir/file.txt"));
    let darwin_acl = restored_ext
        .acls
        .iter()
        .find(|acl| acl.kind == limnifs_core::metadata_ext::AclKind::Darwin)
        .expect("Darwin ACL restored");
    assert!(
        String::from_utf8_lossy(&darwin_acl.raw).contains("everyone:12:allow:read"),
        "restored ACL text: {}",
        String::from_utf8_lossy(&darwin_acl.raw)
    );
    let created = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    assert!(
        (created as i64 - fixed_secs as i64).abs() <= 2,
        "birthtime {created} vs {fixed_secs}"
    );
    let fidelity = report.fidelity.as_ref().expect("fidelity report");
    assert!(
        fidelity.lossless,
        "macOS fixture must be lossless: {:?}",
        fidelity.losses
    );
    assert!(
        fidelity
            .preserved
            .contains_key("xattr:com.apple.ResourceFork"),
        "{:?}",
        fidelity.preserved
    );
    assert!(
        fidelity.preserved.contains_key("acl:Darwin"),
        "{:?}",
        fidelity.preserved
    );
    let strict_dest = work.join("dest-strict");
    let strict = RestoreOptions {
        overwrite: false,
        fidelity: FidelityMode::Strict,
    };
    vault
        .restore_with(1, None, &strict_dest, &strict)
        .expect("strict restore on a lossless macOS fixture");
}

#[cfg(windows)]
fn set_hidden_attr(path: &Path) -> bool {
    std::process::Command::new("attrib")
        .arg("+h")
        .arg(path)
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn fidelity_fixture_roundtrips_metadata() {
    let work = workdir("fidelity");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let fixed_secs = 1_600_000_000u64;
    let (content, hardlink_made) = build_fidelity_fixture(&src, fixed_secs);
    #[cfg(windows)]
    let hidden_set = set_hidden_attr(&src.join("dir/second.txt"));

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "fixture", &SnapshotOptions::default())
        .expect("snapshot");
    let dest = work.join("dest");
    let opts = RestoreOptions {
        overwrite: false,
        fidelity: FidelityMode::Report,
    };
    let report = vault.restore_with(1, None, &dest, &opts).expect("restore");
    assert_restored_content_and_links(&dest, &content, fixed_secs, hardlink_made);

    #[cfg(windows)]
    if hidden_set {
        use std::os::windows::fs::MetadataExt as _;
        let attrs = std::fs::metadata(dest.join("dir/second.txt"))
            .expect("meta")
            .file_attributes();
        assert_ne!(
            attrs & 0x2,
            0,
            "hidden FILE_ATTRIBUTE_* restored: {attrs:#x}"
        );
    }
    #[cfg(windows)]
    {
        let fidelity = report.fidelity.as_ref().expect("fidelity report");
        assert!(
            fidelity.preserved.contains_key("win_sd"),
            "Windows security descriptor restored: {:?}",
            fidelity.preserved
        );
    }

    #[cfg(target_os = "macos")]
    assert_macos_fidelity(&dest, &work, fixed_secs, &report, &mut vault);

    let fidelity = report.fidelity.as_ref().expect("fidelity report");
    assert!(fidelity.entries >= 4, "{fidelity:?}");
    assert!(
        fidelity.preserved.contains_key("mtime"),
        "{:?}",
        fidelity.preserved
    );
    #[cfg(unix)]
    {
        assert!(
            fidelity.preserved.contains_key("mode"),
            "{:?}",
            fidelity.preserved
        );
        assert!(
            fidelity.preserved.contains_key("xattr:user.limnium.test"),
            "{:?}",
            fidelity.preserved
        );
    }
    let expected_target = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(windows) {
        "windows"
    } else {
        "other"
    };
    assert_eq!(fidelity.target, expected_target);

    drop(vault);
    let _ = std::fs::remove_dir_all(&work);
}
