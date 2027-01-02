//! Time Machine read-only migration reader (#205 phase 3) against
//! generated tiny Time Machine-style fixtures (directory layouts and an
//! HFS+ sparsebundle image built purely in Rust).

use std::path::{Path, PathBuf};

use limnium_core::time_machine::{TimeMachineFindQuery, TimeMachineRepo};
use limnium_core::{FidelityMode, RestoreOptions, SnapshotOptions, Vault};

const HELLO: &[u8] = b"hello from time machine fixture\n";
const NOTES_V1: &[u8] = b"limnium migration notes\nline two\n";
const NOTES_V2: &[u8] = b"limnium migration notes\nline two\nappended line\n";
const HARD_LINK: &[u8] = b"hardlink content\n";

fn sparse_notes() -> Vec<u8> {
    let mut notes = b"limnium migration notes\nline two\nappended line\n".to_vec();
    notes.resize(5000, b'.');
    notes
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-tm-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data_bin() -> Vec<u8> {
    (0..4096usize)
        .map(|index| u8::try_from((index * 73 + 19) & 0xFF).expect("byte"))
        .collect()
}

const HOST_INFO_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>BackupHostName</key><string>FixtureHost</string>
<key>BackupHostUUID</key><string>11111111-2222-3333-4444-555555555555</string>
<key>BackupHostOSVersion</key><string>14.1</string>
</dict></plist>
"#;

const SPARSE_HOST_INFO_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>BackupHostName</key><string>Sparse Host</string>
<key>BackupHostUUID</key><string>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</string>
<key>BackupHostOSVersion</key><string>14.1</string>
</dict></plist>
"#;

const DIRECTORY_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>BackupItemCount</key><integer>7</integer>
<key>BackupLabel</key><string>fixture-dir</string>
</dict></plist>
"#;

/// Build a tiny `Backups.backupdb` directory layout with two complete
/// snapshots, an `.inProgress` snapshot, a `Latest` symlink, hardlinks,
/// a symlink, an empty directory, and metadata plists.
fn directory_fixture(root: &Path) -> PathBuf {
    let volume = root.join("TMVolume");
    let db = volume.join("Backups.backupdb");
    let host = db.join("FixtureHost");

    let snap1 = host.join("2026-12-29-120000");
    let data1 = snap1.join("Data");
    std::fs::create_dir_all(data1.join("docs")).expect("snap1 docs");
    std::fs::create_dir_all(data1.join("dir")).expect("snap1 dir");
    std::fs::create_dir_all(data1.join("empty")).expect("snap1 empty");
    std::fs::write(snap1.join("BackupHostInfo.plist"), HOST_INFO_PLIST).expect("plist");
    std::fs::write(data1.join("hello.txt"), HELLO).expect("hello");
    std::fs::write(data1.join("docs/notes.md"), NOTES_V1).expect("notes v1");
    std::fs::write(data1.join("docs/data.bin"), data_bin()).expect("data.bin");
    std::fs::write(data1.join("dir/a-link.txt"), HARD_LINK).expect("hardlink master");
    if std::fs::hard_link(data1.join("dir/a-link.txt"), data1.join("dir/a.txt")).is_err() {
        std::fs::write(data1.join("dir/a.txt"), HARD_LINK).expect("hardlink copy");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("../hello.txt", data1.join("dir/sym")).expect("symlink");

    let snap2 = host.join("2026-12-29-130000.backup");
    let data2 = snap2.join("Data");
    std::fs::create_dir_all(data2.join("docs")).expect("snap2 docs");
    std::fs::create_dir_all(data2.join("dir")).expect("snap2 dir");
    std::fs::create_dir_all(data2.join("empty")).expect("snap2 empty");
    std::fs::write(snap2.join("BackupHostInfo.plist"), HOST_INFO_PLIST).expect("plist");
    std::fs::write(snap2.join("Directory.xml"), DIRECTORY_XML).expect("directory.xml");
    std::fs::write(data2.join("hello.txt"), HELLO).expect("hello");
    std::fs::write(data2.join("docs/notes.md"), NOTES_V2).expect("notes v2");
    std::fs::write(data2.join("docs/data.bin"), data_bin()).expect("data.bin");
    std::fs::write(data2.join("dir/a-link.txt"), HARD_LINK).expect("hardlink master");
    if std::fs::hard_link(data2.join("dir/a-link.txt"), data2.join("dir/a.txt")).is_err() {
        std::fs::write(data2.join("dir/a.txt"), HARD_LINK).expect("hardlink copy");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("../hello.txt", data2.join("dir/sym")).expect("symlink");

    // A backup that is still running / was interrupted.
    let snap3 = host.join("2026-12-29-140000.inProgress");
    let data3 = snap3.join("Data");
    std::fs::create_dir_all(&data3).expect("inprogress data");
    std::fs::write(data3.join("partial.txt"), b"partial").expect("partial");

    #[cfg(unix)]
    std::os::unix::fs::symlink("FixtureHost/2026-12-29-130000.backup", host.join("Latest"))
        .expect("Latest symlink");

    volume
}

#[test]
#[allow(clippy::too_many_lines)]
fn directory_layout_snapshots_ls_read_and_find() {
    let work = workdir("dir-read");
    let _guard = Guard(work.clone());
    let volume = directory_fixture(&work);
    let repo = TimeMachineRepo::open(&volume).expect("open backupdb layout");
    assert_eq!(repo.layout(), "backupdb");
    assert_eq!(repo.repository_id().len(), 64);

    let snapshots = repo.snapshots().expect("snapshots");
    let names: Vec<&str> = snapshots.iter().map(|snap| snap.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "2026-12-29-120000",
            "2026-12-29-130000.backup",
            "2026-12-29-140000.inProgress"
        ],
        "{snapshots:?}"
    );
    assert_eq!(snapshots[0].time, "2026-12-29T12:00:00Z");
    assert_eq!(snapshots[1].time, "2026-12-29T13:00:00Z");
    assert_eq!(snapshots[1].hostname, "FixtureHost");
    assert_eq!(
        snapshots[1].path,
        "Backups.backupdb/FixtureHost/2026-12-29-130000.backup"
    );
    assert!(!snapshots[1].in_progress);
    assert!(snapshots[2].in_progress);
    assert_eq!(
        snapshots[1].host_uuid.as_deref(),
        Some("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(snapshots[1].os_version.as_deref(), Some("14.1"));
    assert!(snapshots[1].directory_xml);
    assert_eq!(
        snapshots[1]
            .metadata
            .get("directory_xml.BackupLabel")
            .map(String::as_str),
        Some("fixture-dir")
    );
    assert_eq!(
        snapshots[1]
            .metadata
            .get("directory_xml.BackupItemCount")
            .map(String::as_str),
        Some("7")
    );
    assert!(!snapshots[0].directory_xml);

    // Latest complete skips the .inProgress snapshot.
    let latest = repo.latest_complete_snapshot().expect("latest complete");
    assert_eq!(latest.name, "2026-12-29-130000.backup");

    // Selectors: full ID, hex prefix, name, host/name, date prefix, prefix.
    let snap2 = &snapshots[1];
    for selector in [
        snap2.id.clone(),
        snap2.id[..8].to_string(),
        "time-machine:2026-12-29-130000.backup".to_string(),
        "tm:FixtureHost/2026-12-29-130000.backup".to_string(),
        "2026-12-29-13".to_string(),
        format!("time-machine:{}", &snap2.id[..12]),
    ] {
        let found = repo
            .find_snapshot(&selector)
            .unwrap_or_else(|error| panic!("selector {selector}: {error}"));
        assert_eq!(found.id, snap2.id, "{selector}");
    }
    assert!(repo.find_snapshot("deadbeef").is_err());

    // ls root, docs, single file, symlink.
    let root = repo.ls(&snap2.id, None).expect("ls root");
    let names: Vec<&str> = root.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, vec!["dir", "docs", "empty", "hello.txt"], "{root:?}");
    let docs = repo.ls(&snap2.id, Some("docs")).expect("ls docs");
    let doc_names: Vec<&str> = docs.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(doc_names, vec!["data.bin", "notes.md"], "{docs:?}");
    assert_eq!(docs[0].size, 4096);
    let single = repo.ls(&snap2.id, Some("hello.txt")).expect("ls file");
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].kind, "File");
    assert_eq!(single[0].size, u64::try_from(HELLO.len()).expect("len"));
    assert!(single[0].mtime.is_some());
    let dir = repo.ls(&snap2.id, Some("dir")).expect("ls dir");
    let sym = dir.iter().find(|entry| entry.name == "sym");
    #[cfg(unix)]
    {
        let sym = sym.expect("symlink entry");
        assert_eq!(sym.kind, "Symlink");
        assert_eq!(sym.link_target.as_deref(), Some("../hello.txt"));
    }
    #[cfg(not(unix))]
    let _ = sym;
    assert!(repo.ls(&snap2.id, Some("missing")).is_err());
    assert!(repo.ls(&snap2.id, Some("../escape")).is_err());
    assert!(repo.ls(&snap2.id, Some("docs/../hello.txt")).is_err());

    // read_file: regular files, hardlink slave, refusals.
    assert_eq!(
        repo.read_file(&snap2.id, "hello.txt").expect("hello"),
        HELLO
    );
    assert_eq!(
        repo.read_file(&snap2.id, "docs/notes.md")
            .expect("notes v2"),
        NOTES_V2
    );
    assert_eq!(
        repo.read_file(&snap2.id, "docs/data.bin")
            .expect("data.bin"),
        data_bin()
    );
    assert_eq!(
        repo.read_file(&snap2.id, "dir/a-link.txt")
            .expect("hardlink master"),
        HARD_LINK
    );
    assert_eq!(
        repo.read_file(&snap2.id, "dir/a.txt")
            .expect("hardlink slave"),
        HARD_LINK
    );
    assert!(repo.read_file(&snap2.id, "docs").is_err());
    assert!(repo.read_file(&snap2.id, "dir/sym").is_err());
    assert!(repo.read_file(&snap2.id, "docs/../hello.txt").is_err());
    assert!(repo.read_file(&snap2.id, "").is_err());

    // v1 content differs from v2.
    assert_eq!(
        repo.read_file("2026-12-29-120000", "docs/notes.md")
            .expect("notes v1"),
        NOTES_V1
    );

    // Explicit access to the .inProgress snapshot still works.
    assert_eq!(
        repo.read_file("2026-12-29-140000.inProgress", "partial.txt")
            .expect("partial"),
        b"partial"
    );

    // Walk lists every entry sorted by path.
    let walk = repo.walk_snapshot(&snap2.id).expect("walk");
    let paths: Vec<&str> = walk.iter().map(|entry| entry.path.as_str()).collect();
    #[cfg(unix)]
    {
        assert_eq!(
            paths,
            vec![
                "dir",
                "dir/a-link.txt",
                "dir/a.txt",
                "dir/sym",
                "docs",
                "docs/data.bin",
                "docs/notes.md",
                "empty",
                "hello.txt",
            ],
            "{walk:?}"
        );
    }
    #[cfg(not(unix))]
    {
        assert_eq!(paths.len(), 8, "{walk:?}");
    }

    // Find: name, content, extension, metadata, tag, source.
    let by_name = repo
        .find(
            &snap2.id,
            &TimeMachineFindQuery {
                query: "notes".to_string(),
                ..TimeMachineFindQuery::default()
            },
        )
        .expect("find name");
    assert_eq!(by_name.total_hits, 1, "{by_name:?}");
    assert_eq!(by_name.hits[0].path, "docs/notes.md");
    assert_eq!(by_name.hits[0].time_machine_snapshot, snap2.id);

    let by_content = repo
        .find(
            &snap2.id,
            &TimeMachineFindQuery {
                query: "appended line".to_string(),
                content: true,
                ..TimeMachineFindQuery::default()
            },
        )
        .expect("find content");
    assert_eq!(by_content.total_hits, 1, "{by_content:?}");
    assert_eq!(by_content.hits[0].path, "docs/notes.md");
    assert!(by_content.hits[0]
        .matched
        .iter()
        .any(|kind| kind == "content"));

    let by_ext = repo
        .find(
            &snap2.id,
            &TimeMachineFindQuery {
                query: "data".to_string(),
                extension: Some("bin".to_string()),
                ..TimeMachineFindQuery::default()
            },
        )
        .expect("find ext");
    assert_eq!(by_ext.total_hits, 1, "{by_ext:?}");

    let by_meta = repo
        .find(
            &snap2.id,
            &TimeMachineFindQuery {
                query: "fixture-dir".to_string(),
                metadata: true,
                ..TimeMachineFindQuery::default()
            },
        )
        .expect("find metadata");
    assert!(by_meta.total_hits > 0, "{by_meta:?}");

    let by_tag_miss = repo
        .find(
            &snap2.id,
            &TimeMachineFindQuery {
                query: "hello".to_string(),
                tag: Some("2026-12-29-120000".to_string()),
                ..TimeMachineFindQuery::default()
            },
        )
        .expect("find tag mismatch");
    assert_eq!(by_tag_miss.total_hits, 0);
    let by_tag = repo
        .find(
            &snap2.id,
            &TimeMachineFindQuery {
                query: "hello".to_string(),
                tag: Some(snap2.name.clone()),
                source: Some("FixtureHost".to_string()),
                ..TimeMachineFindQuery::default()
            },
        )
        .expect("find tag match");
    assert_eq!(by_tag.total_hits, 1, "{by_tag:?}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn directory_restore_is_byte_identical_and_import_dedups() {
    let work = workdir("dir-restore");
    let _guard = Guard(work.clone());
    let volume = directory_fixture(&work);
    let repo = TimeMachineRepo::open(&volume).expect("open");
    let snap2 = repo
        .find_snapshot("2026-12-29-130000.backup")
        .expect("snap2");

    let restored = work.join("restored");
    let report = repo
        .restore(&snap2.id, None, &restored, false)
        .expect("restore whole snapshot");
    assert_eq!(report.snapshot, snap2.id);
    assert_eq!(report.files, 5, "{report:?}");
    assert_eq!(report.directories, 3, "{report:?}");
    let hardlink_extra = if report.hardlinks == 1 {
        0
    } else {
        HARD_LINK.len()
    };
    assert_eq!(
        report.bytes,
        u64::try_from(HELLO.len() + NOTES_V2.len() + 4096 + HARD_LINK.len() + hardlink_extra)
            .expect("bytes"),
        "{report:?}"
    );
    assert_eq!(
        std::fs::read(restored.join("hello.txt")).expect("hello"),
        HELLO
    );
    assert_eq!(
        std::fs::read(restored.join("docs/notes.md")).expect("notes"),
        NOTES_V2
    );
    assert_eq!(
        std::fs::read(restored.join("docs/data.bin")).expect("data"),
        data_bin()
    );
    assert_eq!(
        std::fs::read(restored.join("dir/a.txt")).expect("slave"),
        HARD_LINK
    );
    assert!(restored.join("empty").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(report.symlinks, 1, "{report:?}");
        assert_eq!(report.hardlinks, 1, "{report:?}");
        assert_eq!(
            std::fs::read_link(restored.join("dir/sym")).expect("symlink"),
            Path::new("../hello.txt")
        );
        let master = std::fs::metadata(restored.join("dir/a-link.txt")).expect("master");
        let slave = std::fs::metadata(restored.join("dir/a.txt")).expect("slave");
        assert_eq!(master.ino(), slave.ino(), "hardlink shares the inode");
        assert_eq!(master.nlink(), 2);
    }
    #[cfg(not(unix))]
    {
        assert_eq!(report.hardlinks, 0, "{report:?}");
    }

    // overwrite=false skips existing entries.
    let second = repo
        .restore(&snap2.id, None, &restored, false)
        .expect("restore again");
    assert_eq!(second.files, 0, "{second:?}");
    #[cfg(unix)]
    assert!(second.skipped.len() >= 6, "{second:?}");
    #[cfg(not(unix))]
    assert!(second.skipped.len() >= 5, "{second:?}");
    let overwritten = repo
        .restore(&snap2.id, None, &restored, true)
        .expect("restore overwrite");
    assert_eq!(overwritten.files, 5, "{overwritten:?}");

    // Subtree and single-file restores.
    let docs_dest = work.join("docs-only");
    let docs_report = repo
        .restore(&snap2.id, Some("docs"), &docs_dest, false)
        .expect("restore docs");
    assert_eq!(docs_report.files, 2, "{docs_report:?}");
    assert_eq!(
        std::fs::read(docs_dest.join("notes.md")).expect("notes"),
        NOTES_V2
    );
    let file_dest = work.join("one-file");
    let file_report = repo
        .restore(&snap2.id, Some("hello.txt"), &file_dest, false)
        .expect("restore file");
    assert_eq!(file_report.files, 1, "{file_report:?}");
    assert_eq!(
        std::fs::read(file_dest.join("hello.txt")).expect("hello"),
        HELLO
    );

    // Import into the vault dedups against an existing snapshot of the
    // same data: content drops are all reused.
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let existing = work.join("existing");
    std::fs::create_dir_all(existing.join("docs")).expect("dirs");
    std::fs::create_dir_all(existing.join("dir")).expect("dirs");
    std::fs::create_dir_all(existing.join("empty")).expect("dirs");
    std::fs::write(existing.join("hello.txt"), HELLO).expect("hello");
    std::fs::write(existing.join("docs/notes.md"), NOTES_V2).expect("notes");
    std::fs::write(existing.join("docs/data.bin"), data_bin()).expect("data");
    std::fs::write(existing.join("dir/a-link.txt"), HARD_LINK).expect("master");
    std::fs::write(existing.join("dir/a.txt"), HARD_LINK).expect("slave");
    let first = vault
        .snapshot(&existing, "existing", &SnapshotOptions::default())
        .expect("snapshot existing");
    assert_eq!(first.regular_files, 5, "{first:?}");

    let staging = work.join("staging");
    repo.restore(&snap2.id, None, &staging, false)
        .expect("materialize import");
    let imported = vault
        .snapshot(&staging, "time-machine", &SnapshotOptions::default())
        .expect("import snapshot");
    assert_eq!(imported.regular_files, 5, "{imported:?}");
    assert_eq!(
        imported.new_drops, 0,
        "identical content imported from Time Machine must not add drops: {imported:?}"
    );

    let out = work.join("vault-restore");
    vault
        .restore_with(
            imported.seq,
            None,
            &out,
            &RestoreOptions {
                overwrite: false,
                fidelity: FidelityMode::Off,
            },
        )
        .expect("restore imported snapshot");
    assert_eq!(
        std::fs::read(out.join("docs/notes.md")).expect("notes"),
        NOTES_V2
    );
    assert_eq!(std::fs::read(out.join("hello.txt")).expect("hello"), HELLO);
}

#[test]
#[allow(clippy::too_many_lines)]
fn backup_directory_variants_open_with_metadata() {
    let work = workdir("variants");
    let _guard = Guard(work.clone());
    let volume = directory_fixture(&work);

    // Opening the Backups.backupdb directory itself works.
    let db = TimeMachineRepo::open(&volume.join("Backups.backupdb")).expect("open backupdb");
    assert_eq!(db.layout(), "backupdb");
    assert_eq!(db.snapshots().expect("snaps").len(), 3);

    // Opening a host directory works (layout backupdb-host).
    let host =
        TimeMachineRepo::open(&volume.join("Backups.backupdb/FixtureHost")).expect("open host dir");
    assert_eq!(host.layout(), "backupdb-host");
    let names: Vec<String> = host
        .snapshots()
        .expect("snaps")
        .into_iter()
        .map(|snap| snap.name)
        .collect();
    assert_eq!(
        names,
        vec![
            "2026-12-29-120000",
            "2026-12-29-130000.backup",
            "2026-12-29-140000.inProgress"
        ]
    );
    assert_eq!(
        host.read_file("2026-12-29-120000", "hello.txt")
            .expect("hello"),
        HELLO
    );

    // Opening a single snapshot directory works.
    let single =
        TimeMachineRepo::open(&volume.join("Backups.backupdb/FixtureHost/2026-12-29-120000"))
            .expect("open single snapshot dir");
    assert_eq!(single.layout(), "backup-directory");
    let snaps = single.snapshots().expect("snapshots");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].hostname, "FixtureHost");
    assert_eq!(
        single
            .read_file(&snaps[0].id, "docs/notes.md")
            .expect("notes"),
        NOTES_V1
    );

    // A standalone `<host>.backup` directory with a binary
    // BackupHostInfo.plist and a Data/ tree.
    let backup_dir = work.join("BinaryHost.backup");
    std::fs::create_dir_all(backup_dir.join("Data/docs")).expect("backup dirs");
    std::fs::write(backup_dir.join("BackupHostInfo.plist"), binary_host_plist())
        .expect("binary plist");
    std::fs::write(backup_dir.join("Data/note.txt"), b"binary metadata\n").expect("note");
    let standalone = TimeMachineRepo::open(&backup_dir).expect("open *.backup dir");
    assert_eq!(standalone.layout(), "backup-directory");
    let snaps = standalone.snapshots().expect("snaps");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].hostname, "BinaryHost");
    assert_eq!(snaps[0].host_uuid.as_deref(), Some("binary-uuid"));
    assert_eq!(snaps[0].os_version.as_deref(), Some("15.0"));
    assert_eq!(
        standalone
            .read_file(&snaps[0].id, "note.txt")
            .expect("note"),
        b"binary metadata\n"
    );

    // Singular `Backup.backupdb` spelling and a volume root holding one
    // `*.backup` directory are both accepted.
    let singular = work.join("singular");
    let singular_snap = singular.join("Backup.backupdb/Host/2026-12-29-160000");
    std::fs::create_dir_all(singular_snap.join("Data/sub")).expect("singular dirs");
    std::fs::write(singular_snap.join("Data/sub/file.txt"), b"singular").expect("file");
    let singular_repo = TimeMachineRepo::open(&singular).expect("singular backupdb");
    assert_eq!(singular_repo.layout(), "backupdb");
    assert_eq!(
        singular_repo
            .read_file("2026-12-29-160000", "sub/file.txt")
            .expect("read singular"),
        b"singular"
    );

    let holder = work.join("holder");
    let backup_child = holder.join("OnlyHost.backup");
    std::fs::create_dir_all(backup_child.join("Data")).expect("holder child");
    std::fs::write(backup_child.join("Data/only.txt"), b"only").expect("only");
    let holder_repo = TimeMachineRepo::open(&holder).expect("single .backup child");
    assert_eq!(holder_repo.layout(), "backup-directory");
    assert_eq!(
        holder_repo
            .read_file("OnlyHost.backup", "only.txt")
            .expect("read only"),
        b"only"
    );

    // Not a Time Machine backup: clear error.
    let empty = work.join("empty-dir");
    std::fs::create_dir_all(&empty).expect("empty dir");
    let error = TimeMachineRepo::open(&empty).expect_err("not a backup");
    assert!(
        error.to_string().contains("not a Time Machine backup"),
        "{error}"
    );
}

/// Minimal binary plist (`bplist00`) dictionary with three string pairs:
/// BackupHostName=BinaryHost, BackupHostUUID=binary-uuid,
/// BackupHostOSVersion=15.0.
fn binary_host_plist() -> Vec<u8> {
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let dict_count = 3u8;
    let mut dict = vec![0xD0 | dict_count];
    for index in 0..dict_count {
        dict.push(1 + index); // key refs 1,2,3
    }
    for index in 0..dict_count {
        dict.push(1 + dict_count + index); // value refs 4,5,6
    }
    objects.push(dict);
    for text in [
        "BackupHostName",
        "BackupHostUUID",
        "BackupHostOSVersion",
        "BinaryHost",
        "binary-uuid",
        "15.0",
    ] {
        let bytes = text.as_bytes();
        let mut object = if bytes.len() < 15 {
            vec![0x50 | u8::try_from(bytes.len()).expect("len")]
        } else {
            // Extended-length ASCII string: marker 0x5F + 1-byte int length.
            vec![0x5F, 0x10, u8::try_from(bytes.len()).expect("len")]
        };
        object.extend_from_slice(bytes);
        objects.push(object);
    }
    let mut out = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in &objects {
        offsets.push(u8::try_from(out.len()).expect("offset"));
        out.extend_from_slice(object);
    }
    let table_offset = out.len();
    out.extend_from_slice(&offsets);
    out.extend_from_slice(&[0u8; 6]);
    out.push(1); // offset_int_size
    out.push(1); // object_ref_size
    out.extend_from_slice(&(objects.len() as u64).to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&(table_offset as u64).to_be_bytes());
    out
}

// ---------------------------------------------------------------------
// Pure-Rust HFS+ sparsebundle fixture
// ---------------------------------------------------------------------

const BLOCK: usize = 4096;
const TOTAL_BLOCKS: u32 = 64;
const NODE_SIZE: usize = 8192;
const HFS_TIME: u32 = 3_889_000_000; // ~2027 in HFS+ epoch seconds
const HFS_PARTITION_TYPE_GUID: [u8; 16] = [
    0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

#[cfg(target_os = "macos")]
struct HdiutilDetach(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for HdiutilDetach {
    fn drop(&mut self) {
        use std::process::Command;
        // Clean unmount first so the HFS+ volume is flushed to its bands;
        // fall back to a forced detach if the clean detach fails.
        let clean = Command::new("/usr/bin/hdiutil")
            .arg("detach")
            .arg(&self.0)
            .output();
        if !clean.is_ok_and(|output| output.status.success()) {
            let _ = Command::new("/usr/bin/hdiutil")
                .args(["detach", "-force"])
                .arg(&self.0)
                .output();
        }
    }
}

#[derive(Clone)]
struct Fork {
    logical_size: u64,
    total_blocks: u32,
    extents: Vec<(u32, u32)>,
}

#[derive(Clone)]
struct FolderSpec {
    parent: u32,
    name: String,
    cnid: u32,
    flags: u16,
    mode: u16,
    special: u32,
    file_type: [u8; 4],
    file_creator: [u8; 4],
}

#[derive(Clone)]
struct FileSpec {
    parent: u32,
    name: String,
    cnid: u32,
    flags: u16,
    mode: u16,
    special: u32,
    file_type: [u8; 4],
    file_creator: [u8; 4],
    fork: Fork,
}

fn zero_fork() -> Fork {
    Fork {
        logical_size: 0,
        total_blocks: 0,
        extents: Vec::new(),
    }
}

fn catalog_key(parent: u32, name: &str) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut out = Vec::new();
    let key_len = 6 + units.len() * 2;
    out.extend_from_slice(&(key_len as u16).to_be_bytes());
    out.extend_from_slice(&parent.to_be_bytes());
    out.extend_from_slice(&(units.len() as u16).to_be_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

fn folder_record(spec: &FolderSpec) -> Vec<u8> {
    let mut record = catalog_key(spec.parent, &spec.name);
    let mut data = vec![0u8; 88];
    data[0..2].copy_from_slice(&1u16.to_be_bytes());
    data[2..4].copy_from_slice(&spec.flags.to_be_bytes());
    data[8..12].copy_from_slice(&spec.cnid.to_be_bytes());
    data[12..16].copy_from_slice(&HFS_TIME.to_be_bytes());
    data[16..20].copy_from_slice(&HFS_TIME.to_be_bytes());
    data[42..44].copy_from_slice(&spec.mode.to_be_bytes());
    data[44..48].copy_from_slice(&spec.special.to_be_bytes());
    data[64..68].copy_from_slice(&spec.file_type);
    data[68..72].copy_from_slice(&spec.file_creator);
    record.extend_from_slice(&data);
    record
}

fn file_record(spec: &FileSpec) -> Vec<u8> {
    let mut record = catalog_key(spec.parent, &spec.name);
    let mut data = vec![0u8; 248];
    data[0..2].copy_from_slice(&2u16.to_be_bytes());
    data[2..4].copy_from_slice(&spec.flags.to_be_bytes());
    data[8..12].copy_from_slice(&spec.cnid.to_be_bytes());
    data[12..16].copy_from_slice(&HFS_TIME.to_be_bytes());
    data[16..20].copy_from_slice(&HFS_TIME.to_be_bytes());
    data[42..44].copy_from_slice(&spec.mode.to_be_bytes());
    data[44..48].copy_from_slice(&spec.special.to_be_bytes());
    // File records store Finder type/creator in `userInfo` (48..56).
    data[48..52].copy_from_slice(&spec.file_type);
    data[52..56].copy_from_slice(&spec.file_creator);
    data[88..96].copy_from_slice(&spec.fork.logical_size.to_be_bytes());
    data[100..104].copy_from_slice(&spec.fork.total_blocks.to_be_bytes());
    for (index, (start, count)) in spec.fork.extents.iter().enumerate().take(8) {
        let base = 104 + index * 8;
        data[base..base + 4].copy_from_slice(&start.to_be_bytes());
        data[base + 4..base + 8].copy_from_slice(&count.to_be_bytes());
    }
    record.extend_from_slice(&data);
    record
}

fn build_header_node(leaf_records: u32, total_nodes: u32) -> Vec<u8> {
    let mut node = vec![0u8; NODE_SIZE];
    node[8] = 1; // kBTHeaderNode
    node[10..12].copy_from_slice(&3u16.to_be_bytes());
    node[14..16].copy_from_slice(&2u16.to_be_bytes());
    node[16..20].copy_from_slice(&1u32.to_be_bytes());
    node[20..24].copy_from_slice(&leaf_records.to_be_bytes());
    node[24..28].copy_from_slice(&1u32.to_be_bytes());
    node[28..32].copy_from_slice(&1u32.to_be_bytes());
    node[32..34].copy_from_slice(&(NODE_SIZE as u16).to_be_bytes());
    node[34..36].copy_from_slice(&516u16.to_be_bytes());
    node[36..40].copy_from_slice(&total_nodes.to_be_bytes());
    let free_start = NODE_SIZE - 2 * 4;
    for (index, offset) in [14usize, 56, 184, free_start].iter().enumerate() {
        let pos = NODE_SIZE - 2 * (index + 1);
        node[pos..pos + 2]
            .copy_from_slice(&(u16::try_from(*offset).expect("offset")).to_be_bytes());
    }
    node
}

fn build_leaf_node(records: &[Vec<u8>]) -> Vec<u8> {
    let mut node = vec![0u8; NODE_SIZE];
    node[8] = 0xFF; // kBTLeafNode (-1)
    node[9] = 1; // height
    node[10..12].copy_from_slice(&(u16::try_from(records.len()).expect("count")).to_be_bytes());
    let mut starts = Vec::with_capacity(records.len());
    let mut cursor = 14usize;
    for record in records {
        starts.push(cursor);
        node[cursor..cursor + record.len()].copy_from_slice(record);
        cursor += record.len();
    }
    let table_bytes = 2 * (records.len() + 1);
    assert!(
        cursor + table_bytes <= NODE_SIZE,
        "catalog leaf records ({cursor} bytes) exceed node size {NODE_SIZE}"
    );
    for (index, start) in starts.iter().enumerate() {
        let pos = NODE_SIZE - 2 * (index + 1);
        node[pos..pos + 2].copy_from_slice(&(u16::try_from(*start).expect("start")).to_be_bytes());
    }
    let pos = NODE_SIZE - 2 * (records.len() + 1);
    node[pos..pos + 2].copy_from_slice(&(u16::try_from(cursor).expect("cursor")).to_be_bytes());
    node
}

struct SparseFixture {
    image: Vec<u8>,
    next_block: u32,
    records: Vec<Vec<u8>>,
}

impl SparseFixture {
    fn new() -> Self {
        Self {
            image: vec![0u8; TOTAL_BLOCKS as usize * BLOCK],
            next_block: 10,
            records: Vec::new(),
        }
    }

    fn add_folder(&mut self, spec: &FolderSpec) {
        self.records.push(folder_record(spec));
    }

    fn add_file(&mut self, spec: &FileSpec) {
        self.records.push(file_record(spec));
    }

    fn alloc(&mut self, content: &[u8]) -> Fork {
        let blocks = content.len().div_ceil(BLOCK).max(1);
        let start = self.next_block;
        let end = start + u32::try_from(blocks).expect("blocks");
        assert!(end < TOTAL_BLOCKS, "fixture out of blocks (needed {end})");
        let offset = start as usize * BLOCK;
        self.image[offset..offset + content.len()].copy_from_slice(content);
        self.next_block = end;
        Fork {
            logical_size: u64::try_from(content.len()).expect("len"),
            total_blocks: u32::try_from(blocks).expect("blocks"),
            extents: vec![(start, u32::try_from(blocks).expect("blocks"))],
        }
    }

    fn write_catalog(&mut self) {
        let leaf = build_leaf_node(&self.records);
        let header = build_header_node(u32::try_from(self.records.len()).expect("records"), 2);
        let catalog_offset = 2 * BLOCK;
        assert!(catalog_offset + header.len() + leaf.len() <= self.image.len());
        self.image[catalog_offset..catalog_offset + NODE_SIZE].copy_from_slice(&header);
        self.image[catalog_offset + NODE_SIZE..catalog_offset + 2 * NODE_SIZE]
            .copy_from_slice(&leaf);

        // Volume header at byte 1024 of block 0.
        let mut vh = vec![0u8; 512];
        vh[0..2].copy_from_slice(&0x482Bu16.to_be_bytes()); // H+
        vh[2..4].copy_from_slice(&4u16.to_be_bytes()); // version 4
        vh[32..36].copy_from_slice(&12u32.to_be_bytes()); // fileCount
        vh[36..40].copy_from_slice(&8u32.to_be_bytes()); // folderCount
        vh[40..44].copy_from_slice(&(BLOCK as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&TOTAL_BLOCKS.to_be_bytes());
        // Catalog fork (offset 272..352 in the volume header).
        let catalog_fork = Fork {
            logical_size: u64::try_from(2 * NODE_SIZE).expect("size"),
            total_blocks: u32::try_from(2 * NODE_SIZE / BLOCK).expect("blocks"),
            extents: vec![(2, u32::try_from(2 * NODE_SIZE / BLOCK).expect("blocks"))],
        };
        vh[272..280].copy_from_slice(&catalog_fork.logical_size.to_be_bytes());
        vh[284..288].copy_from_slice(&catalog_fork.total_blocks.to_be_bytes());
        for (index, (start, count)) in catalog_fork.extents.iter().enumerate() {
            let base = 288 + index * 8;
            vh[base..base + 4].copy_from_slice(&start.to_be_bytes());
            vh[base + 4..base + 8].copy_from_slice(&count.to_be_bytes());
        }
        self.image[1024..1024 + 512].copy_from_slice(&vh);
    }

    fn write_sparsebundle(&self, bundle: &Path, band_size: usize) {
        std::fs::create_dir_all(bundle.join("bands")).expect("bands dir");
        let mut bands = 0usize;
        for (index, chunk) in self.image.chunks(band_size).enumerate() {
            if chunk.iter().all(|byte| *byte == 0) {
                continue;
            }
            std::fs::write(bundle.join("bands").join(format!("{index:x}")), chunk).expect("band");
            bands += 1;
        }
        assert!(bands > 0, "fixture has no non-zero bands");
        let info = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>band-size</key><integer>{band_size}</integer>
<key>bundle-backingstore-version</key><integer>1</integer>
<key>diskimage-bundle-type</key><string>com.apple.diskimage.sparsebundle</string>
<key>size</key><integer>{}</integer>
</dict></plist>
"#,
            self.image.len()
        );
        std::fs::write(bundle.join("Info.plist"), info).expect("Info.plist");
        let last_band = self.image.len().div_ceil(band_size) - 1;
        std::fs::write(bundle.join("token"), format!("{last_band:x}")).expect("token");
    }
}

#[allow(clippy::too_many_lines)]
fn sparsebundle_image() -> SparseFixture {
    let mut fixture = SparseFixture::new();
    let folder = |parent, name: &str, cnid, flags, mode, special, ft, fc| FolderSpec {
        parent,
        name: name.to_string(),
        cnid,
        flags,
        mode,
        special,
        file_type: ft,
        file_creator: fc,
    };
    let file = |parent, name: &str, cnid, flags, mode, special, ft, fc, fork| FileSpec {
        parent,
        name: name.to_string(),
        cnid,
        flags,
        mode,
        special,
        file_type: ft,
        file_creator: fc,
        fork,
    };
    let dir_mode = 0o040_755;
    let file_mode = 0o100_644;

    // Allocate file contents first so extents are known.
    let notes_content = sparse_notes();
    let hello_fork = fixture.alloc(HELLO);
    let notes_first = fixture.alloc(&notes_content[..4096]);
    let notes_second = fixture.alloc(&notes_content[4096..]);
    let notes_fork = Fork {
        logical_size: u64::try_from(notes_content.len()).expect("len"),
        total_blocks: 1 + notes_second.total_blocks,
        extents: vec![
            (notes_first.extents[0].0, 1),
            (notes_second.extents[0].0, 1),
        ],
    };
    let data_bin_content = data_bin();
    let data_bin_fork = fixture.alloc(&data_bin_content);
    let hardlink_fork = fixture.alloc(HARD_LINK);
    let symlink_fork = fixture.alloc(b"../hello.txt");
    let inside_fork = fixture.alloc(b"inside hardlinked dir\n");
    let plist_fork = fixture.alloc(SPARSE_HOST_INFO_PLIST.as_bytes());
    let second_snap_fork = fixture.alloc(b"second snapshot\n");

    // Root folder.
    fixture.add_folder(&folder(1, "TestVolume", 2, 0, dir_mode, 0, [0; 4], [0; 4]));
    // Backups.backupdb / host / snapshots.
    fixture.add_folder(&folder(
        2,
        "Backups.backupdb",
        10,
        0,
        dir_mode,
        0,
        [0; 4],
        [0; 4],
    ));
    fixture.add_folder(&folder(
        10,
        "SparseHost",
        11,
        0,
        dir_mode,
        0,
        [0; 4],
        [0; 4],
    ));
    fixture.add_folder(&folder(
        11,
        "2026-12-29-120000",
        12,
        0,
        dir_mode,
        0,
        [0; 4],
        [0; 4],
    ));
    fixture.add_folder(&folder(
        11,
        "2026-12-29-130000.backup",
        50,
        0,
        dir_mode,
        0,
        [0; 4],
        [0; 4],
    ));
    // Snapshot 1 metadata + Data tree.
    fixture.add_file(&file(
        12,
        "BackupHostInfo.plist",
        20,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        plist_fork.clone(),
    ));
    fixture.add_folder(&folder(12, "Data", 13, 0, dir_mode, 0, [0; 4], [0; 4]));
    fixture.add_file(&file(
        13,
        "hello.txt",
        21,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        hello_fork.clone(),
    ));
    fixture.add_folder(&folder(13, "docs", 14, 0, dir_mode, 0, [0; 4], [0; 4]));
    fixture.add_file(&file(
        14, "notes.md", 22, 0, file_mode, 0, [0; 4], [0; 4], notes_fork,
    ));
    fixture.add_file(&file(
        14,
        "data.bin",
        27,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        data_bin_fork,
    ));
    fixture.add_folder(&folder(13, "dir", 15, 0, dir_mode, 0, [0; 4], [0; 4]));
    fixture.add_folder(&folder(13, "empty", 16, 0, dir_mode, 0, [0; 4], [0; 4]));
    // File hard links: both records point at inode 25 (`iNode25`).
    fixture.add_file(&file(
        15,
        "a-link.txt",
        23,
        0x0020,
        file_mode,
        25,
        *b"hlnk",
        *b"hfs+",
        zero_fork(),
    ));
    fixture.add_file(&file(
        15,
        "a.txt",
        24,
        0x0020,
        file_mode,
        25,
        *b"hlnk",
        *b"hfs+",
        zero_fork(),
    ));
    // Symlink (mode type bits S_IFLNK; target in the data fork).
    fixture.add_file(&file(
        13,
        "sym",
        26,
        0,
        0o120_777,
        0,
        [0; 4],
        [0; 4],
        symlink_fork,
    ));
    // Directory hard link placeholder: a *file* record with Finder
    // type/creator `fdrp`/`MACS` and the directory inode in `special`.
    fixture.add_file(&file(
        13,
        "shared",
        17,
        0x0020,
        0,
        141,
        *b"fdrp",
        *b"MACS",
        zero_fork(),
    ));
    // Private data directory with `iNode25`.
    fixture.add_folder(&folder(
        2,
        "\u{2400}\u{2400}\u{2400}\u{2400}HFS+ Private Data",
        30,
        0,
        dir_mode,
        0,
        [0; 4],
        [0; 4],
    ));
    fixture.add_file(&file(
        30,
        "iNode25",
        25,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        hardlink_fork,
    ));
    // Private directory-data directory with `dir_141` holding the real
    // contents of the hard-linked `shared` directory.
    fixture.add_folder(&folder(
        2,
        ".HFS+ Private Directory Data\r",
        40,
        0,
        dir_mode,
        0,
        [0; 4],
        [0; 4],
    ));
    fixture.add_folder(&folder(40, "dir_141", 41, 0, dir_mode, 0, [0; 4], [0; 4]));
    fixture.add_file(&file(
        41,
        "inside.txt",
        42,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        inside_fork,
    ));
    // Snapshot 2 (`.backup` suffix).
    fixture.add_file(&file(
        50,
        "BackupHostInfo.plist",
        51,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        plist_fork.clone(),
    ));
    fixture.add_folder(&folder(50, "Data", 52, 0, dir_mode, 0, [0; 4], [0; 4]));
    fixture.add_file(&file(
        52,
        "hello.txt",
        53,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        hello_fork.clone(),
    ));
    fixture.add_file(&file(
        52,
        "second.txt",
        54,
        0,
        file_mode,
        0,
        [0; 4],
        [0; 4],
        second_snap_fork,
    ));

    fixture.write_catalog();
    fixture
}

fn sparsebundle_fixture(root: &Path) -> PathBuf {
    let fixture = sparsebundle_image();
    let bundle = root.join("TM.backupbundle");
    fixture.write_sparsebundle(&bundle, 8192);
    bundle
}

#[test]
fn gpt_partitioned_hfs_sparsebundle_opens() {
    let work = workdir("gpt");
    let _guard = Guard(work.clone());
    let fixture = sparsebundle_image();
    let hfs = &fixture.image;
    let part_start = 8 * 512usize;
    let mut image = vec![0u8; part_start + hfs.len()];
    image[part_start..].copy_from_slice(hfs);

    // GPT header at LBA 1 (offset 512), one 128-byte partition entry at
    // LBA 2 (offset 1024).
    let gpt = &mut image[512..512 + 92];
    gpt[..8].copy_from_slice(b"EFI PART");
    gpt[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    gpt[12..16].copy_from_slice(&92u32.to_le_bytes());
    gpt[24..32].copy_from_slice(&1u64.to_le_bytes());
    gpt[72..80].copy_from_slice(&2u64.to_le_bytes());
    gpt[80..84].copy_from_slice(&1u32.to_le_bytes());
    gpt[84..88].copy_from_slice(&128u32.to_le_bytes());
    let entry = &mut image[1024..1024 + 128];
    entry[..16].copy_from_slice(&HFS_PARTITION_TYPE_GUID);
    entry[32..40].copy_from_slice(&8u64.to_le_bytes());
    entry[40..48].copy_from_slice(
        &(8u64 + u64::try_from(hfs.len() / 512).expect("blocks") - 1).to_le_bytes(),
    );

    let bundle = work.join("GPT.sparsebundle");
    let wrapped = SparseFixture {
        image,
        next_block: 0,
        records: Vec::new(),
    };
    wrapped.write_sparsebundle(&bundle, 8192);
    let repo = TimeMachineRepo::open(&bundle).expect("open GPT HFS+ sparsebundle");
    assert_eq!(repo.layout(), "sparsebundle-hfs");
    let snapshots = repo.snapshots().expect("snapshots");
    assert_eq!(snapshots.len(), 2);
    assert_eq!(
        repo.read_file(&snapshots[0].id, "hello.txt")
            .expect("hello"),
        HELLO
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn hfs_sparsebundle_snapshots_ls_read_find_and_restore() {
    let work = workdir("hfs");
    let _guard = Guard(work.clone());
    let bundle = sparsebundle_fixture(&work);
    // A parent directory holding exactly one bundle opens it.
    let parent_repo = TimeMachineRepo::open(&work).expect("open parent folder");
    assert_eq!(parent_repo.layout(), "backupbundle-hfs");

    let repo = TimeMachineRepo::open(&bundle).expect("open sparsebundle");
    assert_eq!(repo.layout(), "backupbundle-hfs");
    let snapshots = repo.snapshots().expect("snapshots");
    let names: Vec<&str> = snapshots.iter().map(|snap| snap.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["2026-12-29-120000", "2026-12-29-130000.backup"],
        "{snapshots:?}"
    );
    let snap1 = &snapshots[0];
    let snap2 = &snapshots[1];
    assert_eq!(snap1.hostname, "Sparse Host");
    assert_eq!(
        snap1.host_uuid.as_deref(),
        Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    );
    assert_eq!(snap1.os_version.as_deref(), Some("14.1"));
    assert_eq!(snap1.time, "2026-12-29T12:00:00Z");
    assert_eq!(snap1.path, "Backups.backupdb/SparseHost/2026-12-29-120000");
    assert!(!snap1.in_progress);

    // Root listing.
    let root = repo.ls(&snap1.id, None).expect("ls root");
    let names: Vec<&str> = root.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["dir", "docs", "empty", "hello.txt", "shared", "sym"],
        "{root:?}"
    );
    let docs = repo.ls(&snap1.id, Some("docs")).expect("ls docs");
    let doc_names: Vec<&str> = docs.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(doc_names, vec!["data.bin", "notes.md"], "{docs:?}");
    let by_name = repo
        .ls(&snap1.id, Some("hello.txt"))
        .expect("ls single file");
    assert_eq!(by_name[0].size, u64::try_from(HELLO.len()).expect("len"));
    assert_eq!(by_name[0].mode, 0o644);

    // Reading: regular files, fragmented fork, hardlink slaves,
    // directory hardlink contents, symlink target.
    assert_eq!(
        repo.read_file(&snap1.id, "hello.txt").expect("hello"),
        HELLO
    );
    assert_eq!(
        repo.read_file(&snap1.id, "docs/notes.md").expect("notes"),
        sparse_notes()
    );
    assert_eq!(
        repo.read_file(&snap1.id, "docs/data.bin")
            .expect("data.bin"),
        data_bin()
    );
    assert_eq!(
        repo.read_file(&snap1.id, "dir/a-link.txt").expect("master"),
        HARD_LINK
    );
    assert_eq!(
        repo.read_file(&snap1.id, "dir/a.txt").expect("slave"),
        HARD_LINK
    );
    assert_eq!(
        repo.read_file(&snap1.id, "shared/inside.txt")
            .expect("dir hardlink child"),
        b"inside hardlinked dir\n"
    );
    assert!(repo.read_file(&snap1.id, "docs").is_err());
    assert!(repo.read_file(&snap1.id, "sym").is_err());
    assert!(repo.read_file(&snap1.id, "../hello.txt").is_err());
    assert_eq!(
        repo.read_file(&snap2.id, "second.txt").expect("second"),
        b"second snapshot\n"
    );

    // Walk resolves the directory hard link and lists the private
    // bookkeeping dirs nowhere.
    let walk = repo.walk_snapshot(&snap1.id).expect("walk");
    let paths: Vec<&str> = walk.iter().map(|entry| entry.path.as_str()).collect();
    assert!(paths.contains(&"shared"), "{paths:?}");
    assert!(paths.contains(&"shared/inside.txt"), "{paths:?}");
    assert!(
        !paths.iter().any(|path| path.contains("Private")),
        "{paths:?}"
    );
    let sym = walk.iter().find(|entry| entry.name == "sym").expect("sym");
    assert_eq!(sym.kind, "Symlink");
    assert_eq!(sym.link_target.as_deref(), Some("../hello.txt"));
    let notes = walk
        .iter()
        .find(|entry| entry.path == "docs/notes.md")
        .expect("notes");
    assert_eq!(
        notes.size,
        u64::try_from(sparse_notes().len()).expect("len")
    );
    assert!(notes.mtime.is_some());

    // Find by name, content, and extension.
    let by_content = repo
        .find(
            &snap1.id,
            &TimeMachineFindQuery {
                query: "hardlinked dir".to_string(),
                content: true,
                ..TimeMachineFindQuery::default()
            },
        )
        .expect("find content");
    assert_eq!(by_content.total_hits, 1, "{by_content:?}");
    assert_eq!(by_content.hits[0].path, "shared/inside.txt");
    assert_eq!(by_content.hits[0].time_machine_snapshot, snap1.id);

    // Restore: hardlinked files are re-linked; directory hard link is
    // materialized as a real directory; symlink and mode preserved.
    let restored = work.join("restored");
    let report = repo
        .restore(&snap1.id, None, &restored, false)
        .expect("restore");
    assert_eq!(report.snapshot, snap1.id);
    assert_eq!(report.files, 6, "{report:?}");
    assert_eq!(report.directories, 4, "{report:?}");
    let hardlink_extra = if report.hardlinks == 1 {
        0
    } else {
        HARD_LINK.len()
    };
    assert_eq!(
        report.bytes,
        u64::try_from(
            HELLO.len()
                + sparse_notes().len()
                + 4096
                + HARD_LINK.len()
                + hardlink_extra
                + b"inside hardlinked dir\n".len()
        )
        .expect("bytes"),
        "{report:?}"
    );
    assert_eq!(
        std::fs::read(restored.join("hello.txt")).expect("hello"),
        HELLO
    );
    assert_eq!(
        std::fs::read(restored.join("docs/notes.md")).expect("notes"),
        sparse_notes()
    );
    assert_eq!(
        std::fs::read(restored.join("docs/data.bin")).expect("data.bin"),
        data_bin()
    );
    assert_eq!(
        std::fs::read(restored.join("dir/a.txt")).expect("hardlink"),
        HARD_LINK
    );
    assert_eq!(
        std::fs::read(restored.join("shared/inside.txt")).expect("shared"),
        b"inside hardlinked dir\n"
    );
    assert!(restored.join("empty").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(report.symlinks, 1, "{report:?}");
        assert_eq!(report.hardlinks, 1, "{report:?}");
        assert_eq!(
            std::fs::read_link(restored.join("sym")).expect("symlink"),
            Path::new("../hello.txt")
        );
        let master = std::fs::metadata(restored.join("dir/a-link.txt")).expect("master");
        let slave = std::fs::metadata(restored.join("dir/a.txt")).expect("slave");
        assert_eq!(master.ino(), slave.ino(), "hardlink shares the inode");
        assert_eq!(master.nlink(), 2);
        let hello = std::fs::metadata(restored.join("hello.txt")).expect("hello");
        assert_eq!(hello.permissions().mode() & 0o7777, 0o644);
        let mtime = hello
            .modified()
            .expect("mtime")
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after epoch")
            .as_secs();
        assert!(
            mtime > 1_790_000_000,
            "restored mtime should come from the HFS+ catalog: {mtime}"
        );
    }

    // Subtree restore through the directory hard link.
    let shared_dest = work.join("shared-only");
    let shared_report = repo
        .restore(&snap1.id, Some("shared"), &shared_dest, false)
        .expect("restore shared");
    assert_eq!(shared_report.files, 1, "{shared_report:?}");
    assert_eq!(
        std::fs::read(shared_dest.join("inside.txt")).expect("inside"),
        b"inside hardlinked dir\n"
    );

    // Import into a vault dedups against existing content.
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let existing = work.join("existing");
    std::fs::create_dir_all(existing.join("docs")).expect("dirs");
    std::fs::create_dir_all(existing.join("dir")).expect("dirs");
    std::fs::create_dir_all(existing.join("shared")).expect("dirs");
    std::fs::create_dir_all(existing.join("empty")).expect("dirs");
    std::fs::write(existing.join("hello.txt"), HELLO).expect("hello");
    std::fs::write(existing.join("docs/notes.md"), sparse_notes()).expect("notes");
    std::fs::write(existing.join("docs/data.bin"), data_bin()).expect("data");
    std::fs::write(existing.join("dir/a-link.txt"), HARD_LINK).expect("master");
    std::fs::write(existing.join("dir/a.txt"), HARD_LINK).expect("slave");
    std::fs::write(
        existing.join("shared/inside.txt"),
        b"inside hardlinked dir\n",
    )
    .expect("inside");
    let first = vault
        .snapshot(&existing, "existing", &SnapshotOptions::default())
        .expect("snapshot existing");
    assert_eq!(first.regular_files, 6, "{first:?}");
    let staging = work.join("staging");
    repo.restore(&snap1.id, None, &staging, false)
        .expect("materialize import");
    let imported = vault
        .snapshot(&staging, "time-machine", &SnapshotOptions::default())
        .expect("import snapshot");
    assert_eq!(imported.regular_files, 6, "{imported:?}");
    assert_eq!(
        imported.new_drops, 0,
        "identical HFS+ content imported into the vault must not add drops: {imported:?}"
    );
}

#[test]
fn apfs_and_non_hfs_images_are_rejected_with_guidance() {
    let work = workdir("apfs");
    let _guard = Guard(work.clone());
    let bundle = work.join("APFS.sparsebundle");
    std::fs::create_dir_all(bundle.join("bands")).expect("bands");
    let info = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>band-size</key><integer>4096</integer>
<key>size</key><integer>8192</integer>
</dict></plist>"#;
    std::fs::write(bundle.join("Info.plist"), info).expect("info");
    std::fs::write(bundle.join("token"), "1").expect("token");
    let mut band = vec![0u8; 4096];
    band[..4].copy_from_slice(b"NXSB");
    std::fs::write(bundle.join("bands/0"), band).expect("band");
    let error = TimeMachineRepo::open(&bundle).expect_err("APFS rejected");
    let message = error.to_string();
    assert!(message.contains("APFS"), "{message}");
    assert!(message.contains("Mount"), "{message}");

    // Garbage HFS+ signature.
    let garbage = work.join("garbage.sparsebundle");
    let mut sparse = SparseFixture::new();
    sparse.image[0] = 0x42;
    sparse.write_sparsebundle(&garbage, 4096);
    let error = TimeMachineRepo::open(&garbage).expect_err("garbage rejected");
    assert!(
        error.to_string().contains("not an HFS+ Time Machine image"),
        "{error}"
    );
}

#[cfg(target_os = "macos")]
#[test]
#[allow(clippy::too_many_lines)]
fn hdiutil_sparsebundle_real_image_roundtrip() {
    use std::process::Command;

    let work = workdir("hdiutil");
    let _guard = Guard(work.clone());
    let bundle = work.join("RealTM.sparsebundle");
    let create = Command::new("/usr/bin/hdiutil")
        .args([
            "create",
            "-size",
            "8m",
            "-fs",
            "HFS+",
            "-type",
            "SPARSEBUNDLE",
            "-volname",
            "LimniumTM",
        ])
        .arg(&bundle)
        .output();
    let create = match create {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            eprintln!(
                "skipping hdiutil Time Machine sparsebundle test: hdiutil create failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        Err(error) => {
            eprintln!("skipping hdiutil Time Machine sparsebundle test: {error}");
            return;
        }
    };
    let _ = create;
    let mountpoint = work.join("mnt");
    std::fs::create_dir_all(&mountpoint).expect("mountpoint");
    let attach = Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nobrowse", "-mountpoint"])
        .arg(&mountpoint)
        .arg(&bundle)
        .output();
    match attach {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            eprintln!(
                "skipping hdiutil Time Machine sparsebundle test: hdiutil attach failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        Err(error) => {
            eprintln!("skipping hdiutil Time Machine sparsebundle test: {error}");
            return;
        }
    }
    let detach = HdiutilDetach(mountpoint.clone());

    let snap = mountpoint.join("Backups.backupdb/RealHost/2026-12-29-150000");
    let data = snap.join("Data/Documents");
    std::fs::create_dir_all(&data).expect("create snapshot tree");
    std::fs::write(snap.join("BackupHostInfo.plist"), HOST_INFO_PLIST).expect("plist");
    std::fs::write(data.join("hello.txt"), b"hello from a real sparsebundle\n")
        .expect("write hello");
    std::fs::write(data.join("notes.md"), b"real hfs+ image\n").expect("write notes");
    let linked = std::fs::hard_link(data.join("hello.txt"), data.join("hello-link.txt")).is_ok();
    std::fs::write(mountpoint.join(".metadata_never_index"), b"").ok();
    // Flush and unmount the fixture volume before reading its bands.
    drop(detach);

    let repo = match TimeMachineRepo::open(&bundle) {
        Ok(repo) => repo,
        Err(error) => {
            panic!("real HFS+ sparsebundle failed to open: {error}");
        }
    };
    let snapshots = repo.snapshots().expect("snapshots");
    let target = snapshots
        .iter()
        .find(|snapshot| snapshot.name == "2026-12-29-150000")
        .unwrap_or_else(|| panic!("snapshot missing: {snapshots:?}"));
    assert_eq!(target.hostname, "FixtureHost");
    assert_eq!(
        repo.read_file(&target.id, "Documents/hello.txt")
            .expect("read hello"),
        b"hello from a real sparsebundle\n"
    );
    assert_eq!(
        repo.read_file(&target.id, "Documents/hello-link.txt")
            .expect("read hardlink"),
        b"hello from a real sparsebundle\n"
    );
    let restored = work.join("restored");
    let report = repo
        .restore(&target.id, None, &restored, false)
        .expect("restore real image");
    assert_eq!(report.files, 2 + u64::from(linked), "{report:?}");
    if linked {
        assert_eq!(report.hardlinks, 1, "{report:?}");
    }
    assert_eq!(
        std::fs::read(restored.join("Documents/notes.md")).expect("notes"),
        b"real hfs+ image\n"
    );
    let restored_hello = std::fs::read(restored.join("Documents/hello.txt")).expect("hello");
    assert_eq!(restored_hello, b"hello from a real sparsebundle\n");
}

#[test]
fn write_file_streams_regular_files_for_directory_and_hfs_backends() {
    let work = workdir("write-file");
    let _guard = Guard(work.clone());

    let volume = directory_fixture(&work);
    let repo = TimeMachineRepo::open(&volume).expect("open directory layout");
    let snap = repo
        .find_snapshot("2026-12-29-130000.backup")
        .expect("snap2");
    let mut out = Vec::new();
    let written = repo
        .write_file(&snap.id, "docs/data.bin", &mut out)
        .expect("stream directory file");
    assert_eq!(written, 4096);
    assert_eq!(out, data_bin());
    assert!(repo.write_file(&snap.id, "docs", &mut Vec::new()).is_err());
    assert!(repo
        .write_file(&snap.id, "dir/sym", &mut Vec::new())
        .is_err());
    assert!(repo
        .write_file(&snap.id, "missing.txt", &mut Vec::new())
        .is_err());

    let bundle = sparsebundle_fixture(&work);
    let hfs = TimeMachineRepo::open(&bundle).expect("open HFS sparsebundle");
    let snaps = hfs.snapshots().expect("hfs snapshots");
    let snap = &snaps[0];
    let mut out = Vec::new();
    let written = hfs
        .write_file(&snap.id, "docs/notes.md", &mut out)
        .expect("stream HFS file");
    assert_eq!(written, u64::try_from(sparse_notes().len()).expect("len"));
    assert_eq!(out, sparse_notes());
    assert!(hfs.write_file(&snap.id, "docs", &mut Vec::new()).is_err());
    assert!(hfs.write_file(&snap.id, "sym", &mut Vec::new()).is_err());
    assert!(hfs
        .write_file(&snap.id, "../hello.txt", &mut Vec::new())
        .is_err());
}
