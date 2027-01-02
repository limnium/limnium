//! Acceptance tests for verified camera-card and removable-media ingest (#331).

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use limnium_core::ingest::{
    ingest, IngestOptions, IngestStatus, INGEST_LAYOUT, INGEST_REPORT_VERSION,
};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-ingest-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("workdir");
        Self { path }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn blob_bytes(seed: u64, len: usize) -> Vec<u8> {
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

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn collect_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| entry.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                visit(root, &path, out);
            } else if path.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((relative, fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    visit(root, root, &mut out);
    out
}

fn set_mtime(path: &Path, time: SystemTime) {
    let file = File::options().write(true).open(path).expect("open mtime");
    file.set_modified(time).expect("set mtime");
}

#[test]
fn ingest_copies_verifies_preserves_source_and_is_deterministic() {
    let work = Work::new("copy");
    let source = work.path.join("card");
    let destination = work.path.join("library");
    let fixed_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let photo = b"camera raw bytes \x00\x01\x02";
    let sidecar = b"sidecar data";
    write(&source.join("DCIM/100CANON/IMG_0001.JPG"), photo);
    set_mtime(&source.join("DCIM/100CANON/IMG_0001.JPG"), fixed_time);
    write(&source.join("DCIM/100CANON/IMG_0002.JPG"), sidecar);
    set_mtime(&source.join("DCIM/100CANON/IMG_0002.JPG"), fixed_time);
    fs::create_dir_all(source.join("MISC/empty")).expect("empty dir");
    let source_before = collect_tree(&source);

    let report = ingest(&source, &destination, &IngestOptions::default()).expect("ingest");
    assert_eq!(report.version, INGEST_REPORT_VERSION);
    assert_eq!(report.layout, INGEST_LAYOUT);
    assert_eq!(report.date, None);
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.files_copied, 2);
    assert_eq!(report.files_duplicate, 0);
    assert_eq!(report.files_skipped, 0);
    assert_eq!(report.files_failed, 0);
    assert_eq!(report.bytes_scanned, (photo.len() + sidecar.len()) as u64);
    assert_eq!(report.bytes_copied, report.bytes_scanned);
    assert_eq!(report.bytes_verified, report.bytes_scanned);
    assert!(report.near_duplicates.is_none());
    assert!(report.snapshot.is_none());
    assert!(report.guidance.iter().any(|line| line.contains("eject")));

    let first = report
        .entries
        .iter()
        .find(|entry| entry.source == "DCIM/100CANON/IMG_0001.JPG")
        .expect("photo entry");
    assert_eq!(first.status, IngestStatus::Copied);
    assert_eq!(
        first.destination.as_deref(),
        Some("2023-11-14/DCIM/100CANON/IMG_0001.JPG")
    );
    assert_eq!(first.kind, "file");
    assert_eq!(first.size, photo.len() as u64);
    assert_eq!(first.bytes_copied, photo.len() as u64);
    assert_eq!(first.sha256.as_deref(), Some(sha256_hex(photo).as_str()));
    assert_eq!(first.modified_ms, Some(1_700_000_000_000));
    assert!(first.verified);
    assert!(first.duplicate_of.is_none());
    let second = report
        .entries
        .iter()
        .find(|entry| entry.source == "DCIM/100CANON/IMG_0002.JPG")
        .expect("sidecar entry");
    assert_eq!(second.status, IngestStatus::Copied);
    assert_eq!(second.sha256.as_deref(), Some(sha256_hex(sidecar).as_str()));

    // Copies exist with identical bytes and preserved mtime; source untouched.
    let copied = destination.join("2023-11-14/DCIM/100CANON/IMG_0001.JPG");
    assert_eq!(fs::read(&copied).expect("copied bytes"), photo);
    let copied_secs = fs::metadata(&copied)
        .expect("meta")
        .modified()
        .expect("mtime")
        .duration_since(UNIX_EPOCH)
        .expect("after epoch")
        .as_secs();
    assert_eq!(copied_secs, 1_700_000_000);
    assert_eq!(
        collect_tree(&source),
        source_before,
        "source never modified"
    );

    // Re-running is an idempotent exact-duplicate pass with no new files.
    let before = collect_tree(&destination);
    let again = ingest(&source, &destination, &IngestOptions::default()).expect("ingest again");
    assert_eq!(again.files_scanned, 2);
    assert_eq!(again.files_copied, 0);
    assert_eq!(again.files_duplicate, 2);
    assert_eq!(again.files_failed, 0);
    assert_eq!(again.bytes_copied, 0);
    assert_eq!(again.bytes_verified, 0);
    for entry in &again.entries {
        assert_eq!(entry.status, IngestStatus::Duplicate);
        assert_eq!(entry.duplicate_of, entry.destination);
        assert!(entry.verified);
        assert_eq!(entry.bytes_copied, 0);
    }
    assert_eq!(collect_tree(&destination), before, "no files re-copied");
    let third = ingest(&source, &destination, &IngestOptions::default()).expect("ingest third");
    assert_eq!(
        serde_json::to_string(&again).expect("json"),
        serde_json::to_string(&third).expect("json"),
        "identical inputs produce identical reports"
    );
}

#[test]
fn ingest_collision_policy_and_exact_duplicates_never_overwrite() {
    let work = Work::new("collide");
    let source = work.path.join("card");
    let destination = work.path.join("library");
    let fixed = IngestOptions {
        date: Some("2027-01-02".to_string()),
        ..IngestOptions::default()
    };
    write(&source.join("a/photo.jpg"), b"one");
    write(
        &destination.join("2027-01-02/a/photo.jpg"),
        b"existing different",
    );
    write(&destination.join("other/dup.bin"), b"same elsewhere");
    write(&source.join("b/dup.bin"), b"same elsewhere");
    write(&source.join("c/fresh.bin"), b"fresh bytes");

    let report = ingest(&source, &destination, &fixed).expect("ingest");
    let entry = |path: &str| {
        report
            .entries
            .iter()
            .find(|entry| entry.source == path)
            .unwrap_or_else(|| panic!("missing entry {path}: {report:?}"))
    };
    let photo = entry("a/photo.jpg");
    assert_eq!(photo.status, IngestStatus::Copied);
    assert_eq!(
        photo.destination.as_deref(),
        Some("2027-01-02/a/photo-1.jpg")
    );
    assert_eq!(
        fs::read(destination.join("2027-01-02/a/photo.jpg")).expect("existing"),
        b"existing different",
        "existing destination file is never overwritten"
    );
    assert_eq!(
        fs::read(destination.join("2027-01-02/a/photo-1.jpg")).expect("new"),
        b"one"
    );
    let duplicate = entry("b/dup.bin");
    assert_eq!(duplicate.status, IngestStatus::Duplicate);
    assert_eq!(duplicate.destination.as_deref(), Some("other/dup.bin"));
    assert_eq!(duplicate.duplicate_of.as_deref(), Some("other/dup.bin"));
    assert!(
        !destination.join("2027-01-02/b/dup.bin").exists(),
        "duplicate not re-copied"
    );
    assert_eq!(entry("c/fresh.bin").status, IngestStatus::Copied);
    assert_eq!(report.files_copied, 2);
    assert_eq!(report.files_duplicate, 1);

    // A second modified file with the same base keeps counting collisions.
    write(&source.join("a/photo.jpg"), b"two");
    let second = ingest(&source, &destination, &fixed).expect("second ingest");
    let photo = second
        .entries
        .iter()
        .find(|entry| entry.source == "a/photo.jpg")
        .expect("photo entry");
    assert_eq!(
        photo.destination.as_deref(),
        Some("2027-01-02/a/photo-2.jpg")
    );
    assert_eq!(
        fs::read(destination.join("2027-01-02/a/photo-2.jpg")).expect("new"),
        b"two"
    );
    // `b/dup.bin` and `c/fresh.bin` are now duplicates of the first run's copies.
    assert_eq!(second.files_duplicate, 2);

    // Skipping the destination index copies even an existing equal file under a
    // fresh collision suffix rather than recording it as duplicate.
    let no_dedupe = IngestOptions {
        date: Some("2027-01-02".to_string()),
        scan_destination: false,
        ..IngestOptions::default()
    };
    let copied = ingest(&source, &destination, &no_dedupe).expect("no-dedupe ingest");
    assert_eq!(copied.files_duplicate, 0);
    assert!(copied
        .entries
        .iter()
        .all(|entry| entry.status == IngestStatus::Copied));
}

#[cfg(unix)]
#[test]
fn ingest_skips_symlinks_and_special_files_with_report_entries() {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    let work = Work::new("skip");
    let source = work.path.join("card");
    let destination = work.path.join("library");
    write(&source.join("real.txt"), b"real");
    symlink(source.join("real.txt"), source.join("link.txt")).expect("symlink");
    let socket_path = source.join("card.sock");
    let _listener = UnixListener::bind(&socket_path).expect("unix socket");

    let report = ingest(&source, &destination, &IngestOptions::default()).expect("ingest");
    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.files_copied, 1);
    assert_eq!(report.files_skipped, 2);
    assert_eq!(report.files_failed, 0);
    let link = report
        .entries
        .iter()
        .find(|entry| entry.source == "link.txt")
        .expect("symlink entry");
    assert_eq!(link.status, IngestStatus::Skipped);
    assert_eq!(link.kind, "symlink");
    assert_eq!(link.reason.as_deref(), Some("symbolic link not followed"));
    assert!(link.destination.is_none());
    let socket = report
        .entries
        .iter()
        .find(|entry| entry.source == "card.sock")
        .expect("special entry");
    assert_eq!(socket.status, IngestStatus::Skipped);
    assert_eq!(socket.kind, "special");
    assert_eq!(socket.reason.as_deref(), Some("special file not read"));
    assert!(!destination.join("link.txt").exists());
    assert!(!destination.join("card.sock").exists());
}

#[test]
fn ingest_records_partial_failures_without_aborting_the_batch() {
    let work = Work::new("partial");
    let source = work.path.join("card");
    let destination = work.path.join("library");
    write(&source.join("a/photo.jpg"), b"first");
    write(&source.join("blocked/photo.jpg"), b"second");
    // A regular file where the dated directory `blocked` would need to be a
    // directory forces one deterministic per-file failure.
    write(&destination.join("2027-01-02/blocked"), b"not a directory");

    let options = IngestOptions {
        date: Some("2027-01-02".to_string()),
        ..IngestOptions::default()
    };
    let report = ingest(&source, &destination, &options).expect("ingest");
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.files_copied, 1);
    assert_eq!(report.files_failed, 1);
    assert_eq!(report.bytes_copied, 5);
    assert_eq!(report.bytes_verified, 5);
    let ok = report
        .entries
        .iter()
        .find(|entry| entry.source == "a/photo.jpg")
        .expect("ok entry");
    assert_eq!(ok.status, IngestStatus::Copied);
    assert!(ok.verified);
    let failed = report
        .entries
        .iter()
        .find(|entry| entry.source == "blocked/photo.jpg")
        .expect("failed entry");
    assert_eq!(failed.status, IngestStatus::Failed);
    assert_eq!(failed.bytes_copied, 0);
    assert!(!failed.verified);
    assert!(
        failed
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("cannot create destination directory")),
        "{:?}",
        failed.reason
    );
    assert_eq!(
        fs::read(destination.join("2027-01-02/blocked")).expect("blocker untouched"),
        b"not a directory"
    );
    // Subsequent runs are stable: the copied file becomes a duplicate and the
    // blocked entry keeps failing deterministically.
    let second = ingest(&source, &destination, &options).expect("second run");
    assert_eq!(second.files_copied, 0);
    assert_eq!(second.files_duplicate, 1);
    assert_eq!(second.files_failed, 1);
    let third = ingest(&source, &destination, &options).expect("third run");
    assert_eq!(
        serde_json::to_string(&second).expect("json"),
        serde_json::to_string(&third).expect("json")
    );
}

#[test]
fn ingest_validates_arguments_and_overlap() {
    let work = Work::new("validate");
    let source = work.path.join("card");
    write(&source.join("a.txt"), b"a");
    let destination = work.path.join("library");

    for date in [
        "2027-1-2",
        "2027-13-01",
        "2027-02-29",
        "2027-00-10",
        "bad",
        "2027-04-31",
    ] {
        let options = IngestOptions {
            date: Some(date.to_string()),
            ..IngestOptions::default()
        };
        let error = ingest(&source, &destination, &options).expect_err("invalid date");
        assert!(error.to_string().contains("--date"), "date {date}: {error}");
    }
    // Leap day is accepted.
    let leap = IngestOptions {
        date: Some("2024-02-29".to_string()),
        ..IngestOptions::default()
    };
    assert!(ingest(&source, &destination, &leap).is_ok());

    let overlap = ingest(&source, &source.join("inner"), &IngestOptions::default())
        .expect_err("destination inside source");
    assert!(
        overlap.to_string().contains("must not overlap"),
        "{overlap}"
    );
    let reverse = ingest(&source, &work.path, &IngestOptions::default())
        .expect_err("source inside destination");
    assert!(
        reverse.to_string().contains("must not overlap"),
        "{reverse}"
    );
    let file_source = work.path.join("card/a.txt");
    let not_dir =
        ingest(&file_source, &destination, &IngestOptions::default()).expect_err("file source");
    assert!(
        not_dir.to_string().contains("must be a directory"),
        "{not_dir}"
    );
    let file_dest = work.path.join("dest-file");
    write(&file_dest, b"file");
    let bad_dest =
        ingest(&source, &file_dest, &IngestOptions::default()).expect_err("file destination");
    assert!(
        bad_dest.to_string().contains("not a directory"),
        "{bad_dest}"
    );
    let missing = ingest(
        &work.path.join("missing"),
        &destination,
        &IngestOptions::default(),
    )
    .expect_err("missing source");
    assert!(
        missing.to_string().contains("cannot read ingest source"),
        "{missing}"
    );
}

#[test]
fn ingest_near_duplicates_flag_summarizes_bounded_clusters() {
    let work = Work::new("near");
    let source = work.path.join("card");
    let destination = work.path.join("library");
    let full = blob_bytes(42, 3_000_000);
    let mut variant = full.clone();
    for byte in &mut variant[1_000_000..1_001_024] {
        *byte ^= 0xA5;
    }
    write(&destination.join("old.bin"), &full);
    write(&source.join("new.bin"), &variant);
    assert_ne!(full, variant);

    let options = IngestOptions {
        date: Some("2027-01-02".to_string()),
        near_duplicates: true,
        ..IngestOptions::default()
    };
    let report = ingest(&source, &destination, &options).expect("ingest");
    assert_eq!(report.files_copied, 1);
    assert_eq!(report.files_failed, 0);
    let near = report.near_duplicates.expect("near duplicate summary");
    assert!(near.scanned_files >= 2, "{near:?}");
    assert!(!near.truncated);
    let cluster = near
        .clusters
        .iter()
        .find(|cluster| {
            cluster
                .members
                .iter()
                .any(|member| member == "2027-01-02/new.bin")
        })
        .unwrap_or_else(|| panic!("no near cluster for ingested file: {near:?}"));
    assert!(
        cluster.kind == "near" || cluster.kind == "perceptual",
        "{}",
        cluster.kind
    );
    assert!(cluster.members.contains(&"old.bin".to_string()));
    assert!(cluster.members.len() >= 2);
    assert!(cluster.reclaimable_bytes > 0);
    // Clusters are deterministic and sorted.
    let ids: Vec<&str> = near
        .clusters
        .iter()
        .map(|cluster| cluster.id.as_str())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
}
