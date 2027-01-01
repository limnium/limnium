//! Acceptance tests for the Google Takeout repair/import (#326).

use std::fs::{self, File, FileTimes};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use limnium_core::takeout::{import_takeout, TakeoutOptions, TAKEOUT_REPORT_FILE};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-takeout-{}-{name}-{n}", std::process::id()));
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

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn mtime_ms(path: &Path) -> Option<u64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    let delta = modified.duration_since(UNIX_EPOCH).ok()?;
    Some(delta.as_millis() as u64)
}

fn sidecar(timestamp: &str, title: &str, lat: f64, lon: f64, altitude: f64) -> String {
    format!(
        r#"{{
  "title": "{title}",
  "description": "A description",
  "photoTakenTime": {{ "timestamp": "{timestamp}", "formatted": "ignored" }},
  "geoData": {{ "latitude": {lat}, "longitude": {lon}, "altitude": {altitude}, "latitudeSpan": 0, "longitudeSpan": 0 }},
  "favorited": true
}}"#
    )
}

fn fixture(root: &Path) {
    let photos = root.join("Takeout").join("Google Photos");
    let year = photos.join("Photos from 2023");
    let album = photos.join("Trip 2023");
    let year24 = photos.join("Photos from 2024");
    write(&year.join("IMG_0001.jpg"), b"photo-one-bytes");
    write(
        &year.join("IMG_0001.jpg.json"),
        sidecar("1700000000", "Beach", 22.3, 114.2, 10.0).as_bytes(),
    );
    // Same bytes in an album folder with the newer supplemental sidecar name.
    write(&album.join("IMG_0001.jpg"), b"photo-one-bytes");
    write(
        &album.join("IMG_0001.jpg.supplemental-metadata.json"),
        sidecar("1700000000", "Beach", 22.3, 114.2, 10.0).as_bytes(),
    );
    // Unique to the album, no sidecar: its mtime comes from the source.
    write(&album.join("IMG_0002.jpg"), b"photo-two-bytes");
    // Same bytes again in a later year folder: the year copy wins canonical.
    write(&year24.join("IMG_0002.jpg"), b"photo-two-bytes");
    // Malformed, matched sidecar for a third file.
    write(&year.join("IMG_0003.jpg"), b"photo-three-bytes");
    write(&year.join("IMG_0003.jpg.json"), b"{ not json");
    // Orphan sidecar, plus Takeout metadata and OS junk that is skipped.
    write(&year.join("unmatched.json"), b"{}");
    write(&year.join("metadata.json"), b"{}");
    write(&year.join(".DS_Store"), b"junk");
    write(&photos.join("__MACOSX").join("._IMG_0001.jpg"), b"junk");
    // Give IMG_0002 a fixed source mtime so the no-recover-timestamps path is testable.
    let fixed = UNIX_EPOCH + Duration::from_mins(25_000_000);
    let file = File::options()
        .write(true)
        .open(year24.join("IMG_0002.jpg"))
        .expect("open");
    file.set_times(FileTimes::new().set_modified(fixed))
        .expect("times");
}

#[test]
fn takeout_collapses_exact_duplicates_restores_metadata_and_timestamps() {
    let work = workdir("repair");
    let _guard = Guard(work.clone());
    let source = work.join("export");
    fixture(&source);
    let destination = work.join("library");

    let report =
        import_takeout(&source, &destination, &TakeoutOptions::default()).expect("import takeout");

    assert_eq!(report.version, 1);
    assert_eq!(report.media_files, 5);
    assert_eq!(report.copied_files, 3);
    assert_eq!(report.duplicate_files, 2);
    assert_eq!(report.duplicate_bytes, 15 + 15);
    assert_eq!(report.timestamps_recovered, 1);
    assert_eq!(report.duplicates.len(), 2);
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("malformed sidecar"));
    assert!(report
        .skipped
        .iter()
        .any(|item| item.path == "Photos from 2023/unmatched.json"
            && item.reason == "orphan_sidecar"));
    assert!(report
        .skipped
        .iter()
        .any(|item| item.reason == "takeout_metadata"));
    assert!(!report
        .entries
        .iter()
        .any(|entry| entry.path.contains("__MACOSX") || entry.path.contains(".DS_Store")));

    // Canonical copies live in year folders when the same bytes appear in an album.
    let one = report
        .entries
        .iter()
        .find(|entry| entry.path.ends_with("IMG_0001.jpg"))
        .expect("entry one");
    assert_eq!(one.path, "Photos from 2023/IMG_0001.jpg");
    assert_eq!(one.captured_ms, Some(1_700_000_000_000));
    assert_eq!(one.title.as_deref(), Some("Beach"));
    assert_eq!(one.description.as_deref(), Some("A description"));
    assert_eq!(one.latitude, Some(22.3));
    assert_eq!(one.longitude, Some(114.2));
    assert_eq!(one.altitude, Some(10.0));
    assert!(one.favorited);
    assert_eq!(one.albums, vec!["Trip 2023".to_string()]);
    assert_eq!(one.sources.len(), 2);
    assert_eq!(one.sidecars.len(), 2);

    let two = report
        .entries
        .iter()
        .find(|entry| entry.path.ends_with("IMG_0002.jpg"))
        .expect("entry two");
    assert_eq!(two.path, "Photos from 2024/IMG_0002.jpg");
    assert_eq!(two.captured_ms, None);
    assert_eq!(two.albums, vec!["Trip 2023".to_string()]);
    assert_eq!(two.sources.len(), 2);

    let three = report
        .entries
        .iter()
        .find(|entry| entry.path.ends_with("IMG_0003.jpg"))
        .expect("entry three");
    assert_eq!(three.path, "Photos from 2023/IMG_0003.jpg");
    assert_eq!(three.captured_ms, None);

    // Albums are reconstructed over canonical paths.
    assert_eq!(report.albums.len(), 1);
    assert_eq!(report.albums[0].name, "Trip 2023");
    assert_eq!(
        report.albums[0].members,
        vec![
            "Photos from 2023/IMG_0001.jpg".to_string(),
            "Photos from 2024/IMG_0002.jpg".to_string(),
        ]
    );

    // Staged bytes, duplicate omission, and restored mtime.
    assert_eq!(
        fs::read(destination.join("Photos from 2023/IMG_0001.jpg")).expect("staged one"),
        b"photo-one-bytes"
    );
    assert_eq!(
        fs::read(destination.join("Photos from 2024/IMG_0002.jpg")).expect("staged two"),
        b"photo-two-bytes"
    );
    assert!(!destination.join("Trip 2023/IMG_0001.jpg").exists());
    assert!(!destination.join("Trip 2023/IMG_0002.jpg").exists());
    assert!(destination.join(TAKEOUT_REPORT_FILE).is_file());
    let restored = mtime_ms(&destination.join("Photos from 2023/IMG_0001.jpg")).expect("mtime one");
    assert!(
        restored.abs_diff(1_700_000_000_000) < 1_000,
        "restored mtime {restored}"
    );
    // No sidecar timestamp for IMG_0002: the source mtime was preserved.
    let preserved =
        mtime_ms(&destination.join("Photos from 2024/IMG_0002.jpg")).expect("mtime two");
    assert!(
        preserved.abs_diff(1_500_000_000_000) < 1_000,
        "preserved mtime {preserved}"
    );

    // Input was not modified: both original album copies remain.
    assert!(source
        .join("Takeout/Google Photos/Trip 2023/IMG_0001.jpg")
        .is_file());
    assert!(source
        .join("Takeout/Google Photos/Trip 2023/IMG_0002.jpg")
        .is_file());
}

#[test]
fn takeout_is_deterministic_and_can_disable_timestamp_recovery() {
    let work = workdir("determinism");
    let _guard = Guard(work.clone());
    let source = work.join("export");
    fixture(&source);
    let destination = work.join("library");
    let options = TakeoutOptions::default();

    let first = import_takeout(&source, &destination, &options).expect("first import");
    let first_report = fs::read(destination.join(TAKEOUT_REPORT_FILE)).expect("report");
    let second = import_takeout(&source, &destination, &options).expect("second import");
    let second_report = fs::read(destination.join(TAKEOUT_REPORT_FILE)).expect("report");
    assert_eq!(first, second);
    assert_eq!(first_report, second_report);

    let plain_destination = work.join("library-no-times");
    let plain = import_takeout(
        &source,
        &plain_destination,
        &TakeoutOptions {
            recover_timestamps: false,
            force: false,
        },
    )
    .expect("import without timestamps");
    assert_eq!(plain.timestamps_recovered, 0);
    // Metadata is still reported even when mtime recovery is disabled.
    let one = plain
        .entries
        .iter()
        .find(|entry| entry.path.ends_with("IMG_0001.jpg"))
        .expect("entry one");
    assert_eq!(one.captured_ms, Some(1_700_000_000_000));
    // And IMG_0001 kept the source mtime instead of the sidecar time.
    let kept = mtime_ms(&plain_destination.join("Photos from 2023/IMG_0001.jpg")).expect("mtime");
    assert!(
        kept.abs_diff(1_700_000_000_000) > 60_000,
        "mtime {kept} was recovered"
    );
}

#[test]
fn takeout_refuses_unsafe_destinations_and_reports_bad_roots() {
    let work = workdir("safety");
    let _guard = Guard(work.clone());
    let source = work.join("export");
    fixture(&source);

    // Destination inside the source is refused.
    let inside = source.join("Takeout/Google Photos/library");
    let error = import_takeout(&source, &inside, &TakeoutOptions::default())
        .expect_err("inside destination must fail");
    assert!(error.to_string().contains("outside the Takeout source"));

    // Non-empty destination without a takeout report or --force is refused.
    let occupied = work.join("occupied");
    write(&occupied.join("unrelated.txt"), b"keep me");
    let error = import_takeout(&source, &occupied, &TakeoutOptions::default())
        .expect_err("occupied destination must fail");
    assert!(error.to_string().contains("not empty"));
    assert_eq!(
        fs::read(occupied.join("unrelated.txt")).expect("kept"),
        b"keep me"
    );

    // --force writes into it without deleting existing files.
    let forced = import_takeout(
        &source,
        &occupied,
        &TakeoutOptions {
            recover_timestamps: true,
            force: true,
        },
    )
    .expect("forced import");
    assert_eq!(forced.copied_files, 3);
    assert_eq!(
        fs::read(occupied.join("unrelated.txt")).expect("kept"),
        b"keep me"
    );

    // Google Photos root directly also works.
    let photos_root = source.join("Takeout/Google Photos");
    let direct = work.join("direct");
    let direct_report =
        import_takeout(&photos_root, &direct, &TakeoutOptions::default()).expect("direct root");
    assert_eq!(direct_report.copied_files, 3);

    // A Takeout directory without a Google Photos folder is a clear error.
    let bare = work.join("bare");
    fs::create_dir_all(bare.join("Takeout")).expect("bare takeout");
    let error = import_takeout(&bare, &work.join("out"), &TakeoutOptions::default())
        .expect_err("missing Google Photos");
    assert!(error.to_string().contains("no `Google Photos` folder"));
}

#[cfg(unix)]
#[test]
fn takeout_skips_symlinks_instead_of_following_them() {
    use std::os::unix::fs::symlink;

    let work = workdir("symlink");
    let _guard = Guard(work.clone());
    let photos = work.join("export/Google Photos");
    write(&photos.join("Photos from 2025/real.jpg"), b"real-bytes");
    let outside = work.join("outside.txt");
    write(&outside, b"outside-secret");
    symlink(&outside, photos.join("Photos from 2025/link.jpg")).expect("symlink");

    let destination = work.join("library");
    let report = import_takeout(
        &work.join("export"),
        &destination,
        &TakeoutOptions::default(),
    )
    .expect("import");
    assert_eq!(report.copied_files, 1);
    assert_eq!(
        report.skipped,
        vec![limnium_core::takeout::TakeoutSkipped {
            path: "Photos from 2025/link.jpg".to_string(),
            reason: "symlink".to_string(),
        }]
    );
    assert!(!destination.join("Photos from 2025/link.jpg").exists());
}
