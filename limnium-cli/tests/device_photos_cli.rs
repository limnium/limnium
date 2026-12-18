//! `limnium device` and `limnium photos` CLI surfaces (#94): inspect,
//! import/backup, verify/export with JSON and human output, incremental
//! re-import, and failure exit codes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-device-{}-{name}-{n}",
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

fn run_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_raw(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 37 + seed as usize * 11 + 5) % 251) as u8)
        .collect()
}

fn make_backup(root: &Path) -> u64 {
    fs::create_dir_all(root.join("00")).expect("dir");
    fs::write(
        root.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Device Name</key>
    <string>Alice &amp; Bob&#39;s iPhone</string>
    <key>Display Name</key>
    <string>Alice iPhone</string>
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
"#,
    )
    .expect("info");
    fs::write(
        root.join("Manifest.plist"),
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>IsEncrypted</key><false/></dict></plist>",
    )
    .expect("manifest");
    fs::write(root.join("Manifest.db"), b"SQLite format 3\0db").expect("db");
    let hashed = pattern(30_000, 3);
    fs::write(
        root.join("00/00aabbccddeeff00112233445566778899aabbcc"),
        &hashed,
    )
    .expect("hashed");
    hashed.len() as u64
}

fn make_photos_library(package: &Path) -> u64 {
    fs::create_dir_all(package.join("originals/2024")).expect("originals");
    fs::create_dir_all(package.join("resources/derivatives")).expect("resources");
    fs::create_dir_all(package.join("database")).expect("database");
    let jpg = pattern(24_000, 1);
    let mov = pattern(6_000, 2);
    fs::write(package.join("originals/2024/IMG_0001.JPG"), &jpg).expect("jpg");
    fs::write(package.join("originals/2024/clip.MOV"), &mov).expect("mov");
    fs::write(package.join("resources/derivatives/thumb.jpg"), b"thumb").expect("thumb");
    fs::write(
        package.join("database/Photos.sqlite"),
        b"SQLite format 3\0x",
    )
    .expect("sqlite");
    (jpg.len() + mov.len()) as u64
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_device_inspect_import_and_verify() {
    let work = workdir("device");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let backup = work.join("Device");
    let hashed_bytes = make_backup(&backup);
    let scratch = work.join("scratch");

    run_bin(&["init"], &vault);

    // Inspect (JSON + human).
    let out = run_bin(
        &[
            "device",
            "inspect",
            backup.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let info = json(&out);
    assert_eq!(info["device_name"], "Alice & Bob's iPhone");
    assert_eq!(info["display_name"], "Alice iPhone");
    assert_eq!(info["product_type"], "iPhone15,2");
    assert_eq!(info["product_version"], "17.4");
    assert_eq!(info["build_version"], "21E219");
    assert_eq!(info["unique_identifier"], "00008110-001A2B3C4D5E6F70");
    assert_eq!(info["serial_number"], "F2LX1234ABCD");
    assert_eq!(info["is_encrypted"], false);
    assert_eq!(info["hashed_files"], 1);
    assert_eq!(info["hashed_bytes"], hashed_bytes);
    assert_eq!(info["manifest_db_present"], true);

    let human = run_bin(
        &["device", "inspect", backup.to_str().expect("utf8")],
        &vault,
    );
    let text = String::from_utf8_lossy(human.stdout.as_slice());
    assert!(text.contains("Alice & Bob's iPhone"), "{text}");
    assert!(text.contains("iPhone15,2"), "{text}");

    // Import with restore validation.
    let out = run_bin(
        &[
            "device",
            "import",
            backup.to_str().expect("utf8"),
            "--json",
            "--verify",
            "full",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
        ],
        &vault,
    );
    let report = json(&out);
    assert_eq!(report["snapshot"]["seq"], 1);
    assert_eq!(report["snapshot"]["tag"], "ios-backup");
    assert_eq!(report["tag"], "ios-backup");
    assert_eq!(report["verified"], true, "{report}");
    assert_eq!(report["verification"]["mode"], "full");
    assert_eq!(report["verification"]["files_total"], 4);
    assert_eq!(report["verification"]["files_verified"], 4);
    assert!(report["info"]["device_name"]
        .as_str()
        .is_some_and(|name| name.contains("iPhone")));
    assert!(
        fs::read_dir(&scratch).map_or(true, |entries| entries.count() == 0),
        "verification scratch cleaned"
    );

    // Second import is incremental and verified with a sample.
    let out = run_bin(
        &["device", "import", backup.to_str().expect("utf8"), "--json"],
        &vault,
    );
    let again = json(&out);
    assert_eq!(again["snapshot"]["seq"], 2);
    assert_eq!(again["snapshot"]["new_drops"], 0);
    assert_eq!(again["verification"]["mode"], "sample");
    assert_eq!(again["verified"], true, "{again}");

    let human = run_bin(&["snapshots", "--json"], &vault);
    let snaps = json(&human);
    assert_eq!(snaps[0]["tag"], "ios-backup");
    assert_eq!(snaps[1]["tag"], "ios-backup");

    // Device snapshot verify path (drill-based content + metadata check).
    let out = run_bin(
        &[
            "device",
            "verify",
            "1",
            "--sample",
            "2",
            "--json",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
        ],
        &vault,
    );
    let verify = json(&out);
    assert_eq!(verify["passed"], true, "{verify}");
    assert_eq!(verify["snapshot"], 1);
    assert_eq!(verify["files_selected"], 2);

    let human = run_bin(&["device", "verify", "1", "--sample", "1"], &vault);
    let text = String::from_utf8_lossy(human.stdout.as_slice());
    assert!(text.contains("PASS"), "{text}");

    // A missing snapshot and a bad directory fail with a non-zero exit.
    let missing = run_raw(&["device", "verify", "99"], &vault);
    assert!(!missing.status.success());
    let bad_dir = work.join("not-a-backup");
    fs::create_dir_all(&bad_dir).expect("bad dir");
    let bad = run_raw(
        &["device", "inspect", bad_dir.to_str().expect("utf8")],
        &vault,
    );
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(bad.stderr.as_slice());
    assert!(stderr.contains("not an iOS backup directory"), "{stderr}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_photos_inspect_backup_and_export() {
    let work = workdir("photos");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let package = work.join("Family.photoslibrary");
    let asset_bytes = make_photos_library(&package);

    run_bin(&["init"], &vault);

    let out = run_bin(
        &[
            "photos",
            "inspect",
            package.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let info = json(&out);
    assert_eq!(info["package_name"], "Family.photoslibrary");
    assert_eq!(info["asset_files"], 2);
    assert_eq!(info["asset_bytes"], asset_bytes);
    assert_eq!(info["assets_by_extension"]["jpg"], 1);
    assert_eq!(info["assets_by_extension"]["mov"], 1);
    assert_eq!(info["has_database"], true);
    assert_eq!(info["database_files"].as_array().map(Vec::len), Some(1));

    let human = run_bin(
        &["photos", "inspect", package.to_str().expect("utf8")],
        &vault,
    );
    let text = String::from_utf8_lossy(human.stdout.as_slice());
    assert!(text.contains("Photos library"), "{text}");
    assert!(text.contains("jpg:1"), "{text}");

    let out = run_bin(
        &[
            "photos",
            "backup",
            package.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let backup = json(&out);
    assert_eq!(backup["snapshot"]["seq"], 1);
    assert_eq!(backup["snapshot"]["tag"], "photos");
    assert_eq!(backup["tag"], "photos");
    assert_eq!(backup["info"]["asset_files"], 2);

    // Full export.
    let full = work.join("full");
    let out = run_bin(
        &[
            "photos",
            "export",
            "1",
            "--dest",
            full.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let export = json(&out);
    assert_eq!(export["verified"], true, "{export}");
    assert_eq!(export["originals_only"], false);
    assert_eq!(export["verification"]["files_total"], 4);
    assert_eq!(export["restore"]["files"], 4);
    assert!(full.join("originals/2024/IMG_0001.JPG").is_file());
    assert!(full.join("database/Photos.sqlite").is_file());

    // Originals-only export (human output).
    let originals = work.join("originals");
    let human = run_bin(
        &[
            "photos",
            "export",
            "1",
            "--dest",
            originals.to_str().expect("utf8"),
            "--originals-only",
        ],
        &vault,
    );
    let text = String::from_utf8_lossy(human.stdout.as_slice());
    assert!(text.contains("originals only"), "{text}");
    assert!(text.contains("verified true"), "{text}");
    assert!(originals.join("2024/clip.MOV").is_file());
    assert!(!originals.join("database").exists());

    // Originals-only JSON verifies against the manifest.
    let originals_json = work.join("originals-json");
    let out = run_bin(
        &[
            "photos",
            "export",
            "1",
            "--dest",
            originals_json.to_str().expect("utf8"),
            "--originals-only",
            "--json",
        ],
        &vault,
    );
    let export = json(&out);
    assert_eq!(export["verified"], true, "{export}");
    assert_eq!(export["verification"]["files_total"], 2);
    assert_eq!(export["verification"]["bytes_total"], asset_bytes);

    // Invalid library path fails clearly.
    let bad = run_raw(
        &["photos", "inspect", "/no/such/library.photoslibrary"],
        &vault,
    );
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(bad.stderr.as_slice());
    assert!(stderr.contains("not a Photos library"), "{stderr}");
}
