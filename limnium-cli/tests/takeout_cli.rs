//! CLI wiring for `limnium import takeout` (#326).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-takeout-cli-{}-{name}-{n}",
        std::process::id()
    ));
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

#[test]
fn import_takeout_json_reports_the_staged_library() {
    let work = workdir("json");
    let _guard = Guard(work.clone());
    let photos = work.join("Takeout/Google Photos");
    write(&photos.join("Photos from 2023/a.jpg"), b"same-bytes");
    write(
        &photos.join("Photos from 2023/a.jpg.json"),
        br#"{"title":"A","photoTakenTime":{"timestamp":"1700000000"},"geoData":{"latitude":1.5,"longitude":2.5,"altitude":3.0}}"#,
    );
    write(&photos.join("Album/a.jpg"), b"same-bytes");
    write(&photos.join("Photos from 2023/b.jpg"), b"other-bytes");
    let destination = work.join("library");

    let output = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args([
            "import",
            "takeout",
            "--source",
            photos.to_str().expect("utf8"),
            "--to",
            destination.to_str().expect("utf8"),
            "--json",
        ])
        .env("LIMNIUM_VAULT", work.join("vault"))
        .current_dir(&work)
        .output()
        .expect("spawn limnium");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("json output");
    assert_eq!(report["version"], 1);
    assert_eq!(report["copied_files"], 2);
    assert_eq!(report["duplicate_files"], 1);
    assert_eq!(report["timestamps_recovered"], 1);
    assert_eq!(report["entries"][0]["title"], "A");
    assert!(destination.join("Photos from 2023/a.jpg").is_file());
    assert!(!destination.join("Album/a.jpg").exists());
    assert!(destination.join(".limnium-takeout-report.json").is_file());

    // Human output mentions the staged counts.
    let human = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args([
            "import",
            "takeout",
            "--source",
            photos.to_str().expect("utf8"),
            "--to",
            work.join("library-human").to_str().expect("utf8"),
        ])
        .env("LIMNIUM_VAULT", work.join("vault"))
        .current_dir(&work)
        .output()
        .expect("spawn limnium");
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("takeout: staged 2 file(s)"), "stdout: {text}");
    assert!(text.contains("1 duplicate(s) omitted"));
}
