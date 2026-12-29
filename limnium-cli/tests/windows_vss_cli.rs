//! Windows VSS crash-consistent capture (#194) through the CLI.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-vss-cli-{}-{name}-{n}", std::process::id()));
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

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

#[test]
fn windows_vss_flag_rejects_unknown_policy() {
    let work = workdir("policy");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"a").expect("file");
    let init = run(&["init", "--json"], &vault);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let out = run(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "vss",
            "--windows-vss",
            "sometimes",
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success(), "unknown policy must fail");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("unknown windows vss policy"),
        "unexpected error: {text}"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn backup_defaults_to_vss_and_captures_exclusively_locked_file() {
    use std::io::Write as _;
    use std::os::windows::fs::OpenOptionsExt as _;

    let work = workdir("locked");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let expected = b"vss cli locked content\n";
    let mut locked = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(0)
        .open(src.join("locked.db"))
        .expect("open exclusive");
    locked.write_all(expected).expect("write");
    locked.sync_all().expect("flush");

    let init = run(&["init", "--json"], &vault);
    assert!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    // No --windows-vss: the Windows default policy is `preferred`.
    let out = run(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "vss",
            "--json",
        ],
        &vault,
    );
    assert!(
        out.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let entry: serde_json::Value = serde_json::from_slice(&out.stdout).expect("backup json");
    let session = &entry["snapshot_session"];
    assert_eq!(session["provider"], "vss", "{entry}");
    assert_eq!(session["status"], "created", "{entry}");
    assert_eq!(session["vss"], true, "{entry}");
    assert!(
        session["shadow_copy_id"]
            .as_str()
            .is_some_and(|id| id.len() == 36),
        "{entry}"
    );
    drop(locked);

    let restored = work.join("restored");
    let restore = run(
        &[
            "restore",
            "1",
            "--to",
            restored.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        restore.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restore.stderr)
    );
    assert_eq!(
        std::fs::read(restored.join("locked.db")).expect("read restored"),
        expected
    );
}
