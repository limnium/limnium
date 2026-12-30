//! CLI journey for `limnium cache status|purge` (#256).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cache-cli-{}-{name}-{n}",
        std::process::id()
    ));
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

fn run_ok(args: &[&str], vault: &Path) -> Value {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("json stdout")
}

#[test]
fn cache_status_and_purge_cli_journey() {
    let work = workdir("purge");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init", "--json"], &vault);

    let status = run_ok(&["cache", "status", "--json"], &vault);
    assert_eq!(status["entries"].as_u64(), Some(0));
    assert_eq!(status["bytes"].as_u64(), Some(0));
    assert!(status["capacity_bytes"].as_u64().is_some());
    assert_eq!(
        status["dir"].as_str(),
        Some(vault.join("hydration").to_string_lossy().as_ref())
    );

    // Drop a fake cached range and orphan file into the hydration dir.
    let hydration = vault.join("hydration");
    std::fs::write(hydration.join("orphan.cache"), b"stale plaintext").expect("orphan");
    std::fs::write(hydration.join("leftover.cache.tmp"), b"temp").expect("tmp");
    let purged = run_ok(&["cache", "purge", "--json"], &vault);
    assert_eq!(purged["entries_removed"].as_u64(), Some(0));
    assert_eq!(purged["files_removed"].as_u64(), Some(2));
    assert!(!hydration.join("orphan.cache").exists());
    assert!(!hydration.join("leftover.cache.tmp").exists());
    assert_eq!(purged["entries"].as_u64(), Some(0));

    // Human output for purge and status is available and mentions the cache.
    let human_purge = run(&["cache", "purge"], &vault);
    assert!(human_purge.status.success());
    let text = String::from_utf8_lossy(&human_purge.stdout);
    assert!(text.contains("hydration cache purged"), "{text}");
    let human_status = run(&["cache", "status"], &vault);
    assert!(human_status.status.success());
    let text = String::from_utf8_lossy(&human_status.stdout);
    assert!(text.contains("hydration cache"), "{text}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&hydration)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "hydration dir owner-only");
    }

    // Cache command refuses a directory that is not a vault.
    let not_vault = work.join("not-a-vault");
    std::fs::create_dir_all(&not_vault).expect("dir");
    let failed = run(&["cache", "status", "--json"], &not_vault);
    assert!(!failed.status.success());
}
