//! `limnium schedule` command hooks (#196): per-source `pre` / `post` /
//! `post_on_failure` commands run around every snapshot — direct backups
//! and daemon snapshots alike — with timeouts, redaction, the
//! `on_pre_failure` policy, and `hook_failure` alerts.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
#[cfg(unix)]
use std::time::Instant;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-hooks-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct BinGuard(PathBuf);

impl Drop for BinGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_bin_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_bin_raw(args, vault);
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

fn marker_lines(marker: &Path) -> Vec<String> {
    std::fs::read_to_string(marker)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

fn append(marker: &Path, text: &str) -> String {
    // Double quotes + no space before `>>`: valid in both sh and cmd /C,
    // and cmd preserves pre-redirect spacing in the echoed text.
    format!("echo {text}>>\"{}\"", marker.display())
}

fn snapshot_count(vault: &Path) -> usize {
    let out = run_bin(&["snapshots", "--json"], vault);
    json(&out).as_array().map_or(0, Vec::len)
}

#[test]
#[allow(clippy::too_many_lines)]
fn hooks_run_around_direct_backups_and_clear_cleanly() {
    let work = workdir("direct");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), "hello").expect("file");
    let marker = work.join("marker.log");
    run_bin(&["init"], &vault);

    // Hooks are configured per source and persisted in daemon.json only.
    let out = run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().unwrap(),
            "--hook-pre",
            &append(&marker, "pre"),
            "--hook-post",
            &append(&marker, "post"),
            "--hook-post-on-failure",
            &append(&marker, "pof"),
            "--hook-timeout",
            "30",
            "--json",
        ],
        &vault,
    );
    assert_eq!(json(&out)["sources"], 1);
    let out = run_bin(&["schedule", "--list", "--json"], &vault);
    let value = json(&out);
    assert_eq!(
        value["sources"][0]["hooks"]["pre"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        value["sources"][0]["hooks"]["post"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        value["sources"][0]["hooks"]["post_on_failure"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(value["sources"][0]["hooks"]["timeout_secs"], 30);
    assert_eq!(value["sources"][0]["hooks"]["on_pre_failure"], "abort");
    let stored: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("config");
    assert_eq!(stored["sources"][0]["hooks"]["timeout_secs"], 30);

    // The human listing summarises the hooks.
    let listed = run_bin(&["schedule", "--list"], &vault);
    let text = String::from_utf8_lossy(listed.stdout.as_slice()).to_string();
    assert!(
        text.contains(
            "hooks: 1 pre · 1 post · 1 post-on-failure · timeout 30 s · on pre failure abort"
        ),
        "{text}"
    );

    // A direct backup runs pre, then the snapshot, then post (never
    // post_on_failure on success); outcomes ride in the JSON output.
    let out = run_bin(
        &["backup", src.to_str().unwrap(), "--tag", "src", "--json"],
        &vault,
    );
    let value = json(&out);
    assert_eq!(value["hooks"]["pre"][0]["ok"], true, "{value}");
    assert_eq!(value["hooks"]["post"][0]["ok"], true, "{value}");
    assert_eq!(value["hooks"]["failed"], 0, "{value}");
    assert_eq!(value["hooks"]["post"][0]["phase"], "post");
    assert_eq!(marker_lines(&marker), vec!["pre", "post"]);
    assert_eq!(snapshot_count(&vault), 1);

    // Clearing by tag removes the hooks from the config and the listing.
    run_bin(
        &["schedule", "--hook-source", "src", "--clear-hooks"],
        &vault,
    );
    let out = run_bin(&["schedule", "--list", "--json"], &vault);
    let value = json(&out);
    assert!(value["sources"][0].get("hooks").is_none(), "{value}");
    let listed = run_bin(&["schedule", "--list"], &vault);
    let text = String::from_utf8_lossy(listed.stdout.as_slice()).to_string();
    assert!(!text.contains("hooks:"), "{text}");
    let out = run_bin(
        &["backup", src.to_str().unwrap(), "--tag", "src", "--json"],
        &vault,
    );
    assert!(json(&out).get("hooks").is_none());
    assert_eq!(marker_lines(&marker), vec!["pre", "post"]);
}

#[cfg(unix)]
#[test]
fn pre_hook_failure_aborts_or_continues_per_policy_and_times_out() {
    let work = workdir("abort");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), "hello").expect("file");
    let marker = work.join("marker.log");
    run_bin(&["init"], &vault);

    // Default policy: a failing pre hook skips the snapshot; post hooks
    // still run so nothing is left quiesced; the command exits non-zero.
    let failing_pre = format!("{} ; exit 3", append(&marker, "pre"));
    run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().unwrap(),
            "--hook-pre",
            &failing_pre,
            "--hook-post",
            &append(&marker, "post"),
            "--hook-post-on-failure",
            &append(&marker, "pof"),
        ],
        &vault,
    );
    let out = run_bin_raw(
        &["backup", src.to_str().unwrap(), "--tag", "src", "--json"],
        &vault,
    );
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("pre-snapshot hook failed (exit code 3)"),
        "{stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains("snapshot of src skipped (on_pre_failure=abort)"),
        "{stdout}"
    );
    assert_eq!(marker_lines(&marker), vec!["pre", "post"]);
    assert_eq!(snapshot_count(&vault), 0, "aborted snapshot must not land");

    // `continue` snapshots anyway; the failure is reported, not fatal.
    run_bin(
        &[
            "schedule",
            "--hook-source",
            "src",
            "--hook-pre",
            &failing_pre,
            "--hook-post",
            &append(&marker, "post"),
            "--on-pre-failure",
            "continue",
        ],
        &vault,
    );
    let out = run_bin(
        &["backup", src.to_str().unwrap(), "--tag", "src", "--json"],
        &vault,
    );
    let value = json(&out);
    assert_eq!(value["hooks"]["failed"], 1, "{value}");
    assert_eq!(value["hooks"]["pre"][0]["exit_code"], 3, "{value}");
    assert_eq!(marker_lines(&marker), vec!["pre", "post", "pre", "post"]);
    assert_eq!(snapshot_count(&vault), 1);

    // A hook that outlives --hook-timeout is killed and reported.
    run_bin(
        &[
            "schedule",
            "--hook-source",
            "src",
            "--hook-pre",
            "sleep 20",
            "--hook-timeout",
            "1",
        ],
        &vault,
    );
    let started = Instant::now();
    let out = run_bin_raw(
        &["backup", src.to_str().unwrap(), "--tag", "src", "--json"],
        &vault,
    );
    assert!(!out.status.success(), "{out:?}");
    assert!(
        started.elapsed().as_secs() < 10,
        "timed-out hook was not killed"
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("pre-snapshot hook failed (timed out)"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn post_on_failure_hooks_run_only_after_a_failed_snapshot() {
    let work = workdir("pof");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), "hello").expect("file");
    let marker = work.join("marker.log");
    run_bin(&["init"], &vault);
    run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().unwrap(),
            "--hook-pre",
            &append(&marker, "pre"),
            "--hook-post",
            &append(&marker, "post"),
            "--hook-post-on-failure",
            &append(&marker, "pof"),
        ],
        &vault,
    );
    // Hooks are matched by tag, so a failing source path still quiesces
    // and resumes in order: pre, post_on_failure, post.
    let missing = work.join("missing");
    let out = run_bin_raw(
        &[
            "backup",
            missing.to_str().unwrap(),
            "--tag",
            "src",
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(snapshot_count(&vault), 0);
    assert_eq!(marker_lines(&marker), vec!["pre", "pof", "post"]);
}

#[test]
fn hook_flag_misuse_is_refused() {
    let work = workdir("misuse");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    run_bin(&["init"], &vault);
    run_bin(&["schedule", "--source", src.to_str().unwrap()], &vault);

    let cases: [(&[&str], &str); 6] = [
        (
            &["schedule", "--hook-pre", "echo x"],
            "require --source or --hook-source",
        ),
        (
            &["schedule", "--hook-source", "src"],
            "--hook-source requires",
        ),
        (
            &[
                "schedule",
                "--hook-source",
                "src",
                "--source",
                "/tmp/other",
                "--hook-pre",
                "echo x",
            ],
            "cannot be combined with --source",
        ),
        (
            &[
                "schedule",
                "--hook-source",
                "src",
                "--on-pre-failure",
                "maybe",
            ],
            "invalid --on-pre-failure",
        ),
        (
            &["schedule", "--hook-source", "src", "--hook-timeout", "0"],
            "at least 1",
        ),
        (
            &["schedule", "--hook-source", "nope", "--hook-pre", "echo x"],
            "source not configured",
        ),
    ];
    for (args, expected) in cases {
        let out = run_bin_raw(args, &vault);
        assert!(!out.status.success(), "`{}` should fail", args.join(" "));
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(stderr.contains(expected), "`{}`: {stderr}", args.join(" "));
    }
}
