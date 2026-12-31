//! CLI tests for cloud workload / VM / Kubernetes backups (#301):
//! `limnium workload add/list/inventory/preview/backup/restore/export/
//! verify/status/remove` against a local libvirt image directory, plus
//! credential-reference validation.

#![allow(clippy::too_many_lines)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!(
        "limnium-workload-cli-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str], vault: &Path) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    cmd.output().expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run_cli(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn json_output(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("json output")
}

#[test]
fn cli_workload_local_backup_restore_export_verify_and_remove() {
    let work = workdir("local");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    let images = work.join("images");
    std::fs::create_dir_all(&images).expect("images dir");
    let raw: Vec<u8> = (0..30_000usize)
        .map(|index| ((index * 31 + 7) % 251) as u8)
        .collect();
    std::fs::write(images.join("disk.raw"), &raw).expect("write image");

    let added = json_output(&run_ok(
        &[
            "--json",
            "workload",
            "add",
            "--id",
            "kv",
            "--kind",
            "libvirt",
            "--root-path",
            images.to_str().expect("utf8"),
            "--pre-hook",
            "echo quiesce",
            "--post-hook",
            "echo done",
            "--hook-timeout-secs",
            "10",
            "--retry-delay-ms",
            "0",
        ],
        &vault,
    ));
    assert_eq!(added["endpoints"][0]["id"], "kv", "{added}");
    assert_eq!(added["endpoints"][0]["kind"], "libvirt", "{added}");

    let listed = json_output(&run_ok(&["--json", "workload", "list"], &vault));
    assert_eq!(listed["endpoints"].as_array().expect("endpoints").len(), 1);

    let inventory = json_output(&run_ok(
        &["--json", "workload", "inventory", "--id", "kv"],
        &vault,
    ));
    assert_eq!(
        inventory["items"].as_array().expect("items").len(),
        1,
        "{inventory}"
    );
    assert_eq!(inventory["items"][0]["id"], "disk.raw");

    let preview = json_output(&run_ok(
        &["--json", "workload", "preview", "--id", "kv"],
        &vault,
    ));
    assert!(preview["hot_monthly_usd"].as_f64().is_some(), "{preview}");

    // Preview-only backup without --confirm.
    let preview_backup = json_output(&run_ok(
        &["--json", "workload", "backup", "--id", "kv"],
        &vault,
    ));
    assert_eq!(preview_backup["executed"], false, "{preview_backup}");

    let backup = json_output(&run_ok(
        &["--json", "workload", "backup", "--id", "kv", "--confirm"],
        &vault,
    ));
    assert_eq!(backup["executed"], true, "{backup}");
    assert_eq!(backup["app_consistent"], true, "{backup}");
    assert_eq!(
        backup["snapshots"].as_array().expect("snapshots").len(),
        1,
        "{backup}"
    );

    let restored_dir = work.join("restored");
    let restored = json_output(&run_ok(
        &[
            "--json",
            "workload",
            "restore",
            "--id",
            "kv",
            "--to",
            restored_dir.to_str().expect("utf8"),
            "--format",
            "raw",
            "--overwrite",
        ],
        &vault,
    ));
    assert_eq!(restored["verified"], true, "{restored}");
    assert_eq!(
        std::fs::read(restored["restored"][0]["path"].as_str().expect("path"))
            .expect("restored bytes"),
        raw
    );

    let vmdk_dir = work.join("vmdk");
    let exported = json_output(&run_ok(
        &[
            "--json",
            "workload",
            "export",
            "--id",
            "kv",
            "--to",
            vmdk_dir.to_str().expect("utf8"),
            "--format",
            "vmdk",
            "--overwrite",
        ],
        &vault,
    ));
    assert_eq!(exported["verified"], true, "{exported}");
    let vmdk =
        std::fs::read(exported["restored"][0]["path"].as_str().expect("path")).expect("vmdk bytes");
    assert!(vmdk.starts_with(b"KDMV"), "VMDK magic");

    let verified = json_output(&run_ok(
        &["--json", "workload", "verify", "--id", "kv"],
        &vault,
    ));
    assert_eq!(verified["ok"], true, "{verified}");

    let status = json_output(&run_ok(
        &["--json", "workload", "status", "--id", "kv"],
        &vault,
    ));
    assert!(
        status[0]["state"]["last_backup_ms"].as_u64().is_some(),
        "{status}"
    );

    // Credential validation: keychain-only references.
    let out = run_cli(
        &[
            "workload",
            "add",
            "--id",
            "k8s",
            "--kind",
            "kubernetes",
            "--api-base",
            "https://cluster.example.test",
            "--namespace",
            "prod",
            "--credential-ref",
            "env:KUBE_TOKEN",
        ],
        &vault,
    );
    assert!(!out.status.success(), "env credential refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("keychain:SERVICE/ACCOUNT"), "{stderr}");
    // Local providers require root_path.
    let out = run_cli(
        &["workload", "add", "--id", "bad", "--kind", "libvirt"],
        &vault,
    );
    assert!(!out.status.success(), "missing root-path refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("root_path"), "{stderr}");

    let removed = json_output(&run_ok(
        &["--json", "workload", "remove", "--id", "kv"],
        &vault,
    ));
    assert_eq!(removed["endpoints"], serde_json::json!([]));
}
