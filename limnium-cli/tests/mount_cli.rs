//! CLI-level tests for `limnium mount` that never establish a real
//! FUSE session: mount-point and selector validation, the feature-off
//! fallback, and the `--json` error shape.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> TempDir {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-mount-cli-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    TempDir(dir)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .env_remove("LIMNIUM_VAULT")
        .env_remove("LIMNIUM_IDENTITY")
        .env_remove("LIMNIUM_LOCALE")
        .args(args)
        .output()
        .expect("spawn limnium")
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[cfg(not(feature = "fuse"))]
#[test]
fn mount_without_feature_reports_not_compiled_in() {
    let work = workdir("nofeat");
    let vault = work.0.join("vault");
    let mountpoint = work.0.join("mnt");
    std::fs::create_dir_all(&mountpoint).expect("mount dir");

    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&mountpoint),
    ]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("not compiled into this build"), "{err}");
    assert!(err.contains("serve --webdav"), "{err}");

    let out = run(&[
        "--json",
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&mountpoint),
    ]);
    assert!(!out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(stdout(&out).trim()).expect("json error line");
    assert_eq!(value["ok"], false, "{value}");
    assert!(
        value["error"]
            .as_str()
            .is_some_and(|text| text.contains("not compiled into this build")),
        "{value}"
    );
}

#[cfg(all(feature = "fuse", unix))]
#[test]
fn mount_rejects_non_empty_mountpoint_with_json_error_shape() {
    let work = workdir("nonempty");
    let vault = work.0.join("vault");
    let mountpoint = work.0.join("mnt");
    std::fs::create_dir_all(&mountpoint).expect("mount dir");
    std::fs::write(mountpoint.join("occupied.txt"), b"x").expect("occupy");

    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&mountpoint),
    ]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("error:"), "{err}");
    assert!(err.contains("mount point is not empty"), "{err}");
    assert!(out.stdout.is_empty(), "{}", stdout(&out));

    let out = run(&[
        "--json",
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&mountpoint),
    ]);
    assert!(!out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(stdout(&out).trim()).expect("json error line");
    assert_eq!(value["ok"], false, "{value}");
    assert!(
        value["error"]
            .as_str()
            .is_some_and(|text| text.contains("mount point is not empty")),
        "{value}"
    );
}

#[cfg(all(feature = "fuse", unix))]
#[test]
fn mount_rejects_symlink_and_vault_contained_mountpoints() {
    let work = workdir("safety");
    let vault = work.0.join("vault");
    let target = work.0.join("target");
    let link = work.0.join("link");
    std::fs::create_dir_all(&vault).expect("vault dir");
    std::fs::create_dir_all(&target).expect("target dir");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");

    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&link),
    ]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("must be a real directory, not a symlink"),
        "{}",
        stderr(&out)
    );

    let nested = vault.join("mnt");
    std::fs::create_dir_all(&nested).expect("nested mountpoint");
    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&nested),
    ]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("must not be the vault directory or inside it"),
        "{}",
        stderr(&out)
    );
}

#[cfg(all(feature = "fuse", unix))]
#[test]
fn mount_rejects_invalid_selector_and_uninitialized_vault() {
    let work = workdir("selector");
    let vault = work.0.join("vault");
    std::fs::create_dir_all(&vault).expect("vault dir");
    let mountpoint = work.0.join("mnt");
    std::fs::create_dir_all(&mountpoint).expect("mount dir");

    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "bogus",
        path_str(&mountpoint),
    ]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("invalid snapshot selector"),
        "{}",
        stderr(&out)
    );

    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&mountpoint),
    ]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("not a Limnium vault"),
        "{}",
        stderr(&out)
    );
}

#[cfg(all(feature = "fuse", unix))]
#[test]
fn mount_resolves_snapshot_and_rejects_bad_subtree() {
    use limnium_core::{SnapshotOptions, Vault};

    let work = workdir("vault");
    let vault = work.0.join("vault");
    let src = work.0.join("src");
    std::fs::create_dir_all(&src).expect("src dir");
    std::fs::write(src.join("notes.txt"), b"hello mount\n").expect("write");
    let mut vault_obj = Vault::open(&vault).expect("open vault");
    vault_obj
        .snapshot(&src, "t1", &SnapshotOptions::default())
        .expect("snapshot");
    vault_obj.checkpoint().expect("checkpoint");
    let mountpoint = work.0.join("mnt");
    std::fs::create_dir_all(&mountpoint).expect("mount dir");

    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "999",
        path_str(&mountpoint),
    ]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("snapshot 999 not found"),
        "{}",
        stderr(&out)
    );

    let out = run(&[
        "--vault",
        path_str(&vault),
        "mount",
        "latest",
        path_str(&mountpoint),
        "--path",
        "../escape",
    ]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("invalid snapshot subpath"),
        "{}",
        stderr(&out)
    );
}
