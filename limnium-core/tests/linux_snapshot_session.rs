//! Crash-consistent snapshot sessions (#195): policy fallbacks on every
//! platform, plus the root-only loopback-btrfs integration on Linux.

use std::path::PathBuf;

use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-session-{}-{name}-{n}", std::process::id()));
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

#[test]
fn snapshot_records_session_policy_and_fallbacks() {
    let work = workdir("policy");
    let _guard = Guard(work.clone());
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"snapshot session test").expect("doc");
    let mut vault = Vault::open(&vault_dir).expect("open");

    // off: live read, recorded as disabled.
    let entry = vault
        .snapshot(
            &src,
            "off",
            &SnapshotOptions {
                snapshot_policy: Some("off".to_string()),
                ..SnapshotOptions::default()
            },
        )
        .expect("off snapshot");
    let session = entry.snapshot_session.expect("session record");
    assert_eq!(session.provider, "off");
    assert_eq!(session.status, "disabled");

    // invalid policy string is refused before reading the source.
    let error = vault
        .snapshot(
            &src,
            "bad",
            &SnapshotOptions {
                snapshot_policy: Some("ext4".to_string()),
                ..SnapshotOptions::default()
            },
        )
        .expect_err("invalid policy");
    assert!(
        error.to_string().contains("unknown linux snapshot policy"),
        "{error}"
    );

    // auto: on non-Linux this is a live fallback; on Linux it either
    // snapshots (if the temp fs supports it and we are privileged) or
    // falls back to live reads.
    let entry = vault
        .snapshot(
            &src,
            "auto",
            &SnapshotOptions {
                snapshot_policy: Some("auto".to_string()),
                ..SnapshotOptions::default()
            },
        )
        .expect("auto snapshot");
    let session = entry.snapshot_session.expect("session record");
    if cfg!(target_os = "linux") {
        assert!(
            session.status == "created" || session.status == "fallback",
            "{session:?}"
        );
        if session.status == "fallback" {
            assert_eq!(session.provider, "live");
        }
    } else {
        assert_eq!(session.provider, "live");
        assert_eq!(session.status, "fallback");
    }
}

#[cfg(target_os = "linux")]
mod linux_btrfs {
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use limnium_core::{RestoreOptions, SnapshotOptions, Vault};

    struct MountGuard {
        mount: PathBuf,
        image: PathBuf,
    }

    impl Drop for MountGuard {
        fn drop(&mut self) {
            let _ = Command::new("umount").arg(&self.mount).status();
            let _ = std::fs::remove_dir_all(&self.mount);
            let _ = std::fs::remove_file(&self.image);
        }
    }

    fn command_available(name: &str) -> bool {
        Command::new("sh")
            .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
            .status()
            .is_ok_and(|status| status.success())
    }

    fn run(program: &str, args: &[&str]) -> std::process::Output {
        Command::new(program)
            .args(args)
            .output()
            .expect("spawn helper")
    }

    #[allow(clippy::too_many_lines)]
    fn locked_btrfs_session() {
        // Root-only, loopback btrfs image, exclusively locked SQLite DB.
        // The test skips cleanly when not run as root or tools are absent.
        // The owner of /proc/self is the process's effective uid.
        let is_root = std::fs::metadata("/proc/self").is_ok_and(|meta| meta.uid() == 0);
        if !is_root {
            eprintln!("skipping btrfs snapshot session test: requires root");
            return;
        }
        for tool in ["mkfs.btrfs", "mount", "umount", "btrfs", "sqlite3"] {
            if !command_available(tool) {
                eprintln!("skipping btrfs snapshot session test: `{tool}` not installed");
                return;
            }
        }
        let work =
            std::env::temp_dir().join(format!("limnium-btrfs-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).expect("workdir");
        let image = work.join("btrfs.img");
        let mount = work.join("mnt");
        std::fs::create_dir_all(&mount).expect("mount dir");
        {
            let file = File::create(&image).expect("image");
            file.set_len(128 * 1024 * 1024).expect("truncate image");
        }
        let formatted = run("mkfs.btrfs", &["-q", image.to_str().expect("utf8")]);
        assert!(
            formatted.status.success(),
            "mkfs.btrfs failed: {}",
            String::from_utf8_lossy(&formatted.stderr)
        );
        let mounted = run(
            "mount",
            &[
                "-o",
                "loop",
                image.to_str().expect("utf8"),
                mount.to_str().expect("utf8"),
            ],
        );
        assert!(
            mounted.status.success(),
            "mount failed: {}",
            String::from_utf8_lossy(&mounted.stderr)
        );
        let _mount_guard = MountGuard {
            mount: mount.clone(),
            image: image.clone(),
        };
        let source = mount.join("src");
        let created = run(
            "btrfs",
            &["subvolume", "create", source.to_str().expect("utf8")],
        );
        assert!(
            created.status.success(),
            "btrfs subvolume create failed: {}",
            String::from_utf8_lossy(&created.stderr)
        );

        // Create the SQLite database with one committed row.
        let db = source.join("app.db");
        let init = run(
            "sqlite3",
            &[
                db.to_str().expect("utf8"),
                "CREATE TABLE t(v TEXT); INSERT INTO t VALUES('committed');",
            ],
        );
        assert!(
            init.status.success(),
            "sqlite3 init failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        // Hold an exclusive transaction with an uncommitted row while
        // the snapshot is taken: the snapshot must capture the committed
        // state only and pass SQLite integrity_check. The transaction
        // runs from `-cmd` (executed at startup); the open stdin pipe
        // keeps sqlite3 alive with the transaction pending. The
        // busy_timeout lets BEGIN EXCLUSIVE wait out a transient probe
        // connection instead of failing with SQLITE_BUSY.
        let mut holder = Command::new("sqlite3")
            .arg("-cmd")
            .arg(
                "PRAGMA busy_timeout=10000; \
                 BEGIN EXCLUSIVE; INSERT INTO t VALUES('uncommitted');",
            )
            .arg(db.to_str().expect("utf8"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sqlite3 holder");
        let started = Instant::now();
        let deadline = started + Duration::from_secs(10);
        loop {
            let probe = run(
                "sqlite3",
                &[db.to_str().expect("utf8"), "SELECT count(*) FROM t;"],
            );
            if !probe.status.success() {
                break;
            }
            if Instant::now() >= deadline {
                let status = holder.try_wait().ok().flatten().map(|s| s.to_string());
                let _ = holder.kill();
                let _ = holder.wait();
                let mut holder_stderr = String::new();
                if let Some(mut stderr) = holder.stderr.take() {
                    use std::io::Read as _;
                    let _ = stderr.read_to_string(&mut holder_stderr);
                }
                panic!(
                    "sqlite3 exclusive transaction never took effect after {:?}: \
                     holder_exit={status:?} holder_stderr={holder_stderr:?} \
                     probe_stdout={:?} probe_stderr={:?}",
                    started.elapsed(),
                    String::from_utf8_lossy(&probe.stdout),
                    String::from_utf8_lossy(&probe.stderr),
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let entry = vault
            .snapshot(
                &source,
                "btrfs",
                &SnapshotOptions {
                    snapshot_policy: Some("btrfs".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect("btrfs snapshot");
        let session = entry.snapshot_session.expect("session record");
        assert_eq!(session.provider, "btrfs");
        assert_eq!(session.status, "created");
        assert_eq!(
            entry.regular_files, 2,
            "app.db and its journal state are captured once"
        );

        let _ = holder.kill();
        let _ = holder.wait();

        // Snapshot cleanup removed the temporary btrfs snapshot from the
        // mount's parent directory.
        let leftovers: Vec<String> = std::fs::read_dir(&mount)
            .expect("read mount")
            .flatten()
            .map(|item| item.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with(".limnium-session-"))
            .collect();
        assert!(leftovers.is_empty(), "snapshot leftovers: {leftovers:?}");

        // Restore and check the captured DB: committed row only, valid SQLite.
        let restored = work.join("restored");
        vault
            .restore_with(
                1,
                None,
                &restored,
                &RestoreOptions {
                    overwrite: false,
                    fidelity: limnium_core::FidelityMode::Off,
                },
            )
            .expect("restore");
        let restored_db = restored.join("app.db");
        let check = run(
            "sqlite3",
            &[
                restored_db.to_str().expect("utf8"),
                "PRAGMA integrity_check; SELECT count(*) FROM t;",
            ],
        );
        assert!(
            check.status.success(),
            "restored DB integrity check failed: {}",
            String::from_utf8_lossy(&check.stderr)
        );
        let output = String::from_utf8_lossy(&check.stdout).replace('\r', "");
        assert_eq!(output.trim(), "ok\n1", "restored DB output: {output:?}");

        // `auto` policy detects btrfs and snapshots as well.
        let second = vault
            .snapshot(
                &source,
                "auto",
                &SnapshotOptions {
                    snapshot_policy: Some("auto".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect("auto snapshot");
        let session = second.snapshot_session.expect("session record");
        assert_eq!(session.provider, "btrfs", "{session:?}");
        assert_eq!(session.status, "created");

        // Explicit btrfs on a non-subvolume directory fails the snapshot
        // (no silent torn live read); auto falls back to live.
        let plain = mount.join("plain");
        std::fs::create_dir_all(&plain).expect("plain dir");
        std::fs::write(plain.join("x.txt"), b"x").expect("plain file");
        let error = vault
            .snapshot(
                &plain,
                "explicit-fail",
                &SnapshotOptions {
                    snapshot_policy: Some("btrfs".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect_err("non-subvolume explicit btrfs must fail");
        assert!(error.to_string().contains("btrfs snapshot"), "{error}");
        let fallback = vault
            .snapshot(
                &plain,
                "auto-fallback",
                &SnapshotOptions {
                    snapshot_policy: Some("auto".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect("auto fallback");
        let session = fallback.snapshot_session.expect("session record");
        assert_eq!(session.provider, "live", "{session:?}");
        assert_eq!(session.status, "fallback", "{session:?}");
    }

    #[test]
    fn btrfs_loopback_session_keeps_locked_sqlite_consistent() {
        locked_btrfs_session();
    }
}
