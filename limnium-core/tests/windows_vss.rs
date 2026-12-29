//! Windows VSS shadow-copy capture (#194): an exclusively locked file is
//! captured from the shadow device object and recorded as `vss: true`.

#[cfg(target_os = "windows")]
mod windows_vss {
    use std::io::Write as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::path::PathBuf;

    use limnium_core::{FidelityMode, RestoreOptions, SnapshotOptions, Vault};

    fn workdir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("limnium-vss-{}-{name}-{n}", std::process::id()));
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
    #[allow(clippy::too_many_lines)]
    fn vss_captures_exclusively_locked_file_as_consistent_copy() {
        let work = workdir("locked");
        let _guard = Guard(work.clone());
        let src = work.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("notes.txt"), b"second file\n").expect("notes");

        // Hold an exclusive handle (share mode 0) on app.db while the
        // snapshot runs: live reads get ERROR_SHARING_VIOLATION, while
        // the VSS shadow copy exposes the flushed bytes.
        let expected = b"committed row 1\ncommitted row 2\n";
        let mut locked = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(src.join("app.db"))
            .expect("open app.db exclusively");
        locked.write_all(expected).expect("write app.db");
        locked.sync_all().expect("flush app.db");

        // Preflight lists the locked file while the handle is held.
        let locked_files = limnium_core::snapshot_session::preflight_locked_files(&src);
        assert!(
            locked_files.iter().any(|path| path == "app.db"),
            "preflight locked files: {locked_files:?}"
        );

        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let entry = vault
            .snapshot(
                &src,
                "vss",
                &SnapshotOptions {
                    windows_vss: Some("required".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect("required VSS snapshot");
        let session = entry.snapshot_session.clone().expect("session record");
        assert_eq!(session.provider, "vss", "{session:?}");
        assert_eq!(session.status, "created", "{session:?}");
        assert!(session.vss, "{session:?}");
        assert!(
            session
                .shadow_copy_id
                .as_deref()
                .is_some_and(|id| id.len() == 36),
            "{session:?}"
        );
        assert!(
            session
                .snapshot_set_id
                .as_deref()
                .is_some_and(|id| id.len() == 36),
            "{session:?}"
        );
        assert!(
            session
                .snapshot_device
                .as_deref()
                .is_some_and(|device| { device.contains("HarddiskVolumeShadowCopy") }),
            "{session:?}"
        );
        assert_eq!(entry.regular_files, 2, "{entry:?}");

        drop(locked);

        // Explicit `preferred` also uses VSS when available.
        let second = vault
            .snapshot(
                &src,
                "vss-default",
                &SnapshotOptions {
                    windows_vss: Some("preferred".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect("preferred VSS snapshot");
        let second_session = second.snapshot_session.expect("session record");
        assert!(second_session.vss, "{second_session:?}");
        assert_eq!(second_session.provider, "vss", "{second_session:?}");

        // The restored snapshot contains the locked file's flushed bytes.
        let restored = work.join("restored");
        vault
            .restore_with(
                1,
                None,
                &restored,
                &RestoreOptions {
                    overwrite: false,
                    fidelity: FidelityMode::Off,
                },
            )
            .expect("restore");
        assert_eq!(
            std::fs::read(restored.join("app.db")).expect("read restored app.db"),
            expected
        );
        assert_eq!(
            std::fs::read(restored.join("notes.txt")).expect("read restored notes.txt"),
            b"second file\n"
        );
    }
}

#[cfg(not(target_os = "windows"))]
mod off_windows {
    use std::path::PathBuf;

    use limnium_core::{SnapshotOptions, Vault};

    fn workdir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("limnium-vss-{}-{name}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    #[test]
    fn vault_windows_vss_options_are_validated_and_recorded_off_windows() {
        let work = workdir("options");
        let src = work.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("a.txt"), b"a").expect("file");
        let mut vault = Vault::open(&work.join("vault")).expect("open");

        let error = vault
            .snapshot(
                &src,
                "bad",
                &SnapshotOptions {
                    windows_vss: Some("sometimes".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect_err("unknown windows vss policy");
        assert!(
            error.to_string().contains("unknown windows vss policy"),
            "{error}"
        );

        let off = vault
            .snapshot(
                &src,
                "off",
                &SnapshotOptions {
                    windows_vss: Some("off".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect("off snapshot");
        let session = off.snapshot_session.expect("session");
        assert_eq!(session.provider, "off");
        assert_eq!(session.status, "disabled");
        assert!(!session.vss);

        let preferred = vault
            .snapshot(
                &src,
                "preferred",
                &SnapshotOptions {
                    windows_vss: Some("preferred".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect("preferred fallback");
        let session = preferred.snapshot_session.expect("session");
        assert_eq!(session.provider, "live");
        assert_eq!(session.status, "fallback");
        assert!(!session.vss);

        let error = vault
            .snapshot(
                &src,
                "required",
                &SnapshotOptions {
                    windows_vss: Some("required".to_string()),
                    ..SnapshotOptions::default()
                },
            )
            .expect_err("required is Windows-only");
        assert!(
            error.to_string().contains("only supported on Windows"),
            "{error}"
        );
    }
}
