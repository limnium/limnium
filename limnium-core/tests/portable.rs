//! Acceptance tests for the portable vault-on-stick kit (#332).

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::airgap::{ExportManifest, ExportVerify, EXPORT_MANIFEST_FILE, EXPORT_VERSION};
use limnium_core::portable::{
    create_portable, verify_portable, PortableOptions, PortablePlatform, PORTABLE_AIRGAP_REF_FILE,
    PORTABLE_CHECKSUMS_FILE, PORTABLE_INDEX_FILE, PORTABLE_MANIFEST_FILE, PORTABLE_README_FILE,
    PORTABLE_VAULT_DIR,
};
use limnium_core::{SnapshotOptions, Vault};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-portable-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("workdir");
        Self { path }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn write_binaries(dir: &Path, windows: bool, tag: &str) {
    if windows {
        write(
            &dir.join("limnium.exe"),
            format!("fake limnium {tag}").as_bytes(),
        );
        write(
            &dir.join("limniumd.exe"),
            format!("fake limniumd {tag}").as_bytes(),
        );
    } else {
        write(
            &dir.join("limnium"),
            format!("fake limnium {tag}").as_bytes(),
        );
        write(
            &dir.join("limniumd"),
            format!("fake limniumd {tag}").as_bytes(),
        );
    }
}

fn setup_vault(work: &Work) -> PathBuf {
    let vault_dir = work.path.join("vault-src");
    let src = work.path.join("src");
    write(&src.join("docs/report.txt"), b"report bytes");
    write(&src.join("photo.bin"), b"photo bytes");
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault
            .snapshot(&src, "case", &SnapshotOptions::default())
            .expect("snapshot");
    }
    // Credential-bearing / transient files that must never travel in a kit.
    write(&vault_dir.join("ai.json"), b"{\"secret\":\"do-not-copy\"}");
    write(&vault_dir.join("serve.json"), b"{\"token\":\"secret\"}");
    write(
        &vault_dir.join("keys/private.pem"),
        b"PRIVATE KEY DO NOT COPY",
    );
    vault_dir
}

fn collect_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                visit(root, &path, out);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((relative, fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    visit(root, root, &mut out);
    out
}

fn sample_export_manifest(set: &str, verify_ok: Option<bool>) -> ExportManifest {
    ExportManifest {
        version: EXPORT_VERSION,
        set: set.to_string(),
        created_ms: 1_800_000_000_000,
        created: "2027-01-15T08:00:00Z".to_string(),
        limnium_version: "0.1.0".to_string(),
        media_id: "media-123".to_string(),
        catalog_digest: Some("ab".repeat(32)),
        snapshots: 4,
        max_seq: 4,
        encrypted: true,
        files: 12,
        bytes: 4096,
        skipped: vec!["limnium.lock".to_string()],
        verify: ExportVerify::None,
        verify_ok,
        sample: None,
        verify_note: None,
        recovery_kit_error: None,
    }
}

fn setup_airgap_set(work: &Work, verify_ok: Option<bool>) -> PathBuf {
    let set = work.path.join("Limnium-Export-20270115-080000");
    let manifest = sample_export_manifest("Limnium-Export-20270115-080000", verify_ok);
    write(
        &set.join(EXPORT_MANIFEST_FILE),
        serde_json::to_string_pretty(&manifest)
            .expect("json")
            .as_bytes(),
    );
    write(&set.join("SHA256SUMS"), b"");
    set
}

#[test]
#[allow(clippy::too_many_lines)]
fn create_portable_full_vault_kit_is_deterministic_and_verifies() {
    let work = Work::new("full");
    let vault_dir = setup_vault(&work);
    let linux_bin = work.path.join("bin-linux");
    let win_bin = work.path.join("bin-windows");
    write_binaries(&linux_bin, false, "linux");
    write_binaries(&win_bin, true, "windows");
    let out = work.path.join("kit");
    let options = PortableOptions {
        out: out.clone(),
        platforms: vec![
            PortablePlatform {
                label: "windows-x86_64".to_string(),
                bin_dir: win_bin,
            },
            PortablePlatform {
                label: "linux-x86_64".to_string(),
                bin_dir: linux_bin,
            },
        ],
        bin_dir: None,
        vault_dir: Some(vault_dir.clone()),
        airgap_set: None,
        force: false,
    };
    let report = create_portable(&options).expect("create portable kit");
    assert_eq!(report.version, 1);
    assert_eq!(report.out, out.to_string_lossy().replace('\\', "/"));
    let manifest = &report.manifest;
    assert_eq!(
        manifest
            .platforms
            .iter()
            .map(|platform| platform.label.as_str())
            .collect::<Vec<_>>(),
        vec!["linux-x86_64", "windows-x86_64"],
        "platforms are sorted deterministically"
    );
    assert_eq!(manifest.platforms[0].binaries.len(), 2);
    assert_eq!(
        manifest.platforms[0].binaries[0].path,
        "bin/linux-x86_64/limnium"
    );
    assert_eq!(
        manifest.platforms[1].binaries[0].path,
        "bin/windows-x86_64/limnium.exe"
    );
    let vault = manifest.vault.as_ref().expect("vault entry");
    assert_eq!(vault.root, PORTABLE_VAULT_DIR);
    assert_eq!(vault.catalog_snapshots, Some(1));
    assert_eq!(vault.catalog_max_seq, Some(1));
    assert_eq!(vault.catalog_sha256.len(), 64);
    assert!(vault.files >= 1);
    assert!(manifest.airgap_reference.is_none());
    assert_eq!(manifest.scripts.len(), 4);
    assert_eq!(report.files_listed, manifest.files + 1);
    assert!(report.bytes_listed > manifest.bytes);

    // Layout and credential hygiene.
    for relative in [
        PORTABLE_README_FILE,
        PORTABLE_INDEX_FILE,
        PORTABLE_MANIFEST_FILE,
        PORTABLE_CHECKSUMS_FILE,
        "scripts/restore.sh",
        "scripts/restore.ps1",
        "scripts/serve-readonly.sh",
        "scripts/serve-readonly.ps1",
        "vault/catalog.json",
        "bin/linux-x86_64/limnium",
        "bin/linux-x86_64/limniumd",
        "bin/windows-x86_64/limnium.exe",
        "bin/windows-x86_64/limniumd.exe",
    ] {
        assert!(out.join(relative).is_file(), "missing kit file {relative}");
    }
    assert!(
        !out.join("vault/ai.json").exists(),
        "ai.json must not travel"
    );
    assert!(!out.join("vault/serve.json").exists());
    assert!(
        !out.join("vault/keys/private.pem").exists(),
        "private key must not travel"
    );
    let all_text = collect_tree(&out)
        .into_iter()
        .filter_map(|(path, bytes)| {
            if path == PORTABLE_MANIFEST_FILE || path.starts_with("vault/") {
                return None;
            }
            String::from_utf8(bytes).ok().map(|text| (path, text))
        })
        .collect::<Vec<_>>();
    for (path, text) in &all_text {
        assert!(!text.contains("do-not-copy"), "secret leaked into {path}");
        assert!(
            !text.contains("DO NOT COPY"),
            "private key leaked into {path}"
        );
        assert!(
            !text.contains("PRIVATE KEY"),
            "key material leaked into {path}"
        );
    }
    let index = fs::read_to_string(out.join(PORTABLE_INDEX_FILE)).expect("index");
    assert!(index.contains("<html") && !index.to_ascii_lowercase().contains("<script"));
    assert!(index.contains("SHA256SUMS"));
    assert!(index.contains("serve-readonly.sh"));
    let readme = fs::read_to_string(out.join(PORTABLE_README_FILE)).expect("readme");
    assert!(readme.contains("limnium portable verify"));
    assert!(readme.contains("air-gap"));
    let script = fs::read_to_string(out.join("scripts/restore.sh")).expect("restore.sh");
    assert!(script.starts_with("#!/bin/sh"));
    assert!(!script.contains("--webdav"));
    assert!(!script.contains("token="));
    let serve = fs::read_to_string(out.join("scripts/serve-readonly.sh")).expect("serve.sh");
    assert!(serve.contains("--webdav") && serve.contains("127.0.0.1"));
    assert!(!serve.contains("token="));
    let sums = fs::read_to_string(out.join(PORTABLE_CHECKSUMS_FILE)).expect("sums");
    assert!(
        !sums.contains("  SHA256SUMS\n"),
        "SHA256SUMS does not list itself"
    );
    assert!(sums.contains("  portable.json\n"));
    assert!(sums.contains("  vault/catalog.json\n"));
    assert!(!sums.contains("ai.json"));

    // Verification succeeds and checks every listed file.
    let verification = verify_portable(&out).expect("verify");
    assert!(verification.ok, "errors: {:?}", verification.errors);
    assert_eq!(verification.files_checked, report.files_listed as usize);
    assert_eq!(verification.bytes_checked, report.bytes_listed);
    assert!(verification.manifest_ok);
    assert!(verification.scripts_ok);
    assert!(verification.vault_ok);
    assert!(verification.airgap_ok);
    assert!(verification.binaries_ok);
    assert_eq!(verification.missing, Vec::<String>::new());
    assert_eq!(verification.mismatched, Vec::<String>::new());
    assert_eq!(verification.extra, Vec::<String>::new());

    // Determinism: same inputs -> byte-identical layout (scripts, manifest,
    // README, index, checksums, copied vault and binaries).
    let out2 = work.path.join("kit2");
    let report2 = create_portable(&PortableOptions {
        out: out2.clone(),
        ..options
    })
    .expect("create second kit");
    assert_eq!(report.manifest, report2.manifest);
    assert_eq!(report.files_listed, report2.files_listed);
    assert_eq!(report.bytes_listed, report2.bytes_listed);
    assert_eq!(collect_tree(&out), collect_tree(&out2));
}

#[test]
#[allow(clippy::too_many_lines)]
fn portable_airgap_reference_kit_verifies_and_validation_errors_are_deterministic() {
    let work = Work::new("airgap");
    let bin = work.path.join("bin");
    write_binaries(&bin, false, "current");
    let set = setup_airgap_set(&work, Some(true));
    let out = work.path.join("kit");
    let options = PortableOptions {
        out: out.clone(),
        platforms: Vec::new(),
        bin_dir: Some(bin.clone()),
        vault_dir: None,
        airgap_set: Some(set.clone()),
        force: false,
    };
    let report = create_portable(&options).expect("create airgap-reference kit");
    assert!(report.manifest.vault.is_none());
    assert!(!out.join(PORTABLE_VAULT_DIR).exists());
    assert!(out.join(PORTABLE_AIRGAP_REF_FILE).is_file());
    let airgap = report
        .manifest
        .airgap_reference
        .as_ref()
        .expect("airgap reference");
    assert_eq!(airgap.file, PORTABLE_AIRGAP_REF_FILE);
    assert_eq!(airgap.set, "Limnium-Export-20270115-080000");
    assert_eq!(airgap.version, EXPORT_VERSION);
    assert_eq!(airgap.media_id, "media-123");
    assert_eq!(airgap.snapshots, 4);
    assert_eq!(airgap.max_seq, 4);
    assert!(airgap.encrypted);
    assert_eq!(airgap.files, 12);
    assert_eq!(airgap.bytes, 4096);
    assert_eq!(airgap.verify_ok, Some(true));
    assert_eq!(airgap.sha256.len(), 64);
    assert_eq!(report.manifest.platforms.len(), 1);
    assert_ne!(report.manifest.platforms[0].label, "");
    let verification = verify_portable(&out).expect("verify airgap kit");
    assert!(verification.ok, "errors: {:?}", verification.errors);
    assert!(verification.airgap_ok);
    assert!(verification.vault_ok);
    assert!(verification.scripts_ok);
    assert!(verification.binaries_ok);
    let readme = fs::read_to_string(out.join(PORTABLE_README_FILE)).expect("readme");
    assert!(readme.contains("Limnium-Export-20270115-080000"));
    assert!(readme.contains("airgap-reference.json"));

    // A failed air-gap export set is refused at create time.
    let failed_work = Work::new("failed-set");
    let failed_bin = failed_work.path.join("bin");
    write_binaries(&failed_bin, false, "current");
    let bad_set = setup_airgap_set(&failed_work, Some(false));
    let error = create_portable(&PortableOptions {
        out: failed_work.path.join("kit"),
        platforms: Vec::new(),
        bin_dir: Some(failed_bin),
        vault_dir: None,
        airgap_set: Some(bad_set),
        force: false,
    })
    .expect_err("failed export set refused");
    assert!(error.to_string().contains("verify_ok=false"), "{error}");

    // Option and input validation.
    let missing_both = create_portable(&PortableOptions {
        out: work.path.join("x1"),
        platforms: Vec::new(),
        bin_dir: Some(bin.clone()),
        vault_dir: None,
        airgap_set: None,
        force: false,
    })
    .expect_err("neither vault nor airgap");
    assert!(
        missing_both.to_string().contains("--airgap-ref"),
        "{missing_both}"
    );
    let both = create_portable(&PortableOptions {
        out: work.path.join("x2"),
        platforms: Vec::new(),
        bin_dir: Some(bin.clone()),
        vault_dir: Some(set.clone()),
        airgap_set: Some(set.clone()),
        force: false,
    })
    .expect_err("both sources");
    assert!(both.to_string().contains("not both"), "{both}");
    let duplicate = create_portable(&PortableOptions {
        out: work.path.join("x3"),
        platforms: vec![
            PortablePlatform {
                label: "same".to_string(),
                bin_dir: bin.clone(),
            },
            PortablePlatform {
                label: "same".to_string(),
                bin_dir: bin.clone(),
            },
        ],
        bin_dir: None,
        vault_dir: None,
        airgap_set: Some(set.clone()),
        force: false,
    })
    .expect_err("duplicate label");
    assert!(
        duplicate.to_string().contains("duplicate platform label"),
        "{duplicate}"
    );
    let bad_label = create_portable(&PortableOptions {
        out: work.path.join("x4"),
        platforms: vec![PortablePlatform {
            label: "../bad".to_string(),
            bin_dir: bin.clone(),
        }],
        bin_dir: None,
        vault_dir: None,
        airgap_set: Some(set.clone()),
        force: false,
    })
    .expect_err("bad label");
    assert!(
        bad_label.to_string().contains("platform label"),
        "{bad_label}"
    );
    let missing_bin = create_portable(&PortableOptions {
        out: work.path.join("x5"),
        platforms: Vec::new(),
        bin_dir: Some(work.path.join("no-bin")),
        vault_dir: None,
        airgap_set: Some(set.clone()),
        force: false,
    })
    .expect_err("missing binaries");
    assert!(
        missing_bin.to_string().contains("binaries not found"),
        "{missing_bin}"
    );
    let bin_and_platform = create_portable(&PortableOptions {
        out: work.path.join("x6"),
        platforms: vec![PortablePlatform {
            label: "linux".to_string(),
            bin_dir: bin.clone(),
        }],
        bin_dir: Some(bin.clone()),
        vault_dir: None,
        airgap_set: Some(set.clone()),
        force: false,
    })
    .expect_err("bin-dir with platform");
    assert!(
        bin_and_platform.to_string().contains("--bin-dir"),
        "{bin_and_platform}"
    );
    // No output directories were created by failed validation.
    for name in ["x1", "x2", "x3", "x4", "x5", "x6"] {
        assert!(!work.path.join(name).exists(), "{name} should not exist");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn portable_tamper_detection_and_non_empty_safety() {
    let work = Work::new("tamper");
    let vault_dir = setup_vault(&work);
    let bin = work.path.join("bin");
    write_binaries(&bin, false, "v1");
    let out = work.path.join("kit");
    let options = PortableOptions {
        out: out.clone(),
        platforms: Vec::new(),
        bin_dir: Some(bin.clone()),
        vault_dir: Some(vault_dir.clone()),
        airgap_set: None,
        force: false,
    };
    let created = create_portable(&options).expect("create kit");
    let binary_path = created.manifest.platforms[0].binaries[0].path.clone();
    let original = collect_tree(&out);
    let original_bytes = |relative: &str| -> Vec<u8> {
        original
            .iter()
            .find(|(path, _)| path == relative)
            .unwrap_or_else(|| panic!("missing original {relative}"))
            .1
            .clone()
    };
    let restore = |relative: &str, bytes: &[u8]| {
        fs::write(out.join(relative), bytes).expect("restore file");
    };
    assert!(verify_portable(&out).expect("verify").ok);

    // Modified README -> mismatch + checksum error.
    let readme = original_bytes(PORTABLE_README_FILE);
    write(&out.join(PORTABLE_README_FILE), b"tampered");
    let result = verify_portable(&out).expect("verify");
    assert!(!result.ok);
    assert!(result
        .mismatched
        .contains(&PORTABLE_README_FILE.to_string()));
    assert!(result
        .errors
        .iter()
        .any(|error| error.contains("digest mismatch")));
    restore(PORTABLE_README_FILE, &readme);
    assert!(verify_portable(&out).expect("verify").ok);

    // Deleted script -> missing + scripts not ok.
    let restore_sh = original_bytes("scripts/restore.sh");
    fs::remove_file(out.join("scripts/restore.sh")).expect("remove script");
    let result = verify_portable(&out).expect("verify");
    assert!(!result.ok);
    assert!(result.missing.contains(&"scripts/restore.sh".to_string()));
    assert!(!result.scripts_ok);
    restore("scripts/restore.sh", &restore_sh);
    assert!(verify_portable(&out).expect("verify").ok);

    // Tampered vault catalog -> vault/checksum failure.
    let catalog = original_bytes("vault/catalog.json");
    write(&out.join("vault/catalog.json"), b"{}");
    let result = verify_portable(&out).expect("verify");
    assert!(!result.ok);
    assert!(result
        .mismatched
        .contains(&"vault/catalog.json".to_string()));
    assert!(!result.vault_ok);
    restore("vault/catalog.json", &catalog);
    assert!(verify_portable(&out).expect("verify").ok);

    // Tampered binary -> binaries not ok.
    let binary = original_bytes(&binary_path);
    write(&out.join(&binary_path), b"evil binary");
    let result = verify_portable(&out).expect("verify");
    assert!(!result.ok);
    assert!(!result.binaries_ok);
    assert!(result.errors.iter().any(|error| error.contains("binary")));
    restore(&binary_path, &binary);
    assert!(verify_portable(&out).expect("verify").ok);

    // Unlisted extra file is reported as a warning and does not fail.
    write(&out.join("notes.txt"), b"user note");
    let result = verify_portable(&out).expect("verify");
    assert!(result.ok, "errors: {:?}", result.errors);
    assert!(result.extra.contains(&"notes.txt".to_string()));
    assert!(result
        .warnings
        .iter()
        .any(|warning| warning.contains("notes.txt")));
    fs::remove_file(out.join("notes.txt")).expect("remove note");

    // Non-empty destination without --force is refused and untouched.
    let non_empty = work.path.join("non-empty");
    write(&non_empty.join("keep.txt"), b"unrelated keep");
    let refused = create_portable(&PortableOptions {
        out: non_empty.clone(),
        ..options.clone()
    })
    .expect_err("non-empty refused");
    assert!(refused.to_string().contains("not empty"), "{refused}");
    assert_eq!(
        fs::read(non_empty.join("keep.txt")).expect("keep"),
        b"unrelated keep"
    );
    assert!(!non_empty.join(PORTABLE_MANIFEST_FILE).exists());

    // With --force the kit is created, unrelated files survive untouched,
    // and verification reports them only as warnings.
    let forced = create_portable(&PortableOptions {
        out: non_empty.clone(),
        force: true,
        ..options.clone()
    })
    .expect("forced create");
    assert_eq!(forced.out, non_empty.to_string_lossy().replace('\\', "/"));
    assert_eq!(
        fs::read(non_empty.join("keep.txt")).expect("keep"),
        b"unrelated keep"
    );
    let sums = fs::read_to_string(non_empty.join(PORTABLE_CHECKSUMS_FILE)).expect("sums");
    assert!(
        !sums.contains("keep.txt"),
        "unrelated file must not be listed"
    );
    let verification = verify_portable(&non_empty).expect("verify forced kit");
    assert!(verification.ok, "errors: {:?}", verification.errors);
    assert!(verification.extra.contains(&"keep.txt".to_string()));

    // Refreshing a previous kit replaces kit files (including stale vault
    // copies) while still preserving unrelated files.
    write(
        &non_empty.join("vault/stale-unrelated.bin"),
        b"stale stale stale",
    );
    // Stale file is not listed, so it is an extra warning only.
    write_binaries(&bin, false, "v2");
    let refreshed = create_portable(&PortableOptions {
        out: non_empty.clone(),
        force: true,
        ..options.clone()
    })
    .expect("refresh kit");
    assert_eq!(
        fs::read(non_empty.join("keep.txt")).expect("keep"),
        b"unrelated keep"
    );
    let verification = verify_portable(&non_empty).expect("verify refreshed kit");
    assert!(verification.ok, "errors: {:?}", verification.errors);
    let fresh_check = fs::read_to_string(non_empty.join(PORTABLE_CHECKSUMS_FILE)).expect("sums");
    assert!(fresh_check != sums, "refreshed binaries change checksums");
    assert_eq!(
        refreshed.manifest.vault.as_ref().map(|v| v.files),
        Some(original_vault_files(&non_empty))
    );
    // A non-kit directory that happens to contain SHA256SUMS must never
    // have its files deleted by --force cleanup.
    let sums_dir = work.path.join("sums-dir");
    write(&sums_dir.join("important.txt"), b"do not delete");
    write(
        &sums_dir.join(PORTABLE_CHECKSUMS_FILE),
        format!("{}  important.txt\n", "0".repeat(64)).as_bytes(),
    );
    create_portable(&PortableOptions {
        out: sums_dir.clone(),
        force: true,
        ..options.clone()
    })
    .expect("forced create into sum-dir");
    assert_eq!(
        fs::read(sums_dir.join("important.txt")).expect("important preserved"),
        b"do not delete",
        "unrelated file listed in a foreign SHA256SUMS must not be deleted"
    );

    // A kit nested inside the vault or air-gap set is rejected.
    let overlap = create_portable(&PortableOptions {
        out: vault_dir.join("nested-kit"),
        platforms: Vec::new(),
        bin_dir: Some(bin),
        vault_dir: Some(vault_dir),
        airgap_set: None,
        force: false,
    })
    .expect_err("overlap");
    assert!(overlap.to_string().contains("overlap"), "{overlap}");
}

fn original_vault_files(kit: &Path) -> u64 {
    // Count non-skipped regular files under vault/ that are listed in SHA256SUMS.
    let sums = fs::read_to_string(kit.join(PORTABLE_CHECKSUMS_FILE)).expect("sums");
    sums.lines()
        .filter(|line| {
            line.split_once("  ")
                .is_some_and(|(_, path)| path.starts_with("vault/"))
        })
        .count() as u64
}

#[test]
fn portable_verify_reports_missing_directory_and_bad_manifest() {
    let work = Work::new("verify-errors");
    let missing = work.path.join("missing");
    let error = verify_portable(&missing).expect_err("missing dir");
    assert!(error.to_string().contains("not found"), "{error}");
    let file = work.path.join("file");
    write(&file, b"x");
    let error = verify_portable(&file).expect_err("not a directory");
    assert!(error.to_string().contains("not a directory"), "{error}");

    let bad = work.path.join("bad-kit");
    fs::create_dir_all(&bad).expect("bad kit");
    write(&bad.join(PORTABLE_MANIFEST_FILE), b"not json");
    let result = verify_portable(&bad).expect("verification result");
    assert!(!result.ok);
    assert!(!result.manifest_ok);
    assert!(result
        .errors
        .iter()
        .any(|error| error.contains(PORTABLE_CHECKSUMS_FILE)));
    assert!(result
        .errors
        .iter()
        .any(|error| error.contains("portable manifest")));
    assert!(!result.scripts_ok);
    assert!(!result.vault_ok);
}
