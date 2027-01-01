//! Acceptance tests for threshold legacy kits (#329).

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::legacy::{
    create_legacy_kit, verify_legacy_kit, LegacyOptions, LEGACY_MANIFEST_FILE, LEGACY_README_FILE,
    LEGACY_SHARES_DIR, LEGACY_SUMS_FILE, SHARE_PREFIX,
};
use limnium_core::recovery::bundle_binary_names;
use limnium_core::vaultkeys::{RecipientIdentity, VaultKeyStore};
use limnium_core::Vault;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-legacy-{}-{name}-{n}", std::process::id()));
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

struct Fixture {
    work: PathBuf,
    _guard: Guard,
    vault_dir: PathBuf,
    identity: PathBuf,
    bin_dir: PathBuf,
}

fn setup(name: &str) -> Fixture {
    let work = workdir(name);
    let guard = Guard(work.clone());
    let vault_dir = work.join("vault");
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault.checkpoint().expect("checkpoint");
    }
    let alice = RecipientIdentity::generate().expect("alice");
    let store = VaultKeyStore::new(&vault_dir);
    store.init(&[alice.public_key()], 1_000).expect("keys init");
    let identity = work.join("alice.id");
    alice.save(&identity).expect("save identity");
    let bin_dir = work.join("bin");
    fs::create_dir_all(&bin_dir).expect("bin dir");
    for name in bundle_binary_names() {
        write(&bin_dir.join(name), b"fake-limnium-binary");
    }
    Fixture {
        work,
        _guard: guard,
        vault_dir,
        identity,
        bin_dir,
    }
}

fn options(fixture: &Fixture, label: Option<&str>) -> LegacyOptions {
    LegacyOptions {
        threshold: 2,
        shares: 3,
        bin_dir: Some(fixture.bin_dir.clone()),
        force: false,
        label: label.map(str::to_string),
        identity: Some(fixture.identity.clone()),
    }
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("copy dst");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let target = dst.join(entry.file_name());
        if entry.file_type().expect("ft").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn legacy_kit_composes_bundle_and_shares_and_verifies() {
    let fixture = setup("create");
    let kit = fixture.work.join("kit");
    let report = create_legacy_kit(
        &fixture.vault_dir,
        &kit,
        &options(&fixture, Some("family-2027")),
        1_800_000_000_000,
    )
    .expect("create");
    assert_eq!(report.version, 1);
    assert_eq!(report.threshold, 2);
    assert_eq!(report.shares_total, 3);
    assert_eq!(report.vault_id.len(), 64);
    assert_eq!(report.label.as_deref(), Some("family-2027"));
    assert!(report.recovery_bundle_ok);
    assert_eq!(report.shares.len(), 3);
    assert_eq!(report.shares[0].name, "shares/share-1.txt");
    assert_eq!(report.shares[2].name, "shares/share-3.txt");
    assert!(report
        .files
        .iter()
        .any(|file| file.name == LEGACY_README_FILE));
    assert!(report.files.iter().any(|file| file.name == "recovery.json"));
    assert!(report.files.iter().any(|file| file.name == "RECOVERY.md"));
    // Share contents never appear in the report.
    let report_text = serde_json::to_string(&report).expect("report json");
    assert!(!report_text.contains(SHARE_PREFIX));
    assert!(!report_text.contains("LIMNIUM-SHARE"));

    // Bundle files and instructions.
    for name in bundle_binary_names() {
        assert!(kit.join(name).is_file(), "bundle binary {name}");
    }
    assert!(kit.join("RECOVERY.md").is_file());
    assert!(kit.join(LEGACY_SUMS_FILE).is_file());
    let readme = fs::read_to_string(kit.join(LEGACY_README_FILE)).expect("readme");
    assert!(readme.contains("2-of-3"));
    assert!(readme.contains("family-2027"));
    assert!(!readme.contains(SHARE_PREFIX));
    assert!(readme.contains("limnium key recover"));
    assert!(readme.contains("any 2 holders can unlock the vault"));

    // Manifest contains hashes, not share contents.
    let manifest_text = fs::read_to_string(kit.join(LEGACY_MANIFEST_FILE)).expect("manifest");
    assert!(!manifest_text.contains(SHARE_PREFIX));
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text).expect("manifest json");
    assert_eq!(manifest["threshold"], 2);
    assert_eq!(manifest["shares_total"], 3);
    assert_eq!(manifest["shares"].as_array().expect("shares").len(), 3);
    assert_eq!(manifest["shares"][0]["name"], "shares/share-1.txt");
    assert_eq!(
        manifest["files"].as_array().expect("files").len(),
        report.files.len()
    );

    // SHA256SUMS covers top-level kit files including legacy.json.
    let sums = fs::read_to_string(kit.join(LEGACY_SUMS_FILE)).expect("sums");
    for name in [LEGACY_MANIFEST_FILE, LEGACY_README_FILE, "recovery.json"] {
        assert!(sums.contains(&format!("  {name}\n")), "sums missing {name}");
    }
    assert!(
        !sums.contains(LEGACY_SHARES_DIR),
        "bundle checksum format is top-level only"
    );

    // Share files are owner-only and carry real threshold shares.
    for index in 1..=3 {
        let path = kit.join("shares").join(format!("share-{index}.txt"));
        let text = fs::read_to_string(&path).expect("share");
        assert!(text.trim().starts_with(SHARE_PREFIX));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
                0o600
            );
        }
    }

    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(verification.ok, "errors: {:?}", verification.errors);
    assert!(verification.recovery_bundle_ok);
    assert!(verification.manifest_valid);
    assert!(verification.shares_valid);
    assert_eq!(verification.threshold, Some(2));
    assert_eq!(verification.shares_total, Some(3));
    assert_eq!(
        verification.vault_id.as_deref(),
        Some(report.vault_id.as_str())
    );
    assert_eq!(
        verification.files_checked,
        report.files.len() + report.shares.len()
    );
    let verification_text = serde_json::to_string(&verification).expect("verification json");
    assert!(!verification_text.contains(SHARE_PREFIX));

    // A previous legacy kit can be refreshed in place.
    let refreshed = create_legacy_kit(
        &fixture.vault_dir,
        &kit,
        &options(&fixture, Some("family-2027")),
        1_800_000_000_500,
    )
    .expect("refresh kit");
    assert!(refreshed.recovery_bundle_ok);
    let verification = verify_legacy_kit(&kit).expect("verify refreshed");
    assert!(verification.ok, "errors: {:?}", verification.errors);

    // Non-empty unrelated destinations are refused without --force and
    // existing files are preserved with it.
    let occupied = fixture.work.join("occupied");
    write(&occupied.join("notes.txt"), b"keep me");
    let error = create_legacy_kit(
        &fixture.vault_dir,
        &occupied,
        &options(&fixture, None),
        1_800_000_000_000,
    )
    .expect_err("occupied");
    assert!(error.to_string().contains("not empty"));
    assert_eq!(
        fs::read(occupied.join("notes.txt")).expect("kept"),
        b"keep me"
    );
    let mut forced = options(&fixture, None);
    forced.force = true;
    create_legacy_kit(&fixture.vault_dir, &occupied, &forced, 1_800_000_000_000).expect("forced");
    assert_eq!(
        fs::read(occupied.join("notes.txt")).expect("kept"),
        b"keep me"
    );
    assert!(verify_legacy_kit(&occupied).expect("verify forced").ok);

    // Invalid threshold parameters are refused before writing.
    let mut bad = options(&fixture, None);
    bad.threshold = 4;
    let error = create_legacy_kit(
        &fixture.vault_dir,
        &fixture.work.join("bad"),
        &bad,
        1_800_000_000_000,
    )
    .expect_err("bad threshold");
    assert!(error
        .to_string()
        .contains("threshold must be >= 1 and <= shares"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn legacy_verify_detects_tampering_and_never_echoes_shares() {
    let fixture = setup("tamper");
    let make = |name: &str| {
        let kit = fixture.work.join(name);
        create_legacy_kit(
            &fixture.vault_dir,
            &kit,
            &options(&fixture, Some("evidence")),
            1_800_000_000_000,
        )
        .expect("create");
        kit
    };

    // Modified share content.
    let kit = make("share-content");
    let share = kit.join("shares/share-1.txt");
    let original = fs::read_to_string(&share).expect("share");
    fs::write(&share, format!("{original}tampered\n")).expect("tamper share");
    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.shares_valid);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("share file shares/share-1.txt hash/size mismatch")));
    let text = serde_json::to_string(&verification).expect("json");
    assert!(
        !text.contains(SHARE_PREFIX),
        "share content leaked in report"
    );

    // Missing share.
    let kit = make("share-missing");
    fs::remove_file(kit.join("shares/share-3.txt")).expect("remove share");
    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.shares_valid);

    // Share content replaced with a malformed value (hash also mismatches).
    let kit = make("share-malformed");
    fs::write(kit.join("shares/share-2.txt"), b"not a share\n").expect("malformed");
    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.shares_valid);

    // Loose permissions are refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let kit = make("share-mode");
        fs::set_permissions(
            kit.join("shares/share-1.txt"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        let verification = verify_legacy_kit(&kit).expect("verify");
        assert!(!verification.ok);
        assert!(!verification.shares_valid);
        assert!(verification
            .errors
            .iter()
            .any(|error| error.contains("expected 600")));
    }

    // Tampered bundle file breaks both the bundle and manifest checks.
    let kit = make("bundle");
    fs::write(kit.join("RECOVERY.md"), b"changed instructions").expect("tamper bundle");
    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.recovery_bundle_ok);
    assert!(!verification.manifest_valid);

    // Tampered manifest threshold is caught and the invalid bound reported.
    let kit = make("manifest");
    let mut manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(kit.join(LEGACY_MANIFEST_FILE)).expect("manifest"),
    )
    .expect("manifest json");
    manifest["threshold"] = serde_json::Value::from(9);
    fs::write(
        kit.join(LEGACY_MANIFEST_FILE),
        serde_json::to_string_pretty(&manifest).expect("json"),
    )
    .expect("write manifest");
    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.manifest_valid);

    // Missing manifest.
    let kit = make("no-manifest");
    fs::remove_file(kit.join(LEGACY_MANIFEST_FILE)).expect("remove manifest");
    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.manifest_valid);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("legacy.json: missing")));

    // Copied kit detects a modified SHA256SUMS line.
    let kit = make("sums");
    let sums = fs::read_to_string(kit.join(LEGACY_SUMS_FILE)).expect("sums");
    let tampered_sums = sums.replace("  legacy.json", "  other.json");
    fs::write(kit.join(LEGACY_SUMS_FILE), tampered_sums).expect("write sums");
    let verification = verify_legacy_kit(&kit).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.manifest_valid);

    // Copying a kit and verifying the copy still works.
    let source = make("copy-source");
    let copy = fixture.work.join("copy");
    copy_tree(&source, &copy);
    let verification = verify_legacy_kit(&copy).expect("verify copy");
    assert!(verification.ok, "errors: {:?}", verification.errors);
}
