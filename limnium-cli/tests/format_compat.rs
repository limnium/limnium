//! N-version vault format compatibility (#217).
//!
//! Every directory under `tests/format_compat/vaults/<version>/` is a vault
//! captured by that release's real binary (`scripts/format-fixture.sh`) plus
//! the exact source tree it snapshotted. The current binary must still open,
//! list, search, verify, and restore each one byte-for-byte, and every
//! captured version must be listed in `docs/format-support.md`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const SUPPORT_DOC: &str = include_str!("../../docs/format-support.md");

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/format_compat/vaults")
}

fn fixtures() -> Vec<(String, PathBuf)> {
    let root = fixtures_root();
    let mut found: Vec<(String, PathBuf)> = std::fs::read_dir(&root)
        .expect("fixtures directory")
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter(|entry| entry.path().join("FIXTURE.json").is_file())
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().to_string(),
                entry.path(),
            )
        })
        .collect();
    found.sort();
    found
}

fn run(vault: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--vault")
        .arg(vault)
        .args(args)
        .env_remove("LIMNIUM_VAULT")
        .output()
        .expect("spawn limnium")
}

fn run_json(vault: &Path, args: &[&str], context: &str) -> serde_json::Value {
    let out = run(vault, args);
    assert!(
        out.status.success(),
        "{context}: `limnium {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
        .unwrap_or_else(|error| panic!("{context}: non-JSON output: {error}"))
}

fn temp_vault(fixture: &Path, name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-format-compat-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    copy_tree(&fixture.join("vault"), &dir);
    dir
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create dir");
    for entry in std::fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("dir entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

#[test]
fn captured_fixtures_exist_and_are_declared_supported() {
    let fixtures = fixtures();
    assert!(
        !fixtures.is_empty(),
        "no fixtures under {}",
        fixtures_root().display()
    );
    for (version, path) in &fixtures {
        let manifest: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(path.join("FIXTURE.json")).expect("FIXTURE.json"),
        )
        .expect("FIXTURE.json json");
        assert_eq!(manifest["version"].as_str(), Some(version.as_str()));
        assert!(
            SUPPORT_DOC.contains(&format!("`{version}`")),
            "docs/format-support.md does not list fixture version {version}"
        );
        assert!(
            path.join("vault/catalog.json").is_file(),
            "{version}: fixture lacks vault/catalog.json"
        );
        assert!(
            path.join("expected/README.md").is_file(),
            "{version}: fixture lacks the expected source tree"
        );
    }
}

#[test]
fn every_captured_vault_opens_lists_searches_verifies_and_restores() {
    for (version, fixture) in fixtures() {
        let context = format!("fixture {version}");
        let name = version.replace('.', "-");
        let vault = temp_vault(&fixture, &name);

        let snapshots = run_json(&vault, &["snapshots", "--json"], &context);
        let snapshots = snapshots.as_array().expect("snapshots array");
        assert!(!snapshots.is_empty(), "{context}: no snapshots listed");
        let seq = snapshots[0]["seq"].as_u64().expect("seq");

        let listing = run_json(&vault, &["ls", &seq.to_string(), "--json"], &context);
        let paths: Vec<&str> = listing["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|entry| entry["path"].as_str())
            .collect();
        assert!(
            paths.contains(&"README.md"),
            "{context}: README.md not listed"
        );

        let found = run_json(&vault, &["find", "notes.txt", "--json"], &context);
        let hits: Vec<&str> = found["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .filter_map(|hit| hit["path"].as_str())
            .collect();
        assert!(
            hits.iter().any(|path| path.ends_with("docs/notes.txt")),
            "{context}: docs/notes.txt not found"
        );

        let verified = run_json(&vault, &["verify", "--json"], &context);
        assert!(
            verified["failed"].as_array().is_none_or(Vec::is_empty),
            "{context}: verify reported failures: {verified}"
        );
        assert!(
            verified["verified"].as_u64().unwrap_or(0) >= 1,
            "{context}: verify audited no drops: {verified}"
        );

        let out = vault
            .parent()
            .expect("parent")
            .join(format!("restored-{}", version.replace('.', "-")));
        let _ = std::fs::remove_dir_all(&out);
        let restored = run_json(
            &vault,
            &[
                "restore",
                &seq.to_string(),
                "--to",
                out.to_str().expect("utf8"),
                "--json",
            ],
            &context,
        );
        assert_eq!(
            restored["files"].as_u64(),
            Some(3),
            "{context}: restore file count"
        );

        // Byte-for-byte against the fixture's source tree.
        let expected = fixture.join("expected");
        let mut compared = 0;
        for entry in walk_files(&expected) {
            let relative = entry.strip_prefix(&expected).expect("relative");
            let restored_path = out.join(relative);
            let want = std::fs::read(&entry).expect("read expected");
            let got = std::fs::read(&restored_path)
                .unwrap_or_else(|error| panic!("{context}: {}: {error}", restored_path.display()));
            assert_eq!(
                want,
                got,
                "{context}: {} differs after restore",
                relative.display()
            );
            compared += 1;
        }
        assert_eq!(compared, 3, "{context}: expected three source files");

        let _ = std::fs::remove_dir_all(vault.parent().expect("parent"));
    }
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read dir") {
            let entry = entry.expect("dir entry");
            if entry.path().is_dir() {
                stack.push(entry.path());
            } else {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    out
}
