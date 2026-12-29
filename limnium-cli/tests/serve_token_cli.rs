//! CLI journey for `limnium serve token add|list|revoke` (#250).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-serve-token-cli-{}-{name}-{n}",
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
        "`limnium {}` failed: {} {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("json stdout")
}

#[test]
#[allow(clippy::too_many_lines)]
fn serve_token_add_list_revoke_cli_journey() {
    let work = workdir("journey");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init", "--json"], &vault);

    let added = run_ok(
        &[
            "serve",
            "token",
            "add",
            "--label",
            "reader-docs",
            "--snapshot",
            "1",
            "--path-prefix",
            "docs/",
            "--json",
        ],
        &vault,
    );
    let reader_secret = added["token"].as_str().expect("token secret").to_string();
    assert!(reader_secret.starts_with("lms_"), "{reader_secret}");
    assert_eq!(added["label"].as_str(), Some("reader-docs"));
    assert!(added["expires_ms"].is_null());

    // At rest only the hash is stored; the secret never appears.
    let serve_json = std::fs::read_to_string(vault.join("serve.json")).expect("serve.json");
    assert!(!serve_json.contains(&reader_secret));
    assert!(serve_json.contains("sha256:"));
    let parsed: Value = serde_json::from_str(&serve_json).expect("serve.json json");
    let record = &parsed["tokens"]["reader-docs"];
    assert_eq!(record["scope"]["snapshots"], serde_json::json!([1]));
    assert_eq!(record["scope"]["path_prefix"], "docs");
    assert_eq!(record["scope"]["write"], false);

    let expiring = run_ok(
        &[
            "serve",
            "token",
            "add",
            "--label",
            "uploader",
            "--write",
            "--expires-in-hours",
            "2",
            "--json",
        ],
        &vault,
    );
    let uploader_secret = expiring["token"].as_str().expect("token").to_string();
    assert!(uploader_secret.starts_with("lms_"));
    assert!(expiring["expires_ms"].as_u64().is_some());

    // Duplicate labels and invalid labels fail.
    let duplicate = run(
        &["serve", "token", "add", "--label", "uploader", "--json"],
        &vault,
    );
    assert!(!duplicate.status.success());
    let bad_label = run(
        &["serve", "token", "add", "--label", "bad label", "--json"],
        &vault,
    );
    assert!(!bad_label.status.success());

    // Listing exposes metadata only — never secrets or hashes.
    let listed = run_ok(&["serve", "token", "list", "--json"], &vault);
    let tokens = listed["tokens"].as_array().expect("tokens");
    assert_eq!(tokens.len(), 2);
    let listed_text = listed.to_string();
    assert!(!listed_text.contains(&reader_secret));
    assert!(!listed_text.contains(&uploader_secret));
    assert!(!listed_text.contains("sha256:"));
    let reader = tokens
        .iter()
        .find(|token| token["label"] == "reader-docs")
        .expect("reader listed");
    assert_eq!(reader["write"].as_bool(), Some(false));
    assert_eq!(reader["snapshots"], serde_json::json!([1]));
    assert_eq!(reader["path_prefix"].as_str(), Some("docs"));
    let uploader = tokens
        .iter()
        .find(|token| token["label"] == "uploader")
        .expect("uploader listed");
    assert_eq!(uploader["write"].as_bool(), Some(true));
    assert!(uploader["expires_ms"].as_u64().is_some());

    // Human output hides secrets on list, shows the secret once on add.
    let human_list = run(&["serve", "token", "list"], &vault);
    assert!(human_list.status.success());
    let list_text = String::from_utf8_lossy(&human_list.stdout);
    assert!(list_text.contains("reader-docs"), "{list_text}");
    assert!(!list_text.contains(&reader_secret));
    assert!(!list_text.contains("sha256:"));

    // Revoke removes the token; unknown labels fail.
    let revoked = run_ok(
        &[
            "serve",
            "token",
            "revoke",
            "--label",
            "reader-docs",
            "--json",
        ],
        &vault,
    );
    assert_eq!(revoked["revoked"].as_str(), Some("reader-docs"));
    let listed = run_ok(&["serve", "token", "list", "--json"], &vault);
    assert_eq!(listed["tokens"].as_array().map_or(0, Vec::len), 1);
    let missing = run(
        &["serve", "token", "revoke", "--label", "reader-docs"],
        &vault,
    );
    assert!(!missing.status.success());
}
