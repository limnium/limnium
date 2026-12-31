//! End-to-end CLI journeys for hardware-backed vault key custody (#204):
//! `limnium keys status` / `bind` / `unbind` and custody-aware unlocks.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-custody-cli-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .env_remove("LIMNIUM_IDENTITY")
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
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "`limnium {}` did not print JSON ({e}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn platform_provider() -> &'static str {
    if cfg!(target_os = "macos") {
        "enclave"
    } else if cfg!(windows) {
        "cng"
    } else if cfg!(target_os = "linux") {
        "tpm"
    } else {
        ""
    }
}

fn other_platform_provider() -> &'static str {
    if cfg!(target_os = "macos") {
        "tpm"
    } else {
        "enclave"
    }
}

fn setup_encrypted_vault(work: &Path) -> (PathBuf, PathBuf, String) {
    let vault = work.join("vault");
    let identity = work.join("alice.json");
    let generated = run_ok(
        &[
            "key",
            "generate",
            "--out",
            identity.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let public = generated["public_key"]
        .as_str()
        .expect("public")
        .to_string();
    run_ok(&["init", "--recipient", &public, "--json"], &vault);
    (vault, identity, public)
}

#[test]
fn keys_status_reports_software_custody_and_exportability() {
    let work = workdir("status-software");
    let (vault, identity, _public) = setup_encrypted_vault(&work);
    let identity_s = identity.to_str().expect("utf8");

    // `keys` is a visible alias for `key`.
    let status = run_ok(&["keys", "status", "--json"], &vault);
    assert_eq!(status["enabled"].as_bool(), Some(true));
    assert_eq!(status["bound"].as_bool(), Some(false));
    assert_eq!(status["provider"].as_str(), Some("software"));
    assert_eq!(status["exportable"].as_bool(), Some(true));
    assert!(status["key_reference"].is_null());
    let providers = status["platform_providers"]
        .as_array()
        .expect("platform providers");
    let current = platform_provider();
    if !current.is_empty() {
        assert!(
            providers.iter().any(|p| p.as_str() == Some(current)),
            "{status}"
        );
    }
    assert!(status["recovery"]
        .as_str()
        .is_some_and(|text| text.contains("recovery shares")));

    // Human output names custody and exportability.
    let human = run(&["keys", "status"], &vault);
    assert!(human.status.success(), "{}", stderr(&human));
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("key custody: software"), "{text}");
    assert!(text.contains("exportable"), "{text}");
    assert!(text.contains("recovery"), "{text}");

    // Unencrypted vault reports no keys.
    let plain_vault = work.join("plain");
    run_ok(&["init", "--json"], &plain_vault);
    let plain = run_ok(&["keys", "status", "--json"], &plain_vault);
    assert_eq!(plain["enabled"].as_bool(), Some(false));
    assert_eq!(plain["provider"].as_str(), Some("none"));
    assert_eq!(plain["exportable"].as_bool(), Some(false));

    // Bind on a software vault requires an identity.
    let current = if platform_provider().is_empty() {
        "enclave"
    } else {
        platform_provider()
    };
    let out = run(&["keys", "bind", "--to", current], &vault);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--identity"), "{}", stderr(&out));

    // Unbinding a software-custody vault is refused.
    let out = run(&["keys", "unbind", "--identity", identity_s], &vault);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("not bound to hardware custody"),
        "{}",
        stderr(&out)
    );

    // A provider belonging to another platform is rejected with a
    // clear unsupported message.
    let unsupported = other_platform_provider();
    let out = run(
        &[
            "keys",
            "bind",
            "--to",
            unsupported,
            "--identity",
            identity_s,
        ],
        &vault,
    );
    assert!(!out.status.success());
    let message = stderr(&out);
    assert!(
        message.contains("not supported on"),
        "unexpected error for --to {unsupported}: {message}"
    );

    // Software recipient listing has no hardware key reference.
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["recipients"].as_array().map_or(0, Vec::len), 1);
    assert!(listed["recipients"][0]["key_reference"].is_null());
}

#[test]
#[allow(clippy::too_many_lines)]
fn hardware_keys_bind_unbind_status_end_to_end_when_available() {
    let provider = platform_provider();
    if provider.is_empty() {
        eprintln!("skipping hardware CLI test: no platform custody provider");
        return;
    }
    let work = workdir("bind-unbind");
    let (vault, identity, _public) = setup_encrypted_vault(&work);
    let identity_s = identity.to_str().expect("utf8");
    let before = run_ok(
        &["key", "unwrap", "--identity", identity_s, "--json"],
        &vault,
    );
    let master = before["master_key"].as_str().expect("master").to_string();

    let bound = run(
        &[
            "keys",
            "bind",
            "--to",
            provider,
            "--identity",
            identity_s,
            "--json",
        ],
        &vault,
    );
    if !bound.status.success() {
        let message = format!(
            "{}{}",
            String::from_utf8_lossy(&bound.stderr),
            String::from_utf8_lossy(&bound.stdout)
        );
        let availability_skip = [
            "unavailable",
            "not available",
            "not supported",
            "no TPM",
            "not found",
            "missing",
            "Secure Enclave",
            "TPM",
        ]
        .iter()
        .any(|needle| message.contains(needle));
        assert!(
            availability_skip,
            "keys bind --to {provider} failed unexpectedly: {message}"
        );
        eprintln!(
            "skipping {provider} hardware CLI bind/unbind test: {}",
            message.trim()
        );
        return;
    }
    let report: Value = serde_json::from_slice(&bound.stdout).expect("bind json");
    assert_eq!(report["bound"].as_bool(), Some(true));
    assert_eq!(report["provider"].as_str(), Some(provider));
    assert_eq!(report["exportable"].as_bool(), Some(false));
    assert!(report["key_reference"]
        .as_str()
        .is_some_and(|r| r.starts_with(&format!("{provider}:"))));

    // Status reports hardware custody and non-exportability.
    let status = run_ok(&["keys", "status", "--json"], &vault);
    assert_eq!(status["bound"].as_bool(), Some(true));
    assert_eq!(status["provider"].as_str(), Some(provider));
    assert_eq!(status["exportable"].as_bool(), Some(false));
    assert_eq!(
        status["key_reference"].as_str(),
        report["key_reference"].as_str()
    );
    assert_eq!(status["recipient"].as_str(), report["recipient"].as_str());

    // Hardware custody unwraps without any identity file.
    let unwrapped = run_ok(&["key", "unwrap", "--json"], &vault);
    assert_eq!(unwrapped["master_key"].as_str(), Some(master.as_str()));
    assert_eq!(
        unwrapped["recipient"].as_str(),
        report["recipient"].as_str()
    );

    // A software recipient can be added/removed through hardware custody
    // without an identity file.
    let bob = work.join("bob.json");
    let bob_pub = run_ok(
        &[
            "key",
            "generate",
            "--out",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    )["public_key"]
        .as_str()
        .expect("bob public")
        .to_string();
    let added = run_ok(&["key", "add", "--recipient", &bob_pub, "--json"], &vault);
    assert_eq!(added["recipients"].as_array().map_or(0, Vec::len), 2);
    let removed = run_ok(
        &["key", "remove", "--recipient", &bob_pub, "--json"],
        &vault,
    );
    assert_eq!(removed["recipients"].as_array().map_or(0, Vec::len), 1);

    // Rewrap over the bound vault needs no identity.
    let rewrapped = run_ok(&["rewrap", "--json"], &vault);
    assert_eq!(rewrapped["generation"].as_u64(), Some(4));
    assert_eq!(rewrapped["recipients"].as_array().map_or(0, Vec::len), 1);

    // Unbind re-wraps to the software identity; the identity works again.
    let unbound = run_ok(
        &["keys", "unbind", "--identity", identity_s, "--json"],
        &vault,
    );
    assert_eq!(unbound["bound"].as_bool(), Some(false));
    assert_eq!(unbound["exportable"].as_bool(), Some(true));
    assert_eq!(unbound["provider"].as_str(), Some(provider));
    let after = run_ok(
        &["key", "unwrap", "--identity", identity_s, "--json"],
        &vault,
    );
    assert_eq!(after["master_key"].as_str(), Some(master.as_str()));
    let status = run_ok(&["keys", "status", "--json"], &vault);
    assert_eq!(status["bound"].as_bool(), Some(false));
    assert_eq!(status["provider"].as_str(), Some("software"));
    assert_eq!(status["exportable"].as_bool(), Some(true));
}
