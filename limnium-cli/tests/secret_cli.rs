//! `limnium secret` CLI coverage: reference validation, STDIN-only secret
//! entry, and `ai config --key-ref` persistence. Every test uses its own
//! unique temp directory and never touches a real OS keychain (validation
//! and empty-input failures exit before any backend operation).

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-cli-secret-{}-{name}-{n}",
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

fn bin(vault: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_LOCALE");
    cmd.env_remove("LIMNIUM_VAULT");
    cmd.env_remove("LIMNIUM_IDENTITY");
    cmd.arg("--vault").arg(vault);
    cmd
}

fn run_with_stdin(vault: &Path, args: &[&str], input: &str) -> Output {
    let mut child = bin(vault)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn limnium");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    child.wait_with_output().expect("wait limnium")
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run_no_stdin(vault: &Path, args: &[&str]) -> Output {
    bin(vault)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn limnium")
}

#[test]
fn secret_rejects_non_keychain_and_malformed_references_without_leaking_input() {
    let work = Work::new("refs");
    let vault = work.path.join("vault");
    fs::create_dir_all(&vault).expect("vault dir");

    // env:/file: references are read-only; the piped secret is never echoed.
    let env = run_with_stdin(
        &vault,
        &["secret", "set", "env:MY_TOKEN", "--stdin"],
        "piped-supersecret-value\n",
    );
    assert!(!env.status.success(), "env reference must be refused");
    let text = combined(&env);
    assert!(text.contains("only keychain"), "{text}");
    assert!(
        !text.contains("piped-supersecret-value"),
        "secret leaked into output: {text}"
    );

    let file = run_no_stdin(&vault, &["secret", "delete", "file:/tmp/key"]);
    assert!(!file.status.success(), "file reference must be refused");
    let text = combined(&file);
    assert!(text.contains("only keychain"), "{text}");

    let malformed = run_with_stdin(
        &vault,
        &["secret", "set", "keychain:limnium-test", "--stdin"],
        "piped-supersecret-value\n",
    );
    assert!(!malformed.status.success(), "malformed reference refused");
    let text = combined(&malformed);
    assert!(text.contains("invalid keychain"), "{text}");
    assert!(!text.contains("piped-supersecret-value"), "{text}");

    // --stdin is required: no terminal prompt is attempted.
    let missing_flag = run_no_stdin(&vault, &["secret", "set", "keychain:limnium-test/api"]);
    assert!(!missing_flag.status.success(), "--stdin is required");
    let text = combined(&missing_flag);
    assert!(text.contains("--stdin"), "{text}");

    // Empty STDIN fails before any keychain backend call.
    let empty = run_with_stdin(
        &vault,
        &["secret", "set", "keychain:limnium-test/api", "--stdin"],
        "   \n",
    );
    assert!(!empty.status.success(), "empty secret refused");
    let text = combined(&empty);
    assert!(text.contains("empty secret"), "{text}");

    let help = run_no_stdin(&vault, &["secret", "--help"]);
    assert!(help.status.success(), "secret --help succeeds");
    let text = combined(&help);
    assert!(text.contains("set") && text.contains("delete"), "{text}");
}

#[test]
fn target_add_token_ref_accepts_keychain_reference_without_resolving() {
    let work = Work::new("target-ref");
    let vault = work.path.join("vault");
    fs::create_dir_all(&vault).expect("vault dir");

    let out = run_no_stdin(
        &vault,
        &[
            "--json",
            "target",
            "add",
            "nas",
            "--serve-url",
            "http://127.0.0.1:9",
            "--token-ref",
            "keychain:limnium-test/serve-token",
            "--no-test",
        ],
    );
    assert!(
        out.status.success(),
        "target add --token-ref failed: {}",
        combined(&out)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("target JSON");
    assert_eq!(
        value["target"]["token_ref"],
        "keychain:limnium-test/serve-token"
    );
    let stored = fs::read_to_string(vault.join("targets.json")).expect("targets.json");
    assert!(
        stored.contains("keychain:limnium-test/serve-token"),
        "{stored}"
    );

    let rejected = run_no_stdin(
        &vault,
        &[
            "--json",
            "target",
            "add",
            "bad",
            "--serve-url",
            "http://127.0.0.1:9",
            "--token-ref",
            "raw-secret-value",
            "--no-test",
        ],
    );
    assert!(
        !rejected.status.success(),
        "raw --token-ref must be refused"
    );
    let text = combined(&rejected);
    assert!(text.contains("never a secret value"), "{text}");
}

#[test]
fn ai_config_key_ref_persists_a_keychain_reference_without_resolving_it() {
    let work = Work::new("ai-key-ref");
    let vault = work.path.join("vault");
    fs::create_dir_all(&vault).expect("vault dir");

    let out = run_no_stdin(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--endpoint",
            "http://127.0.0.1:11434/v1/chat/completions",
            "--model",
            "llama3",
            "--key-ref",
            "keychain:limnium-test/ai-api-key",
        ],
    );
    assert!(
        out.status.success(),
        "ai config --key-ref failed: {}",
        combined(&out)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("ai config JSON output");
    assert_eq!(value["api_key_ref"], "keychain:limnium-test/ai-api-key");
    assert_eq!(value["valid"], true, "{value}");
    let stored = fs::read_to_string(vault.join("ai.json")).expect("ai.json");
    assert!(
        stored.contains("\"api_key_ref\": \"keychain:limnium-test/ai-api-key\""),
        "{stored}"
    );

    // A raw secret passed to --key-ref is refused and nothing is saved.
    let rejected = run_no_stdin(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--endpoint",
            "http://127.0.0.1:11434/v1/chat/completions",
            "--model",
            "llama3",
            "--key-ref",
            "sk-raw-secret",
        ],
    );
    assert!(!rejected.status.success(), "raw --key-ref must be refused");
    let text = combined(&rejected);
    assert!(text.contains("api_key_ref"), "{text}");
    let stored = fs::read_to_string(vault.join("ai.json")).expect("ai.json");
    assert!(
        stored.contains("keychain:limnium-test/ai-api-key"),
        "previous valid reference remains: {stored}"
    );
}
