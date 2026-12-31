#![allow(clippy::assert_is_empty)]

//! `limnium classify` (#299): on-device DSPM classification against a real
//! vault — scan/status/report/redact, encrypted index, redaction
//! guarantees, `find --classification`, policy redaction/block, growth,
//! newly exposed data, unexpected-path alerts, custom rules, and daemon
//! IPC.

#![allow(clippy::too_many_lines)]

use std::fs;
#[cfg(unix)]
use std::io::Write as _;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use serde_json::{json, Value};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lcls-{}-{name}-{n}", std::process::id()));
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

fn run_bin(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .env("LIMNIUM_LOCALE", "en")
        .output()
        .expect("spawn limnium")
}

fn json_output(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "command failed ({}): stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn run_json(args: &[&str], vault: &Path) -> Value {
    json_output(&run_bin(args, vault))
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent dir");
    }
    fs::write(path, text).expect("write fixture");
}

#[allow(clippy::needless_pass_by_value)]
fn write_policy(vault: &Path, classification: Value) {
    let policy = json!({ "version": 1, "classification": classification });
    write(
        &vault.join("policy.json"),
        &serde_json::to_string_pretty(&policy).expect("policy json"),
    );
}

fn set_old_mtime(path: &Path, secs: u64) {
    let file = fs::File::options()
        .write(true)
        .open(path)
        .expect("open for mtime");
    file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(secs))
        .expect("set mtime");
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            walk_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn assert_no_secret_in_tree(vault: &Path, secrets: &[&str]) {
    // The vault itself is a backup of the sensitive fixture files, so
    // check the classification artifacts (sealed index, key, alerts)
    // rather than the snapshot slabs that intentionally hold the source
    // bytes.
    let mut files = Vec::new();
    walk_files(&vault.join("classification"), &mut files);
    if vault.join("alerts.json").exists() {
        files.push(vault.join("alerts.json"));
    }
    let index = vault.join("classification").join("index.lmc");
    assert!(index.is_file(), "sealed classification index must exist");
    for file in files {
        let bytes = fs::read(&file).expect("read classification artifact");
        let lossy = String::from_utf8_lossy(&bytes);
        for secret in secrets {
            assert!(
                !lossy.contains(secret),
                "secret `{secret}` leaked in {} ({})",
                file.display(),
                lossy.len()
            );
        }
    }
}

fn assert_no_secret(text: &str, label: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !text.contains(secret),
            "secret `{secret}` leaked in {label}: {text}"
        );
    }
}

const SECRETS: &[&str] = &[
    "alice@example.com",
    "4111 1111 1111 1111",
    "DE89370400440532013000",
    "123-45-6789",
    "A12345678",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB",
    "SuperSecret123!",
    "eyJhbGciOiJIUzI1NiJ9",
    "secretbody1234567890",
    "bob@example.com",
    "old@example.com",
    "98765432",
    "Jane Doe",
];

fn build_fixture(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let work = workdir(name);
    let vault = work.join("vault");
    let src = work.join("src");
    write(
        &src.join("docs/contacts.txt"),
        "Owner: Alice Example\nEmail: alice@example.com\nPhone: +1 415 555 0100\n\
         SSN: 123-45-6789\nPassport: A12345678\n",
    );
    write(
        &src.join("finance/cards.txt"),
        "Card: 4111 1111 1111 1111\nIBAN: DE89370400440532013000\n",
    );
    write(
        &src.join("health/patient.txt"),
        "Patient: Jane Doe\nDiagnosis: Type 2 diabetes\nMRN: 98765432\n",
    );
    write(
        &src.join("credentials/api.txt"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n\
         GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789AB\n\
         password: SuperSecret123!\n\
         jwt: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.\
         SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
    );
    write(
        &src.join("credentials/private.pem"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretbody1234567890\n\
         -----END RSA PRIVATE KEY-----\n",
    );
    write(
        &src.join("notes/clean.txt"),
        "Backup retention notes: keep nightly snapshots.\n\
         password: required\n\
         UUID: 550e8400-e29b-41d4-a716-446655440000\n\
         sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
         contact support@example is not an email (no TLD)\n\
         Date 2026-12-31\n",
    );
    write(
        &src.join("public/uploads/roster.txt"),
        "club members: bob@example.com\n",
    );
    let legacy = src.join("old/legacy.txt");
    write(&legacy, "legacy owner: old@example.com\n");
    set_old_mtime(&legacy, 1_577_836_800);
    assert!(run_bin(&["init"], &vault).status.success(), "init failed");
    let backup = run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "docs",
            "--chunk-kb",
            "64",
        ],
        &vault,
    );
    assert!(
        backup.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&backup.stderr)
    );
    (work, vault, src)
}

#[test]
fn classify_scan_status_report_and_no_secret_leak() {
    let (work, vault, _src) = build_fixture("scan");
    let _guard = Guard(work.clone());
    write_policy(
        &vault,
        json!({
            "enabled": true,
            "unexpected_paths": ["public/**"],
            "stale_after_days": 30
        }),
    );

    let scan_out = run_bin(
        &["classify", "scan", "--now-ms", "1700000000000", "--json"],
        &vault,
    );
    let scan_stdout = String::from_utf8_lossy(&scan_out.stdout).into_owned();
    assert_no_secret(&scan_stdout, "scan stdout", SECRETS);
    let scan = json_output(&scan_out);
    assert_eq!(scan["encrypted"], true);
    assert_eq!(scan["index_encrypted"], true);
    assert_eq!(scan["generated_ms"], 1_700_000_000_000_u64);
    assert_eq!(scan["scanned_snapshots"].as_array().map(Vec::len), Some(1));
    assert!(scan["findings"].as_u64().expect("findings") >= 12, "{scan}");
    let categories = scan["counts_by_category"].as_object().expect("categories");
    for category in ["pii", "financial", "health", "credential", "secret_key"] {
        assert!(
            categories
                .get(category)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0,
            "missing category {category}: {categories:?}"
        );
    }
    let inventory = scan["inventory"].as_array().expect("inventory");
    let has = |path: &str, rule: &str| {
        inventory.iter().any(|row| {
            row["path"].as_str().is_some_and(|p| p.ends_with(path))
                && row["rule"].as_str() == Some(rule)
        })
    };
    assert!(has("docs/contacts.txt", "email"), "{inventory:#?}");
    assert!(has("docs/contacts.txt", "ssn"));
    assert!(has("docs/contacts.txt", "phone"));
    assert!(has("docs/contacts.txt", "passport"));
    assert!(has("finance/cards.txt", "credit_card"));
    assert!(has("finance/cards.txt", "iban"));
    assert!(has("health/patient.txt", "health_record"));
    assert!(has("credentials/api.txt", "api_key"));
    assert!(has("credentials/api.txt", "password"));
    assert!(has("credentials/api.txt", "jwt"));
    assert!(has("credentials/private.pem", "private_key"));
    assert!(
        !inventory.iter().any(|row| row["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("notes/clean.txt"))),
        "false positive on clean.txt: {inventory:#?}"
    );
    for row in inventory {
        let sample = row["redacted_sample"].as_str().unwrap_or("");
        assert!(
            sample.starts_with("[REDACTED:"),
            "sample not redacted: {sample}"
        );
    }
    let unexpected = scan["unexpected"].as_array().expect("unexpected");
    assert!(!unexpected.is_empty(), "unexpected paths must alert");
    assert!(unexpected.iter().all(|row| row["path"]
        .as_str()
        .is_some_and(|p| p.contains("public/uploads/roster.txt"))));
    assert!(scan["alerts_raised"].as_u64().unwrap_or(0) >= 1);

    // Redaction guarantee: no secret bytes anywhere in the vault, and the
    // sealed index does not even contain plaintext paths/categories.
    assert_no_secret_in_tree(&vault, SECRETS);
    let index_raw = fs::read(vault.join("classification/index.lmc")).expect("index");
    let index_text = String::from_utf8_lossy(&index_raw);
    assert!(index_text.contains("limnium-sealed-classification"));
    assert!(!index_text.contains("contacts.txt"), "path leaked at rest");
    assert!(!index_text.contains("\"pii\""), "category leaked at rest");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = fs::metadata(vault.join("classification/key")).expect("key");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // Alerts recorded in the vault alert center for unexpected paths.
    let alerts = run_json(&["alerts", "list", "--json"], &vault);
    let alert_list = alerts["alerts"]
        .as_array()
        .or_else(|| alerts.as_array())
        .cloned()
        .unwrap_or_default();
    assert!(
        alert_list
            .iter()
            .any(|alert| alert["kind"].as_str() == Some("sensitive_data")),
        "expected sensitive_data alert: {alerts}"
    );

    // Status.
    let status = run_json(&["classify", "status", "--json"], &vault);
    assert_eq!(status["state"], "fresh");
    assert_eq!(status["encrypted"], true);
    assert_eq!(status["enabled_in_policy"], true);
    assert_eq!(status["findings"], scan["findings"]);
    assert_eq!(status["scans"], 1);
    assert_no_secret(&status.to_string(), "status", SECRETS);

    // Reproducible report (two runs byte-identical).
    let report_a = run_bin(&["classify", "report", "--json"], &vault);
    let report_b = run_bin(&["classify", "report", "--json"], &vault);
    assert_eq!(
        String::from_utf8_lossy(&report_a.stdout),
        String::from_utf8_lossy(&report_b.stdout),
        "report must be reproducible"
    );
    let report_text = String::from_utf8_lossy(&report_a.stdout).into_owned();
    assert_no_secret(&report_text, "report stdout", SECRETS);
    let report = json_output(&report_a);
    assert_eq!(report["findings"], scan["findings"]);
    assert_eq!(report["encrypted"], true);
    assert_eq!(report["generated_ms"], 1_700_000_000_000_u64);
    assert_eq!(report["growth"]["previous_findings"], 0);
    assert_eq!(report["growth"]["delta_findings"], 0);
    assert_eq!(report["history"].as_array().map(Vec::len), Some(1));
    assert_eq!(report["newly_exposed"].as_array().map(Vec::len), Some(0));
    assert!(!report["unexpected"]
        .as_array()
        .expect("unexpected")
        .is_empty());
    assert!(!report["by_path"].as_array().expect("by_path").is_empty());
    assert!(report["stale"]
        .as_array()
        .expect("stale")
        .iter()
        .any(|row| row["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("old/legacy.txt"))));
    #[cfg(unix)]
    assert!(!report["over_permissioned"]
        .as_array()
        .expect("over_permissioned")
        .is_empty());

    // `--out` writes the same deterministic redacted report.
    let out_a = work.join("report-a.json");
    let out_b = work.join("report-b.json");
    assert!(run_bin(
        &[
            "classify",
            "report",
            "--json",
            "--out",
            out_a.to_str().expect("utf8")
        ],
        &vault
    )
    .status
    .success());
    assert!(run_bin(
        &[
            "classify",
            "report",
            "--json",
            "--out",
            out_b.to_str().expect("utf8")
        ],
        &vault
    )
    .status
    .success());
    let first_bytes = fs::read(&out_a).expect("out a");
    let second_bytes = fs::read(&out_b).expect("out b");
    assert_eq!(
        first_bytes, second_bytes,
        "report file must be reproducible"
    );
    let out_a_text = String::from_utf8_lossy(&first_bytes);
    assert_no_secret(&out_a_text, "report file", SECRETS);
    let out_json: Value = serde_json::from_slice(&first_bytes).expect("out json");
    assert_eq!(out_json["findings"], report["findings"]);

    // `find --classification` filters by classification tags.
    let pii = run_json(
        &["find", "contacts", "--classification", "pii", "--json"],
        &vault,
    );
    let pii_hits = pii["hits"].as_array().expect("pii hits");
    assert_eq!(pii_hits.len(), 1, "{pii}");
    let tags = pii_hits[0]["classification"].as_array().expect("tags");
    assert!(tags.iter().any(|tag| tag == "pii"), "{tags:?}");
    assert!(tags.iter().any(|tag| tag == "email"), "{tags:?}");
    let finance_only = run_json(
        &[
            "find",
            "contacts",
            "--classification",
            "financial",
            "--json",
        ],
        &vault,
    );
    assert_eq!(finance_only["returned"], 0, "{finance_only}");
    let cards = run_json(
        &["find", "cards", "--classification", "financial", "--json"],
        &vault,
    );
    let card_hits = cards["hits"].as_array().expect("card hits");
    assert_eq!(card_hits.len(), 1);
    assert!(card_hits[0]["classification"]
        .as_array()
        .expect("tags")
        .iter()
        .any(|tag| tag == "credit_card"));

    // Policy search=redact: the content snippet never echoes the secret.
    write_policy(
        &vault,
        json!({
            "enabled": true,
            "search": "redact",
            "unexpected_paths": ["public/**"],
            "stale_after_days": 30
        }),
    );
    let redacted = run_json(&["find", "alice", "--content", "--json"], &vault);
    assert_no_secret(&redacted.to_string(), "redacted search", SECRETS);
    let redacted_hits = redacted["hits"].as_array().expect("redacted hits");
    assert_eq!(redacted_hits.len(), 1, "{redacted}");
    let snippet = redacted_hits[0]["snippet"].as_str().expect("snippet");
    assert!(snippet.contains("[REDACTED:email]"), "{snippet}");
    assert!(!snippet.contains("alice@example.com"), "{snippet}");
    assert!(redacted["classification_redacted"].as_u64().unwrap_or(0) >= 1);

    // Policy search=block: classified hits are dropped.
    write_policy(
        &vault,
        json!({
            "enabled": true,
            "search": "block",
            "unexpected_paths": ["public/**"],
            "stale_after_days": 30
        }),
    );
    let blocked = run_json(&["find", "alice", "--content", "--json"], &vault);
    assert_eq!(blocked["returned"], 0, "{blocked}");
    assert!(blocked["classification_blocked"].as_u64().unwrap_or(0) >= 1);

    // `classify redact` accepts literal text and never echoes the input.
    let redact_out = run_bin(
        &[
            "classify",
            "redact",
            "--json",
            "--text",
            "Email: alice@example.com card 4111 1111 1111 1111",
        ],
        &vault,
    );
    let redact_text = String::from_utf8_lossy(&redact_out.stdout).into_owned();
    assert_no_secret(&redact_text, "redact stdout", SECRETS);
    let redact = json_output(&redact_out);
    assert!(redact["text"]
        .as_str()
        .expect("text")
        .contains("[REDACTED:email]"));
    assert!(redact["text"]
        .as_str()
        .expect("text")
        .contains("[REDACTED:credit_card]"));
    assert_eq!(redact["by_rule"]["email"], 1);
    assert_eq!(redact["by_rule"]["credit_card"], 1);
}

#[test]
fn classify_growth_newly_exposed_and_staleness() {
    let work = workdir("growth");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    write(
        &src.join("docs/one.txt"),
        "first contact: alice@example.com\n",
    );
    assert!(run_bin(&["init"], &vault).status.success());
    assert!(run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "one"],
        &vault
    )
    .status
    .success());

    let first = run_json(
        &["classify", "scan", "--now-ms", "1700000000000", "--json"],
        &vault,
    );
    assert_eq!(first["newly_exposed"].as_array().map(Vec::len), Some(0));
    let first_findings = first["findings"].as_u64().expect("findings");
    assert!(first_findings >= 1);

    // New secret file appears in a new snapshot.
    write(
        &src.join("docs/new_lead.txt"),
        "new lead: newlead@example.com\n",
    );
    assert!(run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "two"],
        &vault
    )
    .status
    .success());
    // A newer snapshot exists -> status is stale until re-scanned.
    let stale_status = run_json(&["classify", "status", "--json"], &vault);
    assert_eq!(stale_status["state"], "stale", "{stale_status}");

    let second_out = run_bin(
        &["classify", "scan", "--now-ms", "1700000060000", "--json"],
        &vault,
    );
    let second_text = String::from_utf8_lossy(&second_out.stdout).into_owned();
    assert!(
        !second_text.contains("newlead@example.com"),
        "{second_text}"
    );
    let second = json_output(&second_out);
    let newly = second["newly_exposed"].as_array().expect("newly exposed");
    assert!(
        newly
            .iter()
            .any(|row| row["path"].as_str() == Some("docs/new_lead.txt")),
        "{newly:#?}"
    );
    assert!(second["findings"].as_u64().expect("findings") > first_findings);

    let report = run_json(&["classify", "report", "--json"], &vault);
    assert_no_secret(&report.to_string(), "report", &["newlead@example.com"]);
    assert_eq!(report["history"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["growth"]["previous_findings"], first_findings);
    assert!(report["growth"]["delta_findings"].as_i64().expect("delta") > 0);
    assert!(
        report["growth"]["delta_by_category"]["pii"]
            .as_i64()
            .expect("delta pii")
            >= 1
    );
    assert!(!report["newly_exposed"]
        .as_array()
        .expect("newly")
        .is_empty());

    // Fresh again after scanning the latest snapshot.
    let status = run_json(&["classify", "status", "--json"], &vault);
    assert_eq!(status["state"], "fresh");
    assert_eq!(status["scans"], 2);

    // Rebuild resets history/baseline.
    let rebuilt = run_json(
        &[
            "classify",
            "scan",
            "--now-ms",
            "1700000120000",
            "--rebuild",
            "--json",
        ],
        &vault,
    );
    assert_eq!(rebuilt["newly_exposed"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        run_json(&["classify", "status", "--json"], &vault)["scans"],
        1
    );
}

#[test]
fn classify_live_path_custom_rules_and_custom_redaction() {
    let work = workdir("live");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let live = work.join("live");
    write(
        &live.join("emp.txt"),
        "employee EMP-12345 on BLUEFIN launch\n",
    );
    write(&live.join("clean.txt"), "ordinary project notes\n");
    assert!(run_bin(&["init"], &vault).status.success());
    write(
        &vault.join("classify.json"),
        &serde_json::to_string_pretty(&json!({
            "custom_rules": [{
                "name": "employee_id",
                "category": "pii",
                "pattern": "\\bEMP-[0-9]{5}\\b",
                "confidence": 0.9
            }],
            "dictionary": [{
                "name": "project_codename",
                "category": "custom",
                "words": ["bluefin"],
                "confidence": 0.95
            }],
            "stale_after_days": 30
        }))
        .expect("config json"),
    );
    let scan_out = run_bin(
        &[
            "classify",
            "scan",
            "--path",
            live.to_str().expect("utf8"),
            "--now-ms",
            "1700000000000",
            "--json",
        ],
        &vault,
    );
    let stdout = String::from_utf8_lossy(&scan_out.stdout).into_owned();
    assert!(!stdout.contains("EMP-12345"), "{stdout}");
    assert!(!stdout.to_ascii_lowercase().contains("bluefin"), "{stdout}");
    let scan = json_output(&scan_out);
    assert_eq!(scan["scanned_live_roots"].as_array().map(Vec::len), Some(1));
    let inventory = scan["inventory"].as_array().expect("inventory");
    assert_eq!(inventory.len(), 2, "{inventory:#?}");
    let rules: Vec<&str> = inventory
        .iter()
        .filter_map(|row| row["rule"].as_str())
        .collect();
    assert!(rules.contains(&"custom:employee_id"), "{rules:?}");
    assert!(rules.contains(&"custom:project_codename"), "{rules:?}");
    assert!(inventory.iter().any(|row| row["category"] == "custom"));
    assert!(inventory
        .iter()
        .any(|row| row["category"] == "pii" && row["path"] == "emp.txt"));
    assert!(!inventory.iter().any(|row| row["path"] == "clean.txt"));
    let index_raw = fs::read(vault.join("classification/index.lmc")).expect("index");
    let index_text = String::from_utf8_lossy(&index_raw);
    assert!(!index_text.contains("emp.txt"));
    assert!(!index_text.contains("EMP-12345"));
    assert!(!index_text.to_ascii_lowercase().contains("bluefin"));

    let status = run_json(&["classify", "status", "--json"], &vault);
    assert_eq!(status["custom_rules"], 1);
    assert_eq!(status["dictionary_terms"], 1);
    assert_eq!(status["state"], "fresh");

    let redact = run_json(
        &[
            "classify",
            "redact",
            "--json",
            "--text",
            "EMP-12345 BLUEFIN",
        ],
        &vault,
    );
    let text = redact["text"].as_str().expect("text");
    assert!(text.contains("[REDACTED:custom:employee_id]"), "{text}");
    assert!(
        text.contains("[REDACTED:custom:project_codename]"),
        "{text}"
    );
    assert!(!text.contains("EMP-12345"));
    assert!(!text.to_ascii_lowercase().contains("bluefin"));
}

#[cfg(unix)]
#[test]
fn classify_scan_through_daemon_ipc() {
    let (work, vault, src) = build_fixture("daemon");
    let _guard = Guard(work.clone());
    // Configure the source so the daemon's startup snapshot sees it.
    assert!(run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ],
        &vault
    )
    .status
    .success());
    let log_path = work.join("daemon.log");
    let log_file = fs::File::create(&log_path).expect("daemon log");
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args(["--vault", vault.to_str().expect("utf8")])
        .stdout(Stdio::from(log_file.try_clone().expect("clone log")))
        .stderr(Stdio::from(log_file))
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if socket.exists() {
            break;
        }
        if let Some(status) = daemon.try_wait().expect("wait") {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            panic!("limniumd exited early: {status}: {log}");
        }
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Ping).is_ok() {
            break;
        }
        if let Some(status) = daemon.try_wait().expect("wait") {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            panic!("limniumd exited early: {status}: {log}");
        }
        assert!(Instant::now() < deadline, "daemon never answered Ping");
        std::thread::sleep(Duration::from_millis(100));
    }
    // The daemon takes a startup snapshot: wait until it lands so the
    // classification index sees a stable latest snapshot.
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let count = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
            .ok()
            .and_then(|reply| reply.result)
            .and_then(|value| value.as_array().map(Vec::len))
            .unwrap_or(0);
        if count >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon never took its startup snapshot"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let scan = run_json(
        &[
            "--daemon",
            "classify",
            "scan",
            "--now-ms",
            "1700000000000",
            "--json",
        ],
        &vault,
    );
    assert_eq!(scan["encrypted"], true);
    assert!(scan["findings"].as_u64().expect("findings") >= 1);
    assert_no_secret(&scan.to_string(), "daemon scan", SECRETS);
    let status = run_json(&["--daemon", "classify", "status", "--json"], &vault);
    assert_eq!(status["state"], "fresh");
    assert_eq!(status["findings"], scan["findings"]);
    let report = run_json(&["--daemon", "classify", "report", "--json"], &vault);
    assert_eq!(report["findings"], scan["findings"]);
    assert_no_secret_in_tree(&vault, SECRETS);

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = daemon.try_wait().expect("wait") {
            assert!(status.success(), "daemon exit status {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = daemon.kill();
            panic!("daemon did not shut down");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::io::stdout().flush();
}
