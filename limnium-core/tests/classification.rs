#![allow(clippy::assert_is_empty)]

//! DSPM classification and DLP integration (#299): sealed index fail-closed
//! behavior, redaction guarantees, deterministic reports, search filters
//! and policy, portal/share download enforcement, export blocking, and
//! alert records (real vault fixtures; no doubles).

#![allow(clippy::too_many_lines)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::classify::{
    build_report, enforce_bytes, load_index, redact_text, save_index, scan_text, scan_vault,
    status, Category, ClassifyConfig, ClassifyIndexState, EntryFinding, EntryOrigin, ScanOptions,
};
use limnium_core::policy::{DlpAction, Policy};
use limnium_core::serve_ui::handle_api;
use limnium_core::{
    airgap, notify, search::SearchQuery, SnapshotOptions, Vault, VaultError, CLASSIFY_DIR,
};

const BASE_MS: u64 = 1_767_225_600_000; // 2026-01-01T00:00:00Z

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-classification-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Fixture {
    work: PathBuf,
    vault_dir: PathBuf,
    src: PathBuf,
    vault: Option<Vault>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

fn build_fixture(name: &str, policy: Option<serde_json::Value>) -> Fixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("docs")).expect("docs");
    fs::write(
        src.join("docs/contacts.txt"),
        "Owner: Alice Example\nEmail: alice@example.com\nPhone: +1 415 555 0100\n\
         SSN: 123-45-6789\n",
    )
    .expect("contacts");
    fs::write(
        src.join("docs/cards.txt"),
        "Card: 4111 1111 1111 1111\nIBAN: DE89370400440532013000\n",
    )
    .expect("cards");
    fs::write(
        src.join("docs/notes.txt"),
        "release notes: nothing sensitive here\n",
    )
    .expect("notes");
    fs::write(
        src.join("docs/clean.txt"),
        "password: required\nUUID: 550e8400-e29b-41d4-a716-446655440000\n",
    )
    .expect("clean");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let clock = Arc::new(AtomicU64::new(BASE_MS));
    let clock_view = Arc::clone(&clock);
    vault.set_clock(move || clock_view.load(Ordering::SeqCst));
    vault
        .snapshot(&src, "docs", &SnapshotOptions::default())
        .expect("snapshot");
    if let Some(policy) = policy {
        fs::write(
            vault_dir.join("policy.json"),
            serde_json::to_string_pretty(&policy).expect("policy json"),
        )
        .expect("write policy");
    }
    Fixture {
        work,
        vault_dir,
        src,
        vault: Some(vault),
    }
}

fn classification_policy(share: &str, export: &str) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "classification": {
            "enabled": true,
            "share": share,
            "export": export,
            "unexpected_paths": ["public/**"],
            "stale_after_days": 30
        }
    })
}

fn scan(fixture: &mut Fixture, now_ms: u64) -> limnium_core::classify::ScanReport {
    scan_vault(
        fixture.vault.as_mut().expect("vault"),
        &ScanOptions {
            now_ms: Some(now_ms),
            ..ScanOptions::default()
        },
    )
    .expect("scan")
}

#[test]
fn scan_seals_index_and_report_is_reproducible_and_secret_free() {
    let mut fixture = build_fixture("seal", None);
    let first = scan(&mut fixture, BASE_MS);
    assert!(first.encrypted);
    assert!(first.index_encrypted);
    assert!(first.findings >= 5, "{first:?}");
    let categories = &first.counts_by_category;
    assert_eq!(categories.get("pii").copied(), Some(3)); // email, phone, ssn
    assert_eq!(categories.get("financial").copied(), Some(2)); // card, iban
    let paths: Vec<&str> = first
        .inventory
        .iter()
        .map(|row| row.path.as_str())
        .collect();
    assert!(
        paths.iter().all(|path| *path != "docs/clean.txt"),
        "{paths:?}"
    );
    assert!(paths.contains(&"docs/contacts.txt"));

    // Index is encrypted at rest: no plaintext paths, rules, categories,
    // or matched values.
    let index_path = fixture.vault_dir.join(CLASSIFY_DIR).join("index.lmc");
    let raw = fs::read(&index_path).expect("sealed index");
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("limnium-sealed-classification"));
    for needle in [
        "alice@example.com",
        "123-45-6789",
        "4111 1111 1111 1111",
        "contacts.txt",
        "credit_card",
        "pii",
    ] {
        assert!(!text.contains(needle), "leaked `{needle}` at rest");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = fs::metadata(fixture.vault_dir.join(CLASSIFY_DIR).join("key")).expect("key");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // Decrypted index round-trips and is deterministic.
    let loaded = load_index(&fixture.vault_dir)
        .expect("load")
        .expect("present");
    assert_eq!(loaded.findings, first.findings);
    assert_eq!(status(&fixture.vault_dir).state, ClassifyIndexState::Fresh);

    // Reports derive only from the index: two builds are byte-identical.
    let report_a = build_report(&fixture.vault_dir).expect("report a");
    let report_b = build_report(&fixture.vault_dir).expect("report b");
    assert_eq!(report_a, report_b);
    let json_a = serde_json::to_string(&report_a).expect("json a");
    let json_b = serde_json::to_string(&report_b).expect("json b");
    assert_eq!(json_a, json_b);
    for secret in [
        "alice@example.com",
        "123-45-6789",
        "4111 1111 1111 1111",
        "DE89370400440532013000",
    ] {
        assert!(!json_a.contains(secret), "report leaked `{secret}`");
    }
    assert!(report_a
        .inventory
        .iter()
        .all(|row| row.redacted_sample.starts_with("[REDACTED:")));

    // Tampering with the sealed envelope fails closed.
    let mut tampered = raw.clone();
    let last = tampered.len() - 8;
    tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
    fs::write(&index_path, &tampered).expect("write tampered");
    let error = load_index(&fixture.vault_dir).expect_err("tampered index must fail");
    assert!(
        error.to_string().contains("authentication failed"),
        "{error}"
    );
    assert_eq!(
        status(&fixture.vault_dir).state,
        ClassifyIndexState::Unreadable
    );

    // A missing key fails closed too.
    fs::write(&index_path, &raw).expect("restore index");
    fs::remove_file(fixture.vault_dir.join(CLASSIFY_DIR).join("key")).expect("remove key");
    let error = load_index(&fixture.vault_dir).expect_err("missing key must fail");
    assert!(error.to_string().contains("key"), "{error}");
}

#[test]
fn redaction_is_deterministic_and_detection_never_carries_values() {
    let config = ClassifyConfig::default();
    let input = "Email alice@example.com card 4111 1111 1111 1111 ssn 123-45-6789\n";
    let detections = scan_text(input, &config).expect("detect");
    assert!(!detections.is_empty());
    let serialized = serde_json::to_string(&detections).expect("json");
    for secret in ["alice@example.com", "4111 1111 1111 1111", "123-45-6789"] {
        assert!(!serialized.contains(secret), "detection leaked `{secret}`");
    }
    assert!(detections
        .iter()
        .all(|detection| detection.redacted.starts_with("[REDACTED:")));
    let a = redact_text(input, &config).expect("redact a");
    let b = redact_text(input, &config).expect("redact b");
    assert_eq!(a, b);
    assert_eq!(a.redacted, 3);
    for secret in ["alice@example.com", "4111 1111 1111 1111", "123-45-6789"] {
        assert!(!a.text.contains(secret));
    }
    assert!(a.text.contains("[REDACTED:email]"));
    assert!(a.text.contains("[REDACTED:credit_card]"));
    assert!(a.text.contains("[REDACTED:ssn]"));

    // Redacting the already-redacted text is stable (no double markers).
    let again = redact_text(&a.text, &config).expect("redact again");
    assert_eq!(again.redacted, 0);
    assert_eq!(again.text, a.text);

    // False-positive controls.
    let clean = "password: required\nUUID 550e8400-e29b-41d4-a716-446655440000\n\
                 sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
                 contact support@example is not an email\n";
    assert!(scan_text(clean, &config).expect("clean").is_empty());

    // enforce_bytes blocks with a policy refusal that names only counts.
    let config = ClassifyConfig::default();
    let error = enforce_bytes(
        input.as_bytes(),
        DlpAction::Block,
        &config,
        &[],
        "share",
        "docs/a",
    )
    .expect_err("must refuse");
    let message = error.to_string();
    assert!(message.contains("credit_card"), "{message}");
    assert!(!message.contains("alice@example.com"), "{message}");

    // Custom rule validation.
    let bad = ClassifyConfig {
        custom_rules: vec![limnium_core::classify::CustomRule {
            name: "bad".to_string(),
            category: Category::Custom,
            pattern: "(unclosed".to_string(),
            confidence: 0.5,
        }],
        ..ClassifyConfig::default()
    };
    assert!(bad.validate().is_err());
}

#[test]
fn portal_share_downloads_and_export_enforce_classification_policy() {
    let mut fixture = build_fixture("dlp", Some(classification_policy("block", "block")));
    scan(&mut fixture, BASE_MS);
    let vault_dir = fixture.vault_dir.clone();
    let file_query = vec![
        ("seq".to_string(), "1".to_string()),
        ("path".to_string(), "docs/contacts.txt".to_string()),
    ];
    // Release the exclusive vault handle so the shared portal handlers
    // can open the vault.
    drop(fixture.vault.take());

    // Block: file, text, and archive downloads return 403 and never leak.
    for (path, query) in [
        ("/ui/api/file", file_query.clone()),
        ("/ui/api/text", file_query.clone()),
        (
            "/ui/api/download",
            vec![
                ("seq".to_string(), "1".to_string()),
                ("path".to_string(), "docs".to_string()),
                ("format".to_string(), "zip".to_string()),
            ],
        ),
    ] {
        let response = handle_api(path, &query, "share:test", &vault_dir, None, None);
        assert_eq!(response.status, 403, "{path} must be blocked");
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("classification policy"), "{body}");
        assert!(!body.contains("alice@example.com"), "{body}");
    }
    // Unclassified file still downloads.
    let clean = handle_api(
        "/ui/api/text",
        &[
            ("seq".to_string(), "1".to_string()),
            ("path".to_string(), "docs/notes.txt".to_string()),
        ],
        "share:test",
        &vault_dir,
        None,
        None,
    );
    assert_eq!(clean.status, 200);
    // Exfiltration alerts were recorded for the blocks.
    let alerts = notify::load_alerts(&vault_dir);
    assert!(alerts
        .iter()
        .any(|alert| alert.kind == notify::AlertKind::DataExfiltration));

    // Redact: text preview and downloads are redacted deterministically.
    fs::write(
        vault_dir.join("policy.json"),
        serde_json::to_string_pretty(&classification_policy("redact", "allow")).expect("policy"),
    )
    .expect("write policy");
    let response = handle_api(
        "/ui/api/text",
        &file_query,
        "share:test",
        &vault_dir,
        None,
        None,
    );
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body).into_owned();
    assert!(body.contains("[REDACTED:email]"), "{body}");
    assert!(body.contains("[REDACTED:ssn]"), "{body}");
    assert!(!body.contains("alice@example.com"), "{body}");
    assert!(!body.contains("123-45-6789"), "{body}");
    let response = handle_api(
        "/ui/api/file",
        &file_query,
        "share:test",
        &vault_dir,
        None,
        None,
    );
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body).into_owned();
    assert!(body.contains("[REDACTED:email]"), "{body}");
    assert!(!body.contains("alice@example.com"));

    // Export: the raw air-gap export is refused when the policy blocks it.
    fs::write(
        vault_dir.join("policy.json"),
        serde_json::to_string_pretty(&classification_policy("allow", "block")).expect("policy"),
    )
    .expect("write policy");
    let media = fixture.work.join("media");
    fs::create_dir_all(&media).expect("media dir");
    airgap::init_media(&media).expect("init media");
    let options = airgap::ExportOptions {
        recovery_kit: false,
        verify: airgap::ExportVerify::None,
        now_ms: BASE_MS,
        seed: 42,
        ..airgap::ExportOptions::default()
    };
    let export_vault = Vault::open(&vault_dir).expect("reopen vault for export");
    let error = airgap::export(&export_vault, &media, &options)
        .expect_err("export must be blocked by classification policy");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(
        error.to_string().contains("classification policy"),
        "{error}"
    );
    assert!(!error.to_string().contains("alice@example.com"));
    // No export set was written.
    let sets = airgap::list_sets(&media).expect("list sets");
    assert!(sets.is_empty(), "{sets:?}");

    // The in-memory policy mirrors policy.json.
    let policy = Policy::load(&vault_dir)
        .expect("policy parse")
        .expect("policy present");
    assert!(policy.classification.enabled);
    assert_eq!(policy.classification.export, DlpAction::Block);
    assert!(classification_policy_for_export(&fixture.vault_dir));
}

fn classification_policy_for_export(vault_dir: &std::path::Path) -> bool {
    Policy::load(vault_dir)
        .ok()
        .flatten()
        .is_some_and(|policy| policy.classification.export == DlpAction::Block)
}

#[test]
fn search_classification_filter_and_policy_redaction() {
    let mut fixture = build_fixture(
        "search",
        Some(serde_json::json!({
            "version": 1,
            "classification": { "enabled": true, "search": "allow" }
        })),
    );
    scan(&mut fixture, BASE_MS);

    // Without an index, a classification filter is a clear search error.
    let with_filter = SearchQuery {
        query: "contacts".to_string(),
        classification: vec!["pii".to_string()],
        ..SearchQuery::default()
    };
    let report = fixture
        .vault
        .as_mut()
        .expect("vault")
        .search(&with_filter)
        .expect("classified search");
    assert_eq!(report.returned, 1, "{report:?}");
    assert_eq!(report.classification_filter, vec!["pii".to_string()]);
    assert!(report.hits[0]
        .classification
        .iter()
        .any(|tag| tag == "email"));
    assert!(report.hits[0].classification.iter().any(|tag| tag == "pii"));

    let financial = SearchQuery {
        query: "contacts".to_string(),
        classification: vec!["financial".to_string()],
        ..SearchQuery::default()
    };
    assert_eq!(
        fixture
            .vault
            .as_mut()
            .expect("vault")
            .search(&financial)
            .expect("filtered")
            .returned,
        0
    );

    // Policy search=redact rewrites the content snippet.
    fs::write(
        fixture.vault_dir.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "classification": { "enabled": true, "search": "redact" }
        }))
        .expect("policy"),
    )
    .expect("write policy");
    let content = SearchQuery {
        query: "alice".to_string(),
        content: true,
        ..SearchQuery::default()
    };
    let report = fixture
        .vault
        .as_mut()
        .expect("vault")
        .search(&content)
        .expect("redacted search");
    assert_eq!(report.returned, 1, "{report:?}");
    let snippet = report.hits[0].snippet.as_deref().unwrap_or("");
    assert!(snippet.contains("[REDACTED:email]"), "{snippet}");
    assert!(!snippet.contains("alice@example.com"), "{snippet}");
    assert!(report.classification_redacted >= 1);

    // Policy search=block drops classified hits.
    fs::write(
        fixture.vault_dir.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "classification": { "enabled": true, "search": "block" }
        }))
        .expect("policy"),
    )
    .expect("write policy");
    let report = fixture
        .vault
        .as_mut()
        .expect("vault")
        .search(&content)
        .expect("blocked search");
    assert_eq!(report.returned, 0, "{report:?}");
    assert!(report.classification_blocked >= 1);

    // Removing the index makes the filter fail loudly, not silently.
    fs::remove_dir_all(fixture.vault_dir.join(CLASSIFY_DIR)).expect("remove index");
    let error = fixture
        .vault
        .as_mut()
        .expect("vault")
        .search(&with_filter)
        .expect_err("missing index must fail with a hint");
    assert!(matches!(error, VaultError::InvalidSearch(_)), "{error}");
    assert!(error.to_string().contains("classify scan"), "{error}");

    // Sanity: plain search still works without the index.
    let plain = fixture
        .vault
        .as_mut()
        .expect("vault")
        .search(&SearchQuery {
            query: "notes".to_string(),
            ..SearchQuery::default()
        })
        .expect("plain search");
    assert_eq!(plain.returned, 1);
}

#[test]
fn scanning_new_snapshot_reports_newly_exposed_and_growth() {
    let mut fixture = build_fixture("growth", None);
    let first = scan(&mut fixture, BASE_MS);
    assert!(first.newly_exposed.is_empty());
    assert_eq!(first.alerts_raised, 0);
    let first_findings = first.findings;

    fs::write(
        fixture.src.join("docs/new.txt"),
        "new lead: newlead@example.com\n",
    )
    .expect("new file");
    fixture
        .vault
        .as_mut()
        .expect("vault")
        .snapshot(&fixture.src, "docs", &SnapshotOptions::default())
        .expect("snapshot 2");
    assert_eq!(status(&fixture.vault_dir).state, ClassifyIndexState::Stale);

    let second = scan(&mut fixture, BASE_MS + 60_000);
    assert!(second.findings > first_findings);
    assert!(second
        .newly_exposed
        .iter()
        .any(|item| item.path == "docs/new.txt" && item.category == Category::Pii));
    assert!(!serde_json::to_string(&second)
        .expect("json")
        .contains("newlead@example.com"));
    let report = build_report(&fixture.vault_dir).expect("report");
    assert_eq!(report.history.len(), 2);
    assert_eq!(report.growth.previous_findings, first_findings);
    assert!(report.growth.delta_findings > 0);
    assert!(
        report
            .growth
            .delta_by_category
            .get("pii")
            .copied()
            .unwrap_or(0)
            >= 1
    );
    assert!(report
        .newly_exposed
        .iter()
        .any(|item| item.path == "docs/new.txt"));
    assert_eq!(status(&fixture.vault_dir).state, ClassifyIndexState::Fresh);
}

#[test]
fn save_index_roundtrips_manually_built_inventory() {
    let fixture = build_fixture("manual", None);
    let index = limnium_core::classify::ClassificationIndex {
        kind: limnium_core::classify::CLASSIFICATION_INDEX_KIND.to_string(),
        version: limnium_core::classify::CLASSIFICATION_INDEX_VERSION,
        generated_ms: BASE_MS,
        scanned_snapshots: vec![1],
        scanned_live_roots: Vec::new(),
        latest_by_source: std::collections::BTreeMap::new(),
        scanned_files: 1,
        scanned_bytes: 10,
        skipped_files: 0,
        files_with_findings: 1,
        findings: 1,
        counts_by_category: std::collections::BTreeMap::from([("pii".to_string(), 1)]),
        entries: vec![limnium_core::classify::ClassificationEntry {
            source: "/src".to_string(),
            path: "docs/x.txt".to_string(),
            origin: EntryOrigin::Snapshot { seq: 1 },
            size: 10,
            mode: 0o644,
            mtime_ns: BASE_MS * 1_000_000,
            content_key: None,
            findings: vec![EntryFinding {
                category: Category::Pii,
                rule: "email".to_string(),
                count: 1,
                confidence: 0.9,
                fingerprint: "0".repeat(64),
            }],
        }],
        newly_exposed: Vec::new(),
        unexpected: Vec::new(),
        history: Vec::new(),
        rebuilt: false,
    };
    save_index(&fixture.vault_dir, &index).expect("save");
    let loaded = load_index(&fixture.vault_dir)
        .expect("load")
        .expect("present");
    assert_eq!(loaded, index);
    let report = build_report(&fixture.vault_dir).expect("report");
    assert_eq!(report.findings, 1);
    assert_eq!(report.index_state, ClassifyIndexState::Fresh);
    // No scan metadata was recorded in latest_by_source, but the catalog
    // has a snapshot: freshness falls back to comparing recorded sources.
    let _ = fixture.vault;
}
