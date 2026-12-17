//! Redacted diagnostics bundle (#107): structure, vault facts, and
//! secret/path redaction.

use std::path::PathBuf;

use limnium_core::diagnostics::{
    build_diagnostics, bundle_json, write_bundle, CostInfo, DiagnosticsContext, VaultFacts,
    REDACTED, REDACTED_PATH,
};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-diagnostics-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn diagnostics_bundle_is_structured_and_redacted() {
    let work = workdir("bundle");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("photo.bin"), payload(32_000, 2)).expect("write");

    let mut vault = Vault::open(&vault_dir).expect("open");
    limnium_core::VaultConfig::init_if_missing(&vault_dir).expect("vault config");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let cost = vault.costs().expect("costs");

    // Sidecars written by the daemon / verify / schedule paths.
    let secret_signing_path = "/Users/secretuser/.keys/signing.pem";
    let secret_identity_path = "/Users/secretuser/.keys/identity.json";
    let secret_source_path = "/Users/secretuser/Private Docs";
    std::fs::write(
        vault_dir.join("daemon.json"),
        serde_json::json!({
            "sources": [{"path": secret_source_path, "tag": "private-tag"}],
            "rpo_secs": 900,
            "power_policy": "ac-only",
            "signing_key": secret_signing_path,
            "identity_key": secret_identity_path,
        })
        .to_string(),
    )
    .expect("daemon config");
    std::fs::write(
        vault_dir.join("journal.log"),
        "1700000000000\t/Users/secretuser/Private Docs/a.txt\n1700000000001\t/Users/secretuser/Private Docs/b.txt\n",
    )
    .expect("journal");
    std::fs::write(
        vault_dir.join("health.json"),
        serde_json::json!({
            "last_verify_ms": 1_700_000_000_000u64,
            "verified": 12,
            "failed": 1,
            "sampled": true,
            "plaintext_bytes": 4096,
            "scrub_mode": "sample",
            "frame_verify": {
                "last_verify_ms": 1_700_000_000_001u64,
                "drops_audited": 2,
                "frames_verified": 8,
                "failed_frames": 0,
                "plaintext_bytes": 2048,
            }
        })
        .to_string(),
    )
    .expect("health");
    std::fs::write(
        vault_dir.join("coverage.json"),
        serde_json::json!({
            "updated_ms": 1_700_000_000_002u64,
            "verified": [1, 2, 3, 4],
            "coverage": 0.5,
            "universe": 8,
        })
        .to_string(),
    )
    .expect("coverage");
    std::fs::write(
        vault_dir.join("verified.json"),
        serde_json::json!({
            "version": 1,
            "updated_ms": 1_700_000_000_003u64,
            "drops": {"1": 10, "2": 20},
            "slabs": {"slab:abc": 10},
        })
        .to_string(),
    )
    .expect("verified journal");
    let secret_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let secret_bearer = "Bearer bearerSecretValue123";
    let log_text = format!(
        "{{\"event\":\"daemon-start\",\"rpo_secs\":900}}\n\
         {{\"event\":\"error\",\"message\":\"failed to read /Users/secretuser/Private Docs/photo.bin\"}}\n\
         token=supersecret123 secret_key={secret_hex} {secret_bearer}\n\
         -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n\
         Authorization: Bearer logBearerValue456\n"
    );
    std::fs::write(vault_dir.join("limniumd.log"), log_text).expect("log");

    let status = vault.status().expect("status");
    let facts = VaultFacts::from_status(&status);
    // The daemon Status JSON carries the same whitelisted fields.
    let status_value = serde_json::to_value(&status).expect("status json");
    assert_eq!(facts, VaultFacts::from_value(&status_value));

    let context = DiagnosticsContext {
        app_version: "0.1.0-test".to_string(),
        daemon_reachable: true,
        daemon_version: Some("0.1.0-test".to_string()),
        service_installed: Some(true),
        service_state: Some("loaded".to_string()),
        extra_errors: vec![
            "failed to read /Users/secretuser/Private Docs/photo.bin token=extraSecret789"
                .to_string(),
        ],
        max_log_lines: 20,
        cost: Some(CostInfo::from_report(&cost)),
    };
    let bundle = build_diagnostics(&vault_dir, &facts, &context).expect("build bundle");

    assert_eq!(bundle.schema, limnium_core::DIAGNOSTICS_SCHEMA);
    assert_eq!(bundle.versions.app, "0.1.0-test");
    assert!(
        bundle.versions.engine != "unknown" && !bundle.versions.engine.is_empty(),
        "engine version captured from Cargo.lock: {}",
        bundle.versions.engine
    );
    assert_eq!(bundle.versions.os, std::env::consts::OS);
    assert!(bundle.daemon.reachable);
    assert_eq!(bundle.daemon.service_state.as_deref(), Some("loaded"));
    assert_eq!(bundle.schedule.sources, 1);
    assert_eq!(bundle.schedule.rpo_secs, Some(900));
    assert!(bundle.schedule.signing_key_configured);
    assert!(bundle.schedule.identity_key_configured);
    assert!(bundle.journal.present);
    assert_eq!(bundle.journal.pending_entries, 2);
    assert_eq!(bundle.vault.facts.snapshots, 1);
    assert!(bundle.vault.facts.slabs >= 1);
    assert_eq!(bundle.vault.facts.latest_seq, Some(1));
    let health = bundle.vault.health.as_ref().expect("health");
    assert_eq!(health.verified, 12);
    assert_eq!(health.failed, 1);
    assert_eq!(health.scrub_mode.as_deref(), Some("sample"));
    assert_eq!(
        health
            .frame_verify
            .as_ref()
            .expect("frames")
            .frames_verified,
        8
    );
    let coverage = bundle.vault.coverage.as_ref().expect("coverage");
    assert_eq!(coverage.verified_drops, 4);
    assert_eq!(coverage.universe, 8);
    let journal = bundle
        .vault
        .verified_journal
        .as_ref()
        .expect("verified journal");
    assert_eq!(journal.verified_drops, 2);
    assert_eq!(journal.verified_slabs, 1);
    assert!(bundle.config.vault_toml_present);
    assert_eq!(bundle.config.locator_class, "local");
    assert_eq!(bundle.config.encryption_profile, "none");
    assert!(bundle.config.daemon_config_present);
    assert!(bundle.config.signing_key_configured);
    assert!(bundle.cost.is_some(), "cost summary attached");
    assert!(bundle
        .recent_logs
        .iter()
        .any(|line| line.contains("daemon-start")));
    assert!(
        bundle
            .recent_errors
            .iter()
            .any(|line| line.contains("failed to read") || line.contains("last verify")),
        "{:?}",
        bundle.recent_errors
    );

    // Nothing sensitive may survive in the serialized bundle.
    let json = bundle_json(&bundle).expect("bundle json");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    for key in [
        "schema",
        "versions",
        "daemon",
        "schedule",
        "journal",
        "vault",
        "config",
        "recent_logs",
        "recent_errors",
    ] {
        assert!(parsed.get(key).is_some(), "bundle missing `{key}`: {json}");
    }
    for leaked in [
        "secretuser",
        "signing.pem",
        "identity.json",
        "Private Docs",
        "private-tag",
        "supersecret123",
        "extraSecret789",
        "bearerSecretValue123",
        "logBearerValue456",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
        secret_hex,
        vault_dir.to_string_lossy().as_ref(),
    ] {
        assert!(
            !json.contains(leaked),
            "`{leaked}` leaked into bundle: {json}"
        );
    }
    assert!(json.contains(REDACTED), "{json}");
    assert!(json.contains(REDACTED_PATH), "{json}");
    assert!(json.contains("[REDACTED-PRIVATE-KEY]"), "{json}");

    // Writing to a file and to a directory both produce valid JSON.
    let file_target = work.join("support/bundle.json");
    let written = write_bundle(&file_target, &bundle).expect("write bundle");
    assert_eq!(written, file_target);
    let read_back: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file_target).expect("read bundle"))
            .expect("valid written JSON");
    assert_eq!(read_back["schema"], parsed["schema"]);
    let dir_target = work.join("out-dir");
    std::fs::create_dir_all(&dir_target).expect("out dir");
    let written_dir = write_bundle(&dir_target, &bundle).expect("write bundle dir");
    assert_eq!(written_dir, dir_target.join("diagnostics.json"));
    assert!(written_dir.is_file());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn diagnostics_tolerates_missing_vault_and_sidecars() {
    let work = workdir("empty");
    let vault_dir = work.join("does-not-exist");
    let facts = VaultFacts::default();
    let bundle =
        build_diagnostics(&vault_dir, &facts, &DiagnosticsContext::default()).expect("bundle");
    assert_eq!(bundle.vault.facts.snapshots, 0);
    assert!(!bundle.schedule.config_present);
    assert!(!bundle.journal.present);
    assert!(bundle.vault.health.is_none());
    assert!(bundle.recent_logs.is_empty(), "expected empty");
    // Missing sidecars do not fabricate a failure.
    assert!(bundle.warnings.is_empty(), "{:?}", bundle.warnings);
    let _ = std::fs::remove_dir_all(&work);
}
