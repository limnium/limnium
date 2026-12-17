//! Tamper-evident WORM ledger audit chain, legacy ledger compatibility,
//! and snapshot legal-hold management helpers (#115).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::anomaly::{self, HoldReport};
use limnium_core::redundancy::ObjectLockMode;
use limnium_core::vaultkeys::SigningIdentity;
use limnium_core::worm::{
    self, ChainVerifyOptions, WormAuditAction, WormLedger, WormObjectKind, WormPolicy,
};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-worm-chain-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn policy() -> WormPolicy {
    WormPolicy {
        mode: ObjectLockMode::Compliance,
        retention_days: 30,
        ..WormPolicy::default()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn audit_chain_is_deterministic_signed_and_tamper_evident() {
    let dir = workdir("chain");
    let signer = SigningIdentity::from_seed_bytes([7u8; 32]);
    let policy = policy();
    let now = 1_800_000_000_000u64;
    let mut ledger = WormLedger::default();
    ledger
        .lock_with_signer(
            &policy,
            WormObjectKind::Manifest,
            "000001-a.lim",
            "b2",
            now,
            Some(&signer),
        )
        .expect("lock manifest");
    ledger
        .lock_with_signer(
            &policy,
            WormObjectKind::Slab,
            "0-abc",
            "b2",
            now + 10,
            Some(&signer),
        )
        .expect("lock slab");
    ledger
        .lock_with_signer(
            &policy,
            WormObjectKind::Slab,
            "1-def",
            "b2",
            now + 20,
            Some(&signer),
        )
        .expect("lock slab 2");
    let refused = ledger
        .delete_object_with_signer(WormObjectKind::Slab, "0-abc", now + 40, Some(&signer))
        .expect_err("delete within the write-once window is refused");
    assert!(matches!(
        refused,
        limnium_core::VaultError::PolicyRefused(_)
    ));
    assert_eq!(ledger.objects.len(), 3);
    assert_eq!(ledger.audit.len(), 3);
    assert!(ledger.audit.iter().all(|entry| entry.signature.is_some()));

    let options = ChainVerifyOptions {
        trusted_signer: Some(signer.public_key_hex()),
        require_signature: true,
    };
    let verification = ledger.verify_chain_with(&options);
    assert!(verification.valid, "{:?}", verification.errors);
    assert_eq!(verification.entries, 3);
    assert_eq!(verification.signed_entries, 3);
    assert!(!verification.legacy);
    assert!(verification.head_hash.is_some());
    assert!(ledger.verify_chain().valid);
    assert!(ledger.verify_audit_chain().valid);

    // Deterministic serialization roundtrip.
    ledger.save(&dir).expect("save");
    let loaded = WormLedger::load(&dir).expect("load");
    assert_eq!(loaded, ledger);
    assert!(loaded.verify_chain_with(&options).valid);

    // Tamper 1: edit an audit entry payload.
    let mut tampered = ledger.clone();
    tampered.audit[1].ts_ms += 1;
    let result = tampered.verify_chain();
    assert!(!result.valid);
    assert!(
        result.errors.iter().any(|e| e.contains("hash mismatch")),
        "{:?}",
        result.errors
    );

    // Tamper 2: break the prev_hash chain.
    let mut tampered = ledger.clone();
    tampered.audit[2].prev_hash = "0".repeat(64);
    let result = tampered.verify_chain();
    assert!(!result.valid);
    assert!(
        result.errors.iter().any(|e| e.contains("prev_hash")),
        "{:?}",
        result.errors
    );

    // Tamper 3: remove an entry (sequence gap).
    let mut tampered = ledger.clone();
    tampered.audit.remove(1);
    let result = tampered.verify_chain();
    assert!(!result.valid);
    assert!(
        result.errors.iter().any(|e| e.contains("sequence")),
        "{:?}",
        result.errors
    );

    // Tamper 4: modify the signature.
    let mut tampered = ledger.clone();
    let mut sig = tampered.audit[0].signature.clone().expect("signature");
    let last = sig.pop().expect("sig char");
    sig.push(if last == '0' { '1' } else { '0' });
    tampered.audit[0].signature = Some(sig);
    let result = tampered.verify_chain_with(&options);
    assert!(!result.valid);
    assert!(!result.errors.is_empty(), "expected empty");

    // Tamper 5: shorten a ledger lock directly (objects hash mismatch).
    let mut tampered = ledger.clone();
    tampered
        .objects
        .get_mut("slab:1-def")
        .expect("record")
        .locked_until_ms -= 1;
    let result = tampered.verify_chain();
    assert!(!result.valid);
    assert!(
        result
            .errors
            .iter()
            .any(|e| e.contains("objects do not match")),
        "{:?}",
        result.errors
    );

    // A different trusted signer is rejected even though the chain hashes.
    let other = SigningIdentity::from_seed_bytes([9u8; 32]);
    let result = ledger.verify_chain_with(&ChainVerifyOptions {
        trusted_signer: Some(other.public_key_hex()),
        require_signature: true,
    });
    assert!(!result.valid);
    assert!(
        result.errors.iter().any(|e| e.contains("signed by")),
        "{:?}",
        result.errors
    );

    // unsigned chain fails require_signature.
    let mut unsigned = WormLedger::default();
    unsigned
        .lock_with_signer(&policy, WormObjectKind::Slab, "0-abc", "b2", now, None)
        .expect("lock unsigned");
    assert!(unsigned.verify_chain().valid);
    let result = unsigned.verify_chain_with(&ChainVerifyOptions {
        require_signature: true,
        ..ChainVerifyOptions::default()
    });
    assert!(!result.valid);
    assert!(result
        .errors
        .iter()
        .any(|e| e.contains("missing required signature")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expired_delete_and_purge_append_audit_entries() {
    let dir = workdir("purge");
    let signer = SigningIdentity::from_seed_bytes([11u8; 32]);
    let policy = policy();
    let now = 1_800_000_000_000u64;
    let mut ledger = WormLedger::default();
    ledger
        .lock_with_signer(
            &policy,
            WormObjectKind::Slab,
            "0-abc",
            "b2",
            now,
            Some(&signer),
        )
        .expect("lock");
    // Active lock refuses delete and does not mutate the chain.
    let refused = ledger
        .delete_object_with_signer(WormObjectKind::Slab, "0-abc", now + 1, Some(&signer))
        .expect_err("locked delete refused");
    assert!(matches!(
        refused,
        limnium_core::VaultError::PolicyRefused(_)
    ));
    assert_eq!(ledger.audit.len(), 1);

    let expired = now + 31 * 86_400_000;
    ledger
        .delete_object_with_signer(WormObjectKind::Slab, "0-abc", expired, Some(&signer))
        .expect("expired delete");
    assert_eq!(ledger.audit.len(), 2);
    assert_eq!(ledger.audit[1].action, WormAuditAction::Delete);
    assert!(ledger.objects.is_empty(), "expected empty");

    let mut ledger2 = WormLedger::default();
    ledger2
        .lock_with_signer(
            &policy,
            WormObjectKind::Slab,
            "1-def",
            "b2",
            now,
            Some(&signer),
        )
        .expect("lock2");
    let purged = ledger2
        .purge_expired_with_signer(expired, Some(&signer))
        .expect("purge");
    assert_eq!(purged, 1);
    assert_eq!(ledger2.audit.len(), 2);
    assert_eq!(ledger2.audit[1].action, WormAuditAction::Expire);
    let verification = ledger2.verify_chain_with(&ChainVerifyOptions {
        trusted_signer: Some(signer.public_key_hex()),
        require_signature: true,
    });
    assert!(verification.valid, "{:?}", verification.errors);
    assert_eq!(verification.signed_entries, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_version_one_ledger_loads_and_seeds_future_chain() {
    let dir = workdir("legacy");
    let policy = policy();
    let now = 1_800_000_000_000u64;
    // Pre-audit-chain version-1 ledger file.
    let legacy = serde_json::json!({
        "version": 1,
        "objects": {
            "slab:0-abc": {
                "key": "slab:0-abc",
                "kind": "slab",
                "provider": "b2",
                "mode": "compliance",
                "locked_at_ms": now,
                "locked_until_ms": now + 30 * 86_400_000u64
            }
        }
    });
    std::fs::write(
        WormLedger::path(&dir),
        serde_json::to_string_pretty(&legacy).expect("json"),
    )
    .expect("write legacy");
    let mut ledger = WormLedger::load(&dir).expect("load legacy");
    assert_eq!(ledger.objects.len(), 1);
    assert_eq!(ledger.version, worm::WORM_LEDGER_VERSION);
    assert!(ledger.audit.is_empty(), "expected empty");
    let verification = ledger.verify_chain();
    assert!(verification.valid);
    assert!(verification.legacy);
    assert!(!verification.errors.iter().any(|e| e.contains("objects")));

    // Existing refusal still works from the legacy record.
    let error = ledger
        .check_delete(WormObjectKind::Slab, "0-abc", now + 1)
        .expect_err("legacy lock refuses");
    assert!(matches!(error, limnium_core::VaultError::PolicyRefused(_)));

    // The next mutation starts a chain anchored to the current objects.
    ledger
        .lock(
            &policy,
            WormObjectKind::Manifest,
            "000001-a.lim",
            "b2",
            now + 5,
        )
        .expect("lock");
    assert_eq!(ledger.audit.len(), 1);
    let verification = ledger.verify_chain();
    assert!(verification.valid, "{:?}", verification.errors);
    assert!(!verification.legacy);

    // Legacy objects without a chain produce a warning in the audit.
    let back = {
        std::fs::write(
            WormLedger::path(&dir),
            serde_json::to_string_pretty(&legacy).expect("json"),
        )
        .expect("rewrite legacy");
        limnium_core::worm::audit_vault(&dir, &policy, &[], now).expect("audit")
    };
    assert!(back.audit_legacy);
    assert!(back.audit_chain_valid);
    assert!(back
        .warnings
        .iter()
        .any(|warning| warning.contains("legacy")));
    let _ = std::fs::remove_dir_all(&dir);
}

fn snapshot_hold_setup() -> (PathBuf, SigningIdentity) {
    let dir = workdir("holds");
    let signer = SigningIdentity::from_seed_bytes([21u8; 32]);
    let key_path = dir.join("signing.pem");
    signer.save_pem(&key_path).expect("save signer");
    std::fs::write(
        dir.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "sources": [{ "path": "/data", "tag": "data" }],
            "rpo_secs": 900,
            "signing_key": key_path.to_string_lossy(),
            "retention": { "daily": 7, "hold": [9] }
        }))
        .expect("json"),
    )
    .expect("daemon.json");
    (dir, signer)
}

#[test]
fn hold_add_remove_list_dry_run_and_audit_trail() {
    let (dir, signer) = snapshot_hold_setup();
    assert_eq!(anomaly::list_holds(&dir).expect("list initial"), vec![9]);

    // Add dry-run writes nothing.
    let before = std::fs::read_to_string(dir.join("daemon.json")).expect("before");
    let dry = anomaly::pin_snapshots(&dir, &[2, 5], true).expect("pin dry-run");
    assert!(dry.dry_run);
    assert_eq!(dry.requested, vec![2, 5]);
    assert_eq!(dry.added, vec![2, 5]);
    assert!(dry.already_held.is_empty(), "expected empty");
    assert_eq!(dry.holds, vec![2, 5, 9]);
    assert!(!dry.written);
    assert_eq!(
        std::fs::read_to_string(dir.join("daemon.json")).expect("after"),
        before
    );

    // Add writes preserved fields and records signed Hold audit entries.
    let added = anomaly::pin_snapshots(&dir, &[5, 2, 1], false).expect("pin");
    assert_eq!(added.added, vec![1, 2, 5]);
    assert_eq!(added.holds, vec![1, 2, 5, 9]);
    assert!(added.written);
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("daemon.json")).expect("doc"))
            .expect("json");
    assert_eq!(doc["rpo_secs"], 900);
    assert_eq!(doc["retention"]["daily"], 7);
    assert_eq!(doc["retention"]["hold"], serde_json::json!([1, 2, 5, 9]));
    assert_eq!(
        doc["signing_key"],
        serde_json::json!(dir.join("signing.pem").to_string_lossy())
    );

    let ledger = WormLedger::load(&dir).expect("ledger");
    let hold_entries: Vec<_> = ledger
        .audit
        .iter()
        .filter(|entry| entry.action == WormAuditAction::Hold)
        .collect();
    assert_eq!(hold_entries.len(), 3);
    assert!(hold_entries
        .iter()
        .all(|entry| entry.signature.is_some() && entry.key.starts_with("snapshot:")));
    let verification = ledger.verify_chain_with(&ChainVerifyOptions {
        trusted_signer: Some(signer.public_key_hex()),
        require_signature: true,
    });
    assert!(verification.valid, "{:?}", verification.errors);

    // Idempotent add reports already_held and writes nothing.
    let again = anomaly::pin_snapshots(&dir, &[2], false).expect("pin again");
    assert!(again.added.is_empty(), "expected empty");
    assert_eq!(again.already_held, vec![2]);
    assert!(!again.written);

    // Remove dry-run reports the release without writing.
    let dry_remove = anomaly::unpin_snapshots(&dir, &[2, 99], true).expect("unpin dry");
    assert!(dry_remove.dry_run);
    assert_eq!(dry_remove.removed, vec![2]);
    assert_eq!(dry_remove.not_held, vec![99]);
    assert_eq!(dry_remove.holds, vec![1, 5, 9]);
    assert!(!dry_remove.written);
    assert_eq!(
        anomaly::list_holds(&dir).expect("still held"),
        vec![1, 2, 5, 9]
    );

    // Remove releases the hold, preserves other fields, audits Release.
    let released = anomaly::unpin_snapshots(&dir, &[1, 5], false).expect("unpin");
    assert_eq!(released.removed, vec![1, 5]);
    assert_eq!(released.holds, vec![2, 9]);
    assert!(released.written);
    assert_eq!(anomaly::list_holds(&dir).expect("holds"), vec![2, 9]);
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("daemon.json")).expect("doc"))
            .expect("json");
    assert_eq!(doc["rpo_secs"], 900);
    assert_eq!(doc["retention"]["daily"], 7);
    assert_eq!(doc["retention"]["hold"], serde_json::json!([2, 9]));

    let ledger = WormLedger::load(&dir).expect("ledger");
    assert_eq!(
        ledger
            .audit
            .iter()
            .filter(|entry| entry.action == WormAuditAction::Release)
            .count(),
        2
    );
    let verification = ledger.verify_chain_with(&ChainVerifyOptions {
        trusted_signer: Some(signer.public_key_hex()),
        require_signature: true,
    });
    assert!(verification.valid, "{:?}", verification.errors);

    // Removing a missing hold is a no-op.
    let missing = anomaly::unpin_snapshots(&dir, &[42], false).expect("unpin missing");
    assert!(missing.removed.is_empty(), "expected empty");
    assert_eq!(missing.not_held, vec![42]);
    assert!(!missing.written);
    assert_eq!(anomaly::list_holds(&dir).expect("holds"), vec![2, 9]);

    // Corrupt hold shapes are rejected.
    std::fs::write(
        dir.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "retention": { "hold": ["not-a-seq"] }
        }))
        .expect("json"),
    )
    .expect("corrupt daemon.json");
    assert!(anomaly::list_holds(&dir).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hold_report_fields_are_serialized_with_new_arrays() {
    let report = HoldReport {
        dry_run: true,
        requested: vec![1],
        added: vec![1],
        already_held: Vec::new(),
        removed: Vec::new(),
        not_held: Vec::new(),
        holds: vec![1],
        config_file: "daemon.json".to_string(),
        written: false,
    };
    let value = serde_json::to_value(&report).expect("json");
    assert_eq!(value["removed"], serde_json::json!([]));
    assert_eq!(value["not_held"], serde_json::json!([]));
}
