//! Acceptance tests for #297 resilience: canary/anomaly detection with
//! quarantine + alerts, clean-room recovery orchestration, attested
//! RTO/RPO drill evidence/trends/SLA alerts, 3-2-1-1-0 status, WORM
//! presets, provider compatibility, and the air-gap + immutable
//! byte-identical round-trip.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::field_reassign_with_default,
    clippy::uninlined_format_args,
    clippy::bool_assert_comparison,
    clippy::assert_is_empty
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::anomaly::AnomalyThresholds;
use limnium_core::drill::{run_drill, DrillOptions};
use limnium_core::notify::AlertKind;
use limnium_core::policy::Policy;
use limnium_core::provider_route::{ProviderConfig, ProviderEndpoint, ProviderTransport};
use limnium_core::redundancy::{self, ObjectLockMode as RedundancyLockMode, Provider, Topology};
use limnium_core::resilience::{
    append_trend, apply_quarantine, apply_worm_preset, attest_drill, canary_alert_event,
    detect_restored, detect_snapshot, drill_report_digest, drill_report_schema, list_quarantine,
    load_attestation, load_canary_manifest, load_resilience_policy, load_trend, lock_manifests,
    plan_32110, plant_canaries, presets, provider_compatibility, release_quarantine,
    render_airgap_runbook, render_markdown, roundtrip_airgap, run_cleanroom, save_canary_manifest,
    save_resilience_policy, sla_breach_event, tree_digest, trend_summary, verify_airgap_media,
    verify_attestation, write_attestation, CleanRoomOptions, CleanRoomProfile, CleanRoomTarget,
    DetectOptions, ResiliencePolicy, RoundTripOptions, Verdict,
};
use limnium_core::vaultkeys::SigningIdentity;
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-resilience-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        for byte in z.to_le_bytes() {
            if out.len() == len {
                break;
            }
            out.push(byte);
        }
    }
    out
}

fn plaintext(index: usize, len: usize) -> Vec<u8> {
    format!("document {index}: the lake remembers\n")
        .bytes()
        .cycle()
        .take(len)
        .collect()
}

fn write_corpus(src: &Path, count: usize, len: usize) {
    fs::create_dir_all(src).expect("src tree");
    for index in 0..count {
        fs::write(
            src.join(format!("doc{index:02}.txt")),
            plaintext(index, len),
        )
        .expect("doc");
    }
}

#[test]
fn canary_ransomware_detection_false_positives_alerts_and_quarantine() {
    let work = workdir("canary");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    write_corpus(&src, 8, 4_096);
    let manifest = plant_canaries(&src, 2, 7, 1_000).expect("plant");
    assert_eq!(manifest.canaries.len(), 2);
    for canary in &manifest.canaries {
        assert!(src.join(&canary.path).is_file(), "{}", canary.path);
        let bytes = fs::read(src.join(&canary.path)).expect("canary bytes");
        assert!(String::from_utf8_lossy(&bytes).contains("LIMNIUM-CANARY"));
    }
    save_canary_manifest(&vault_dir, &manifest).expect("save manifest");
    let loaded = load_canary_manifest(&vault_dir)
        .expect("load")
        .expect("manifest");
    assert_eq!(loaded, manifest);
    let opts = SnapshotOptions {
        avg_chunk_size: Some(16 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "docs", &opts).expect("snapshot 1");

    // Benign edit: no canary touched, below anomaly thresholds → clean.
    fs::write(src.join("doc00.txt"), plaintext(99, 4_096)).expect("benign edit");
    fs::write(src.join("new.txt"), b"new plaintext document\n").expect("new file");
    vault.snapshot(&src, "docs", &opts).expect("snapshot 2");
    let clean = detect_snapshot(
        &mut vault,
        &DetectOptions {
            seq: Some(2),
            thresholds: AnomalyThresholds::default(),
            now_ms: 2_000,
            include_anomaly: true,
            quarantine: false,
            dry_run: false,
            reason: None,
            canary_manifest: Some(manifest.clone()),
        },
    )
    .expect("clean detect");
    assert_eq!(clean.verdict, Verdict::Clean, "{clean:?}");
    assert!(!clean.compromised);
    assert!(clean.alert_kind.is_none());
    assert!(clean.recommended_recovery_seq.is_none());
    assert_eq!(clean.canary_scan.as_ref().expect("scan").intact, 2);
    assert!(canary_alert_event(&clean).is_none());
    let clean_json_a = serde_json::to_string(&clean).expect("json");
    let clean_again = detect_snapshot(
        &mut vault,
        &DetectOptions {
            seq: Some(2),
            thresholds: AnomalyThresholds::default(),
            now_ms: 2_000,
            include_anomaly: true,
            quarantine: false,
            dry_run: false,
            reason: None,
            canary_manifest: Some(manifest.clone()),
        },
    )
    .expect("deterministic");
    assert_eq!(
        clean_json_a,
        serde_json::to_string(&clean_again).expect("json")
    );

    // Ransomware simulation: encrypt docs, encrypt one canary, delete the
    // other, and rename some files to .locked.
    for index in 0..8 {
        fs::write(
            src.join(format!("doc{index:02}.txt")),
            noise(4_096, index as u64 + 1),
        )
        .expect("encrypt");
    }
    let canary_encrypted = src.join(&manifest.canaries[0].path);
    fs::write(&canary_encrypted, noise(1_024, 77)).expect("encrypt canary");
    fs::remove_file(src.join(&manifest.canaries[1].path)).expect("delete canary");
    vault.snapshot(&src, "docs", &opts).expect("snapshot 3");

    let report = detect_snapshot(
        &mut vault,
        &DetectOptions {
            seq: Some(3),
            thresholds: AnomalyThresholds::default(),
            now_ms: 3_000,
            include_anomaly: true,
            quarantine: false,
            dry_run: false,
            reason: None,
            canary_manifest: Some(manifest.clone()),
        },
    )
    .expect("detect ransomware");
    assert_eq!(report.verdict, Verdict::RansomwareSuspected, "{report:?}");
    assert!(report.compromised);
    assert_eq!(report.alert_kind, Some(AlertKind::RansomwareSuspected));
    let scan = report.canary_scan.as_ref().expect("canary scan");
    assert!(scan.violated);
    assert_eq!(scan.intact, 0);
    assert_eq!(scan.encrypted.len(), 1, "{scan:?}");
    assert_eq!(scan.deleted.len(), 1, "{scan:?}");
    assert_eq!(report.recommended_recovery_seq, Some(2), "{report:?}");
    assert_eq!(report.quarantine_recommended, vec![3]);
    assert!(report
        .anomaly
        .as_ref()
        .is_some_and(|anomaly| anomaly.anomalous));
    assert!(
        report
            .indicators
            .iter()
            .any(|indicator| indicator.kind == "canary_encrypted"),
        "{:?}",
        report.indicators
    );
    assert!(report
        .indicators
        .iter()
        .any(|indicator| indicator.kind == "canary_deleted"));
    let event = canary_alert_event(&report).expect("alert event");
    assert_eq!(event.kind, AlertKind::RansomwareSuspected);
    assert_eq!(
        event
            .details
            .get("recommended_recovery_seq")
            .and_then(serde_json::Value::as_u64),
        Some(2)
    );
    assert!(
        event.message.contains("clean recovery snapshot #2"),
        "{}",
        event.message
    );

    // Quarantine pins the compromised snapshot and the clean recovery
    // point, persists the record, and appends WORM hold entries.
    let quarantine = apply_quarantine(&vault_dir, &[3], "ransomware", Some(2), false, 3_100)
        .expect("quarantine");
    assert_eq!(quarantine.applied, vec![3]);
    assert_eq!(quarantine.clean_recovery_seq, Some(2));
    assert!(quarantine.written);
    assert!(quarantine.holds.contains(&2) && quarantine.holds.contains(&3));
    let state = list_quarantine(&vault_dir).expect("list");
    assert_eq!(state.records.len(), 1);
    assert_eq!(state.records[0].seq, 3);
    assert_eq!(state.records[0].clean_recovery_seq, Some(2));
    assert!(state.records[0].released_ms.is_none());
    let ledger = limnium_core::worm::WormLedger::load(&vault_dir).expect("worm ledger");
    assert!(
        ledger
            .audit
            .iter()
            .any(|entry| entry.action == limnium_core::worm::WormAuditAction::Hold),
        "quarantine must append hold audit entries"
    );
    // Idempotent re-apply.
    let again =
        apply_quarantine(&vault_dir, &[3], "ransomware", Some(2), false, 3_200).expect("reapply");
    assert_eq!(again.applied, Vec::<u64>::new());
    assert_eq!(again.already_quarantined, vec![3]);
    // Dry-run release writes nothing.
    let dry = release_quarantine(&vault_dir, &[3], "resolved", true, 3_300).expect("dry release");
    assert_eq!(dry.released, vec![3]);
    assert!(!dry.written);
    assert!(list_quarantine(&vault_dir).expect("list").records[0]
        .released_ms
        .is_none());
    let released = release_quarantine(&vault_dir, &[3], "resolved", false, 3_400).expect("release");
    assert_eq!(released.released, vec![3]);
    assert!(!released.holds.contains(&3));
    assert!(
        released.holds.contains(&2),
        "clean recovery point stays pinned"
    );
    let state = list_quarantine(&vault_dir).expect("list");
    assert!(state.records[0].released_ms.is_some());

    // Restored-tree detection: snapshot 3 triggers, snapshot 2 is clean.
    let restored_bad = work.join("restored-bad");
    vault
        .restore(3, None, &restored_bad, true)
        .expect("restore 3");
    let dir_report = detect_restored(
        &restored_bad,
        Some(&manifest),
        &AnomalyThresholds::default(),
        4_000,
    )
    .expect("detect restored");
    assert_eq!(
        dir_report.verdict,
        Verdict::RansomwareSuspected,
        "{dir_report:?}"
    );
    assert!(dir_report
        .restore_scan
        .as_ref()
        .is_some_and(|scan| !scan.safe));
    let restored_good = work.join("restored-good");
    vault
        .restore(2, None, &restored_good, true)
        .expect("restore 2");
    let dir_clean = detect_restored(
        &restored_good,
        Some(&manifest),
        &AnomalyThresholds::default(),
        4_000,
    )
    .expect("detect clean restored");
    assert_eq!(dir_clean.verdict, Verdict::Clean, "{dir_clean:?}");
    assert!(dir_clean
        .restore_scan
        .as_ref()
        .is_some_and(|scan| scan.safe));

    // Detection without canaries still flags a plain anomaly.
    let vault2_dir = work.join("vault2");
    let src2 = work.join("src2");
    let mut vault2 = Vault::open(&vault2_dir).expect("vault2");
    write_corpus(&src2, 12, 4_096);
    vault2
        .snapshot(&src2, "docs", &opts)
        .expect("v2 snapshot 1");
    fs::write(src2.join("doc00.txt"), plaintext(50, 4_096)).expect("edit");
    vault2
        .snapshot(&src2, "docs", &opts)
        .expect("v2 snapshot 2");
    // Delete most files without touching canaries (none planted).
    for index in 0..10 {
        fs::remove_file(src2.join(format!("doc{index:02}.txt"))).expect("delete");
    }
    vault2
        .snapshot(&src2, "docs", &opts)
        .expect("v2 snapshot 3");
    let anomaly_report = detect_snapshot(
        &mut vault2,
        &DetectOptions {
            seq: Some(3),
            thresholds: AnomalyThresholds::default(),
            now_ms: 5_000,
            include_anomaly: true,
            quarantine: false,
            dry_run: false,
            reason: None,
            canary_manifest: None,
        },
    )
    .expect("anomaly detect");
    assert_eq!(
        anomaly_report.verdict,
        Verdict::Anomaly,
        "{anomaly_report:?}"
    );
    assert_eq!(anomaly_report.alert_kind, Some(AlertKind::Anomaly));
    assert!(canary_alert_event(&anomaly_report).is_some());
}

#[test]
fn cleanroom_restores_verifies_drills_and_tears_down() {
    let work = workdir("cleanroom");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    fs::create_dir_all(src.join("docs")).expect("tree");
    fs::write(src.join("docs/alpha.bin"), noise(64_000, 1)).expect("alpha");
    fs::write(src.join("beta.txt"), b"beta text body\n".repeat(500)).expect("beta");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");

    // Invalid profiles are refused.
    let bad = CleanRoomProfile {
        network: "bridge".to_string(),
        ..CleanRoomProfile::default()
    };
    assert!(bad.validate().is_err());
    let container = CleanRoomProfile {
        target: CleanRoomTarget::Container,
        ..CleanRoomProfile::default()
    };
    assert!(container.validate().is_err());
    let bad_paths = CleanRoomProfile {
        verify_paths: vec!["../escape".to_string()],
        ..CleanRoomProfile::default()
    };
    assert!(bad_paths.validate().is_err());

    // Dry-run creates nothing.
    let dry_parent = work.join("dry-scratch");
    let dry_opts = CleanRoomOptions {
        seq: Some(1),
        seed: 7,
        drift_sample: 2,
        source_label: "vault".to_string(),
        now_ms: 1_000,
        dry_run: true,
        profile: CleanRoomProfile {
            scratch_parent: Some(dry_parent.clone()),
            ..CleanRoomProfile::default()
        },
        ..CleanRoomOptions::default()
    };
    let dry = run_cleanroom(&mut vault, &dry_opts).expect("dry run");
    assert!(dry.dry_run);
    assert!(!dry.passed);
    assert!(!dry_parent.exists(), "dry-run must not create the sandbox");
    assert_eq!(dry.isolation.network, "none");
    assert!(dry.isolation.isolated);

    // End-to-end local sandbox run with drill.
    let scratch_parent = work.join("scratch");
    let profile = CleanRoomProfile {
        scratch_parent: Some(scratch_parent.clone()),
        ..CleanRoomProfile::default()
    };
    let opts = CleanRoomOptions {
        seq: Some(1),
        seed: 7,
        drift_sample: 2,
        source_label: "vault".to_string(),
        now_ms: 2_000,
        profile,
        ..CleanRoomOptions::default()
    };
    let report = run_cleanroom(&mut vault, &opts).expect("cleanroom run");
    assert!(report.passed, "{report:?}");
    assert_eq!(report.snapshot, 1);
    assert_eq!(report.files_restored, 2);
    assert_eq!(report.bytes_restored, 64_000 + 15 * 500);
    assert!(!report.drift.drift, "{:?}", report.drift);
    assert_eq!(report.drift.files_expected, 2);
    assert_eq!(report.drift.sample_checked, 2);
    assert_eq!(report.drift.sample_matched, 2);
    assert!(report.scan.as_ref().is_some_and(|scan| scan.safe));
    let drill = report.drill.as_ref().expect("drill report");
    assert!(drill.passed, "{drill:?}");
    assert!(drill.erofs_verified);
    assert!(report.launch.executed);
    assert!(report.scratch_cleaned);
    assert!(report.scratch_path.is_none());
    assert!(report.error.is_none());
    let step_names: Vec<&str> = report.steps.iter().map(|step| step.name.as_str()).collect();
    for expected in [
        "profile",
        "restore",
        "drift",
        "scan",
        "drill",
        "launch-plan",
        "teardown",
    ] {
        assert!(step_names.contains(&expected), "{step_names:?}");
    }
    let scratch_entries = fs::read_dir(&scratch_parent).map_or(0, std::iter::Iterator::count);
    assert_eq!(scratch_entries, 0, "sandbox must be removed");
    let markdown = limnium_core::resilience::render_cleanroom_markdown(&report);
    assert!(markdown.contains("# Limnium clean-room recovery report"));
    assert!(markdown.contains("Drift verification"));
    assert!(markdown.contains("Attestation drill"));

    // verify_paths restricts drift checks.
    let restricted = CleanRoomProfile {
        scratch_parent: Some(scratch_parent.clone()),
        verify_paths: vec!["docs/alpha.bin".to_string()],
        ..CleanRoomProfile::default()
    };
    let restricted_report = run_cleanroom(
        &mut vault,
        &CleanRoomOptions {
            seq: Some(1),
            seed: 7,
            drift_sample: 2,
            source_label: "vault".to_string(),
            now_ms: 2_100,
            profile: restricted,
            ..CleanRoomOptions::default()
        },
    )
    .expect("restricted");
    assert!(restricted_report.passed);
    assert_eq!(restricted_report.drift.files_expected, 1);
    assert_eq!(restricted_report.drift.files_restored, 1);

    // QEMU target prepares an EROFS-verified image and a -nic none launch
    // plan without spawning a subprocess.
    let qemu_parent = work.join("scratch-qemu");
    let qemu = CleanRoomProfile {
        target: CleanRoomTarget::QemuVm,
        scratch_parent: Some(qemu_parent.clone()),
        keep_scratch: true,
        ..CleanRoomProfile::default()
    };
    let qemu_report = run_cleanroom(
        &mut vault,
        &CleanRoomOptions {
            seq: Some(1),
            seed: 7,
            drift_sample: 2,
            source_label: "vault".to_string(),
            now_ms: 2_200,
            profile: qemu,
            ..CleanRoomOptions::default()
        },
    )
    .expect("qemu run");
    assert!(qemu_report.passed, "{qemu_report:?}");
    assert_eq!(
        qemu_report.launch.executable.as_deref(),
        Some("qemu-system-x86_64")
    );
    assert!(qemu_report
        .launch
        .args
        .windows(2)
        .any(|pair| pair == ["-nic", "none"]));
    assert!(qemu_report.launch.args.iter().any(|arg| arg == "-snapshot"));
    assert!(!qemu_report.launch.executed);
    assert!(qemu_report.launch.honest_skip.is_some());
    assert!(qemu_report.launch.image_erofs_verified);
    let kept = qemu_report.scratch_path.clone().expect("kept scratch");
    assert!(Path::new(&kept).join("image.qcow2").is_file());
    assert!(!qemu_report.scratch_cleaned);
    let _ = fs::remove_dir_all(&qemu_parent);

    // Container target emits a --network none launch plan.
    let container = CleanRoomProfile {
        target: CleanRoomTarget::Container,
        container_image: Some("limnium-cleanroom:test".to_string()),
        scratch_parent: Some(scratch_parent.clone()),
        ..CleanRoomProfile::default()
    };
    let container_report = run_cleanroom(
        &mut vault,
        &CleanRoomOptions {
            seq: Some(1),
            seed: 7,
            drift_sample: 2,
            source_label: "vault".to_string(),
            now_ms: 2_300,
            profile: container,
            ..CleanRoomOptions::default()
        },
    )
    .expect("container run");
    assert!(container_report.passed, "{container_report:?}");
    assert_eq!(
        container_report.launch.executable.as_deref(),
        Some("docker")
    );
    assert!(container_report
        .launch
        .args
        .windows(2)
        .any(|pair| pair == ["--network", "none"]));
    assert!(!container_report.launch.executed);
    assert!(container_report.launch.honest_skip.is_some());

    // Byte estimate ceiling is enforced.
    let capped = CleanRoomProfile {
        max_restore_bytes: Some(10),
        ..CleanRoomProfile::default()
    };
    let error = run_cleanroom(
        &mut vault,
        &CleanRoomOptions {
            seq: Some(1),
            now_ms: 2_400,
            profile: capped,
            ..CleanRoomOptions::default()
        },
    )
    .expect_err("max bytes");
    assert!(error.to_string().contains("max_restore_bytes"), "{error}");
}

#[test]
fn attested_drill_evidence_signature_tamper_trend_schema_and_sla() {
    let work = workdir("evidence");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    write_corpus(&src, 4, 8_192);
    fs::write(src.join("bin.dat"), noise(32_000, 3)).expect("bin");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let signer = SigningIdentity::generate().expect("signer");
    // Coverage + anchor context.
    fs::write(
        vault_dir.join("coverage.json"),
        br#"{"updated_ms":123,"verified":[1,2,3],"coverage":1.0,"universe":3}"#,
    )
    .expect("coverage");
    fs::write(
        vault_dir.join("health.json"),
        br#"{"last_verify_ms":456,"verified":3,"failed":0,"sampled":true,"plaintext_bytes":10}"#,
    )
    .expect("health");
    fs::write(vault_dir.join("catalog.anchor.json"), b"anchor-bytes").expect("anchor");
    fs::write(
        vault_dir.join("catalog.anchor.receipts.json"),
        br#"{"receipts":[{"leaf":0},{"leaf":1}]}"#,
    )
    .expect("receipts");

    let report = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(1),
            seed: 7,
            sample_count: 3,
            scratch_parent: None,
            keep_scratch: false,
            rpo_target_ms: None,
            rto_target_ms: None,
        },
    )
    .expect("drill");
    assert!(report.passed, "{report:?}");
    let digest = drill_report_digest(&report).expect("digest");
    assert_eq!(digest.len(), 64);
    assert_eq!(
        digest,
        drill_report_digest(&report).expect("deterministic digest")
    );
    let attestation =
        attest_drill(&vault_dir, report.clone(), Some(&signer), 5_000).expect("attest");
    assert_eq!(attestation.version, 1);
    assert!(attestation.passed);
    assert_eq!(attestation.rto_ms, report.rto_ms);
    assert_eq!(attestation.files_checked, 3);
    assert!(!attestation.sla_breach);
    assert!(attestation.signature.is_some());
    assert_eq!(
        attestation.signer.as_deref(),
        Some(signer.signer_key().public_key_hex().as_str())
    );
    assert_eq!(attestation.report_blake3.as_deref(), Some(digest.as_str()));
    assert!(attestation.verify_coverage.present);
    assert!((attestation.verify_coverage.coverage - 1.0).abs() < 1e-9);
    assert_eq!(attestation.verify_coverage.verified_drops, 3);
    assert_eq!(attestation.verify_coverage.last_verified, 3);
    assert!(attestation.anchor.anchor_present);
    assert_eq!(attestation.anchor.witness_receipts, 2);
    assert!(attestation.anchor.catalog_digest.is_some());
    assert!(attestation.anchor.anchor_digest.is_some());

    let verification = verify_attestation(&vault_dir, &attestation).expect("verify");
    assert!(verification.ok, "{verification:?}");
    assert!(verification.signature_valid);
    assert!(verification.digest_valid);
    assert!(verification.summary_valid);
    assert!(verification.version_ok);
    assert_eq!(verification.signer, attestation.signer);

    // Tamper: change a report byte -> digest and signature fail.
    let mut tampered = attestation.clone();
    tampered.report.rto_ms = tampered.report.rto_ms.saturating_add(1);
    let bad = verify_attestation(&vault_dir, &tampered).expect("verify tampered");
    assert!(!bad.ok);
    assert!(!bad.digest_valid);
    assert!(!bad.signature_valid);
    // Tamper: change only a mirrored summary field -> summary fails.
    let mut tampered2 = attestation.clone();
    tampered2.bytes_restored = tampered2.bytes_restored.saturating_add(1);
    let bad2 = verify_attestation(&vault_dir, &tampered2).expect("verify tampered summary");
    assert!(!bad2.ok);
    assert!(!bad2.summary_valid);
    assert!(!bad2.signature_valid);
    // Unsigned attestation verifies as unsigned (not ok).
    let unsigned = limnium_core::resilience::build_attestation(&vault_dir, report.clone(), 5_001)
        .expect("unsigned");
    let unsigned_check = verify_attestation(&vault_dir, &unsigned).expect("verify unsigned");
    assert!(!unsigned_check.ok);
    assert!(unsigned_check
        .errors
        .iter()
        .any(|error| error.contains("unsigned")));

    // Markdown rendering is deterministic and includes the evidence.
    let markdown = render_markdown(&attestation);
    assert_eq!(markdown, render_markdown(&attestation));
    assert!(markdown.contains("# Limnium attested restore drill report"));
    assert!(markdown.contains("RTO"));
    assert!(markdown.contains("Verify coverage"));
    assert!(markdown.contains("Anchor and witness context"));
    assert!(markdown.contains("Signature"));
    assert!(markdown.contains(&digest));

    // Write / load round-trip.
    let json_path = work.join("report.json");
    let md_path = work.join("report.md");
    write_attestation(&json_path, Some(&md_path), &attestation).expect("write");
    assert_eq!(load_attestation(&json_path).expect("load"), attestation);
    assert!(md_path.is_file());

    // SLA breach: rto_target_ms = 0 so any duration breaches; alert fires.
    let breach_report = run_drill(
        &mut vault,
        &DrillOptions {
            seq: Some(1),
            seed: 7,
            sample_count: 2,
            scratch_parent: None,
            keep_scratch: false,
            rpo_target_ms: None,
            rto_target_ms: Some(0),
        },
    )
    .expect("breach drill");
    assert!(!breach_report.rto_ok);
    assert!(!breach_report.passed);
    let breach =
        attest_drill(&vault_dir, breach_report, Some(&signer), 5_002).expect("attest breach");
    assert!(breach.sla_breach, "{breach:?}");
    let event = sla_breach_event(&breach).expect("sla alert");
    assert_eq!(event.kind, AlertKind::SlaBreach);
    assert_eq!(
        event
            .details
            .get("snapshot")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert!(sla_breach_event(&attestation).is_none());

    // Trend history and dashboard summary.
    append_trend(&vault_dir, &attestation).expect("trend 1");
    append_trend(&vault_dir, &breach).expect("trend 2");
    let trend = load_trend(&vault_dir).expect("load trend");
    assert_eq!(trend.points.len(), 2);
    let summary = trend_summary(&trend);
    assert_eq!(summary.runs, 2);
    assert_eq!(summary.passed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.signed_runs, 2);
    assert_eq!(summary.sla_breaches, 1);
    assert!((summary.pass_rate - 0.5).abs() < 1e-9);
    assert_eq!(summary.latest_snapshot, Some(1));
    assert_eq!(summary.latest_passed, Some(false));
    assert!(summary.latest_rto_ms.is_some());
    assert!(summary.max_rto_ms.is_some());
    assert!(summary.avg_rto_ms.is_some());
    assert!(
        summary.rto_trend == "improving"
            || summary.rto_trend == "degrading"
            || summary.rto_trend == "stable"
    );
    let empty = trend_summary(&limnium_core::resilience::DrillTrend::default());
    assert_eq!(empty.runs, 0);
    assert_eq!(empty.rto_trend, "insufficient-data");

    // JSON schema.
    let schema = drill_report_schema();
    assert!(schema["$schema"]
        .as_str()
        .is_some_and(|value| value.contains("2020-12")));
    assert_eq!(
        schema["$id"].as_str(),
        Some(limnium_core::resilience::DRILL_REPORT_SCHEMA_ID)
    );
    assert_eq!(schema["properties"]["version"]["const"], 1);
    assert!(schema["properties"]["report"].is_object());
    let required: Vec<&str> = schema["required"]
        .as_array()
        .expect("required")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    for field in [
        "version",
        "report",
        "passed",
        "rto_ms",
        "rpo_age_ms",
        "sla_breach",
    ] {
        assert!(required.contains(&field), "schema required misses {field}");
    }
}

#[test]
fn immutable_32110_presets_compat_and_airgap_roundtrip() {
    let work = workdir("immutable");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    write_corpus(&src, 3, 4_096);
    fs::write(src.join("bin.dat"), noise(24_000, 9)).expect("bin");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let manifest_name = vault.latest().expect("latest").manifest.clone();

    // Presets: list, lookup, preview/apply, validation against providers.
    let all = presets();
    let names: Vec<&str> = all.iter().map(|preset| preset.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "immutable-30d",
            "immutable-90d",
            "immutable-1y",
            "immutable-3y",
            "immutable-7y"
        ]
    );
    assert_eq!(
        limnium_core::resilience::worm_preset("immutable-90d")
            .expect("90d")
            .policy
            .mode,
        RedundancyLockMode::Governance
    );
    assert_eq!(
        limnium_core::resilience::worm_preset("IMMUTABLE-1Y")
            .expect("1y")
            .policy
            .retention_days,
        365
    );
    assert!(limnium_core::resilience::worm_preset("nope").is_none());
    let preview = apply_worm_preset(&vault_dir, "immutable-90d", false, 1_000).expect("preview");
    assert!(!preview.applied);
    assert_eq!(preview.mode, "governance");
    assert_eq!(preview.retention_days, 90);
    assert!(!Policy::path(&vault_dir).exists(), "preview must not write");
    let applied = apply_worm_preset(&vault_dir, "immutable-90d", true, 1_000).expect("apply");
    assert!(applied.applied);
    assert!(Policy::path(&vault_dir).exists());
    let policy = Policy::load(&vault_dir).expect("load").expect("policy");
    assert_eq!(policy.worm.retention_days, 90);
    assert!(policy.worm.lock_manifests && policy.worm.lock_slabs);
    assert!(apply_worm_preset(&vault_dir, "bogus", false, 1_000).is_err());

    // Preset validation refuses placement providers with no object-lock one.
    let blocked_dir = work.join("blocked");
    fs::create_dir_all(&blocked_dir).expect("blocked vault dir");
    let blocked_policy = Policy {
        placement: limnium_core::policy::PlacementPolicy {
            providers: vec![Provider {
                name: "local".to_string(),
                failure_domain: "local".to_string(),
                media: "local".to_string(),
                local: true,
                object_lock: false,
            }],
            ..limnium_core::policy::PlacementPolicy::default()
        },
        ..Policy::default()
    };
    blocked_policy
        .save(&blocked_dir)
        .expect("save blocked policy");
    let error =
        apply_worm_preset(&blocked_dir, "immutable-90d", true, 1_000).expect_err("blocked preset");
    assert!(error.to_string().contains("object-lock"), "{error}");

    // Provider compatibility.
    let endpoints = vec![
        ProviderEndpoint {
            id: "local".to_string(),
            transport: ProviderTransport::LocalDir {
                root: work.join("local-store"),
            },
            latency_ms: 0,
            storage_class: None,
        },
        ProviderEndpoint {
            id: "gcs-immutable".to_string(),
            transport: ProviderTransport::Gcs(limnium_core::gcs::GcsTransport::new(
                "immutable-bucket",
            )),
            latency_ms: 0,
            storage_class: None,
        },
    ];
    let compat = provider_compatibility(&endpoints);
    assert!(!compat[0].object_lock_capable);
    assert!(compat[1].object_lock_capable);
    assert_eq!(compat[1].transport, "gcs");

    // Configure the air-gap volume and round-trip it.
    let media_dir = work.join("offsite");
    fs::create_dir_all(&media_dir).expect("media dir");
    limnium_core::airgap::init_media(&media_dir).expect("init media");
    let resilience = ResiliencePolicy {
        airgap_volume: Some(media_dir.clone()),
        airgap_rotate: 2,
        offline_media: Some("ironkey-01".to_string()),
        independent_copy: Some("gcs-immutable".to_string()),
        sla_rto_ms: Some(60_000),
        sla_rpo_ms: Some(3_600_000),
        ..ResiliencePolicy::default()
    };
    save_resilience_policy(&vault_dir, &resilience).expect("save resilience");
    let roundtrip = roundtrip_airgap(
        &mut vault,
        &media_dir,
        &RoundTripOptions {
            seq: Some(1),
            rotate: Some(2),
            verify: limnium_core::airgap::ExportVerify::Sample,
            seed: 7,
            identity: None,
            apply_locks: true,
            now_ms: 10_000,
        },
    )
    .expect("roundtrip");
    assert!(roundtrip.passed, "{roundtrip:?}");
    assert!(roundtrip.verified);
    assert!(roundtrip.byte_identical);
    assert_eq!(roundtrip.original, roundtrip.exported);
    assert_eq!(roundtrip.original.files, 4);
    assert!(roundtrip.scratch_cleaned);
    assert!(
        roundtrip.locks_applied.contains(&manifest_name),
        "{:?}",
        roundtrip.locks_applied
    );
    assert_eq!(roundtrip.worm_chain_valid, Some(true));
    assert!(roundtrip.errors.is_empty());
    let set_dir = media_dir.join(&roundtrip.set);
    assert!(set_dir.join("vault/catalog.json").is_file());
    assert!(set_dir.join("export.json").is_file());

    // Verify media records the outcome in resilience.json.
    let verified = verify_airgap_media(
        &vault_dir,
        &media_dir,
        None,
        limnium_core::airgap::ExportVerify::Sample,
        7,
        None,
        10_100,
    )
    .expect("verify media");
    assert!(verified.verification.ok, "{verified:?}");
    let policy_after = load_resilience_policy(&vault_dir).expect("load resilience");
    assert_eq!(policy_after.last_airgap_ok, Some(true));
    assert_eq!(
        policy_after.last_airgap_set.as_deref(),
        Some(roundtrip.set.as_str())
    );
    assert_eq!(policy_after.last_roundtrip_ok, Some(true));

    // Second export + rotation keeps the newest set.
    let second = roundtrip_airgap(
        &mut vault,
        &media_dir,
        &RoundTripOptions {
            seq: Some(1),
            rotate: Some(2),
            verify: limnium_core::airgap::ExportVerify::Sample,
            seed: 7,
            identity: None,
            apply_locks: true,
            now_ms: 10_500,
        },
    )
    .expect("roundtrip 2");
    assert!(second.passed);
    assert_ne!(second.set, roundtrip.set);
    let removed = limnium_core::resilience::rotate_airgap_media(&media_dir, 1).expect("rotate");
    assert_eq!(removed, vec![roundtrip.set.clone()]);
    let sets = limnium_core::airgap::list_sets(&media_dir).expect("sets");
    assert_eq!(sets.len(), 1);

    // 3-2-1-1-0 status with an immutable provider + air-gap media.
    let provider_config = ProviderConfig {
        providers: endpoints,
        allow_archive: false,
        limits: limnium_core::ratelimit::RateLimitConfig::default(),
    };
    provider_config.save(&vault_dir).expect("save providers");
    let redundancy_config = redundancy::RedundancyConfig {
        version: 1,
        providers: vec![
            Provider {
                name: "local".to_string(),
                failure_domain: "local".to_string(),
                media: "local".to_string(),
                local: true,
                object_lock: false,
            },
            Provider {
                name: "gcs-immutable".to_string(),
                failure_domain: "gcp".to_string(),
                media: "object".to_string(),
                local: false,
                object_lock: true,
            },
            Provider {
                name: "offsite-b".to_string(),
                failure_domain: "site-b".to_string(),
                media: "archive".to_string(),
                local: false,
                object_lock: false,
            },
        ],
        topology: Topology::ThreeTwoOne,
        object_lock: limnium_core::redundancy::ObjectLockPolicy::default(),
        placements: Vec::new(),
    };
    redundancy::save_config(&vault_dir, &redundancy_config).expect("save redundancy");
    let status = plan_32110(&vault_dir, 11_000).expect("status");
    assert!(status.compliant, "{status:?}");
    assert!(
        status.checks.iter().all(|check| check.ok),
        "{:?}",
        status.checks
    );
    let check_ids: Vec<&str> = status
        .checks
        .iter()
        .map(|check| check.id.as_str())
        .collect();
    for id in [
        "3.copies",
        "2.media",
        "1.offsite",
        "1.offline",
        "1.immutable",
        "1.independent",
        "0.errors",
    ] {
        assert!(check_ids.contains(&id), "{check_ids:?}");
    }
    assert!(status.airgap.marked);
    assert!(status.airgap.sets >= 1);
    assert!(status.targets.iter().any(|target| target.offline));
    assert!(status
        .providers
        .iter()
        .any(|provider| provider.id == "gcs-immutable" && provider.object_lock_capable));
    assert!(status
        .worm_audit
        .as_ref()
        .is_some_and(|audit| audit.audit_chain_valid));

    // A fresh vault is honestly non-compliant.
    let empty_dir = work.join("empty-vault");
    Vault::open(&empty_dir).expect("empty vault");
    let empty_status = plan_32110(&empty_dir, 11_500).expect("empty status");
    assert!(!empty_status.compliant);
    assert!(empty_status
        .checks
        .iter()
        .any(|check| check.id == "1.offline" && !check.ok));
    assert!(empty_status
        .checks
        .iter()
        .any(|check| check.id == "1.immutable" && !check.ok));

    // Local manifest locking: dry-run leaves the ledger unchanged.
    let ledger_before = limnium_core::worm::WormLedger::load(&vault_dir)
        .expect("ledger")
        .audit
        .len();
    let dry_lock = lock_manifests(&vault_dir, true, 12_000).expect("dry lock");
    assert!(dry_lock.dry_run);
    assert!(dry_lock.locked.contains(&manifest_name));
    let ledger_after_dry = limnium_core::worm::WormLedger::load(&vault_dir)
        .expect("ledger")
        .audit
        .len();
    assert_eq!(ledger_before, ledger_after_dry);
    let real_lock = lock_manifests(&vault_dir, false, 12_100).expect("lock");
    assert!(!real_lock.dry_run);
    assert_eq!(real_lock.chain_valid, Some(true));
    assert_eq!(real_lock.ledger_entries, dry_lock.ledger_entries);
    let ledger_after_real = limnium_core::worm::WormLedger::load(&vault_dir)
        .expect("ledger")
        .audit
        .len();
    assert!(ledger_after_real > ledger_before);

    // Runbook.
    let runbook = render_airgap_runbook(&policy_after, 12_200);
    assert!(runbook.contains("# Limnium restore-from-airgap runbook"));
    assert!(runbook.contains("cleanroom run --from-airgap"));
    assert!(runbook.contains("immutable verify-media"));
    assert!(runbook.contains("ironkey-01"));
    assert!(runbook.contains("SLA: RTO target 60000 ms"));

    // Tree digest helper is deterministic.
    let digest = tree_digest(&src).expect("tree digest");
    assert_eq!(digest, tree_digest(&src).expect("tree digest again"));
}
