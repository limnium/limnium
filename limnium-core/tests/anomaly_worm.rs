//! Acceptance tests for #115: synthetic ransomware-simulation
//! fixtures (mass encrypt / rename / delete), recovery isolation via
//! legal holds, safe restore + restore-target scanning, and WORM
//! refuse-delete enforcement on manifests/slabs/GC.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::anomaly::{self, AnomalyKind, AnomalyThresholds, Severity};
use limnium_core::redundancy::{ObjectLockMode, Provider};
use limnium_core::tier::{Horizons, TierConfig, STORAGE_CLASS_COLD};
use limnium_core::tierpolicy::slab_key;
use limnium_core::worm::{self, WormLedger, WormObjectKind, WormPolicy};
use limnium_core::{now_ms, RetentionPolicy, SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-anomaly-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

/// Deterministic high-entropy bytes (full 0..=255 spread) — a stand-in
/// for encrypted payloads.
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

/// Deterministic low-entropy plaintext stand-in.
fn plaintext(index: usize, len: usize) -> Vec<u8> {
    format!("document {index}: the lake remembers\n")
        .bytes()
        .cycle()
        .take(len)
        .collect()
}

fn write_corpus(src: &Path, count: usize, len: usize) {
    std::fs::create_dir_all(src).expect("src tree");
    for index in 0..count {
        std::fs::write(
            src.join(format!("doc{index:02}.txt")),
            plaintext(index, len),
        )
        .expect("write plaintext");
    }
}

fn signal_kinds(delta: &anomaly::DeltaAssessment) -> BTreeSet<AnomalyKind> {
    delta.signals.iter().map(|signal| signal.kind).collect()
}

#[test]
fn detects_in_place_mass_encryption_and_entropy_spike() {
    let work = workdir("encrypt");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    write_corpus(&src, 12, 2048);

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "baseline", &SnapshotOptions::default())
        .expect("baseline snapshot");
    for index in 0..12 {
        std::fs::write(
            src.join(format!("doc{index:02}.txt")),
            noise(2304, index as u64 + 1),
        )
        .expect("encrypt in place");
    }
    vault
        .snapshot(&src, "encrypted", &SnapshotOptions::default())
        .expect("encrypted snapshot");

    let thresholds = AnomalyThresholds::default();
    let report =
        anomaly::analyze_vault(&mut vault, &thresholds, 1_800_000_000_000).expect("analyze");
    assert_eq!(report.snapshots_analyzed, 2);
    assert_eq!(report.deltas_analyzed, 1);
    let delta = &report.deltas[0];
    assert_eq!((delta.from_seq, delta.to_seq), (1, 2));
    assert!(delta.anomalous);
    assert_eq!(delta.modified, 12);
    assert_eq!(delta.files_before, 12);
    let kinds = signal_kinds(delta);
    assert!(kinds.contains(&AnomalyKind::MassModification), "{kinds:?}");
    assert!(kinds.contains(&AnomalyKind::EntropySpike), "{kinds:?}");
    assert_eq!(delta.severity, Severity::Critical);
    assert_eq!(report.max_severity, Severity::Critical);

    let entropy = delta
        .signals
        .iter()
        .find(|signal| signal.kind == AnomalyKind::EntropySpike)
        .expect("entropy evidence");
    assert_eq!(entropy.metric, "high_entropy_files");
    assert!((entropy.threshold - thresholds.min_entropy_spike_files as f64).abs() < 1e-12);
    assert!((entropy.value - 12.0).abs() < 1e-12);
    assert!(entropy.detail.contains("bits/byte"));
    let mut sorted = entropy.sample_paths.clone();
    sorted.sort();
    assert_eq!(sorted, entropy.sample_paths, "evidence samples are sorted");
    assert_eq!(entropy.sample_paths.len(), 12);

    let incident = &report.incidents[0];
    assert_eq!(incident.pre_incident_seq, 1);
    assert_eq!((incident.first_seq, incident.last_seq), (1, 2));
    assert!(incident.id.starts_with("incident-"));
    assert_eq!(report.recovery.clean_snapshots, vec![1]);
    assert_eq!(report.recovery.quarantined_snapshots, vec![2]);
    assert_eq!(report.recovery.recommended_seq, Some(1));
    assert_eq!(report.recovery.hold_candidates, vec![1]);
    assert_eq!(anomaly::recommended_holds(&report), vec![1]);

    // Deterministic: same vault, thresholds, and now_ms => identical JSON.
    let again =
        anomaly::analyze_vault(&mut vault, &thresholds, 1_800_000_000_000).expect("analyze again");
    assert_eq!(
        serde_json::to_string(&report).expect("json"),
        serde_json::to_string(&again).expect("json")
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)] // end-to-end ransomware + recovery assertion matrix
fn detects_mass_rename_and_delete_and_isolates_clean_recovery_point() {
    let work = workdir("ransom");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    write_corpus(&src, 12, 2048);

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "baseline", &SnapshotOptions::default())
        .expect("baseline");
    // Ransomware rename: every file gets the `.locked` extension with
    // its original bytes preserved.
    for index in 0..12 {
        let old = src.join(format!("doc{index:02}.txt"));
        let new = src.join(format!("doc{index:02}.txt.locked"));
        std::fs::rename(old, new).expect("rename");
    }
    vault
        .snapshot(&src, "renamed", &SnapshotOptions::default())
        .expect("renamed");
    // Mass deletion: 10 of 12 files disappear.
    for index in 2..12 {
        std::fs::remove_file(src.join(format!("doc{index:02}.txt.locked"))).expect("delete");
    }
    vault
        .snapshot(&src, "deleted", &SnapshotOptions::default())
        .expect("deleted");

    let thresholds = AnomalyThresholds::default();
    let report =
        anomaly::analyze_vault(&mut vault, &thresholds, 1_800_000_000_000).expect("analyze");
    assert_eq!(report.deltas_analyzed, 2);
    let rename = &report.deltas[0];
    assert!(rename.anomalous);
    assert_eq!(rename.renamed, 12);
    assert_eq!(rename.added, 12);
    assert_eq!(rename.removed, 12);
    assert_eq!(rename.modified, 0);
    let rename_kinds = signal_kinds(rename);
    assert!(
        rename_kinds.contains(&AnomalyKind::MassRename),
        "{rename_kinds:?}"
    );
    assert!(
        rename_kinds.contains(&AnomalyKind::ExtensionChange),
        "{rename_kinds:?}"
    );
    assert!(
        rename_kinds.contains(&AnomalyKind::SuspiciousExtension),
        "{rename_kinds:?}"
    );
    let rename_evidence = rename
        .signals
        .iter()
        .find(|signal| signal.kind == AnomalyKind::MassRename)
        .expect("rename evidence");
    assert!(rename_evidence
        .sample_paths
        .iter()
        .all(|pair| pair.contains(" -> doc") && pair.ends_with(".locked")));

    let deletion = &report.deltas[1];
    assert!(deletion.anomalous);
    assert_eq!(deletion.removed, 10);
    assert_eq!(deletion.files_before, 12);
    assert!(signal_kinds(deletion).contains(&AnomalyKind::MassDeletion));

    // Contiguous anomalous deltas group into one incident whose
    // pre-incident snapshot is the clean recovery point.
    assert_eq!(report.incidents.len(), 1);
    let incident = &report.incidents[0];
    assert_eq!(incident.pre_incident_seq, 1);
    assert_eq!((incident.first_seq, incident.last_seq), (1, 3));
    assert!(incident.signals.len() >= 4);
    assert_eq!(report.recovery.clean_snapshots, vec![1]);
    assert_eq!(report.recovery.quarantined_snapshots, vec![2, 3]);
    assert_eq!(report.recovery.recommended_seq, Some(1));
    assert_eq!(report.recovery.hold_candidates, vec![1]);

    // Existing daemon.json settings (and pre-existing holds) survive
    // the automatic hold pinning.
    std::fs::write(
        vault_dir.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "sources": [{ "path": "/data", "tag": "data" }],
            "rpo_secs": 900,
            "retention": { "daily": 5, "hold": [99] }
        }))
        .expect("json"),
    )
    .expect("daemon.json");
    let pin = anomaly::apply_recommended_holds(&vault_dir, &report, false).expect("pin");
    assert_eq!(pin.requested, vec![1]);
    assert_eq!(pin.added, vec![1]);
    assert!(pin.already_held.is_empty(), "expected empty");
    assert_eq!(pin.holds, vec![1, 99]);
    assert!(pin.written);
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault_dir.join("daemon.json")).expect("daemon read"),
    )
    .expect("daemon json");
    assert_eq!(doc["rpo_secs"], 900);
    assert_eq!(doc["retention"]["daily"], 5);
    assert_eq!(doc["retention"]["hold"], serde_json::json!([1, 99]));
    assert_eq!(doc["sources"][0]["tag"], "data");

    // Idempotent: a second dry-run pin adds nothing and writes nothing.
    let before = std::fs::read_to_string(vault_dir.join("daemon.json")).expect("before");
    let again = anomaly::apply_recommended_holds(&vault_dir, &report, true).expect("pin dry");
    assert!(again.added.is_empty(), "expected empty");
    assert_eq!(again.already_held, vec![1]);
    assert_eq!(again.holds, vec![1, 99]);
    assert!(!again.written);
    assert!(again.dry_run);
    assert_eq!(
        std::fs::read_to_string(vault_dir.join("daemon.json")).expect("after"),
        before
    );

    // Recovery isolation: prune with an aggressive keep-latest policy
    // keeps the held pre-incident snapshot (seq 1) even though the
    // latest snapshot is seq 3; seq 2 (the compromised rename point)
    // is deleted.
    let retention = RetentionPolicy {
        keep_latest: Some(1),
        hold: report.recovery.hold_candidates.clone(),
        ..RetentionPolicy::default()
    };
    let pruned = vault
        .prune_with_policy(&retention)
        .expect("prune with pinned hold");
    assert_eq!(pruned.pruned_snapshots, 1);
    let remaining: Vec<u64> = vault.snapshots().iter().map(|entry| entry.seq).collect();
    assert_eq!(remaining, vec![1, 3]);

    // The held pre-incident snapshot restores the clean baseline, not
    // the ransomware payloads.
    let restored = work.join("restored");
    vault
        .restore(1, None, &restored, false)
        .expect("restore clean");
    assert_eq!(
        std::fs::read(restored.join("doc00.txt")).expect("restored doc"),
        plaintext(0, 2048)
    );
    assert!(!restored.join("doc00.txt.locked").exists());
    let clean_scan =
        anomaly::scan_restore_target(&restored, &thresholds).expect("scan restored tree");
    assert!(clean_scan.safe);
    assert_eq!(clean_scan.files, 12);
    assert_eq!(clean_scan.suspicious_extensions, 0);
    assert_eq!(clean_scan.high_entropy_files, 0);

    // One-command safe restore picks the recommended recovery point
    // and verifies the restored tree.
    let safe_dest = work.join("safe-restored");
    let safe = anomaly::safe_restore(&mut vault, &report, &safe_dest, false, &thresholds)
        .expect("safe restore");
    assert_eq!(safe.seq, 1);
    assert!(safe.safe);
    assert_eq!(safe.files, 12);
    assert!(safe.target_scan.safe);
    assert_eq!(safe.quarantined_snapshots, vec![2, 3]);
    assert!(!safe.recovery_evidence.is_empty(), "expected empty");
    assert_eq!(
        std::fs::read(safe_dest.join("doc11.txt")).expect("restored doc11"),
        plaintext(11, 2048)
    );

    // Scanning a restored tree containing suspicious artifacts fails
    // safely with explainable evidence.
    let dirty = work.join("dirty");
    std::fs::create_dir_all(&dirty).expect("dirty dir");
    for index in 0..4 {
        std::fs::write(
            dirty.join(format!("doc{index:02}.txt.locked")),
            noise(4096, 100 + index),
        )
        .expect("dirty file");
    }
    let dirty_scan = anomaly::scan_restore_target(&dirty, &thresholds).expect("scan dirty");
    assert!(!dirty_scan.safe);
    assert_eq!(dirty_scan.suspicious_extensions, 4);
    assert!(dirty_scan.high_entropy_files >= 3);
    let dirty_kinds: BTreeSet<AnomalyKind> = dirty_scan
        .evidence
        .iter()
        .map(|evidence| evidence.kind)
        .collect();
    assert!(dirty_kinds.contains(&AnomalyKind::SuspiciousExtension));
    assert!(dirty_kinds.contains(&AnomalyKind::EntropySpike));
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn false_positive_controls_ignore_paths_and_thresholds() {
    let work = workdir("fp");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("cache")).expect("cache dir");
    for index in 0..12 {
        std::fs::write(
            src.join("cache").join(format!("doc{index:02}.txt")),
            plaintext(index, 2048),
        )
        .expect("write");
    }
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "baseline", &SnapshotOptions::default())
        .expect("baseline");
    for index in 0..12 {
        std::fs::write(
            src.join("cache").join(format!("doc{index:02}.txt")),
            noise(2304, 500 + index as u64),
        )
        .expect("rewrite");
    }
    vault
        .snapshot(&src, "changed", &SnapshotOptions::default())
        .expect("changed");

    // Sanity: without ignores/thresholds the rewrite is flagged.
    let default_report =
        anomaly::analyze_vault(&mut vault, &AnomalyThresholds::default(), 1_800_000_000_000)
            .expect("default analyze");
    assert!(default_report.anomalous);

    // Ignore control: the cache tree is excluded from evaluation.
    let ignored = AnomalyThresholds {
        ignore_paths: vec!["cache".to_string()],
        ..AnomalyThresholds::default()
    };
    let report = anomaly::analyze_vault(&mut vault, &ignored, 1_800_000_000_000).expect("ignored");
    assert!(!report.anomalous);
    assert!(report.incidents.is_empty(), "expected empty");
    assert_eq!(report.deltas[0].files_before, 0);
    assert_eq!(report.deltas[0].files_after, 0);

    // Threshold control: raising the floors suppresses the same delta.
    let strict = AnomalyThresholds {
        min_modified_files: 100,
        min_entropy_spike_files: 100,
        ..AnomalyThresholds::default()
    };
    let report = anomaly::analyze_vault(&mut vault, &strict, 1_800_000_000_000).expect("strict");
    assert!(!report.anomalous);
    assert!(report.incidents.is_empty(), "expected empty");
    assert_eq!(report.max_severity, Severity::None);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn rapid_snapshot_churn_is_configurable() {
    let work = workdir("churn");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("base.txt"), plaintext(0, 512)).expect("base");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("s1");
    for index in 1..=3 {
        std::fs::write(src.join(format!("extra{index}.txt")), plaintext(index, 512))
            .expect("extra");
        vault
            .snapshot(
                &src,
                &format!("s{}", index + 1),
                &SnapshotOptions::default(),
            )
            .expect("snap");
    }
    let thresholds = AnomalyThresholds {
        max_snapshots_per_window: 2,
        ..AnomalyThresholds::default()
    };
    let report =
        anomaly::analyze_vault(&mut vault, &thresholds, 1_800_000_000_000).expect("analyze");
    let churn_signals: Vec<&anomaly::Evidence> = report
        .deltas
        .iter()
        .flat_map(|delta| delta.signals.iter())
        .filter(|signal| signal.kind == AnomalyKind::RapidChurn)
        .collect();
    assert!(!churn_signals.is_empty(), "rapid churn must be flagged");
    let signal = churn_signals[0];
    assert_eq!(signal.metric, "snapshots_in_window");
    assert!((signal.threshold - 2.0).abs() < 1e-12);
    assert!(signal.value >= 3.0);
    assert_eq!(signal.severity, Severity::Medium);
    assert!(report.anomalous);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)] // lock/expiry/prune matrix
fn worm_ledger_refuses_prune_of_locked_manifests_and_slabs() {
    let work = workdir("worm-prune");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("payload.bin"), noise(100_000, 1)).expect("payload");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("s1");
    std::fs::write(src.join("payload.bin"), noise(100_000, 2)).expect("payload2");
    vault
        .snapshot(&src, "s2", &SnapshotOptions::default())
        .expect("s2");

    let now = now_ms();
    let policy = WormPolicy {
        mode: ObjectLockMode::Compliance,
        retention_days: 30,
        ..WormPolicy::default()
    };
    let retention = RetentionPolicy {
        keep_latest: Some(1),
        ..RetentionPolicy::default()
    };

    // Locked manifest refuses prune before any mutation.
    let manifest = vault.snapshots()[0].manifest.clone();
    let mut ledger = WormLedger::default();
    ledger
        .lock(&policy, WormObjectKind::Manifest, &manifest, "b2", now)
        .expect("lock manifest");
    ledger.save(&vault_dir).expect("save ledger");
    let error = vault
        .prune_with_policy(&retention)
        .expect_err("locked manifest refusal");
    assert!(matches!(error, VaultError::PolicyRefused(_)));
    assert_eq!(vault.snapshots().len(), 2);
    assert!(vault_dir.join("snapshots").join(&manifest).exists());

    // Locked slab refuses prune too.
    let mut slab_ledger = WormLedger::default();
    for slab_id in vault.slab_ids() {
        slab_ledger
            .lock(
                &policy,
                WormObjectKind::Slab,
                &slab_key(&slab_id),
                "b2",
                now,
            )
            .expect("lock slab");
    }
    slab_ledger.save(&vault_dir).expect("save slab ledger");
    let error = vault
        .prune_with_policy(&retention)
        .expect_err("locked slab refusal");
    assert!(matches!(error, VaultError::PolicyRefused(_)));
    assert_eq!(vault.snapshots().len(), 2);

    // After the write-once window expires, prune succeeds normally and
    // the expired ledger records are purged.
    let expired_at = now.saturating_sub(40 * 86_400_000);
    let mut expired = WormLedger::default();
    expired
        .lock(
            &policy,
            WormObjectKind::Manifest,
            &manifest,
            "b2",
            expired_at,
        )
        .expect("expired manifest lock");
    for slab_id in vault.slab_ids() {
        expired
            .lock(
                &policy,
                WormObjectKind::Slab,
                &slab_key(&slab_id),
                "b2",
                expired_at,
            )
            .expect("expired slab lock");
    }
    expired.save(&vault_dir).expect("save expired ledger");
    let report = vault
        .prune_with_policy(&retention)
        .expect("expired lock allows prune");
    assert_eq!(report.pruned_snapshots, 1);
    assert_eq!(vault.snapshots().len(), 1);
    let remaining = WormLedger::load(&vault_dir).expect("ledger").objects.len();
    assert_eq!(remaining, 0, "expired locks are purged after prune");

    // WORM audit reports eligible providers and lock state.
    let providers = vec![
        Provider {
            name: "b2".to_string(),
            failure_domain: "b2".to_string(),
            media: "object".to_string(),
            local: false,
            object_lock: true,
        },
        Provider {
            name: "local".to_string(),
            failure_domain: "local".to_string(),
            media: "local".to_string(),
            local: true,
            object_lock: false,
        },
    ];
    let audit = worm::audit_vault(&vault_dir, &policy, &providers, now).expect("audit");
    assert_eq!(audit.mode, ObjectLockMode::Compliance);
    assert_eq!(audit.retention_days, 30);
    assert_eq!(audit.eligible_providers, vec!["b2".to_string()]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn worm_refuses_gc_of_locked_tombstoned_slab_until_expiry() {
    let work = workdir("worm-gc");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("payload.bin"), noise(100_000, 7)).expect("payload");

    let t0 = 1_000_000_000_000u64;
    let clock = Arc::new(AtomicU64::new(t0));
    let mut vault = Vault::open(&vault_dir).expect("open");
    let clock_ref = Arc::clone(&clock);
    vault.set_clock(move || clock_ref.load(Ordering::SeqCst));
    vault
        .set_tier_config(TierConfig {
            hot_slabs: Some(0),
            cold_class: STORAGE_CLASS_COLD,
            horizons: Horizons {
                warm_days: 1,
                cold_days: 1,
            },
            max_retrieval_tier: None,
        })
        .expect("cold tier config");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("s1");
    std::fs::write(src.join("payload.bin"), noise(100_000, 8)).expect("payload2");
    vault
        .snapshot(&src, "s2", &SnapshotOptions::default())
        .expect("s2");

    let retention = RetentionPolicy {
        keep_latest: Some(1),
        ..RetentionPolicy::default()
    };
    let prune = vault.prune_with_policy(&retention).expect("prune");
    assert!(prune.tombstoned_slabs >= 1, "cold slabs tombstoned");
    let tombstones = vault.tombstones().expect("tombstones").tombstones;
    let due_total = tombstones.len();
    let policy = WormPolicy {
        mode: ObjectLockMode::Compliance,
        retention_days: 30,
        ..WormPolicy::default()
    };
    let mut ledger = WormLedger::default();
    for tombstone in &tombstones {
        let key = slab_key(&tombstone.slab_id().expect("slab id"));
        ledger
            .lock(&policy, WormObjectKind::Slab, &key, "b2", t0)
            .expect("lock slab");
    }
    ledger.save(&vault_dir).expect("save ledger");

    // Past the billable horizon (1 day) but inside the 30-day WORM
    // window: GC must refuse every locked slab.
    clock.store(t0 + 2 * 86_400_000, Ordering::SeqCst);
    let gc = vault.gc_execute().expect("gc");
    assert_eq!(gc.due_slabs as usize, due_total);
    assert_eq!(gc.reclaimed_slabs, 0);
    assert_eq!(gc.failed.len(), due_total);
    assert!(gc.failed[0].contains("object lock"));
    assert_eq!(
        vault.tombstones().expect("tomb").tombstones.len(),
        due_total
    );

    // Past the WORM window: GC reclaims and removes the tombstones.
    clock.store(t0 + 40 * 86_400_000, Ordering::SeqCst);
    let gc = vault.gc_execute().expect("gc after expiry");
    assert_eq!(gc.reclaimed_slabs as usize, due_total);
    assert!(gc.failed.is_empty(), "expected empty");
    assert!(
        vault.tombstones().expect("tomb").tombstones.is_empty(),
        "expected empty"
    );
    let _ = std::fs::remove_dir_all(&work);
}
