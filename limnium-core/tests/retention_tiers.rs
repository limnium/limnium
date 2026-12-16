//! Acceptance tests for #18: exact GFS keep sets, per-path policies,
//! legal hold under aggressive pruning, and the reversible tier
//! transition schedule with its cost estimate.

use std::fs;
use std::path::PathBuf;

use limnium_core::{
    PathRule, RetentionPolicy, SnapshotOptions, TierClass, TierPolicy, Vault, VaultConfig,
    WarmBackSelect,
};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnium-retention-test-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

#[test]
fn per_path_rules_drive_prune_with_global_fallback() {
    let work = workdir("path-rules");
    let vault_dir = work.join("vault");
    let db_src = work.join("databases");
    let media_src = work.join("media");
    fs::create_dir_all(&db_src).expect("db tree");
    fs::create_dir_all(&media_src).expect("media tree");

    let mut vault = Vault::open(&vault_dir).expect("open");
    // Interleave two sources: seq 1,3,5 are databases; 2,4 are media.
    let turns: [(&std::path::Path, &[u8]); 5] = [
        (&db_src, b"db one"),
        (&media_src, b"media one"),
        (&db_src, b"db two"),
        (&media_src, b"media two"),
        (&db_src, b"db three"),
    ];
    for (i, (src, content)) in turns.iter().enumerate() {
        fs::write(src.join("data.bin"), content).expect("write");
        vault
            .snapshot(src, &format!("s{}", i + 1), &SnapshotOptions::default())
            .expect("snapshot");
    }

    // Global: keep only the latest snapshot of unmatched sources.
    // Databases rule: keep the newest 2 database snapshots.
    let policy = RetentionPolicy {
        keep_latest: Some(1),
        paths: vec![PathRule {
            path: "databases".to_string(),
            policy: RetentionPolicy {
                keep_latest: Some(2),
                ..RetentionPolicy::default()
            },
        }],
        ..RetentionPolicy::default()
    };

    let preview = vault.prune_preview(&policy).expect("preview");
    let delete: Vec<u64> = preview.delete.iter().map(|e| e.seq).collect();
    assert_eq!(delete, vec![1, 2], "delete: old db + old media");
    let keep: Vec<u64> = preview.keep.iter().map(|e| e.seq).collect();
    assert_eq!(keep, vec![3, 4, 5], "keep: 2 newest db + newest media");

    let report = vault.prune_with_policy(&policy).expect("prune");
    assert_eq!(report.pruned_snapshots, 2);
    let remaining: Vec<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
    assert_eq!(remaining, vec![3, 4, 5]);

    // The kept database snapshot still restores byte-exact.
    let restored = work.join("restored");
    vault
        .restore(3, None, &restored, false)
        .expect("restore kept db snapshot");
    assert_eq!(
        fs::read(restored.join("data.bin")).expect("restored bytes"),
        b"db two"
    );
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn legal_held_snapshot_survives_aggressive_pruning() {
    let work = workdir("legal-hold");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let payloads: Vec<Vec<u8>> = (0u8..4).map(|i| pattern(40_000, i + 1)).collect();
    for (i, data) in payloads.iter().enumerate() {
        fs::write(src.join("data.bin"), data).expect("write");
        vault
            .snapshot(&src, &format!("s{}", i + 1), &SnapshotOptions::default())
            .expect("snapshot");
    }

    // Aggressive policy: keep nothing by bucket or floor; only the
    // legal hold on seq 1 survives.
    let policy = RetentionPolicy {
        keep_latest: Some(0),
        hold: vec![1],
        ..RetentionPolicy::default()
    };
    let keep = limnium_core::keep_set(vault.snapshots(), &policy, limnium_core::now_ms());
    assert_eq!(
        keep.into_iter().collect::<Vec<_>>(),
        vec![1],
        "only the legal hold survives"
    );

    let report = vault.prune_with_policy(&policy).expect("prune");
    assert_eq!(report.pruned_snapshots, 3, "{report:?}");
    let remaining: Vec<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
    assert_eq!(
        remaining,
        vec![1],
        "legal-held snapshot kept: {remaining:?}"
    );

    let restored = work.join("held");
    vault
        .restore(1, None, &restored, false)
        .expect("held snapshot restores");
    assert_eq!(
        fs::read(restored.join("data.bin")).expect("held bytes"),
        payloads[0]
    );
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn tier_schedule_apply_and_warm_back_round_trip() {
    let work = workdir("tiers");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("data.bin"), pattern(200_000, 3)).expect("write");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let slab_bytes_before = vault.status().expect("status").slab_bytes;

    // Zero-day horizons make every slab immediately cold-eligible so
    // the test is deterministic regardless of wall-clock time.
    let config = VaultConfig {
        tiers: TierPolicy {
            hot_days: 0,
            warm_days: 0,
        },
        ..VaultConfig::default()
    };
    config.save(&vault_dir).expect("write vault.toml");

    let now = limnium_core::now_ms() + 60_000;
    let plan = vault.tier_plan_at(now).expect("tier plan");
    assert!(!plan.transitions.is_empty(), "{plan:?}");
    assert!(
        plan.transitions
            .iter()
            .all(|t| t.from == TierClass::Hot && t.to == TierClass::Cold),
        "fresh slabs transition hot -> cold: {:?}",
        plan.transitions
    );
    assert_eq!(plan.horizons.len(), 3, "per-class horizons visible");
    assert_eq!(plan.horizons[0].class, TierClass::Hot);
    assert_eq!(plan.horizons[0].max_age_days, Some(0));
    assert!(
        plan.projected.after_monthly_usd < plan.projected.before_monthly_usd,
        "cold storage projects cheaper: {:?}",
        plan.projected
    );

    // The schedule is visible in status.
    let status = vault.status().expect("status");
    assert_eq!(status.tiers.policy.hot_days, 0);
    assert_eq!(status.tiers.policy.warm_days, 0);
    assert_eq!(status.tiers.horizons.len(), 3);
    assert_eq!(status.tiers.totals.hot_slabs, status.slabs as u64);
    assert_eq!(status.vault_config.tiers.hot_days, 0);

    let applied = vault.tier_apply_at(now).expect("tier apply");
    assert_eq!(applied.applied, applied.plan.transitions.len());
    assert_eq!(applied.applied, plan.transitions.len());
    let status = vault.status().expect("status after apply");
    assert_eq!(status.tiers.totals.cold_slabs, status.slabs as u64);
    assert_eq!(status.tiers.totals.hot_slabs, 0);
    assert!(
        status.tiers.projected_monthly_usd < plan.projected.before_monthly_usd,
        "applied effective class projects colder"
    );
    assert_eq!(
        status.slab_bytes, slab_bytes_before,
        "tiers.json is metadata and never counts as slab bytes"
    );
    assert!(
        limnium_core::TierState::path(&vault_dir).is_file(),
        "tier state written"
    );

    // Re-planning after apply is a no-op (already in the target class).
    let repeat = vault.tier_plan_at(now).expect("repeat plan");
    assert!(repeat.transitions.is_empty(), "{:?}", repeat.transitions);

    // Warm-back restores the previous class and prints a cost estimate.
    let warm = vault.warm_back(&WarmBackSelect::All).expect("warm back");
    assert_eq!(warm.restored, applied.applied);
    assert!(
        warm.estimated_retrieval_cost_usd > 0.0,
        "cold retrieval has a positive estimate: {}",
        warm.estimated_retrieval_cost_usd
    );
    assert!(
        warm.slabs
            .iter()
            .all(|s| s.from == TierClass::Cold && s.to == TierClass::Hot),
        "warm-back restores previous class: {:?}",
        warm.slabs
    );
    let status = vault.status().expect("status after warm-back");
    assert_eq!(status.tiers.totals.hot_slabs, status.slabs as u64);
    assert_eq!(status.tiers.totals.cold_slabs, 0);

    // Reversible: the same transition plan is available again.
    let again = vault.tier_plan_at(now).expect("plan after warm-back");
    assert_eq!(again.transitions.len(), applied.applied);
    let _ = fs::remove_dir_all(&work);
}
