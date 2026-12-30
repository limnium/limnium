//! Acceptance tests for #248: executed tier transitions move bytes,
//! verify read-back hashes, update placement and tier state, remove
//! hot copies per policy, and warm-back performs the inverse fetch.

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::{
    HotCopyPolicy, ProviderConfig, ProviderEndpoint, ProviderTransport, SnapshotOptions, TierClass,
    TierPolicy, TierState, Vault, VaultConfig, WarmBackSelect,
};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("limnium-tier-exec-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 37 + seed as usize * 11 + 5) % 251) as u8)
        .collect()
}

fn two_providers(hot_root: &Path, cold_root: &Path) -> ProviderConfig {
    ProviderConfig {
        providers: vec![
            ProviderEndpoint {
                id: "b2".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: hot_root.to_path_buf(),
                },
                latency_ms: 0,
                storage_class: None,
            },
            ProviderEndpoint {
                id: "glacier-deep".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: cold_root.to_path_buf(),
                },
                latency_ms: 0,
                storage_class: None,
            },
        ],
        allow_archive: true,
        ..ProviderConfig::default()
    }
}

fn cold_objects(cold_root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = fs::read_dir(cold_root)
        .expect("cold root")
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().to_string(),
                fs::read(entry.path()).expect("cold object"),
            )
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn zero_day_config() -> VaultConfig {
    VaultConfig {
        tiers: TierPolicy {
            hot_days: 0,
            warm_days: 0,
        },
        ..VaultConfig::default()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn executed_tier_apply_moves_hot_to_cold_and_warm_back_restores() {
    let work = workdir("move");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let hot_root = work.join("provider-hot");
    let cold_root = work.join("provider-cold");
    fs::create_dir_all(&src).expect("src");
    let payload = pattern(300_000, 9);
    fs::write(src.join("data.bin"), &payload).expect("write");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    zero_day_config().save(&vault_dir).expect("vault.toml");
    vault
        .set_provider_config(&two_providers(&hot_root, &cold_root))
        .expect("provider config");
    let now = limnium_core::now_ms() + 60_000;
    let plan = vault.tier_plan_at(now).expect("plan");
    assert!(!plan.transitions.is_empty(), "{plan:?}");
    assert!(
        plan.transitions
            .iter()
            .all(|t| t.from == TierClass::Hot && t.to == TierClass::Cold),
        "{:?}",
        plan.transitions
    );
    let slab_count = plan.transitions.len();
    let slab_bytes: u64 = plan.transitions.iter().map(|t| t.bytes).sum();
    assert!(slab_bytes > 0);

    // Dry-run: projected transfer + storage costs, no mutation.
    let before_locators = vault.slab_locators();
    let hot_files_before: Vec<PathBuf> = vault
        .slab_paths()
        .expect("slab paths")
        .into_iter()
        .map(|(_, path)| path)
        .collect();
    assert_eq!(hot_files_before.len(), slab_count);
    let dry = vault.tier_apply_plan_at(now).expect("dry run");
    assert!(dry.dry_run);
    assert_eq!(dry.applied, 0);
    assert_eq!(dry.planned, slab_count);
    assert!(dry.complete, "{dry:?}");
    assert_eq!(dry.failures.len(), 0);
    assert_eq!(dry.transfers.len(), slab_count);
    assert!(
        dry.transfers
            .iter()
            .all(|t| t.provider.as_deref() == Some("glacier-deep")),
        "{:?}",
        dry.transfers
    );
    assert!(dry.projected.transfer_usd > 0.0, "{:?}", dry.projected);
    assert!(
        dry.projected.target_storage_usd > 0.0,
        "{:?}",
        dry.projected
    );
    assert!(dry.projected.total_usd > 0.0, "{:?}", dry.projected);
    assert_eq!(dry.projected.objects, slab_count as u64);
    assert_eq!(dry.projected.bytes, slab_bytes);
    assert!(
        dry.projected.storage_after_monthly_usd < dry.projected.storage_before_monthly_usd,
        "{:?}",
        dry.projected
    );
    assert_eq!(
        vault.slab_locators(),
        before_locators,
        "dry-run must not change placement"
    );
    assert!(
        !TierState::path(&vault_dir).exists(),
        "dry-run must not write tiers.json"
    );
    assert!(
        !cold_root.exists() || cold_objects(&cold_root).is_empty(),
        "dry-run transferred bytes"
    );
    assert!(hot_files_before.iter().all(|path| path.is_file()));

    // Execute: cold placement only, verified read-back, hot copies removed.
    let report = vault
        .tier_apply_execute_at(now, HotCopyPolicy::Remove)
        .expect("execute");
    assert!(!report.dry_run);
    assert!(report.complete, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(report.applied, slab_count);
    assert_eq!(report.planned, slab_count);
    for (slab_id, locators, storage_class) in vault.slab_locators() {
        assert_eq!(storage_class, Some(TierClass::Cold.storage_class()));
        assert!(
            locators
                .iter()
                .all(|uri| uri.starts_with("provider:glacier-deep/")),
            "cold placement only for {slab_id:?}: {locators:?}"
        );
    }
    assert!(
        vault.slab_paths().expect("slab paths").is_empty(),
        "hot copies removed"
    );
    for path in &hot_files_before {
        assert!(!path.exists(), "hot slab file still present: {path:?}");
    }
    let cold = cold_objects(&cold_root);
    assert_eq!(cold.len(), slab_count, "one cold object per slab");
    assert!(
        cold.iter().all(|(_, bytes)| !bytes.is_empty()),
        "cold objects carry slab bytes"
    );
    let state = TierState::load(&vault_dir).expect("tier state");
    assert_eq!(state.overrides.len(), slab_count);
    assert!(
        state
            .overrides
            .values()
            .all(|o| o.class == TierClass::Cold && o.previous == TierClass::Hot),
        "{:?}",
        state.overrides
    );

    // Idempotent re-run: no further transitions and no new transfers.
    let repeat = vault
        .tier_apply_execute_at(now, HotCopyPolicy::Remove)
        .expect("repeat execute");
    assert_eq!(repeat.applied, 0);
    assert_eq!(repeat.failures.len(), 0);
    assert!(repeat.complete);
    assert_eq!(
        repeat.plan.transitions.len(),
        0,
        "idempotent re-run has no transitions"
    );
    assert_eq!(cold_objects(&cold_root).len(), slab_count);

    // Restores are identical from cold placement only.
    let restored = work.join("restored-cold");
    vault
        .restore(1, None, &restored, false)
        .expect("restore from cold provider");
    assert_eq!(
        fs::read(restored.join("data.bin")).expect("restored bytes"),
        payload
    );

    // Warm-back dry-run: retrieval cost estimate, no mutation.
    let warm_dry = vault
        .warm_back_plan(&WarmBackSelect::All)
        .expect("warm-back plan");
    assert!(warm_dry.dry_run);
    assert_eq!(warm_dry.restored, 0);
    assert_eq!(warm_dry.planned, slab_count);
    assert!(warm_dry.estimated_retrieval_cost_usd > 0.0);
    assert!(
        TierState::load(&vault_dir).expect("state").overrides.len() == slab_count,
        "warm-back dry-run must not mutate tier state"
    );
    assert!(
        vault.slab_locators().iter().all(|(_, locators, _)| locators
            .iter()
            .all(|uri| uri.starts_with("provider:glacier-deep/"))),
        "warm-back dry-run must not change placement"
    );

    // Warm-back execute: inverse fetch to local sidecars, remote copies removed.
    let warm = vault
        .warm_back_execute(&WarmBackSelect::All, false)
        .expect("warm back");
    assert!(!warm.dry_run);
    assert!(warm.complete, "{warm:?}");
    assert!(warm.failures.is_empty(), "{warm:?}");
    assert_eq!(warm.restored, slab_count);
    assert_eq!(warm.planned, slab_count);
    assert!(warm
        .slabs
        .iter()
        .all(|s| s.from == TierClass::Cold && s.to == TierClass::Hot));
    assert!(warm.estimated_retrieval_cost_usd > 0.0);
    for (_, locators, storage_class) in vault.slab_locators() {
        assert_eq!(storage_class, None);
        assert!(
            locators.iter().all(|uri| uri.starts_with("file:")),
            "warm-back restores local placement: {locators:?}"
        );
    }
    assert_eq!(vault.slab_paths().expect("slab paths").len(), slab_count);
    assert!(
        cold_objects(&cold_root).is_empty(),
        "remote cold copies removed after local copy is durable"
    );
    assert!(
        TierState::load(&vault_dir)
            .expect("state")
            .overrides
            .is_empty(),
        "warm-back clears overrides"
    );
    let restored = work.join("restored-warm");
    vault
        .restore(1, None, &restored, false)
        .expect("restore warmed");
    assert_eq!(
        fs::read(restored.join("data.bin")).expect("restored bytes"),
        payload
    );
    let again = vault.tier_plan_at(now).expect("plan again");
    assert_eq!(again.transitions.len(), slab_count);
    let _ = fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn failing_target_provider_leaves_original_placement_and_data_intact() {
    let work = workdir("failure");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    let hot_root = work.join("provider-hot");
    // A regular file at the cold root makes the local-dir provider
    // fail every write (create_dir_all / write cannot descend into it).
    let blocked_root = work.join("provider-cold-blocked");
    fs::create_dir_all(&src).expect("src");
    let payload = pattern(120_000, 4);
    fs::write(src.join("data.bin"), &payload).expect("write");
    fs::write(&blocked_root, b"not a directory").expect("blocked root");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    zero_day_config().save(&vault_dir).expect("vault.toml");
    vault
        .set_provider_config(&two_providers(&hot_root, &blocked_root))
        .expect("provider config");
    let now = limnium_core::now_ms() + 60_000;
    let plan = vault.tier_plan_at(now).expect("plan");
    assert_ne!(plan.transitions.len(), 0, "{plan:?}");
    let slab_count = plan.transitions.len();

    let before_locators = vault.slab_locators();
    let local_contents: Vec<(PathBuf, Vec<u8>)> = vault
        .slab_paths()
        .expect("slab paths")
        .into_iter()
        .map(|(_, path)| {
            let bytes = fs::read(&path).expect("local slab");
            (path, bytes)
        })
        .collect();
    assert_eq!(local_contents.len(), slab_count);

    let report = vault
        .tier_apply_execute_at(now, HotCopyPolicy::Remove)
        .expect("execute reports failures");
    assert!(!report.complete);
    assert_eq!(report.applied, 0);
    assert_eq!(report.planned, slab_count);
    assert_eq!(report.failures.len(), slab_count, "{report:?}");
    for failure in &report.failures {
        assert_eq!(failure.provider.as_deref(), Some("glacier-deep"));
        assert!(failure.error.contains("glacier-deep"), "{failure:?}");
    }
    // Deterministic failure order matches the slab-key sorted plan.
    let failure_order: Vec<&str> = report
        .failures
        .iter()
        .map(|failure| failure.slab.as_str())
        .collect();
    let plan_order: Vec<&str> = plan
        .transitions
        .iter()
        .map(|transition| transition.slab.as_str())
        .collect();
    assert_eq!(failure_order, plan_order);

    assert_eq!(
        vault.slab_locators(),
        before_locators,
        "failed target leaves prior placement intact"
    );
    for (path, bytes) in &local_contents {
        assert!(path.is_file(), "hot copy lost: {path:?}");
        assert_eq!(&fs::read(path).expect("hot copy"), bytes);
    }
    assert!(
        TierState::load(&vault_dir)
            .expect("tier state")
            .overrides
            .is_empty(),
        "failed transitions must not record overrides"
    );
    assert!(vault
        .slab_paths()
        .expect("slab paths")
        .iter()
        .all(|(_, path)| path.is_file()));
    let restored = work.join("restored");
    vault
        .restore(1, None, &restored, false)
        .expect("restore after failure");
    assert_eq!(
        fs::read(restored.join("data.bin")).expect("restored bytes"),
        payload
    );
    assert_eq!(
        vault.tier_plan_at(now).expect("plan").transitions.len(),
        slab_count
    );
    let _ = fs::remove_dir_all(&work);
}
