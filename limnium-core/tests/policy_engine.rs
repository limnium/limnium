//! Acceptance tests for #114: the declarative policy document,
//! validation/guardrails, legacy-config migration, and deterministic
//! what-if projection against the shared cost model.

use std::path::{Path, PathBuf};

use limnium_core::cost::{CostConfig, PriceBook, DEFAULT_SLAB_BYTES};
use limnium_core::policy::{
    migrate_from_vault, resolve_policy, PlanOptions, Policy, PolicyOrigin, TierBytes,
};
use limnium_core::redundancy::{
    self, ObjectLockMode, ObjectLockPolicy, Provider, RedundancyConfig, Topology,
};
use limnium_core::{RetentionPolicy, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-policy-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn write_json(path: &Path, value: &serde_json::Value) {
    std::fs::write(path, serde_json::to_string_pretty(&value).expect("json")).expect("write");
}

#[test]
fn defaults_are_valid_and_deterministic() {
    let policy = Policy::default();
    policy.validate().expect("defaults valid");
    let first = policy.to_json().expect("canonical json");
    let second = Policy::parse(&first)
        .expect("parse canonical")
        .to_json()
        .expect("canonical json");
    assert_eq!(first, second);
    assert!(first.contains("\"version\": 1"));
    assert!(first.contains("\"manifests_hot_only\": true"));
    assert!(first.contains("\"dry_run_destructive\": true"));
}

#[test]
fn validation_enforces_guardrails_and_secret_hygiene() {
    // Manifests/index must never be priced on a retrieval-class tier.
    let text = serde_json::json!({
        "version": 1,
        "placement": { "tier_providers": { "hot": "glacier-deep" } }
    })
    .to_string();
    let error = Policy::parse(&text).expect_err("retrieval-class hot tier");
    assert!(error.to_string().contains("manifests"));

    // manifests_hot_only cannot be disabled.
    let text = serde_json::json!({
        "version": 1,
        "guardrails": { "manifests_hot_only": false }
    })
    .to_string();
    assert!(Policy::parse(&text).is_err());

    // Cost caps must be finite and non-negative.
    let text = serde_json::json!({
        "version": 1,
        "guardrails": { "monthly_cost_cap_usd": -5.0 }
    })
    .to_string();
    assert!(Policy::parse(&text).is_err());

    // Unknown fields and unsupported versions are rejected loudly.
    let text = serde_json::json!({ "version": 1, "mystery": 1 }).to_string();
    let error = Policy::parse(&text).expect_err("unknown field");
    assert!(error.to_string().contains("mystery"));
    let text = serde_json::json!({ "version": 9 }).to_string();
    assert!(Policy::parse(&text).is_err());

    // Secrets must be references, never inline material.
    let text = serde_json::json!({
        "version": 1,
        "cloud_sync": {
            "enabled": true,
            "endpoint": "http://localhost:7878",
            "token_ref": "super-secret-token"
        }
    })
    .to_string();
    assert!(Policy::parse(&text).is_err());
    let text = serde_json::json!({
        "version": 1,
        "cloud_sync": {
            "enabled": true,
            "endpoint": "https://user:pass@example.test",
            "token_ref": "env:LIMNIUM_TOKEN"
        }
    })
    .to_string();
    assert!(Policy::parse(&text).is_err());
    let text = serde_json::json!({
        "version": 1,
        "cloud_sync": {
            "enabled": true,
            "endpoint": "http://localhost:7878",
            "token_ref": "env:LIMNIUM_TOKEN"
        }
    })
    .to_string();
    Policy::parse(&text).expect("reference is valid");

    // WORM mode requires an object-lock-capable provider when placement
    // providers are declared.
    let text = serde_json::json!({
        "version": 1,
        "worm": { "mode": "compliance", "retention_days": 30 },
        "placement": {
            "providers": [{
                "name": "b2",
                "failure_domain": "b2",
                "media": "object",
                "local": false,
                "object_lock": false
            }]
        }
    })
    .to_string();
    let error = Policy::parse(&text).expect_err("no object-lock provider");
    assert!(error.to_string().contains("object-lock"));
}

#[test]
#[allow(clippy::too_many_lines)] // end-to-end migration assertion matrix
fn migrates_existing_daemon_tier_cost_and_redundancy_configs() {
    let dir = workdir("migrate");
    // vault.toml: tier age schedule (hot -> warm -> cold).
    std::fs::write(
        dir.join("vault.toml"),
        "[vault]\nband_target_bytes = 62914560\nlocator_class = \"local\"\n\
         encryption_profile = \"none\"\n\n[tiers]\nhot_days = 3\nwarm_days = 14\n",
    )
    .expect("vault.toml");
    write_json(
        &dir.join("daemon.json"),
        &serde_json::json!({
            "sources": [{ "path": "/data/docs", "tag": "docs" }],
            "rpo_secs": 600,
            "retention": { "daily": 7, "hold": [3] },
            "power_policy": "ac-only",
            "signing_key": "/keys/sign.pem",
            "identity_key": "/keys/id.pem"
        }),
    );
    write_json(
        &dir.join("tier.json"),
        &serde_json::json!({
            "hot_slabs": 2,
            "cold_class": 2,
            "horizons": { "warm_days": 60, "cold_days": 120 },
            "max_retrieval_tier": "cold"
        }),
    );
    write_json(
        &dir.join("cost.json"),
        &serde_json::json!({
            "providers": [],
            "tier_providers": { "hot": "b2", "cold": "glacier-deep" }
        }),
    );
    let redundancy_config = RedundancyConfig {
        version: 1,
        providers: vec![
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
        ],
        topology: Topology::Mirror { replicas: 2 },
        object_lock: ObjectLockPolicy {
            mode: ObjectLockMode::Compliance,
            retention_days: 30,
        },
        placements: Vec::new(),
    };
    redundancy::save_config(&dir, &redundancy_config).expect("redundancy.json");
    let daemon_before = std::fs::read_to_string(dir.join("daemon.json")).expect("daemon before");

    let migration = migrate_from_vault(&dir).expect("migrate");
    let policy = &migration.policy;
    assert_eq!(policy.sources.len(), 1);
    assert_eq!(policy.sources[0].path, PathBuf::from("/data/docs"));
    assert_eq!(policy.sources[0].tag, "docs");
    assert_eq!(policy.schedule.rpo_secs, 600);
    assert_eq!(policy.schedule.power_policy, "ac-only");
    assert_eq!(policy.retention.daily, Some(7));
    assert_eq!(policy.retention.hold, vec![3]);
    assert_eq!(
        policy.encryption.signing_key.as_deref(),
        Some(Path::new("/keys/sign.pem"))
    );
    assert_eq!(
        policy.encryption.identity_key.as_deref(),
        Some(Path::new("/keys/id.pem"))
    );
    assert!(policy.encryption.encrypt);
    assert_eq!(policy.tiers.hot_days, 3);
    assert_eq!(policy.tiers.warm_days, 14);
    assert_eq!(policy.tiers.hot_slabs, Some(2));
    assert_eq!(policy.tiers.billable_horizons.warm_days, 60);
    assert_eq!(policy.tiers.billable_horizons.cold_days, 120);
    assert_eq!(
        policy.guardrails.max_retrieval_tier,
        Some(limnium_core::RetrievalTier::Cold)
    );
    assert_eq!(
        policy.tier_config().max_retrieval_tier,
        Some(limnium_core::RetrievalTier::Cold)
    );
    assert_eq!(
        policy
            .placement
            .tier_providers
            .get("hot")
            .map(String::as_str),
        Some("b2")
    );
    assert_eq!(
        policy
            .placement
            .tier_providers
            .get("cold")
            .map(String::as_str),
        Some("glacier-deep")
    );
    assert_eq!(
        policy.placement.topology,
        Some(Topology::Mirror { replicas: 2 })
    );
    assert_eq!(policy.worm.mode, ObjectLockMode::Compliance);
    assert_eq!(policy.worm.retention_days, 30);
    assert_eq!(
        migration.report.files,
        vec![
            "cost.json".to_string(),
            "daemon.json".to_string(),
            "redundancy.json".to_string(),
            "tier.json".to_string(),
            "vault.toml".to_string(),
        ]
    );

    // Resolution is non-destructive: no policy.json appears and legacy
    // files are untouched.
    let resolved = resolve_policy(&dir).expect("resolve");
    assert_eq!(resolved.source, PolicyOrigin::Migrated);
    assert_eq!(&resolved.policy, policy);
    assert!(!policy_path(&dir).exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("daemon.json")).expect("daemon after"),
        daemon_before
    );

    // Once written, policy.json wins.
    policy.save(&dir).expect("save policy");
    let resolved = resolve_policy(&dir).expect("resolve file");
    assert_eq!(resolved.source, PolicyOrigin::File);
    assert!(resolved.migration.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

fn policy_path(dir: &Path) -> PathBuf {
    dir.join("policy.json")
}

#[test]
fn plan_matches_hand_computed_cost_model_numbers() {
    // Flat 1 TB hot on B2 for one year (horizons longer than the
    // projection keep every byte hot).
    let mut policy = Policy::default();
    policy.tiers.hot_days = 400;
    policy.tiers.warm_days = 400;
    policy
        .placement
        .tier_providers
        .insert("hot".to_string(), "b2".to_string());
    let options = PlanOptions {
        years: 1,
        now_ms: 1_797_422_400_000,
        current: TierBytes {
            hot: 1_000_000_000_000,
            warm: 0,
            cold: 0,
        },
        annual_growth_bytes: 0,
        annual_restore_bytes: 0,
        slab_bytes: DEFAULT_SLAB_BYTES,
        snapshot_interval_secs: 86_400,
    };
    let projection = policy.plan(&options).expect("plan");
    let slabs = 1_000_000_000_000u64.div_ceil(DEFAULT_SLAB_BYTES);
    let expected_monthly = 6.0 + slabs as f64 / 1_000.0 * 0.005;
    assert!(
        (projection.final_monthly_cost_usd - expected_monthly).abs() < 1e-5,
        "projected {} vs expected {expected_monthly}",
        projection.final_monthly_cost_usd
    );
    assert!((projection.total_horizon_cost_usd - expected_monthly * 12.0).abs() < 1e-4);
    assert_eq!(projection.final_stored_bytes, 1_000_000_000_000);
    assert_eq!(projection.final_tier_bytes.hot, 1_000_000_000_000);
    assert!(projection.restore.full_restore_usd.abs() < 1e-12);
    // Price book override is honoured.
    let book = policy.price_book();
    assert_eq!(book.provider("b2").map(|row| row.id.as_str()), Some("b2"));
    assert!(PriceBook::default_2026().provider("r2").is_some());

    // Cold-tier restore cost: Glacier Deep Archive = $20/TB retrieval
    // + $92/TB egress = $112/TB.
    let mut cold = Policy::default();
    cold.placement
        .tier_providers
        .insert("cold".to_string(), "glacier-deep".to_string());
    let options = PlanOptions {
        years: 1,
        now_ms: 1_797_422_400_000,
        current: TierBytes {
            hot: 0,
            warm: 0,
            cold: 1_000_000_000_000,
        },
        ..PlanOptions::default()
    };
    let projection = cold.plan(&options).expect("cold plan");
    let cold_per_tb = projection
        .restore
        .cold_restore_per_tb_usd
        .expect("cold restore price");
    assert!((cold_per_tb - 112.0).abs() < 1e-6, "got {cold_per_tb}");
    assert!((projection.restore.full_restore_usd - 112.0).abs() < 1e-6);
    assert_eq!(projection.restore.rto_worst_case, "12-48 h".to_string());
}

#[test]
fn plan_projects_growth_retention_guardrails_deterministically() {
    let mut policy = Policy {
        retention: RetentionPolicy {
            daily: Some(7),
            monthly: Some(12),
            keep_latest: Some(3),
            ..RetentionPolicy::default()
        },
        ..Policy::default()
    };
    policy
        .placement
        .tier_providers
        .insert("hot".to_string(), "b2".to_string());
    policy
        .placement
        .tier_providers
        .insert("cold".to_string(), "glacier-deep".to_string());
    policy.sources.push(limnium_core::policy::PolicySource {
        path: PathBuf::from("/data"),
        tag: "data".to_string(),
        enabled: true,
        linux: None,
        windows: None,
    });
    policy.guardrails.monthly_cost_cap_usd = Some(100.0);
    policy.guardrails.restore_cost_approval_usd = Some(500.0);
    let options = PlanOptions {
        years: 3,
        now_ms: 1_797_422_400_000,
        current: TierBytes {
            hot: 100_000_000_000,
            warm: 0,
            cold: 900_000_000_000,
        },
        annual_growth_bytes: 500_000_000_000,
        annual_restore_bytes: 10_000_000_000,
        ..PlanOptions::default()
    };
    let projection = policy.plan(&options).expect("plan");
    assert_eq!(projection.yearly.len(), 3);
    assert_eq!(
        projection.final_stored_bytes,
        1_000_000_000_000 + 3 * 500_000_000_000
    );
    assert_eq!(
        projection.yearly.last().map(|year| year.stored_bytes),
        Some(projection.final_stored_bytes)
    );
    // Cold bytes inherit the glacier-deep restore/egress costs; the
    // annual restore volume is priced.
    assert!(projection.restore.full_restore_usd > 0.0);
    assert!(projection.restore.annual_restore_usd > 0.0);
    assert!(
        projection.guardrails.ok,
        "within caps: {:?}",
        projection.guardrails.violations
    );
    // Retention simulation: daily+monthly buckets keep a bounded set,
    // older snapshots are pruned, and the oldest kept snapshot is old.
    assert_eq!(projection.retention.simulated_snapshots, 3 * 365);
    assert!(projection.retention.snapshots_kept > 0);
    assert!(projection.retention.snapshots_pruned > 0);
    assert!(projection.retention.snapshots_kept < 60);
    assert!(projection.retention.oldest_kept_age_days.unwrap_or(0) >= 300);
    assert_eq!(projection.retention.years.len(), 3);

    // Byte-identical across runs.
    let again = policy.plan(&options).expect("plan again");
    assert_eq!(
        serde_json::to_string(&projection).expect("json"),
        serde_json::to_string(&again).expect("json")
    );

    // A tight cap is a guardrail violation that `enforce_guardrails`
    // refuses.
    let mut capped = policy.clone();
    capped.guardrails.monthly_cost_cap_usd = Some(0.01);
    let projected = capped.plan(&options).expect("capped plan");
    assert!(!projected.guardrails.ok);
    assert!(!projected.guardrails.within_cost_cap);
    assert!(projected
        .guardrails
        .violations
        .iter()
        .any(|violation| violation.code == "monthly-cost-cap"));
    let refusal = capped
        .enforce_guardrails(&projected)
        .expect_err("guardrail refusal");
    assert!(matches!(refusal, VaultError::PolicyRefused(_)));
}

#[test]
fn migration_maps_legacy_cost_config_verbatim() {
    let dir = workdir("cost-map");
    let mut cost = CostConfig::default();
    cost.tier_providers
        .insert("warm".to_string(), "glacier-instant".to_string());
    cost.save(&dir).expect("cost.json");
    let migration = migrate_from_vault(&dir).expect("migrate");
    assert_eq!(
        migration
            .policy
            .placement
            .tier_providers
            .get("warm")
            .map(String::as_str),
        Some("glacier-instant")
    );
    let _ = std::fs::remove_dir_all(&dir);
}
