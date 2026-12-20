//! Cross-cloud object layer (#20): a vault spanning two providers,
//! egress-aware replica routing with fallback, and a two-provider cost
//! bill that matches a hand-computed total within 5%.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::cost::{CostConfig, PriceBook, ProviderPricing, StorageClass};
use limnium_core::provider_route::{
    ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-provider-route-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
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

fn pricing(
    id: &str,
    storage_per_tb_month: f64,
    egress_per_tb: f64,
    put_per_1k: f64,
) -> ProviderPricing {
    ProviderPricing {
        id: id.to_string(),
        name: format!("Provider {id}"),
        tier: StorageClass::Hot,
        storage_per_tb_month,
        egress_per_tb,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 0,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: put_per_1k,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: String::new(),
    }
}

struct Fixture {
    work: PathBuf,
    vault_dir: PathBuf,
    root_a: PathBuf,
    root_b: PathBuf,
    original: Vec<u8>,
    vault: Vault,
    slabs: usize,
}

/// Two providers: `prov-a` bills paid egress ($100/TB) and is
/// expensive to read; `prov-b` is free-egress. Explicit price table
/// ($4/TB-month vs $8/TB-month storage) lives in `cost.json`.
fn fixture(name: &str, file_len: usize) -> Fixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let root_a = work.join("providers/prov-a/slabs");
    let root_b = work.join("providers/prov-b/slabs");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");

    let cost = CostConfig {
        providers: vec![
            pricing("prov-a", 4.0, 100.0, 0.01),
            pricing("prov-b", 8.0, 0.0, 0.02),
        ],
        ..CostConfig::default()
    };
    cost.save(&vault_dir).expect("save cost config");
    let providers = ProviderConfig {
        providers: vec![
            ProviderEndpoint {
                id: "prov-a".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: root_a.clone(),
                },
                latency_ms: 5,
                storage_class: None,
            },
            ProviderEndpoint {
                id: "prov-b".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: root_b.clone(),
                },
                latency_ms: 10,
                storage_class: None,
            },
        ],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    providers.save(&vault_dir).expect("save providers");

    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = noise(file_len, 11);
    std::fs::write(src.join("data.bin"), &original).expect("data.bin");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let slabs = vault.slab_ids().len();
    assert!(slabs > 0, "snapshot must write at least one slab");
    let report = vault
        .place_provider_replicas(&["prov-a".to_string(), "prov-b".to_string()])
        .expect("place replicas");
    assert_eq!(report.slabs, slabs as u64);
    assert_eq!(report.replicas_written, slabs as u64 * 2);

    let objects_a = std::fs::read_dir(&root_a)
        .expect("prov-a dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .count();
    let objects_b = std::fs::read_dir(&root_b)
        .expect("prov-b dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .count();
    assert_eq!(objects_a, slabs, "one replica object per slab on prov-a");
    assert_eq!(objects_b, slabs, "one replica object per slab on prov-b");

    Fixture {
        work,
        vault_dir,
        root_a,
        root_b,
        original,
        vault,
        slabs,
    }
}

fn remove_provider_objects(root: &Path) {
    let entries = std::fs::read_dir(root).expect("provider dir");
    let mut removed = 0usize;
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            std::fs::remove_file(entry.path()).expect("remove replica");
            removed += 1;
        }
    }
    assert!(removed > 0, "expected at least one replica object to break");
}

#[test]
fn restore_routes_to_cheaper_provider_and_falls_back_when_it_breaks() {
    let mut f = fixture("routing", 180_000);
    // Every slab now carries locators for both providers.
    let locators: Vec<String> = f
        .vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert!(
        locators.iter().any(|u| u.starts_with("provider:prov-a/")),
        "prov-a replica locator recorded: {locators:?}"
    );
    assert!(
        locators.iter().any(|u| u.starts_with("provider:prov-b/")),
        "prov-b replica locator recorded: {locators:?}"
    );

    // First restore: prov-b has zero egress and prov-a pays $100/TB,
    // so the routed read must come from prov-b — not from prov-a and
    // not from the local vault file fallback.
    let dest_b = f.work.join("restore-b");
    let report = f.vault.restore(1, None, &dest_b, true).expect("restore 1");
    assert!(report.files >= 1, "restored the file");
    assert_eq!(
        std::fs::read(dest_b.join("data.bin")).expect("restored data.bin"),
        f.original
    );
    let stats = f.vault.provider_stats();
    let b = stats.get("prov-b").cloned().unwrap_or_default();
    let a = stats.get("prov-a").cloned().unwrap_or_default();
    assert!(
        b.requests > 0 && b.bytes_fetched > 0,
        "prov-b must serve the restore: {b:?}"
    );
    assert_eq!(a.requests, 0, "prov-a must not be read: {a:?}");
    assert_eq!(a.bytes_fetched, 0, "prov-a fetched zero bytes: {a:?}");
    assert_eq!(
        f.vault.provider_ledger().egressed_bytes.get("prov-b"),
        Some(&b.bytes_fetched),
        "fetched bytes are charged to the egress ledger"
    );

    // Break the expensive-to-read (expensive egress) provider; the
    // restore must fall back to the paid replica and stay byte-exact.
    remove_provider_objects(&f.root_b);
    f.vault
        .hydration_cache()
        .clear()
        .expect("clear hydration cache");
    let before = f.vault.provider_stats();
    let dest_a = f.work.join("restore-a");
    f.vault.restore(1, None, &dest_a, true).expect("restore 2");
    assert_eq!(
        std::fs::read(dest_a.join("data.bin")).expect("restored data.bin"),
        f.original
    );
    let after = f.vault.provider_stats();
    let b_after = after.get("prov-b").cloned().unwrap_or_default();
    let a_after = after.get("prov-a").cloned().unwrap_or_default();
    let b_before = before.get("prov-b").cloned().unwrap_or_default();
    let a_before = before.get("prov-a").cloned().unwrap_or_default();
    assert!(
        b_after.failures > b_before.failures,
        "prov-b failure recorded: before {b_before:?} after {b_after:?}"
    );
    assert!(
        a_after.requests > a_before.requests && a_after.bytes_fetched > a_before.bytes_fetched,
        "prov-a served the fallback read: before {a_before:?} after {a_after:?}"
    );
    assert!(!f.root_a.exists() || std::fs::read_dir(&f.root_a).expect("dir").count() > 0);
    // The second path still leaves the ledger traceable.
    let ledger = f.vault.provider_ledger();
    assert_eq!(
        ledger.egressed_bytes.get("prov-a"),
        Some(&a_after.bytes_fetched),
        "fallback bytes are charged to prov-a"
    );
    let _ = f.vault_dir;
}

#[test]
fn two_provider_vault_cost_matches_hand_computed_bill_within_five_percent() {
    let f = fixture("cost", 1_500_000);
    let now = 1_797_422_400_000u64; // 2026-12-16 12:00 UTC (50% of month)
    let report = f.vault.costs_at(now).expect("costs");
    assert_eq!(report.snapshot, Some(1));
    assert_eq!(
        report.tiers.len(),
        2,
        "one spend row per provider replica: {:?}",
        report.tiers
    );
    let row_a = report
        .tiers
        .iter()
        .find(|row| row.provider == "prov-a")
        .expect("prov-a row");
    let row_b = report
        .tiers
        .iter()
        .find(|row| row.provider == "prov-b")
        .expect("prov-b row");
    assert_eq!(row_a.tier, StorageClass::Hot);
    assert_eq!(row_b.tier, StorageClass::Hot);
    assert!(row_a.slabs >= 1, "prov-a slab count: {row_a:?}");
    assert!(row_b.slabs >= 1, "prov-b slab count: {row_b:?}");

    // Hand-computed bill with the explicit price table:
    // prov-a: stored × $4/TB-month + slabs × $0.01/1k PUTs
    // prov-b: stored × $8/TB-month + slabs × $0.02/1k PUTs
    let stored = report.stored_bytes as f64;
    let slabs_a = row_a.slabs as f64;
    let slabs_b = row_b.slabs as f64;
    let hand_a = stored / 1e12 * 4.0 + slabs_a / 1_000.0 * 0.01;
    let hand_b = stored / 1e12 * 8.0 + slabs_b / 1_000.0 * 0.02;
    let hand_total = hand_a + hand_b;
    assert!(
        (row_a.bytes as f64 - stored).abs() <= stored * 0.05,
        "prov-a bills the mirrored stored bytes: {} vs {stored}",
        row_a.bytes
    );
    assert!(
        (row_b.bytes as f64 - stored).abs() <= stored * 0.05,
        "prov-b bills the mirrored stored bytes: {} vs {stored}",
        row_b.bytes
    );
    assert!(
        (row_a.month_usd - hand_a).abs() <= hand_a * 0.05,
        "prov-a ${} vs hand-computed ${hand_a}",
        row_a.month_usd
    );
    assert!(
        (row_b.month_usd - hand_b).abs() <= hand_b * 0.05,
        "prov-b ${} vs hand-computed ${hand_b}",
        row_b.month_usd
    );
    assert!(
        (report.monthly_usd - hand_total).abs() <= hand_total * 0.05,
        "monthly ${} vs hand-computed ${hand_total} (within 5%)",
        report.monthly_usd
    );
    assert!(
        (report.projected_month_usd - report.monthly_usd).abs() < 1e-12,
        "projection equals the monthly bill"
    );
    assert!(
        report.warnings.is_empty(),
        "no local-storage warnings for priced providers: {:?}",
        report.warnings
    );

    // The priced summary traces every dollar back to bytes × price.
    let sum_lines: f64 = report.tiers.iter().map(|row| row.month_usd).sum();
    assert!(
        (sum_lines - report.monthly_usd).abs() < 1e-12,
        "tier rows sum to the monthly bill"
    );
    // And both providers are actually configured/authored by the vault.
    let config = f.vault.provider_config().expect("provider config");
    assert_eq!(config.providers.len(), 2);
    let mut map = BTreeMap::new();
    map.insert("prov-a", f.root_a.clone());
    map.insert("prov-b", f.root_b.clone());
    for endpoint in &config.providers {
        let ProviderTransport::LocalDir { root } = &endpoint.transport else {
            panic!("expected local-dir transport for {}", endpoint.id);
        };
        assert_eq!(Some(root), map.get(endpoint.id.as_str()));
    }
    assert!(f.slabs >= 1);
}

/// Provider transfer limits configured in providers.json (`limits`,
/// #97) are loaded with the config and throttle provider uploads.
#[test]
fn provider_limits_throttle_uploads_from_config() {
    let work = workdir("provider-limits");
    let root = work.join("provider");
    std::fs::create_dir_all(&root).expect("provider root");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "prov-a".to_string(),
            transport: ProviderTransport::LocalDir { root },
            latency_ms: 0,
            storage_class: None,
        }],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig {
            upload_bps: Some(100_000),
            download_bps: None,
            burst_bytes: Some(1_000),
            pause_windows: Vec::new(),
        },
    };
    config.save(&vault_dir).expect("save providers");
    let loaded = ProviderConfig::load(&vault_dir).expect("load providers");
    assert_eq!(loaded.limits.upload_bps, Some(100_000));
    let book = limnium_core::PriceBook::default_2026();
    let router =
        limnium_core::provider_route::ProviderRouter::from_config(&vault_dir, &loaded, &book)
            .expect("router");
    let payload = vec![0u8; 5_000];
    let started = std::time::Instant::now();
    router
        .write_object("prov-a", "obj.bin", &payload)
        .expect("write object");
    let elapsed = started.elapsed();
    // (5000 - 1000 burst) / 100000 B/s = 40 ms.
    assert!(
        elapsed >= std::time::Duration::from_millis(25),
        "provider upload throttle not applied: {elapsed:?}"
    );
    assert_eq!(
        std::fs::read(work.join("provider/obj.bin")).expect("written object"),
        payload
    );
}

#[test]
fn https_http_provider_reads_use_tls() {
    let mock = common::MockS3::start_tls();
    let payload = noise(512, 23);
    // The S3 mock serves plain object GET (with Range support) for the
    // configured bucket/key, so it doubles as the HTTPS range endpoint.
    mock.put_object("limnium-test", "slabs/obj.bin", &payload);
    common::trust_test_tls_ca();

    let vault_dir = workdir("https-http");
    let config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "r2".to_string(),
            transport: ProviderTransport::Http {
                base_url: format!("{}/limnium-test/slabs", mock.endpoint()),
                ca_file: None,
                client_cert: None,
                client_key: None,
            },
            latency_ms: 0,
            storage_class: None,
        }],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    config.validate().expect("https provider config accepted");
    let book = PriceBook::default_2026();
    let router = ProviderRouter::from_config(&vault_dir, &config, &book).expect("router");
    let locators = vec!["provider:r2/obj.bin".to_string()];

    let full = router
        .fetch(&locators, None, None, false)
        .expect("full fetch")
        .expect("route");
    assert_eq!(full.provider, "r2");
    assert_eq!(full.bytes, payload);

    let range = router
        .fetch(&locators, Some((100, 48)), None, false)
        .expect("range fetch")
        .expect("route");
    assert_eq!(range.provider, "r2");
    assert_eq!(range.bytes, payload[100..148]);

    let missing = router.fetch(&["provider:r2/missing.bin".to_string()], None, None, false);
    assert!(
        missing.is_err(),
        "missing object over HTTPS fails: {missing:?}"
    );

    let requests = mock.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.range.as_deref() == Some("bytes=100-147")),
        "ranged GET over TLS recorded: {requests:?}"
    );
    let _ = std::fs::remove_dir_all(&vault_dir);
}
