//! Vault cost accounting (#20, #59): per-tier stored bytes from the
//! engine's `stored_size_summary` × the vault's price config, and
//! cold-byte hints in the restore listing.

use std::path::{Path, PathBuf};

use limnifs_core::slab_hints::STORAGE_CLASS_COLD;
use limnium_core::cost::{month_elapsed_fraction, CostConfig, StorageClass};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cost-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

fn with_haiku(src: &Path) {
    std::fs::create_dir_all(src).expect("src tree");
    std::fs::write(src.join("photo.bin"), pattern(300_000, 1)).expect("photo");
    std::fs::write(src.join("notes.txt"), b"the lake remembers").expect("notes");
}

#[test]
fn vault_costs_match_a_hand_computed_bill_within_five_percent() {
    let work = workdir("hand-bill");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    with_haiku(&src);

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snap");

    // Empty config: local storage, $0 — honest for a local-only vault.
    let report = vault.costs().expect("costs default");
    assert_eq!(report.snapshot, Some(1));
    assert!(report.stored_bytes > 0, "stored bytes measured");
    assert_eq!(report.tiers.len(), 1);
    assert_eq!(report.tiers[0].provider, "local");
    assert_eq!(report.tiers[0].bytes, report.stored_bytes);
    assert!(
        report.monthly_usd.abs() < 1e-12,
        "local pricing is $0: {}",
        report.monthly_usd
    );
    assert!(
        report.warnings.iter().any(|w| w.contains("local storage")),
        "local pricing must be called out: {:?}",
        report.warnings
    );

    // Price the hot tier at B2 ($6/TB-month) and hand-compute the bill.
    let mut cfg = CostConfig::default();
    cfg.tier_providers
        .insert("hot".to_string(), "b2".to_string());
    cfg.save(&vault_dir).expect("save config");

    let now = 1_797_422_400_000u64; // 2026-12-16 12:00 UTC (50% of month)
    let report = vault.costs_at(now).expect("costs b2");
    assert_eq!(report.tiers.len(), 1);
    let tier = &report.tiers[0];
    assert_eq!(tier.tier, StorageClass::Hot);
    assert_eq!(tier.provider, "b2");
    assert_eq!(tier.bytes, report.stored_bytes);
    assert!(tier.slabs >= 1);

    let hand_storage = report.stored_bytes as f64 / 1e12 * 6.0;
    let hand_requests = tier.slabs as f64 / 1_000.0 * 0.005;
    let hand = hand_storage + hand_requests;
    let tolerance = hand * 0.05;
    assert!(
        (tier.storage_usd - hand_storage).abs() <= hand_storage.max(1e-12) * 0.05,
        "storage ${} vs hand-computed ${hand_storage}",
        tier.storage_usd
    );
    assert!(
        (tier.request_usd - hand_requests).abs() < 1e-9,
        "requests ${} vs hand-computed ${hand_requests}",
        tier.request_usd
    );
    assert!(
        (report.monthly_usd - hand).abs() <= tolerance,
        "monthly ${} vs hand-computed ${hand}",
        report.monthly_usd
    );
    let fraction = month_elapsed_fraction(now);
    assert!(
        (report.month_to_date_usd - report.projected_month_usd * fraction).abs() < 1e-6,
        "month-to-date must trace to the elapsed month fraction"
    );
    assert!(
        (report.projected_month_usd - report.monthly_usd).abs() < 1e-12,
        "projection equals the monthly bill"
    );
    assert!(
        !report.per_codec_bytes.is_empty(),
        "codec breakdown present: {:?}",
        report.per_codec_bytes
    );
    let codec_sum: u64 = report.per_codec_bytes.values().sum();
    assert!(
        codec_sum <= report.stored_bytes,
        "codec bytes {codec_sum} exceed stored bytes {}",
        report.stored_bytes
    );
}

#[test]
fn cold_tier_bytes_price_against_the_configured_cold_provider() {
    let work = workdir("cold-tier");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    with_haiku(&src);

    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        slab_storage_class: Some(STORAGE_CLASS_COLD),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "archive", &opts).expect("snap");

    // Default config prices everything as local ($0), including cold.
    // Inline metadata is always hot, so the cold snapshot has two rows.
    let report = vault.costs().expect("costs default");
    let cold = report
        .tiers
        .iter()
        .find(|t| t.tier == StorageClass::Cold)
        .expect("cold tier row");
    assert_eq!(cold.provider, "local");
    let tier_total: u64 = report.tiers.iter().map(|t| t.bytes).sum();
    assert_eq!(tier_total, report.stored_bytes);
    assert!(
        report.tiers.iter().all(|t| t.provider == "local"),
        "default config is local for every tier: {:?}",
        report.tiers
    );

    // Configure cold → Glacier Deep Archive: $1.01/TB-month + requests.
    let mut cfg = CostConfig::default();
    cfg.tier_providers
        .insert("cold".to_string(), "glacier-deep".to_string());
    cfg.save(&vault_dir).expect("save config");

    let report = vault.costs().expect("costs deep");
    let cold = report
        .tiers
        .iter()
        .find(|t| t.tier == StorageClass::Cold)
        .expect("cold tier row");
    assert_eq!(cold.provider, "glacier-deep");
    let hand = cold.bytes as f64 / 1e12 * 1.01;
    assert!(
        (cold.storage_usd - hand).abs() <= hand.max(1e-12) * 0.05,
        "cold storage ${} vs hand-computed ${hand}",
        cold.storage_usd
    );
    assert!(
        (report.cold_restore_per_tb_usd - 112.0).abs() < 1e-9,
        "Glacier Deep restore = $20 retrieval + $92 egress/TB: {}",
        report.cold_restore_per_tb_usd
    );
    assert_eq!(report.cold_restore_time, "12-48 h");

    // Unknown provider names fail loudly rather than billing $0.
    let mut bad = CostConfig::default();
    bad.tier_providers
        .insert("cold".to_string(), "no-such-provider".to_string());
    bad.save(&vault_dir).expect("save bad config");
    assert!(vault.costs().is_err(), "unknown provider must be an error");
}

#[test]
fn restore_listing_reports_cold_bytes_from_slab_storage_classes() {
    let work = workdir("cold-listing");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    with_haiku(&src);

    let mut vault = Vault::open(&vault_dir).expect("open");
    // Hot snapshot: every slab is unhinted/hot → cold_bytes stays 0.
    vault
        .snapshot(&src, "hot", &SnapshotOptions::default())
        .expect("hot snap");
    let listing = vault.restore_listing(1).expect("listing 1");
    for row in &listing.rows {
        assert_eq!(row.cold_bytes, 0, "hot vault has no cold bytes: {row:?}");
    }

    // Cold snapshot of a second tree: its slabs carry storage class cold.
    let src2 = work.join("src2");
    std::fs::create_dir_all(&src2).expect("src2");
    std::fs::write(src2.join("archive.bin"), pattern(400_000, 9)).expect("archive");
    let opts = SnapshotOptions {
        slab_storage_class: Some(STORAGE_CLASS_COLD),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src2, "cold", &opts).expect("cold snap");

    let listing = vault.restore_listing(2).expect("listing 2");
    let row = listing
        .rows
        .iter()
        .find(|r| r.path == "archive.bin")
        .expect("archive row");
    assert!(
        row.cold_bytes > 0,
        "cold slab bytes must be reported: {row:?}"
    );
    let dir_row = listing
        .rows
        .iter()
        .find(|r| r.path.is_empty() || r.path == ".");
    if let Some(dir_row) = dir_row {
        assert_eq!(dir_row.cold_bytes, 0, "directories carry no slab bytes");
    }

    // The snapshot is still restorable byte-exact (cold is advisory).
    let dest = work.join("restored");
    std::fs::create_dir_all(&dest).expect("dest");
    vault.restore(2, None, &dest, true).expect("restore");
    assert_eq!(
        std::fs::read(dest.join("archive.bin")).expect("restored"),
        pattern(400_000, 9)
    );
}
