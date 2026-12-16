//! End-to-end tiered locator (#2) and tier-aware prune/GC (#3):
//! placement storage classes in the vault index, ranged deep-archive
//! restore with cost projection and ceiling, tombstones + `gc`, and
//! refcount prune over shared snapshots.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnifs_core::slab_hints::STORAGE_CLASS_COLD;
use limnium_core::{
    encode_slab_id, Horizons, MockDeepArchiveLocator, RestoreJournal, RetrievalCostModel,
    RetrievalTier, SnapshotOptions, TierConfig, Vault, VaultError, DAY_MS,
};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-tiered-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

/// Deterministic incompressible-ish bytes (splitmix64 stream).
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

fn cold_tier_config() -> TierConfig {
    TierConfig {
        hot_slabs: Some(0),
        cold_class: STORAGE_CLASS_COLD,
        ..TierConfig::default()
    }
}

#[test]
fn placement_writes_storage_class_into_vault_index() {
    let work = workdir("placement");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("a.bin"), noise(64_000, 1)).expect("file");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.set_tier_config(cold_tier_config()).expect("config");
    vault
        .snapshot(&src, "cold", &SnapshotOptions::default())
        .expect("snap cold");
    let cold_slabs = vault.slab_ids();
    assert!(!cold_slabs.is_empty(), "snapshot must write a slab");
    for slab in &cold_slabs {
        assert_eq!(
            vault.slab_storage_class(slab),
            Some(STORAGE_CLASS_COLD),
            "hot_slabs=0 must place every slab in the configured cold class"
        );
    }

    // Persisted through checkpoint: reopen sees the same class.
    drop(vault);
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    for slab in &cold_slabs {
        assert_eq!(vault.slab_storage_class(slab), Some(STORAGE_CLASS_COLD));
    }
    let before: std::collections::BTreeSet<_> = vault.slab_ids().into_iter().collect();

    // A hot placement (last N slabs hot, only one new slab here) lands
    // as unhinted/hot in the index.
    let mut config = vault.tier_config().clone();
    config.hot_slabs = Some(1);
    vault.set_tier_config(config).expect("config hot");
    std::fs::write(src.join("b.bin"), noise(64_000, 2)).expect("file b");
    vault
        .snapshot(&src, "hot", &SnapshotOptions::default())
        .expect("snap hot");
    let fresh: Vec<_> = vault
        .slab_ids()
        .into_iter()
        .filter(|id| !before.contains(id))
        .collect();
    assert_eq!(fresh.len(), 1, "one new slab for the one new drop");
    assert_eq!(
        vault.slab_storage_class(&fresh[0]),
        None,
        "the last hot slab is recorded as hot (unhinted)"
    );
}

struct DeepFixture {
    work: PathBuf,
    vault_dir: PathBuf,
    vault: Vault,
    slab_id: limnifs_format::SlabId,
    slab_bytes: Vec<u8>,
    mock: MockDeepArchiveLocator,
    uri: String,
    journal_path: PathBuf,
    original: Vec<u8>,
}

fn deep_fixture(name: &str) -> DeepFixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    let original = noise(120_000, 7);
    std::fs::write(src.join("data.bin"), &original).expect("file");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.set_tier_config(cold_tier_config()).expect("config");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snap");
    let slab_ids = vault.slab_ids();
    assert_eq!(slab_ids.len(), 1, "one slab for the 120 KB file");
    let slab_id = slab_ids[0];
    assert_eq!(vault.slab_storage_class(&slab_id), Some(STORAGE_CLASS_COLD));
    let (slab_bytes, local_path) = {
        let paths = vault.slab_paths().expect("slab paths");
        let (_, path) = paths.iter().find(|(id, _)| *id == slab_id).expect("path");
        let bytes = std::fs::read(path).expect("read slab");
        assert!(bytes.len() > 12_000, "slab big enough for a window");
        (bytes, path.clone())
    };
    let journal_path = vault_dir.join("restore-jobs.json");
    let journal = RestoreJournal::open(&journal_path).expect("journal");
    let mock = MockDeepArchiveLocator::with_journal(journal).with_polls_required(2);
    let uri = "glacier:slab-0-deep.bin".to_string();
    mock.put_object(&uri, slab_bytes.clone());
    vault.register_locator(Arc::new(mock.clone()), RetrievalTier::Deep);
    vault
        .set_slab_placement(&slab_id, vec![uri.clone()], Some(STORAGE_CLASS_COLD))
        .expect("place deep");
    std::fs::remove_file(&local_path).expect("remove local slab");
    DeepFixture {
        work,
        vault_dir,
        vault,
        slab_id,
        slab_bytes,
        mock,
        uri,
        journal_path,
        original,
    }
}

#[test]
fn deep_archive_window_restore_is_ranged_and_costed() {
    let mut f = deep_fixture("deep-window");
    let report = f
        .vault
        .restore_window(&f.slab_id, 4_096, 8_192)
        .expect("window restore");
    assert_eq!(report.data.len(), 8_192);
    assert_eq!(report.data, f.slab_bytes[4_096..4_096 + 8_192]);
    assert_eq!(report.tier, RetrievalTier::Deep);
    assert_eq!(report.length, 8_192);

    let model = RetrievalCostModel::standard();
    let expected_cost = model.cost(RetrievalTier::Deep, 8_192, 1);
    assert!(
        (report.cost.total_usd - expected_cost).abs() < 1e-12,
        "cost from the model: {} vs {expected_cost}",
        report.cost.total_usd
    );
    assert!(report.cost.render().contains("projected retrieval cost: $"));
    assert_eq!(report.cost.bytes, 8_192);
    assert_eq!(report.cost.requests, 1);

    // The mocked deep archive saw one ranged GET of 8 KiB, one restore
    // request and polling; the hot tier saw zero slab reads.
    let stats = f.mock.stats();
    assert_eq!(stats.restore_requests, 1);
    assert!(stats.polls >= 2, "polled Restore status: {stats:?}");
    assert_eq!(stats.ranged_gets, 1);
    assert_eq!(stats.bytes_served, 8_192);
    let locator_stats = f.vault.locator_stats();
    assert_eq!(locator_stats.requests_for(RetrievalTier::Hot), 0);
    assert_eq!(locator_stats.bytes_for(RetrievalTier::Hot), 0);
    assert_eq!(locator_stats.requests_for(RetrievalTier::Deep), 1);
    assert_eq!(locator_stats.bytes_for(RetrievalTier::Deep), 8_192);

    // The hydration cache holds the fetched window.
    assert_eq!(
        f.vault
            .hydration_cache()
            .get(&f.slab_id, 4_096, 8_192)
            .expect("cached window"),
        report.data
    );

    // Restore projection uses the cost model and the slab length.
    let plan = f.vault.restore_estimate(1, None).expect("estimate");
    assert_eq!(plan.slabs, 1);
    let projected = model.cost(RetrievalTier::Deep, f.slab_bytes.len() as u64, 1);
    assert!(
        (plan.estimate.total_usd - projected).abs() < 1e-12,
        "restore estimate: {} vs {projected}",
        plan.estimate.total_usd
    );
    assert!(plan
        .estimate
        .render()
        .contains("projected retrieval cost: $"));
}

#[test]
fn deep_archive_journal_ceiling_and_reopen() {
    let mut f = deep_fixture("deep-journal");
    let restored = f.work.join("restored");
    let restore_report = f.vault.restore(1, None, &restored, false).expect("restore");
    assert_eq!(restore_report.files, 1);
    assert_eq!(
        std::fs::read(restored.join("data.bin")).expect("restored bytes"),
        f.original
    );
    assert_eq!(
        f.mock.stats().restore_requests,
        1,
        "a second reader must not re-request the restore"
    );

    // Ceiling: verify/restore/window never pull deep archive when the
    // ceiling is hot — and nothing is fetched.
    f.vault.set_max_retrieval_tier(Some(RetrievalTier::Hot));
    let before = f.mock.stats();
    match f.vault.restore_window(&f.slab_id, 0, 16) {
        Err(VaultError::TierCeiling {
            required, ceiling, ..
        }) => {
            assert_eq!(required, RetrievalTier::Deep);
            assert_eq!(ceiling, RetrievalTier::Hot);
        }
        other => panic!("expected tier ceiling, got {other:?}"),
    }
    assert!(matches!(
        f.vault.verify(None, None),
        Err(VaultError::TierCeiling { .. })
    ));
    assert!(matches!(
        f.vault.restore(1, None, &f.work.join("blocked"), false),
        Err(VaultError::TierCeiling { .. })
    ));
    let after = f.mock.stats();
    assert_eq!(after.ranged_gets, before.ranged_gets);
    assert_eq!(after.restore_requests, before.restore_requests);
    f.vault.set_max_retrieval_tier(None);

    // A fresh reader after a reopen (fresh locator + hydration cache,
    // same file-backed journal) sees the job as available and pays no
    // restore request.
    drop(f.vault);
    let _ = std::fs::remove_dir_all(f.vault_dir.join("hydration"));
    let journal = RestoreJournal::open(&f.journal_path).expect("journal reopen");
    let mock2 = MockDeepArchiveLocator::with_journal(journal).with_polls_required(2);
    mock2.put_object(&f.uri, f.slab_bytes.clone());
    let mut vault = Vault::open(&f.vault_dir).expect("reopen");
    vault.register_locator(Arc::new(mock2.clone()), RetrievalTier::Deep);
    let second = vault
        .restore_window(&f.slab_id, 0, 16)
        .expect("second reader window");
    assert_eq!(second.data, f.slab_bytes[..16]);
    let stats2 = mock2.stats();
    assert_eq!(stats2.restore_requests, 0, "journal prevented a re-request");
    assert_eq!(stats2.polls, 0, "available job skips polling");
    assert_eq!(stats2.ranged_gets, 1);
    assert_eq!(stats2.bytes_served, 16);
    assert_eq!(vault.locator_stats().requests_for(RetrievalTier::Hot), 0);
}

struct TombstoneFixture {
    vault: Vault,
    now: Arc<AtomicU64>,
    start: u64,
    slab_a: limnifs_format::SlabId,
    slab_a_bytes: Vec<u8>,
    mock: MockDeepArchiveLocator,
    uri: String,
    slab_b: limnifs_format::SlabId,
    path_b: PathBuf,
    size_b: u64,
}

fn tombstone_fixture(name: &str) -> TombstoneFixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    let now = Arc::new(AtomicU64::new(1_800_000_000_000));
    let clock = Arc::clone(&now);
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.set_clock(move || clock.load(Ordering::Relaxed));
    let mut config = cold_tier_config();
    config.horizons = Horizons {
        warm_days: 90,
        cold_days: 180,
    };
    vault.set_tier_config(config).expect("config");
    let start = now.load(Ordering::Relaxed);

    std::fs::write(src.join("data.bin"), noise(60_000, 11)).expect("a");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snap 1");
    let slab_a = vault.slab_ids()[0];
    let (slab_a_bytes, local_a) = {
        let paths = vault.slab_paths().expect("paths");
        let (_, path) = paths.iter().find(|(id, _)| *id == slab_a).expect("path");
        (std::fs::read(path).expect("read slab"), path.clone())
    };
    let journal = RestoreJournal::open(&vault_dir.join("restore-jobs.json")).expect("journal");
    let mock = MockDeepArchiveLocator::with_journal(journal);
    let uri = "glacier:tombstone-a.bin".to_string();
    mock.put_object(&uri, slab_a_bytes.clone());
    vault.register_locator(Arc::new(mock.clone()), RetrievalTier::Deep);
    vault
        .set_slab_placement(&slab_a, vec![uri.clone()], Some(STORAGE_CLASS_COLD))
        .expect("place");
    std::fs::remove_file(&local_a).expect("remove local copy");

    let before: std::collections::BTreeSet<_> = vault.slab_ids().into_iter().collect();
    std::fs::write(src.join("data.bin"), noise(61_000, 12)).expect("b");
    vault
        .snapshot(&src, "s2", &SnapshotOptions::default())
        .expect("snap 2");
    let slab_b = *vault
        .slab_ids()
        .iter()
        .find(|id| !before.contains(id))
        .expect("snapshot 2 writes a new slab");
    let path_b = {
        let paths = vault.slab_paths().expect("paths");
        paths
            .iter()
            .find(|(id, _)| *id == slab_b)
            .expect("slab b path")
            .1
            .clone()
    };
    let size_b = std::fs::metadata(&path_b).expect("meta b").len();
    TombstoneFixture {
        vault,
        now,
        start,
        slab_a,
        slab_a_bytes,
        mock,
        uri,
        slab_b,
        path_b,
        size_b,
    }
}

#[test]
fn prune_tombstones_cold_slabs_and_gc_respects_horizon() {
    let f = tombstone_fixture("tombstone");
    let mut vault = f.vault;
    let report = vault.prune_keep_latest(1).expect("prune");
    assert_eq!(report.pruned_snapshots, 1);
    assert_eq!(report.dead_slabs, 1);
    assert_eq!(report.tombstoned_slabs, 1);
    assert_eq!(report.reclaimed_bytes, 0, "cold slab is not deleted early");
    assert_eq!(report.pending_reclaim_bytes, f.slab_a_bytes.len() as u64);

    // Tombstone manifest: id, storage class, eligibility date, locators.
    let manifest = vault.tombstones().expect("tombstones");
    assert_eq!(manifest.tombstones.len(), 1);
    let tomb = &manifest.tombstones[0];
    assert_eq!(tomb.slab_id, encode_slab_id(&f.slab_a));
    assert_eq!(tomb.storage_class, STORAGE_CLASS_COLD);
    assert_eq!(tomb.eligible_at_ms, f.start + 180 * DAY_MS);
    assert_eq!(tomb.size_bytes, f.slab_a_bytes.len() as u64);
    assert_eq!(tomb.locators, vec![f.uri.clone()]);

    let status = vault.status().expect("status");
    assert_eq!(status.pending_reclaim_bytes, f.slab_a_bytes.len() as u64);
    assert_eq!(status.tombstones, 1);

    // Before the horizon: dry-run shows pending; execute deletes nothing.
    let preview = vault.gc_preview().expect("preview");
    assert!(preview.due.is_empty(), "{preview:?}");
    assert_eq!(preview.pending.len(), 1);
    assert_eq!(preview.pending_reclaim_bytes, f.slab_a_bytes.len() as u64);
    let early = vault.gc_execute().expect("gc early");
    assert_eq!(early.due_slabs, 0);
    assert_eq!(early.reclaimed_slabs, 0);
    assert_eq!(early.remaining_tombstones, 1);
    assert!(
        f.mock.object(&f.uri).is_some(),
        "cold object stays until due"
    );

    // Just before eligibility still not due; at eligibility it is due.
    f.now.store(f.start + 180 * DAY_MS - 1, Ordering::Relaxed);
    assert_eq!(vault.gc_preview().expect("preview").due.len(), 0);
    f.now.store(f.start + 180 * DAY_MS, Ordering::Relaxed);
    let due = vault.gc_preview().expect("due preview");
    assert_eq!(due.due.len(), 1);
    assert_eq!(due.due_bytes, f.slab_a_bytes.len() as u64);

    let gc = vault.gc_execute().expect("gc");
    assert!(gc.executed);
    assert_eq!(gc.due_slabs, 1);
    assert_eq!(gc.reclaimed_slabs, 1);
    assert_eq!(gc.reclaimed_bytes, f.slab_a_bytes.len() as u64);
    assert_eq!(gc.remaining_tombstones, 0);
    assert_eq!(gc.pending_reclaim_bytes, 0);
    assert!(gc.failed.is_empty(), "{:?}", gc.failed);
    assert!(
        f.mock.object(&f.uri).is_none(),
        "gc deleted the object via the mocked cold locator"
    );
    assert_eq!(f.mock.stats().objects, 0);
    let status = vault.status().expect("status after gc");
    assert_eq!(status.pending_reclaim_bytes, 0);
    assert_eq!(status.tombstones, 0);
}

#[test]
fn local_cold_slab_tombstone_stays_in_place_until_due() {
    let f = tombstone_fixture("tombstone-local");
    let mut vault = f.vault;
    // Prune everything: slab A (mock) and slab B (local file) are both
    // cold and tombstoned. The local file stays in place.
    let report = vault.prune_keep_latest(0).expect("prune all");
    assert_eq!(report.dead_slabs, 2);
    assert_eq!(report.tombstoned_slabs, 2);
    assert_eq!(report.reclaimed_bytes, 0);
    assert_eq!(
        report.pending_reclaim_bytes,
        f.slab_a_bytes.len() as u64 + f.size_b
    );
    assert!(f.path_b.exists(), "cold slab file must stay in place");
    let manifest = vault.tombstones().expect("tombstones");
    assert_eq!(manifest.tombstones.len(), 2);
    let local = manifest
        .tombstones
        .iter()
        .find(|t| t.slab_id == encode_slab_id(&f.slab_b))
        .expect("local slab tombstone");
    assert_eq!(local.eligible_at_ms, f.start + 180 * DAY_MS);
    assert_eq!(local.size_bytes, f.size_b);

    assert_eq!(vault.gc_execute().expect("gc early").reclaimed_slabs, 0);
    assert!(f.path_b.exists(), "not deleted before its billable horizon");
    f.now.store(f.start + 180 * DAY_MS, Ordering::Relaxed);
    let gc = vault.gc_execute().expect("gc");
    assert_eq!(gc.reclaimed_slabs, 2);
    assert_eq!(gc.reclaimed_bytes, f.slab_a_bytes.len() as u64 + f.size_b);
    assert!(!f.path_b.exists(), "local cold slab deleted once due");
    assert!(f.mock.object(&f.uri).is_none());
    assert_eq!(
        vault.status().expect("status final").pending_reclaim_bytes,
        0
    );
}

fn build_shared_snapshots(
    vault: &mut Vault,
    src: &std::path::Path,
    opts: &SnapshotOptions,
    last: &mut Vec<u8>,
) -> Vec<Vec<limnifs_format::SlabId>> {
    let mut fresh_slabs: Vec<Vec<limnifs_format::SlabId>> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..10u64 {
        *last = noise(10_000 + i as usize, 1_000 + i);
        std::fs::write(src.join("data.bin"), &*last).expect("unique");
        vault
            .snapshot(src, &format!("s{i}"), opts)
            .expect("snapshot");
        let fresh: Vec<limnifs_format::SlabId> = vault
            .slab_ids()
            .into_iter()
            .filter(|id| !seen.contains(id))
            .collect();
        for id in &fresh {
            seen.insert(*id);
        }
        fresh_slabs.push(fresh);
    }
    fresh_slabs
}

#[test]
fn prune_reclaims_only_unique_slabs_across_ten_shared_snapshots() {
    let work = workdir("shared-prune");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");

    // 90% shared content: shared.bin never changes; data.bin (10%)
    // changes every snapshot.
    let shared = noise(90_000, 100);
    std::fs::write(src.join("shared.bin"), &shared).expect("shared");
    let mut last_unique = Vec::new();
    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(64 * 1024),
        ..SnapshotOptions::default()
    };
    let fresh_slabs = build_shared_snapshots(&mut vault, &src, &opts, &mut last_unique);
    assert_eq!(vault.snapshots().len(), 10);

    // Slabs written by each snapshot: snapshot 1 carries shared+unique0,
    // snapshots 2..10 each carry exactly their new unique drop.
    let all_slabs = vault.slab_ids();
    assert!(
        all_slabs.len() >= 10,
        "ten snapshots should produce distinct unique slabs, got {}",
        all_slabs.len()
    );
    assert_eq!(fresh_slabs.len(), 10);
    assert_eq!(fresh_slabs[0].len(), 1, "snapshot 1 writes one slab");
    let shared_slab = fresh_slabs[0][0];
    for (i, fresh) in fresh_slabs.iter().enumerate().skip(1) {
        assert_eq!(
            fresh.len(),
            1,
            "snapshot {} writes one unique slab: {fresh:?}",
            i + 1
        );
    }
    let latest_slab = fresh_slabs[9][0];
    let paths_before: std::collections::BTreeMap<_, _> =
        vault.slab_paths().expect("paths").into_iter().collect();
    let bytes_before: std::collections::BTreeMap<_, _> = paths_before
        .iter()
        .map(|(id, path)| (*id, std::fs::metadata(path).expect("meta").len()))
        .collect();

    let policy = limnium_core::RetentionPolicy {
        keep_latest: Some(1),
        ..limnium_core::RetentionPolicy::default()
    };
    let preview = vault.prune_preview(&policy).expect("preview");
    let unique_slabs: Vec<_> = all_slabs
        .iter()
        .copied()
        .filter(|id| *id != shared_slab && *id != latest_slab)
        .collect();
    assert_eq!(
        preview.dead_slabs,
        unique_slabs.len() as u64,
        "prune reclaims only slabs not referenced by the kept snapshot"
    );
    assert!(
        preview.dead_drops > 0 && preview.reclaimed_bytes > 0,
        "unique drops and their slabs are reclaimable: {preview:?}"
    );

    let report = vault.prune_with_policy(&policy).expect("prune");
    assert_eq!(report.pruned_snapshots, 9);
    assert_eq!(report.dead_slabs, unique_slabs.len() as u64);
    assert_eq!(report.tombstoned_slabs, 0, "all slabs are hot by default");
    let expected_reclaimed: u64 = unique_slabs
        .iter()
        .map(|id| bytes_before.get(id).copied().unwrap_or(0))
        .sum();
    assert_eq!(report.reclaimed_bytes, expected_reclaimed);

    // The shared-content slab and the kept snapshot's slab survive; the
    // unique slabs are deleted from disk.
    for id in &unique_slabs {
        assert!(
            !paths_before[id].exists(),
            "dead unique slab file must be deleted"
        );
    }
    assert!(paths_before[&shared_slab].exists(), "shared slab stays");
    assert!(paths_before[&latest_slab].exists(), "kept slab stays");

    // The kept snapshot still restores byte-exact (shared + latest unique).
    let restored = work.join("restored");
    vault
        .restore(10, None, &restored, false)
        .expect("restore kept snapshot");
    assert_eq!(
        std::fs::read(restored.join("shared.bin")).expect("shared"),
        shared
    );
    assert_eq!(
        std::fs::read(restored.join("data.bin")).expect("unique"),
        last_unique
    );
    // No repack: surviving slab files are untouched originals.
    let status = vault.status().expect("status");
    assert_eq!(status.pending_reclaim_bytes, 0);
}
