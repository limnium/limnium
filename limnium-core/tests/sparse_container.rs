//! Acceptance tests for #4: `vault.toml` config, crash-remnant
//! handling (direct crash simulation lives in `vault.rs`), exact
//! slab reclamation after deleting 80% of files, and the
//! sparsebundle-shaped export.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::VaultStore;
use limnifs_format::SlabId;
use limnium_core::{SnapshotOptions, TierPolicy, Vault, VaultConfig, DEFAULT_BAND_TARGET_BYTES};

fn workdir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("limnium-sparse-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

/// Write `len` pseudo-random (LZ4-incompressible) bytes to `path`
/// without holding the whole file in memory.
fn write_random_file(path: &Path, len: usize, seed: u64) {
    let mut file = fs::File::create(path).expect("create random file");
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut remaining = len;
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let take = remaining.min(buf.len());
        for chunk in buf[..take].chunks_mut(8) {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let bytes = state.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        file.write_all(&buf[..take]).expect("write random");
        remaining -= take;
    }
    file.flush().expect("flush random");
}

#[test]
fn vault_toml_init_is_idempotent_and_excluded_from_slab_bytes() {
    let work = workdir("config");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("data.bin"), pattern(120_000, 1)).expect("write");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let before = vault.status().expect("status");
    assert!(
        !VaultConfig::path(&vault_dir).exists(),
        "no vault.toml before init"
    );

    // Init on an existing vault without vault.toml writes the default
    // config and preserves every committed snapshot.
    let config = VaultConfig::init_if_missing(&vault_dir).expect("init config");
    assert_eq!(config, VaultConfig::default());
    assert_eq!(config.band_target_bytes, DEFAULT_BAND_TARGET_BYTES);
    assert!(
        VaultConfig::path(&vault_dir).is_file(),
        "vault.toml written"
    );
    let after = vault.status().expect("status after init");
    assert_eq!(after.snapshots, 1, "existing snapshots preserved");
    assert_eq!(
        after.slab_bytes, before.slab_bytes,
        "vault.toml must not be counted as slab bytes"
    );

    // Edit the config: init must not overwrite it.
    let edited = VaultConfig {
        band_target_bytes: 2_048,
        tiers: TierPolicy {
            hot_days: 3,
            warm_days: 14,
        },
        ..VaultConfig::default()
    };
    edited.save(&vault_dir).expect("save edited config");
    let again = VaultConfig::init_if_missing(&vault_dir).expect("idempotent init");
    assert_eq!(again, edited);
    let status = vault.status().expect("status with edited config");
    assert_eq!(status.vault_config, edited);
    assert_eq!(status.tiers.policy.hot_days, 3);
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn vault_exports_sparsebundle_shaped_slab_bands() {
    let work = workdir("export");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("a.bin"), pattern(150_000, 2)).expect("a");
    fs::write(src.join("b.bin"), pattern(90_000, 4)).expect("b");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let status = vault.status().expect("status");
    let slab_paths = vault.slab_paths().expect("slab paths");
    assert!(!slab_paths.is_empty(), "snapshot wrote slabs");

    let out = work.join("lake.sparsebundle");
    let report = vault.export_sparsebundle(&out).expect("export");
    assert_eq!(report.slabs, slab_paths.len() as u64);
    assert!(
        report.bands >= 1 && report.bands <= report.slabs,
        "bands pack whole slabs: {} bands / {} slabs",
        report.bands,
        report.slabs
    );
    assert_eq!(report.band_target_bytes, DEFAULT_BAND_TARGET_BYTES);
    assert!(out.join("Info.plist").is_file());
    assert!(out.join("bands.json").is_file());
    assert!(out.join("token").is_file());
    assert!(out.join("bands").is_dir());

    let plist = fs::read_to_string(out.join("Info.plist")).expect("plist");
    assert!(plist.contains("<key>band-size</key>"));
    assert!(plist.contains(&format!("<integer>{DEFAULT_BAND_TARGET_BYTES}</integer>")));
    assert!(plist.contains("limnium-slab-bands-v1"));

    // Concatenated band bytes equal concatenated slabs in slab-id order.
    let mut expected = Vec::new();
    let mut slab_total = 0u64;
    for (_, path) in &slab_paths {
        let bytes = fs::read(path).expect("read slab");
        slab_total += bytes.len() as u64;
        expected.extend_from_slice(&bytes);
    }
    assert_eq!(report.total_bytes, slab_total);

    let mut band_names: Vec<(u64, PathBuf)> = fs::read_dir(out.join("bands"))
        .expect("bands dir")
        .filter_map(Result::ok)
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            let index = u64::from_str_radix(&name, 16).expect("hex band name");
            (index, entry.path())
        })
        .collect();
    band_names.sort_by_key(|(index, _)| *index);
    assert_eq!(band_names.len(), report.bands as usize);
    let mut actual = Vec::new();
    for (_, path) in &band_names {
        actual.extend_from_slice(&fs::read(path).expect("read band"));
    }
    assert_eq!(actual, expected, "bands carry the slab bytes verbatim");
    assert!(status.slabs >= 1);
    let _ = fs::remove_dir_all(&work);
}

/// Deleting 80% of the files and pruning to the surviving snapshot
/// reclaims exactly the slabs that hold only deleted content —
/// within one slab of the theoretical optimum — with no repack.
#[test]
fn prune_after_deleting_80_percent_reclaims_within_one_slab_of_optimum() {
    const FILE_LEN: usize = 15 * 1024 * 1024 + 256 * 1024; // > 60 MiB / 4
    const KEEP_LEN: usize = 2 * 1024 * 1024;
    let work = workdir("reclaim80");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");

    for (i, name) in ["a0.bin", "a1.bin", "a2.bin", "a3.bin"].iter().enumerate() {
        write_random_file(&src.join(name), FILE_LEN, 11 + i as u64);
    }
    write_random_file(&src.join("z_keep.bin"), KEEP_LEN, 99);

    let opts = SnapshotOptions {
        avg_chunk_size: Some(1_048_576),
        ..SnapshotOptions::default()
    };
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.snapshot(&src, "s1", &opts).expect("snapshot 1");
    let total_slab_bytes = vault.status().expect("status").slab_bytes;

    // Delete 80% of the files (4 of 5) and snapshot again.
    for name in ["a0.bin", "a1.bin", "a2.bin", "a3.bin"] {
        fs::remove_file(src.join(name)).expect("delete file");
    }
    let s2 = vault.snapshot(&src, "s2", &opts).expect("snapshot 2");
    assert_eq!(s2.regular_files, 1, "only the kept file remains");
    let manifest2 = vault.manifest_bytes(2).expect("manifest 2");
    let kept_source_bytes = fs::read(src.join("z_keep.bin")).expect("kept source");
    drop(vault);

    // Independent theoretical optimum: the slabs that hold NO drop of
    // the surviving snapshot (computed straight from the two manifests
    // and the engine index, without prune's own reverse index).
    let (blob2, root2) = limnium_core::parse_manifest(&manifest2).expect("parse manifest 2");
    let d2 = limnium_core::restore::drop_universe(&blob2, root2).expect("drop universe 2");
    let store = VaultStore::open(&vault_dir).expect("open store");
    let live_slabs: BTreeSet<SlabId> = d2
        .iter()
        .filter_map(|drop| DropRegistry::slab_of(&store.index, drop.as_bytes()))
        .collect();
    let mut theoretical_dead_slabs = 0usize;
    let mut theoretical_dead_bytes = 0u64;
    for slab_id in store.index.slab_ids() {
        if live_slabs.contains(&slab_id) {
            continue;
        }
        let record = store.index.slab_record(&slab_id).expect("slab record");
        let bytes = record
            .locators
            .iter()
            .find_map(|locator| {
                let name = limnifs_core::locator::local_sidecar_name(locator).ok()?;
                fs::metadata(vault_dir.join(name)).ok().map(|m| m.len())
            })
            .unwrap_or(0);
        theoretical_dead_slabs += 1;
        theoretical_dead_bytes += bytes;
    }
    drop(store);
    assert!(
        theoretical_dead_slabs >= 1,
        "deleting 80% of the files must free at least one slab"
    );
    let max_slab = limnifs_write::MAX_SLAB_TOTAL_BYTES as u64;

    let mut vault = Vault::open(&vault_dir).expect("reopen");
    let report = vault.prune_keep_latest(1).expect("prune");
    assert_eq!(report.pruned_snapshots, 1);
    assert_eq!(
        report.dead_slabs, theoretical_dead_slabs as u64,
        "reclaimed slab count meets the theoretical unique-slab optimum"
    );
    let diff = report.reclaimed_bytes.abs_diff(theoretical_dead_bytes);
    assert!(
        diff <= max_slab,
        "reclaimed bytes {} vs theoretical {} (diff {diff} > one slab {max_slab})",
        report.reclaimed_bytes,
        theoretical_dead_bytes
    );
    assert_eq!(
        report.reclaimed_bytes, theoretical_dead_bytes,
        "exact slab-granularity reclamation (no repack)"
    );
    // Deleting 80% of the files reclaims the bulk of the vault.
    let deleted_raw = (4 * FILE_LEN) as u64;
    assert!(
        report.reclaimed_bytes >= deleted_raw * 4 / 5,
        "reclaimed {} of {} deleted bytes",
        report.reclaimed_bytes,
        deleted_raw
    );
    let after = vault.status().expect("status after prune");
    assert_eq!(
        after.slab_bytes,
        total_slab_bytes - report.reclaimed_bytes,
        "on-disk slab bytes match the reported reclamation"
    );
    assert!(after.slab_bytes < total_slab_bytes);

    // The surviving snapshot still restores byte-exact, deleted files gone.
    let restored = work.join("restored");
    vault
        .restore(2, None, &restored, false)
        .expect("restore kept snapshot");
    assert_eq!(
        fs::read(restored.join("z_keep.bin")).expect("kept restored"),
        kept_source_bytes
    );
    assert!(!restored.join("a0.bin").exists(), "deleted file absent");
    let outcome = vault.verify(None, None).expect("verify after prune");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let _ = fs::remove_dir_all(&work);
}
