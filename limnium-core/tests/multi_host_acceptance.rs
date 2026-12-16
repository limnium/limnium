//! Multi-host dedup registry + concurrent snapshot acceptance (#7).
//!
//! Two hosts snapshot disjoint file sets with 30% shared content into
//! one shared vault concurrently:
//! * both open in shared multi-host mode (no lifetime exclusive lock
//!   blocking the other host);
//! * both snapshots succeed and commit through the engine CAS oplog;
//! * the vault registry stores the shared drops once (drop map size is
//!   the union of both snapshots, not the sum);
//! * a later snapshot consults the cross-host registry and writes no
//!   new slab/drop for content another host already stored;
//! * both snapshots restore byte-exact and verify clean.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::VaultStore;
use limnium_core::restore::drop_universe;
use limnium_core::{parse_manifest, SnapshotEntry, SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-multihost-acceptance-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

/// Deterministic incompressible-enough bytes so the chunker produces
/// multiple content drops.
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn chunk_opts() -> SnapshotOptions {
    SnapshotOptions {
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    }
}

fn drops_of(vault: &Vault, seq: u64) -> BTreeSet<[u8; 32]> {
    let bytes = vault.manifest_bytes(seq).expect("manifest bytes");
    let (blob, root) = parse_manifest(&bytes).expect("parse manifest");
    drop_universe(&blob, root)
        .expect("drop universe")
        .into_iter()
        .map(|drop| *drop.as_bytes())
        .collect()
}

fn slab_file_count(vault_dir: &Path) -> usize {
    fs::read_dir(vault_dir)
        .expect("vault dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_ok_and(|t| t.is_file())
                && entry
                    .path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        })
        .count()
}

#[test]
fn two_hosts_snapshot_concurrently_with_shared_dedup_restore_and_verify() {
    let work = workdir("concurrent");
    let vault_dir = work.join("vault");
    let src_a = work.join("host-a");
    let src_b = work.join("host-b");
    fs::create_dir_all(&src_a).expect("src a");
    fs::create_dir_all(&src_b).expect("src b");

    // Each host: 30% shared content (240 KB) + disjoint unique files
    // (560 KB), so both hosts' corpora overlap by 30%.
    let shared = pattern(240_000, 7);
    let only_a = pattern(560_000, 11);
    let only_b = pattern(560_000, 13);
    fs::write(src_a.join("shared.bin"), &shared).expect("a shared");
    fs::write(src_a.join("a.bin"), &only_a).expect("a unique");
    fs::write(src_b.join("shared.bin"), &shared).expect("b shared");
    fs::write(src_b.join("b.bin"), &only_b).expect("b unique");

    let (entry_a, entry_b) = run_concurrent_host_snapshots(&vault_dir, &src_a, &src_b);

    assert_ne!(entry_a.seq, entry_b.seq, "commits must have unique seqs");
    let mut seqs = vec![entry_a.seq, entry_b.seq];
    seqs.sort_unstable();
    assert_eq!(seqs, vec![1, 2], "both hosts committed snapshots");
    assert_eq!(entry_a.logical_bytes, (shared.len() + only_a.len()) as u64);
    assert_eq!(entry_b.logical_bytes, (shared.len() + only_b.len()) as u64);

    // A fresh multi-host opener sees the merged catalog from both
    // writers (the catalog lock + merge reconciliation).
    let mut vault = Vault::open_multi_host(&vault_dir).expect("reopen multi-host");
    vault.refresh().expect("refresh catalog");
    let listed: Vec<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
    assert_eq!(listed, vec![1, 2], "both snapshots listed in the catalog");

    let drops_a = drops_of(&vault, entry_a.seq);
    let drops_b = drops_of(&vault, entry_b.seq);
    let shared_drops: BTreeSet<[u8; 32]> = drops_a.intersection(&drops_b).copied().collect();
    let union: BTreeSet<[u8; 32]> = drops_a.union(&drops_b).copied().collect();
    assert!(
        !shared_drops.is_empty(),
        "the 30% shared content must share content drops"
    );
    assert!(
        shared_drops.len() < union.len() / 2,
        "shared drops are the 30% overlap, not the whole corpus"
    );

    // Vault registry: shared drops are stored once — the drop map
    // holds exactly the union of both snapshots' drops, never the sum.
    let store = VaultStore::open(&vault_dir).expect("engine store");
    assert_eq!(
        store.index.drop_count(),
        union.len(),
        "registry drop count must equal the union length (shared drops once)"
    );
    assert!(
        store.index.drop_count() < drops_a.len() + drops_b.len(),
        "shared drops must not be double-counted in the drop map"
    );
    assert!(store.index.slab_count() >= 1, "slabs registered in index");
    for drop_id in &shared_drops {
        assert!(
            store.index.slab_of(drop_id).is_some(),
            "shared drop must resolve to exactly one registered slab"
        );
    }
    drop(store);

    // Cross-host registry consult: a fresh source containing only the
    // shared bytes (new path, no carry-forward base) must dedup against
    // the other host's snapshot and write zero new slabs/drops.
    let src_c = work.join("host-c");
    fs::create_dir_all(&src_c).expect("src c");
    fs::write(src_c.join("renamed-shared.bin"), &shared).expect("c shared");
    let slabs_before = slab_file_count(&vault_dir);
    let opts_no_carry = SnapshotOptions {
        carry_forward: false,
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    };
    let entry_c = vault
        .snapshot(&src_c, "host-c", &opts_no_carry)
        .expect("dedup snapshot");
    assert_eq!(
        entry_c.new_slabs, 0,
        "drops already stored by another host must not be rewritten as slabs"
    );
    assert_eq!(
        entry_c.new_drops, 0,
        "drops already stored by another host must be deduped"
    );
    assert_eq!(
        slab_file_count(&vault_dir),
        slabs_before,
        "no new slab file written for cross-host deduped content"
    );

    vault.refresh().expect("refresh after host-c commit");
    assert_eq!(vault.snapshots().len(), 3);

    assert_restores_and_verifies(
        &mut vault,
        &work,
        &shared,
        [
            (entry_a.seq, &src_a, "a.bin", only_a.as_slice()),
            (entry_b.seq, &src_b, "b.bin", only_b.as_slice()),
        ],
        &[entry_a.seq, entry_b.seq, entry_c.seq],
    );
}

fn run_concurrent_host_snapshots(
    vault_dir: &Path,
    src_a: &Path,
    src_b: &Path,
) -> (SnapshotEntry, SnapshotEntry) {
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let barrier = &barrier;
        let a = scope.spawn(|| {
            barrier.wait();
            let mut vault = Vault::open_multi_host(vault_dir).expect("open host a");
            let opts = chunk_opts();
            vault
                .snapshot(src_a, "host-a", &opts)
                .expect("host a snapshot")
        });
        let b = scope.spawn(|| {
            barrier.wait();
            let mut vault = Vault::open_multi_host(vault_dir).expect("open host b");
            let opts = chunk_opts();
            vault
                .snapshot(src_b, "host-b", &opts)
                .expect("host b snapshot")
        });
        (a.join().expect("join a"), b.join().expect("join b"))
    })
}

fn assert_restores_and_verifies(
    vault: &mut Vault,
    work: &Path,
    shared: &[u8],
    hosts: [(u64, &Path, &str, &[u8]); 2],
    verify_seqs: &[u64],
) {
    for (seq, src, unique_name, unique_bytes) in hosts {
        let dest = work.join(format!("restore-{seq}"));
        vault
            .restore(seq, None, &dest, false)
            .expect("restore snapshot");
        assert_eq!(
            fs::read(dest.join("shared.bin")).expect("restored shared"),
            shared
        );
        assert_eq!(
            fs::read(dest.join(unique_name)).expect("restored unique"),
            unique_bytes
        );
        // Every file from the source tree is present.
        let mut expected: Vec<String> = fs::read_dir(src)
            .expect("src dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        expected.sort();
        let mut got: Vec<String> = fs::read_dir(&dest)
            .expect("dest dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        got.sort();
        assert_eq!(got, expected);
    }
    for &seq in verify_seqs {
        let outcome = vault.verify(Some(seq), None).expect("verify");
        assert!(
            outcome.failed.is_empty(),
            "snapshot {seq} verify failed: {:?}",
            outcome.failed
        );
        assert!(outcome.universe > 0, "snapshot {seq} has drops");
    }
}

#[test]
fn single_writer_and_multi_host_modes_stay_mutually_exclusive() {
    let work = workdir("locks");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("f.bin"), pattern(200_000, 3)).expect("file");

    let shared = Vault::open_multi_host(&vault_dir).expect("shared open");
    let shared2 = Vault::open_shared(&vault_dir).expect("second shared open");
    assert!(
        matches!(Vault::open(&vault_dir), Err(VaultError::Locked)),
        "exclusive single-writer open must be blocked while shared hosts hold the vault"
    );
    drop(shared2);
    drop(shared);

    let exclusive = Vault::open(&vault_dir).expect("exclusive open");
    assert!(
        matches!(Vault::open_multi_host(&vault_dir), Err(VaultError::Locked)),
        "multi-host open must be blocked while a single-writer owner holds the vault"
    );
    drop(exclusive);

    // Shared mode snapshots work without the exclusive lock.
    let mut vault = Vault::open_multi_host(&vault_dir).expect("reopen shared");
    let entry = vault
        .snapshot(&src, "shared", &SnapshotOptions::default())
        .expect("snapshot in shared mode");
    assert_eq!(entry.seq, 1);
}

#[test]
fn registry_refresh_overhead_is_below_five_percent_of_snapshot_time() {
    let work = workdir("overhead");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    // ~2 MiB of compressible-ish content so the snapshot does real
    // chunk/compress work and the timing ratio is meaningful even in
    // debug builds.
    for (i, seed) in [21u64, 22, 23, 24].into_iter().enumerate() {
        fs::write(src.join(format!("f{i}.bin")), pattern(512_000, seed)).expect("file");
    }

    // Seed the vault from another host so refresh has a non-empty
    // checkpoint/WAL/catalog to observe.
    let mut host_a = Vault::open_multi_host(&vault_dir).expect("open host a");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    };
    host_a.snapshot(&src, "seed", &opts).expect("seed snapshot");

    let mut host_b = Vault::open_multi_host(&vault_dir).expect("open host b");
    // Unchanged-disk refresh is the cross-host consult fast path: two
    // size stats (engine) + an unchanged small catalog read.
    let rounds = 20u32;
    let start = Instant::now();
    for _ in 0..rounds {
        host_b.refresh().expect("refresh");
    }
    let refresh_avg = start.elapsed() / rounds;

    // Matching snapshot on a fresh source path (carry-forward off) has
    // to consult the registry for every chunk of the corpus.
    let src_b = work.join("src-b");
    fs::create_dir_all(&src_b).expect("src b");
    for (i, seed) in [21u64, 22, 23, 24].into_iter().enumerate() {
        fs::write(src_b.join(format!("f{i}.bin")), pattern(512_000, seed)).expect("file");
    }
    let snap_opts = SnapshotOptions {
        carry_forward: false,
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    };
    let snapshot_start = Instant::now();
    let entry = host_b
        .snapshot(&src_b, "consult", &snap_opts)
        .expect("consult snapshot");
    let snapshot_elapsed = snapshot_start.elapsed();
    assert_eq!(
        entry.new_slabs, 0,
        "cross-host content must dedup completely"
    );
    assert_eq!(
        entry.new_drops, 0,
        "cross-host content must dedup completely"
    );

    // Assert the per-refresh consult cost is <5% of a snapshot; on a
    // very fast machine/micro-snapshot a 2 ms absolute floor keeps the
    // timing assertion stable (the measured ratio is still printed in
    // the failure message when it does not hold).
    let budget = (snapshot_elapsed / 20).max(Duration::from_millis(2));
    assert!(
        refresh_avg < budget,
        "registry refresh avg {refresh_avg:?} must stay under 5% of snapshot \
         {snapshot_elapsed:?} (budget {budget:?})"
    );

    // Guard against vacuity: the snapshot itself was real work.
    assert!(
        snapshot_elapsed >= Duration::from_millis(1),
        "snapshot elapsed {snapshot_elapsed:?} too small to measure"
    );
}

#[test]
fn stale_multi_host_reader_sees_other_hosts_snapshot_on_read_paths() {
    let work = workdir("stale-reader");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    let data = pattern(200_000, 31);
    fs::write(src.join("data.bin"), &data).expect("data");

    // Reader opens before any snapshot exists; its in-memory catalog is
    // empty and stays stale while another host commits.
    let mut reader = Vault::open_multi_host(&vault_dir).expect("open reader");
    {
        let mut writer = Vault::open_multi_host(&vault_dir).expect("open writer");
        let entry = writer
            .snapshot(&src, "writer", &chunk_opts())
            .expect("writer snapshot");
        assert_eq!(entry.seq, 1);
    }
    assert!(reader.snapshots().is_empty(), "in-memory view is stale");

    // Read paths refresh in shared mode: manifest lookup falls back to
    // the on-disk catalog, verify/restore refresh index+catalog.
    let manifest = reader.manifest_bytes(1).expect("manifest via disk catalog");
    assert_ne!(manifest.len(), 0, "manifest must not be empty");
    let outcome = reader.verify(Some(1), None).expect("verify");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let dest = work.join("restored");
    reader.restore(1, None, &dest, false).expect("restore");
    assert_eq!(fs::read(dest.join("data.bin")).expect("restored"), data);
    assert_eq!(
        reader.snapshots().len(),
        1,
        "verify/restore refreshed catalog"
    );
}
