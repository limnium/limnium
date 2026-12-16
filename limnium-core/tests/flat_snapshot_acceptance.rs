//! Flat snapshot model acceptance (#17).
//!
//! Builds a multi-snapshot vault on one flat content-addressed slab
//! namespace and pins the product-level acceptance properties:
//! * random-file restore touches one snapshot manifest and the file's
//!   own drops — O(1) index entries, independent of vault depth/age;
//! * listing any snapshot's tree reads only that snapshot's manifest
//!   (instant);
//! * prune over the whole catalog walks parsed thin manifests only
//!   (no per-snapshot layer chains), then verify + restore stay exact.
//!
//! The 10,000-snapshot CLI soak (`.github/soak.py`) exercises the same
//! contract at full scale nightly; this test pins the structural
//! properties on every CI run.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::query::{file_drops, path_map};
use limnifs_core::slab_source::SlabSource;
use limnifs_core::vault::{vault_ref_from_manifest, VaultSlabSource, VaultStore};
use limnifs_format::DropId;
use limnium_core::{parse_manifest, SnapshotOptions, Vault};

// The 10,000-snapshot scale run lives in the nightly soak; 80 snapshots
// in a debug-build CI test is enough to prove the structural contract
// (depth-independent drop sets, one-manifest listings, chain-free prune).
const ROUNDS: usize = 80;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-flat-acceptance-{}-{name}-{n}",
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

fn tick_bytes(round: usize) -> Vec<u8> {
    // > inline threshold so every round writes a fresh content drop.
    format!("{round:08} flat-snapshot-tick\n")
        .repeat(700)
        .into_bytes()
}

fn file_drops_of(vault: &Vault, seq: u64, wanted: &str) -> Vec<DropId> {
    let bytes = vault.manifest_bytes(seq).expect("manifest bytes");
    let (blob, root) = parse_manifest(&bytes).expect("parse manifest");
    let paths = path_map(&blob, root).expect("path map");
    let entry = paths
        .get(Path::new(wanted))
        .unwrap_or_else(|| panic!("{wanted} missing from snapshot {seq}"));
    let inode = blob
        .inode_by_number(entry.inode_number)
        .expect("inode for path");
    file_drops(inode)
}

fn assert_single_file_restore(vault: &mut Vault, work: &Path, seq: u64, expected: &[u8]) {
    let dest = work.join(format!("single-{seq}"));
    let _ = fs::remove_dir_all(&dest);
    let report = vault
        .restore(seq, Some("base.bin"), &dest, false)
        .expect("single-file restore");
    assert_eq!(
        report.files, 1,
        "single-file restore must materialize one file"
    );
    assert_eq!(report.bytes, expected.len() as u64);
    let entries: Vec<String> = fs::read_dir(&dest)
        .expect("read dest")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries, vec!["base.bin".to_string()]);
    assert_eq!(
        fs::read(dest.join("base.bin")).expect("restored base.bin"),
        expected
    );
}

fn assert_thin_manifests(vault: &Vault) {
    for entry in vault.snapshots() {
        let bytes = vault.manifest_bytes(entry.seq).expect("manifest bytes");
        let vault_ref = vault_ref_from_manifest(&bytes).expect("parse vault ref section");
        assert!(
            vault_ref.is_some(),
            "snapshot {} manifest must be a thin vault manifest (no base chain)",
            entry.seq
        );
    }
}

fn build_vault(work: &Path) -> (Vault, PathBuf, Vec<u8>) {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("sub")).expect("src tree");
    let base = pattern(200_000, 7);
    fs::write(src.join("base.bin"), &base).expect("base");
    fs::write(src.join("sub/keep.txt"), b"stable nested file\n").expect("nested");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    };
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    for round in 1..=ROUNDS {
        fs::write(src.join("tick.txt"), tick_bytes(round)).expect("tick");
        let entry = vault
            .snapshot(&src, &format!("s{round}"), &opts)
            .expect("snapshot");
        assert_eq!(entry.seq, round as u64);
    }
    (vault, vault_dir, base)
}

#[test]
fn flat_snapshot_acceptance_at_scale() {
    let work = workdir("scale");
    let (mut vault, vault_dir, base) = build_vault(&work);
    assert_eq!(vault.snapshots().len(), ROUNDS);

    // 1. Every manifest is thin (flat model: no per-snapshot chains).
    assert_thin_manifests(&vault);

    // 2. Random-file restore at the oldest and newest snapshot
    //    materializes exactly that one file, byte-exact.
    assert_single_file_restore(&mut vault, &work, 1, &base);
    assert_single_file_restore(&mut vault, &work, ROUNDS as u64, &base);

    // 3. O(1) index entries: base.bin's drop list is constant across
    //    the vault's age, and reading those drops through the vault's
    //    slab source opens only the slab(s) holding them — never the
    //    rest of the vault.
    let drops_old = file_drops_of(&vault, 1, "base.bin");
    let drops_new = file_drops_of(&vault, ROUNDS as u64, "base.bin");
    assert_eq!(
        drops_old, drops_new,
        "unchanged file must reference the same drops at any snapshot depth"
    );
    assert_ne!(drops_old.len(), 0, "base.bin must have content drops");
    assert!(
        drops_old.len() < ROUNDS,
        "one file's drop set must be much smaller than the vault catalog"
    );
    drop(vault);
    let store = VaultStore::open(&vault_dir).expect("open engine store");
    let total_slabs = store.index.slab_count();
    let total_drops = store.index.drop_count();
    let source = VaultSlabSource::new(Arc::new(store.index), &vault_dir);
    let mut decoded = Vec::new();
    for drop in &drops_old {
        let plain = source
            .plaintext_for(drop.as_bytes())
            .unwrap_or_else(|| panic!("drop {drop} absent from vault index"))
            .expect("decode drop");
        decoded.extend_from_slice(&plain);
    }
    let opened = source.opened_slab_count();
    assert_eq!(decoded, base, "drop reads must reassemble base.bin");
    assert!(
        opened >= 1 && opened <= drops_old.len(),
        "random-file restore must open at most one slab per drop \
         (opened {opened} slabs of {total_slabs}, {total_drops} total drops)"
    );
    drop(source);

    // 4. Listing any snapshot is instant: snapshot_tree reads the
    //    selected manifest (and its same-source predecessor) only.
    let mut vault = Vault::open(&vault_dir).expect("reopen vault");
    assert_eq!(vault.snapshots().len(), ROUNDS);
    for seq in [1_u64, (ROUNDS / 2) as u64, ROUNDS as u64] {
        let start = Instant::now();
        let tree = vault.snapshot_tree(seq).expect("snapshot tree");
        let elapsed = start.elapsed();
        let labels: BTreeMap<&str, u64> = tree
            .children
            .iter()
            .map(|c| (c.label.as_str(), c.size))
            .collect();
        assert!(
            labels.contains_key("base.bin") && labels.contains_key("tick.txt"),
            "snapshot {seq} tree must list its files: {labels:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "snapshot_tree({seq}) took {elapsed:?}; listing must be instant"
        );
    }

    assert_prune_and_restore(&mut vault, &vault_dir, &work, &base);
}

fn assert_prune_and_restore(vault: &mut Vault, vault_dir: &Path, work: &Path, base: &[u8]) {
    // 5. Prune over the whole catalog completes without walking chains
    //    (thin manifests only): refcounts come from parsed manifests.
    let start = Instant::now();
    let report = vault.prune_keep_latest(1).expect("prune");
    let prune_elapsed = start.elapsed();
    assert_eq!(report.pruned_snapshots, (ROUNDS - 1) as u64);
    assert_eq!(report.pruned_manifests, (ROUNDS - 1) as u64);
    assert!(report.dead_drops > 0, "tick drops must be reclaimed");
    assert!(
        report.reclaimed_bytes > 0,
        "prune must delete dead slab files: {report:?}"
    );
    assert!(
        prune_elapsed < Duration::from_secs(30),
        "prune over {ROUNDS} snapshots took {prune_elapsed:?}"
    );
    assert_eq!(vault.snapshots().len(), 1);
    let manifests = fs::read_dir(vault_dir.join("snapshots"))
        .expect("snapshots dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "lim"))
        .count();
    assert_eq!(manifests, 1, "pruned manifests must be deleted");

    // Kept snapshot still verifies clean and restores byte-exact.
    let outcome = vault.verify(None, None).expect("verify after prune");
    assert!(
        outcome.failed.is_empty(),
        "verify after prune failed: {:?}",
        outcome.failed
    );
    let final_dest = work.join("final");
    vault
        .restore(ROUNDS as u64, None, &final_dest, false)
        .expect("restore kept snapshot");
    assert_eq!(
        fs::read(final_dest.join("base.bin")).expect("restored base"),
        base
    );
    assert_eq!(
        fs::read(final_dest.join("tick.txt")).expect("restored tick"),
        tick_bytes(ROUNDS)
    );
    assert_eq!(
        fs::read(final_dest.join("sub/keep.txt")).expect("restored nested"),
        b"stable nested file\n"
    );
}
