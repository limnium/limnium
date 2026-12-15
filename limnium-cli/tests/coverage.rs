//! Accumulated verify-coverage ledger (#54): coverage grows across
//! sampled runs and reaches the full universe after a full verify.

use limnium_cli::health;
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnium-coverage-test-{}-{name}",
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

#[test]
fn coverage_ledger_accumulates_across_runs() {
    let work = workdir("ledger");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    // Eight distinct ~600 KB files → a universe far larger than the
    // sample sizes used below.
    for seed in 0..8u8 {
        std::fs::write(src.join(format!("f{seed}.bin")), pattern(600_000, seed + 2))
            .expect("write");
    }

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snap");

    // No ledger before the first verify.
    assert!(health::load_coverage(&vault_dir).is_none());

    // First small sample covers a fraction of the universe.
    let universe = vault.drop_prefix_universe(None).expect("universe");
    let o1 = vault.verify(None, Some((11, 2))).expect("verify 1");
    assert!(
        o1.universe >= 8,
        "corpus must produce a multi-drop universe: {}",
        o1.universe
    );
    let l1 = health::record_verify(&vault_dir, &o1, &universe);
    assert_eq!(l1.verified.len(), 2);
    assert!(
        l1.coverage > 0.0 && l1.coverage < 1.0,
        "partial coverage: {}",
        l1.coverage
    );

    // A second run with a different seed accumulates.
    let o2 = vault.verify(None, Some((12, 2))).expect("verify 2");
    let l2 = health::record_verify(&vault_dir, &o2, &universe);
    assert!(
        l2.verified.len() >= l1.verified.len(),
        "ledger must accumulate"
    );
    assert!(
        l2.coverage >= l1.coverage,
        "coverage grows monotonically against a fixed universe"
    );

    // Full verify covers everything.
    let o3 = vault.verify(None, None).expect("full verify");
    let l3 = health::record_verify(&vault_dir, &o3, &universe);
    assert!(
        (l3.coverage - 1.0).abs() < 0.001,
        "full verify covers the universe: {}",
        l3.coverage
    );
    assert_eq!(l3.verified.len(), universe.len());
    let _ = std::fs::remove_dir_all(&work);
}
