//! Acceptance test for #88: a 100-file deterministic random restore
//! from a simulated 10 TB cold vault fetches at most 110 slabs, and
//! manifests/index stay on the hot tier (zero cold fetches).

use limnium_core::coldbudget::{
    run, COLD_RESTORE_FILES, COLD_RESTORE_SLAB_BUDGET, SIMULATED_VAULT_BYTES,
};

#[test]
fn cold_random_file_restore_stays_within_slab_budget() {
    let row = run().expect("cold restore budget workload");
    println!(
        "COLD_RESTORE_BUDGET {}",
        serde_json::to_string(&row).expect("row serializes")
    );
    assert!(
        row.passed,
        "cold restore budget workload must pass: {row:?}"
    );
    assert_eq!(row.files_requested, COLD_RESTORE_FILES);
    assert_eq!(row.files_selected, COLD_RESTORE_FILES);
    assert_eq!(row.files_passed, COLD_RESTORE_FILES);
    assert_eq!(
        row.manifest_fetches, 0,
        "manifests/index must stay off retrieval-class tiers: {row:?}"
    );
    assert!(
        row.slab_fetches <= COLD_RESTORE_SLAB_BUDGET,
        "100 random files fetched {} slabs (budget {}): {row:?}",
        row.slab_fetches,
        COLD_RESTORE_SLAB_BUDGET
    );
    assert_eq!(row.simulated_vault_bytes, SIMULATED_VAULT_BYTES);
    assert!(
        row.fixture_bytes < 4 * 1024 * 1024,
        "the 10 TB vault is simulated; physical fixture stays small: {} B",
        row.fixture_bytes
    );
    assert_eq!(row.fixture_files, limnium_core::coldbudget::FIXTURE_FILES);
    assert_eq!(row.fixture_slabs, limnium_core::coldbudget::FIXTURE_SLABS);
    assert_eq!(row.seed, limnium_core::coldbudget::FIXTURE_SEED);
}
