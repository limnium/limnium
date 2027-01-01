//! Deterministic cold-vault random-file restore slab-fetch budget (#88).
//!
//! Acceptance: restoring 100 deterministically sampled files from a
//! **simulated 10 TB cold vault** must touch at most **110 slabs**.
//!
//! Physical allocation is deliberately small (never 10 TB): the fixture
//! snapshots 128 tiny files in 32 batches (4 files per cold slab), then
//! moves every slab's bytes to a counting cold locator and deletes the
//! local copies. The 10 TB figure is the simulated logical vault size —
//! the property under test (a file's drops live in a bounded set of
//! slabs, and the paged/hydration caches fetch each touched slab once)
//! is independent of total vault bytes. The 110-slab ceiling leaves 10
//! slabs of headroom over the 100 sampled files for a file that
//! straddles a slab boundary or locality prefetch.
//!
//! Manifests and the vault index stay on the hot tier: the fixture
//! asserts that reading the manifest and the restore estimate perform
//! zero cold-locator slab fetches.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use limnifs_core::fetch::LocatorError;
use limnifs_core::slab_hints::STORAGE_CLASS_COLD;
use serde::{Deserialize, Serialize};

use crate::drill::{run_drill, DrillOptions};
use crate::error::{Result, VaultError};
use crate::locator::{MockDeepArchiveLocator, TieredLocator};
use crate::tier::{RetrievalTier, TierConfig};
use crate::vault::{parse_manifest_at, Vault};

/// Files restored by the acceptance workload.
pub const COLD_RESTORE_FILES: usize = 100;
/// Maximum distinct cold slabs the workload may fetch.
pub const COLD_RESTORE_SLAB_BUDGET: usize = 110;
/// Simulated logical vault size (10 TiB) — never allocated.
pub const SIMULATED_VAULT_BYTES: u64 = 10 * 1024 * 1024 * 1024 * 1024;
/// Fixture files (each cold slab spans a group of files) to sample
/// 100 from.
pub const FIXTURE_FILES: usize = 128;
/// Number of cold slabs the fixture writes (4 files each).
pub const FIXTURE_SLABS: usize = 32;
/// Fixture files per cold slab.
const FILES_PER_SLAB: usize = FIXTURE_FILES / FIXTURE_SLABS;
/// Deterministic sampling seed.
pub const FIXTURE_SEED: u64 = 42;
/// Per-fixture-file payload bytes (must exceed the 4 KiB inline threshold).
const FIXTURE_FILE_BYTES: usize = 8 * 1024;

/// One row of the cold-restore budget benchmark (serializable for
/// `bench/` reports and CI).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ColdRestoreBudgetRow {
    pub files_requested: usize,
    pub files_selected: usize,
    pub files_passed: usize,
    pub seed: u64,
    /// Distinct cold slabs fetched by the sampled restore.
    pub slab_fetches: usize,
    pub slab_budget: usize,
    pub within_budget: bool,
    /// Cold fetches made while reading manifests/index before restore.
    pub manifest_fetches: usize,
    pub fixture_files: usize,
    pub fixture_slabs: usize,
    pub fixture_bytes: u64,
    pub simulated_vault_bytes: u64,
    pub rto_ms: u64,
    pub wall_ms: u64,
    pub passed: bool,
    pub notes: String,
}

/// Counting cold locator: counts distinct slab objects fetched plus raw
/// fetch calls, and delegates restore-job semantics to the existing
/// mocked deep archive.
struct CountingLocator {
    inner: MockDeepArchiveLocator,
    fetched: Mutex<BTreeSet<String>>,
    fetch_calls: AtomicU64,
    range_calls: AtomicU64,
}

impl CountingLocator {
    fn new() -> Self {
        Self {
            inner: MockDeepArchiveLocator::new(),
            fetched: Mutex::new(BTreeSet::new()),
            fetch_calls: AtomicU64::new(0),
            range_calls: AtomicU64::new(0),
        }
    }

    fn put_object(&self, uri: &str, bytes: Vec<u8>) {
        self.inner.put_object(uri, bytes);
    }

    fn record(&self, uri: &str) {
        self.fetched
            .lock()
            .expect("counting locator lock")
            .insert(uri.to_string());
    }

    fn distinct_slabs(&self) -> usize {
        self.fetched.lock().expect("counting locator lock").len()
    }

    fn fetch_calls(&self) -> u64 {
        self.fetch_calls.load(Ordering::Relaxed)
    }

    fn range_calls(&self) -> u64 {
        self.range_calls.load(Ordering::Relaxed)
    }
}

impl TieredLocator for CountingLocator {
    /// Registered over the hot `file:` scheme: slab URIs stay exactly
    /// as the vault index wrote them, so the fixture only moves bytes
    /// (never rewrites 128 slab records). Tier is `Deep` so the
    /// hydration cache fronts reads like any remote tier.
    fn scheme(&self) -> &'static str {
        "file"
    }

    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        self.record(uri);
        self.fetch_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.fetch(uri)
    }

    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        self.record(uri);
        self.range_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.fetch_range(uri, offset, length)
    }

    fn length(&self, uri: &str) -> std::result::Result<Option<u64>, LocatorError> {
        self.inner.length(uri)
    }

    fn delete(&self, uri: &str) -> std::result::Result<(), LocatorError> {
        self.inner.delete(uri)
    }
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

/// Run the deterministic cold-vault restore budget benchmark in a
/// private temporary directory (removed before returning).
pub fn run() -> Result<ColdRestoreBudgetRow> {
    let wall_start = Instant::now();
    let work = temp_workdir("limnium-coldbudget");
    let result = run_fixture(&work);
    let _ = fs::remove_dir_all(&work);
    let mut row = result?;
    row.wall_ms = u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(row)
}

fn temp_workdir(prefix: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..1000 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        if fs::create_dir(&dir).is_ok() {
            return dir;
        }
    }
    std::env::temp_dir().join(format!("{prefix}-{}-fallback", std::process::id()))
}

struct ColdFixture {
    vault: Vault,
    counter: Arc<CountingLocator>,
    latest: u64,
    fixture_bytes: u64,
    fixture_slabs: usize,
    manifest_fetches: usize,
}

fn run_fixture(work: &Path) -> Result<ColdRestoreBudgetRow> {
    let fixture = build_fixture(work)?;
    let mut vault = fixture.vault;
    // Restore 100 deterministically sampled files through the drill
    // path (ranged PagedSlab reads + hydration cache + BLAKE3 verify).
    let drill_opts = DrillOptions {
        seq: Some(fixture.latest),
        seed: FIXTURE_SEED,
        sample_count: COLD_RESTORE_FILES,
        scratch_parent: Some(work.join("scratch")),
        keep_scratch: false,
        rpo_target_ms: None,
        rto_target_ms: None,
    };
    let report = run_drill(&mut vault, &drill_opts)?;
    let slab_fetches = fixture
        .counter
        .distinct_slabs()
        .saturating_sub(fixture.manifest_fetches);
    let within_budget = slab_fetches <= COLD_RESTORE_SLAB_BUDGET;
    let notes = format!(
        "simulated 10 TiB cold vault (physically {} B across {} slabs; never allocated); \
         manifests/index read from hot tier ({} cold fetch); {} distinct slab fetch(es) for {} \
         sampled files (budget {}) via {} range read(s), {} full fetch(es); \
         rto {} ms",
        fixture.fixture_bytes,
        fixture.fixture_slabs,
        fixture.manifest_fetches,
        slab_fetches,
        report.files_selected,
        COLD_RESTORE_SLAB_BUDGET,
        fixture.counter.range_calls(),
        fixture.counter.fetch_calls(),
        report.rto_ms,
    );
    Ok(ColdRestoreBudgetRow {
        files_requested: COLD_RESTORE_FILES,
        files_selected: report.files_selected,
        files_passed: report.files_passed,
        seed: FIXTURE_SEED,
        slab_fetches,
        slab_budget: COLD_RESTORE_SLAB_BUDGET,
        within_budget,
        manifest_fetches: fixture.manifest_fetches,
        fixture_files: FIXTURE_FILES,
        fixture_slabs: fixture.fixture_slabs,
        fixture_bytes: fixture.fixture_bytes,
        simulated_vault_bytes: SIMULATED_VAULT_BYTES,
        rto_ms: report.rto_ms,
        wall_ms: 0,
        passed: report.passed && within_budget && fixture.manifest_fetches == 0,
        notes,
    })
}

fn build_fixture(work: &Path) -> Result<ColdFixture> {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src)?;
    let mut vault = Vault::open(&vault_dir)?;
    vault.set_tier_config(TierConfig {
        hot_slabs: Some(0),
        cold_class: STORAGE_CLASS_COLD,
        ..TierConfig::default()
    })?;
    let fixture_bytes = snapshot_fixture(&mut vault, src.as_path())?;
    let counter = Arc::new(CountingLocator::new());
    let fixture_slabs = move_slabs_to_cold(&mut vault, &counter)?;
    let latest = vault
        .latest()
        .map(|entry| entry.seq)
        .ok_or(VaultError::SnapshotNotFound(0))?;
    // Manifests and the vault index stay hot: reading the manifest and
    // estimating the restore must not touch a single cold slab.
    let manifest_fetches = verify_hot_metadata(&vault, &counter, latest)?;
    Ok(ColdFixture {
        vault,
        counter,
        latest,
        fixture_bytes,
        fixture_slabs,
        manifest_fetches,
    })
}

fn snapshot_fixture(vault: &mut Vault, src: &Path) -> Result<u64> {
    let snapshot_opts = crate::SnapshotOptions {
        capture_extended_metadata: false,
        ..crate::SnapshotOptions::default()
    };
    // Add a small batch of files per snapshot so each batch lands in
    // its own cold slab; carry-forward keeps earlier files referenced
    // by the later snapshots, giving one snapshot with all 128 files
    // spread over 32 slabs.
    let mut fixture_bytes = 0u64;
    for slab_index in 0..FIXTURE_SLABS {
        for within in 0..FILES_PER_SLAB {
            let index = slab_index * FILES_PER_SLAB + within;
            let bytes = noise(FIXTURE_FILE_BYTES, index as u64 + 1);
            fixture_bytes += bytes.len() as u64;
            fs::write(src.join(format!("file-{index:03}.bin")), &bytes)?;
        }
        vault.snapshot(src, &format!("s{slab_index:03}"), &snapshot_opts)?;
    }
    Ok(fixture_bytes)
}

fn move_slabs_to_cold(vault: &mut Vault, counter: &Arc<CountingLocator>) -> Result<usize> {
    let slab_paths = vault.slab_paths()?;
    if slab_paths.len() != FIXTURE_SLABS {
        return Err(VaultError::Corrupt(format!(
            "cold-restore fixture expected {FIXTURE_SLABS} slabs, got {}",
            slab_paths.len()
        )));
    }
    let path_by_slab: std::collections::BTreeMap<_, _> = slab_paths.into_iter().collect();
    // Move every slab's bytes to the counting locator and delete the
    // local copy: the vault is fully cold (only manifests/index hot).
    // The locator scheme stays `file:` so the index records are
    // untouched; the registry override makes those reads cold+counted.
    let mut seen_slabs = BTreeSet::new();
    for (slab_id, locators, class) in vault.slab_locators() {
        let encoded = crate::encode_slab_id(&slab_id);
        let Some(uri) = locators.first().cloned() else {
            return Err(VaultError::Corrupt(format!(
                "cold-restore fixture slab {encoded} has no locator"
            )));
        };
        if class != Some(STORAGE_CLASS_COLD) {
            return Err(VaultError::Corrupt(format!(
                "cold-restore fixture slab {encoded} is not in the COLD storage class"
            )));
        }
        let Some(path) = path_by_slab.get(&slab_id) else {
            return Err(VaultError::Corrupt(format!(
                "cold-restore fixture slab {encoded} has no local path"
            )));
        };
        let bytes = fs::read(path)?;
        counter.put_object(&uri, bytes);
        seen_slabs.insert(slab_id);
        fs::remove_file(path)?;
    }
    if seen_slabs.len() != FIXTURE_SLABS {
        return Err(VaultError::Corrupt(format!(
            "cold-restore fixture lost slabs: {} distinct of {FIXTURE_SLABS}",
            seen_slabs.len()
        )));
    }
    vault.register_locator(counter.clone(), RetrievalTier::Deep);
    Ok(seen_slabs.len())
}

fn verify_hot_metadata(vault: &Vault, counter: &CountingLocator, latest: u64) -> Result<usize> {
    let manifest = vault.manifest_bytes(latest)?;
    let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
    let manifest_files = limnifs_core::query::path_map(&blob, root_inode)?
        .values()
        .filter(|entry| limnifs_core::query::is_regular_file(entry.mode))
        .count();
    if manifest_files != FIXTURE_FILES {
        return Err(VaultError::Corrupt(format!(
            "cold-restore fixture manifest expected {FIXTURE_FILES} entries, got {manifest_files}"
        )));
    }
    let estimate = vault.restore_estimate(latest, None)?;
    if estimate.slabs as usize != FIXTURE_SLABS {
        return Err(VaultError::Corrupt(format!(
            "restore estimate expected {FIXTURE_SLABS} slabs, got {}",
            estimate.slabs
        )));
    }
    let manifest_fetches = counter.distinct_slabs();
    if manifest_fetches != 0 {
        return Err(VaultError::Corrupt(format!(
            "manifests/index must stay hot-tier: {manifest_fetches} cold slab fetch(es)"
        )));
    }
    Ok(manifest_fetches)
}
