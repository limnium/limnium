//! Network-first reads through the engine `Locator` adapter over
//! Limnium providers (#271): failover across mirror locators, bounded
//! retry, the persistent disk cache with zero provider requests on
//! repeat reads, fetch-budget refusal, unsupported-scheme
//! classification, and the `--json`-shaped report.

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use limnifs_core::fetch::Locator as _;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    ManifestCursor,
};
use limnium_core::cost::SlabProvider;
use limnium_core::provider_route::{
    ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
use limnium_core::remote_read::{
    snapshot_remote_manifest, RemoteLocatorAttempt, RemoteReadConfig, RemoteReader,
};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-remote-locator-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn payload(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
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

/// In-memory range-readable provider transport with controllable
/// failure injection and call counters.
struct ControlledProvider {
    id: &'static str,
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    down: AtomicBool,
    calls: AtomicU64,
    bytes: AtomicU64,
}

impl ControlledProvider {
    fn new(id: &'static str) -> Arc<Self> {
        Arc::new(Self {
            id,
            objects: Mutex::new(BTreeMap::new()),
            down: AtomicBool::new(false),
            calls: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        })
    }

    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::Release);
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::Acquire)
    }

    fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Acquire)
    }

    fn reset_counters(&self) {
        self.calls.store(0, Ordering::Release);
        self.bytes.store(0, Ordering::Release);
    }

    fn object(&self, locator: &str) -> io::Result<Vec<u8>> {
        if self.down.load(Ordering::Acquire) {
            return Err(io::Error::other(format!(
                "provider {} unavailable",
                self.id
            )));
        }
        self.objects
            .lock()
            .expect("objects lock")
            .get(locator)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("missing {locator}")))
    }
}

impl SlabProvider for ControlledProvider {
    fn id(&self) -> &str {
        self.id
    }

    fn read(&self, locator: &str) -> io::Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let bytes = self.object(locator)?;
        self.bytes.fetch_add(bytes.len() as u64, Ordering::AcqRel);
        Ok(bytes)
    }

    fn write(&self, locator: &str, bytes: &[u8]) -> io::Result<()> {
        self.objects
            .lock()
            .expect("objects lock")
            .insert(locator.to_string(), bytes.to_vec());
        Ok(())
    }

    fn exists(&self, locator: &str) -> bool {
        self.objects
            .lock()
            .expect("objects lock")
            .contains_key(locator)
    }

    fn read_range(&self, locator: &str, offset: u64, length: u64) -> io::Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let bytes = self.object(locator)?;
        let total = bytes.len() as u64;
        if offset >= total || length == 0 {
            return Ok(Vec::new());
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = usize::try_from(offset.saturating_add(length).min(total)).unwrap_or(bytes.len());
        let slice = bytes[start..end].to_vec();
        self.bytes.fetch_add(slice.len() as u64, Ordering::AcqRel);
        Ok(slice)
    }

    fn length(&self, locator: &str) -> io::Result<Option<u64>> {
        Ok(self
            .objects
            .lock()
            .expect("objects lock")
            .get(locator)
            .map(|bytes| bytes.len() as u64))
    }
}

struct Fixture {
    work: PathBuf,
    vault_dir: PathBuf,
    primary: Arc<ControlledProvider>,
    mirror: Arc<ControlledProvider>,
    snapshot2: Vec<u8>,
    snapshot2_file: &'static str,
}

/// Build a two-snapshot vault, place every slab on two mock provider
/// mirrors, remove the local slab sidecars (a manifest-only peer), and
/// return the fixture with both providers registered and counters at
/// zero.
fn fixture(name: &str) -> Fixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");

    let primary = ControlledProvider::new("primary");
    let mirror = ControlledProvider::new("mirror");
    let config = ProviderConfig {
        providers: vec![
            ProviderEndpoint {
                id: "primary".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: work.join("providers/primary"),
                },
                latency_ms: 0,
                storage_class: None,
            },
            ProviderEndpoint {
                id: "mirror".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: work.join("providers/mirror"),
                },
                latency_ms: 1,
                storage_class: None,
            },
        ],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    config.save(&vault_dir).expect("save providers.json");

    let big = payload(320_000, 0x1111_2222_3333_4444);
    std::fs::write(src.join("big.bin"), &big).expect("big");
    std::fs::write(src.join("note.txt"), b"first snapshot").expect("note");

    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "one", &SnapshotOptions::default())
        .expect("snapshot 1");
    let second = payload(300_000, 0x5555_6666_7777_8888);
    std::fs::write(src.join("big.bin"), &second).expect("big 2");
    std::fs::write(src.join("note.txt"), b"second snapshot").expect("note 2");
    vault
        .snapshot(&src, "two", &SnapshotOptions::default())
        .expect("snapshot 2");

    vault.register_provider(Arc::clone(&primary) as Arc<dyn SlabProvider>);
    vault.register_provider(Arc::clone(&mirror) as Arc<dyn SlabProvider>);
    let placed = vault
        .place_provider_replicas(&["primary".to_string(), "mirror".to_string()])
        .expect("place replicas");
    assert!(placed.replicas_written > 0, "replica objects written");

    // Remove every local slab sidecar: the vault now holds manifests,
    // the index and provider locators only (a manifest-only peer).
    let local_names: Vec<PathBuf> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .filter_map(|uri| {
            limnifs_core::locator::local_sidecar_name(&uri)
                .ok()
                .map(str::to_owned)
        })
        .map(|name| vault_dir.join(name))
        .collect();
    drop(vault);
    for path in &local_names {
        if path.exists() {
            std::fs::remove_file(path).expect("remove local slab");
        }
    }

    // Reopen and re-register the in-memory mirrors (same Arc state).
    let mut vault = Vault::open(&vault_dir).expect("reopen vault");
    vault.register_provider(Arc::clone(&primary) as Arc<dyn SlabProvider>);
    vault.register_provider(Arc::clone(&mirror) as Arc<dyn SlabProvider>);
    primary.reset_counters();
    mirror.reset_counters();

    Fixture {
        work,
        vault_dir,
        primary,
        mirror,
        snapshot2: second,
        snapshot2_file: "big.bin",
    }
}

fn config(cache_dir: PathBuf) -> RemoteReadConfig {
    RemoteReadConfig {
        cache_dir: Some(cache_dir),
        cache_max_bytes: 8 * 1024 * 1024,
        remote_prefetch_frames: 0,
        max_attempts_per_locator: 2,
        max_fetch_bytes: 64 * 1024 * 1024,
        max_total_bytes: 64 * 1024 * 1024,
        ..RemoteReadConfig::default()
    }
}

fn assert_attempt_classes(attempts: &[RemoteLocatorAttempt]) {
    assert!(!attempts.is_empty(), "expected recorded locator attempts");
    for attempt in attempts {
        let expected = if attempt.ok {
            "ok"
        } else {
            attempt.class.as_str()
        };
        assert_eq!(attempt.class, expected, "{attempt:?}");
        if !attempt.ok {
            assert_eq!(attempt.bytes, 0, "{attempt:?}");
            assert!(attempt.error.is_some(), "{attempt:?}");
        }
    }
}

#[test]
fn snapshot_manifest_is_dense_and_carries_provider_locators() {
    let f = fixture("manifest");
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    vault.register_provider(Arc::clone(&f.primary) as Arc<dyn SlabProvider>);
    let manifest = snapshot_remote_manifest(&mut vault, 2).expect("synthetic manifest");

    // Metadata survives the slab-index splice.
    limnium_core::parse_manifest(&manifest).expect("metadata parses");

    let mut cursor = ManifestCursor::new(&manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("metadata ref");
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    let expected_slabs = vault.snapshot_slab_ids(2).expect("snapshot slabs").len();
    assert_eq!(slab_index.entries.len(), expected_slabs);
    for (ordinal, entry) in slab_index.entries.iter().enumerate() {
        assert_eq!(
            entry.slab_id.ordinal,
            u64::try_from(ordinal).expect("ordinal"),
            "manifest-only opens need dense ordinals"
        );
        let uris: Vec<&str> = entry.locators.iter().map(|l| l.uri.as_str()).collect();
        assert!(
            uris.iter().any(|uri| uri.starts_with("provider:primary/")),
            "primary replica locator present: {uris:?}"
        );
        assert!(
            uris.iter().any(|uri| uri.starts_with("provider:mirror/")),
            "mirror replica locator present: {uris:?}"
        );
    }
    let _ = &f.work;
}

#[test]
fn image_reader_opens_synthetic_manifest_through_provider_locators() {
    // The engine's `ImageReader::open_manifest_only_with_locator` reads
    // the synthetic manifest directly through the Limnium provider
    // `MultiLocator`, with no Limnium fetch path in between: the
    // failing primary proves failover happens inside the engine.
    let f = fixture("image-reader");
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    vault.register_provider(Arc::clone(&f.primary) as Arc<dyn SlabProvider>);
    vault.register_provider(Arc::clone(&f.mirror) as Arc<dyn SlabProvider>);
    let manifest = snapshot_remote_manifest(&mut vault, 2).expect("synthetic manifest");

    let peer = f.work.join("manifest-only-peer");
    std::fs::create_dir_all(&peer).expect("peer dir");
    let manifest_path = peer.join("image.lim");
    std::fs::write(&manifest_path, &manifest).expect("write manifest");

    f.primary.set_down(true);
    f.primary.reset_counters();
    f.mirror.reset_counters();
    let locator = Arc::new(limnium_core::remote_read::provider_multi_locator(
        vault.registry().provider_router().clone(),
    ));
    let image = ImageReader::open_manifest_only_with_locator(
        &manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        locator,
    )
    .expect("engine opens synthetic manifest through providers");

    let mut bytes = Vec::new();
    image
        .file("/big.bin")
        .expect("big.bin inode")
        .read_to_end(&mut bytes)
        .expect("read big.bin through provider locators");
    assert_eq!(bytes, f.snapshot2);
    assert!(f.primary.calls() > 0, "engine tried the failing primary");
    assert!(f.mirror.calls() > 0, "engine failed over to the mirror");
}

#[test]
#[allow(clippy::too_many_lines)]
fn remote_sync_fails_over_caches_and_honors_budgets() {
    let f = fixture("failover");
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    vault.register_provider(Arc::clone(&f.primary) as Arc<dyn SlabProvider>);
    vault.register_provider(Arc::clone(&f.mirror) as Arc<dyn SlabProvider>);
    let slabs = vault.snapshot_slab_ids(2).expect("slabs").len() as u64;
    assert!(slabs > 0);

    // 1. Failing primary: the read retries the primary up to
    //    max_attempts_per_locator and fails over to the mirror; the
    //    destination is byte-exact and inside the lifetime budget.
    f.primary.set_down(true);
    let cache = f.work.join("cache-failover");
    let cfg = config(cache.clone());
    let reader = RemoteReader::new(cfg.clone());
    let dest1 = f.work.join("dest-failover");
    let report = reader
        .sync(&mut vault, 1, 2, &dest1, false)
        .expect("sync survives the failing primary");
    assert_eq!(
        std::fs::read(dest1.join(f.snapshot2_file)).expect("big"),
        f.snapshot2
    );
    let remote = report.remote.clone();
    assert_attempt_classes(&remote.locator_attempts);
    let failed: Vec<&RemoteLocatorAttempt> = remote
        .locator_attempts
        .iter()
        .filter(|attempt| !attempt.ok)
        .collect();
    assert!(
        !failed.is_empty(),
        "primary failures recorded: {:?}",
        remote.locator_attempts
    );
    assert!(
        failed.iter().all(|attempt| attempt.class == "unavailable"
            && attempt.locator.starts_with("provider:primary/")),
        "{failed:?}"
    );
    assert_eq!(
        f.primary.calls(),
        cfg.max_attempts_per_locator as u64 * slabs,
        "bounded retry: each slab's reader retries the primary exactly max_attempts_per_locator times"
    );
    assert!(f.mirror.calls() > 0, "mirror served the reads");
    assert!(f.mirror.bytes() > 0, "mirror transferred bytes");
    assert!(
        remote
            .locator_attempts
            .iter()
            .any(|attempt| attempt.ok && attempt.locator.starts_with("provider:mirror/")),
        "{:?}",
        remote.locator_attempts
    );
    assert!(remote.failover, "failover flagged");
    assert!(
        remote
            .locator_classes
            .get("unavailable")
            .copied()
            .unwrap_or(0)
            == cfg.max_attempts_per_locator as u64 * slabs,
        "classes: {:?}",
        remote.locator_classes
    );
    assert!(remote.locator_classes.contains_key("ok"));
    assert!(remote.bytes_fetched > 0);
    assert!(
        remote.bytes_fetched <= cfg.max_total_bytes,
        "stays inside the lifetime budget: {} <= {}",
        remote.bytes_fetched,
        cfg.max_total_bytes
    );
    assert!(remote.final_error_class.is_none());
    let alert = limnium_core::remote_read_alert(&remote, 2, None).expect("failover alert");
    assert_eq!(
        alert.kind,
        limnium_core::notify::AlertKind::RemoteReadFailure
    );
    assert_eq!(
        alert.details.get("class").and_then(|v| v.as_str()),
        Some("unavailable"),
        "{:?}",
        alert.details
    );
    assert_eq!(
        alert
            .details
            .get("failover")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );

    // 2. Repeat read with the same cache directory: every range is a
    //    cache hit, so zero provider requests occur.
    f.primary.reset_counters();
    f.mirror.reset_counters();
    f.primary.set_down(false);
    let reader = RemoteReader::new(cfg.clone());
    let dest2 = f.work.join("dest-cached");
    let report = reader
        .sync(&mut vault, 1, 2, &dest2, false)
        .expect("cached sync");
    assert_eq!(
        std::fs::read(dest2.join(f.snapshot2_file)).expect("big"),
        f.snapshot2
    );
    let remote = report.remote.clone();
    assert!(
        remote.locator_attempts.is_empty(),
        "cache hits never touch a locator: {:?}",
        remote.locator_attempts
    );
    assert_eq!(remote.bytes_fetched, 0);
    assert!(!remote.failover);
    assert_eq!(f.primary.calls(), 0, "zero primary provider requests");
    assert_eq!(f.mirror.calls(), 0, "zero mirror provider requests");
    assert_eq!(f.mirror.bytes(), 0, "zero mirror bytes on cache hit");

    // 3. Budget refusal: an empty cache and a lifetime budget below one
    //    slab page fails closed with budget_exhausted before any
    //    transport call, and the report still carries the class.
    let budget_cache = f.work.join("cache-budget");
    let tight = RemoteReadConfig {
        max_total_bytes: 1024,
        ..config(budget_cache)
    };
    let reader = RemoteReader::new(tight);
    let dest3 = f.work.join("dest-budget");
    let error = reader
        .sync(&mut vault, 1, 2, &dest3, false)
        .expect_err("over-budget read must fail closed");
    assert!(
        error.to_string().contains("budget"),
        "budget error message: {error}"
    );
    let remote = reader.report();
    assert_eq!(
        remote.final_error_class.as_deref(),
        Some("budget_exhausted")
    );
    assert!(
        remote
            .locator_classes
            .get("budget_exhausted")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{:?}",
        remote.locator_classes
    );
    assert_eq!(f.primary.calls(), 0, "budget refusal precedes transport");
    assert_eq!(f.mirror.calls(), 0, "budget refusal precedes transport");
    let alert = limnium_core::remote_read_alert(&remote, 2, Some(&error.to_string()))
        .expect("budget alert");
    assert_eq!(
        alert.details.get("class").and_then(|v| v.as_str()),
        Some("budget_exhausted"),
        "{:?}",
        alert.details
    );
    assert_eq!(
        alert.details.get("error_class").and_then(|v| v.as_str()),
        Some("budget_exhausted")
    );

    // 4. A single attempt per locator still fails over on a transient
    //    error, without retrying the primary.
    f.primary.reset_counters();
    f.mirror.reset_counters();
    f.primary.set_down(true);
    let one_attempt = RemoteReadConfig {
        max_attempts_per_locator: 1,
        ..config(f.work.join("cache-one-attempt"))
    };
    let reader = RemoteReader::new(one_attempt.clone());
    let dest4 = f.work.join("dest-one-attempt");
    let report = reader
        .sync(&mut vault, 1, 2, &dest4, false)
        .expect("sync with one attempt per locator");
    assert_eq!(report.remote.max_attempts_per_locator, 1);
    assert_eq!(
        f.primary.calls(),
        slabs,
        "one attempt per slab before advancing to the mirror"
    );
    assert!(report.remote.failover);
}

#[test]
fn unsupported_scheme_is_classified_and_surfaced() {
    let f = fixture("unsupported");
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    vault.register_provider(Arc::clone(&f.primary) as Arc<dyn SlabProvider>);
    vault.register_provider(Arc::clone(&f.mirror) as Arc<dyn SlabProvider>);
    let slabs: Vec<limnifs_format::SlabId> = vault
        .slab_locators()
        .into_iter()
        .map(|(slab_id, _, _)| slab_id)
        .collect();
    for slab_id in slabs {
        vault
            .set_slab_placement(
                &slab_id,
                vec!["gs://bucket/slabs/slab.bin".to_string()],
                None,
            )
            .expect("repoint slab at unsupported scheme");
    }
    let cfg = RemoteReadConfig {
        cache_dir: None,
        ..RemoteReadConfig::default()
    };
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest-unsupported");
    let error = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect_err("unsupported scheme fails closed");
    let remote = reader.report();
    assert!(
        error.to_string().contains("no supported remote locator"),
        "error names the missing transport: {error}"
    );
    assert_eq!(
        remote.final_error_class.as_deref(),
        Some("unsupported"),
        "{remote:?}"
    );
    assert!(
        remote
            .locator_classes
            .get("unsupported")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{:?}",
        remote.locator_classes
    );
    assert_eq!(f.primary.calls(), 0);
    assert_eq!(f.mirror.calls(), 0);
    let alert = limnium_core::remote_read_alert(&remote, 2, Some(&error.to_string()))
        .expect("unsupported-scheme alert");
    assert_eq!(
        alert.details.get("class").and_then(|v| v.as_str()),
        Some("unsupported"),
        "{:?}",
        alert.details
    );
}

#[test]
fn provider_locator_adapter_reports_through_multi_locator() {
    // The public adapter routes `provider:` URIs through the provider
    // router's range transport and advertises the scheme to the engine's
    // MultiLocator.
    let provider = ControlledProvider::new("mirror");
    provider
        .write("slab-0-test.bin", b"0123456789")
        .expect("write");
    let mut router = ProviderRouter::new(limnium_core::cost::PriceBook::default_2026());
    router.register_custom(Arc::clone(&provider) as Arc<dyn SlabProvider>, 0, None);
    let multi = limnium_core::remote_read::provider_multi_locator(router);
    assert!(multi.supports_scheme("provider"));
    assert!(multi.supports_scheme("http"));
    assert!(multi.supports_scheme("https"));
    assert!(!multi.supports_scheme("gs"));
    assert_eq!(
        multi
            .fetch_range("provider:mirror/slab-0-test.bin", 2, 4)
            .expect("range"),
        b"2345"
    );
    assert_eq!(provider.calls(), 1);
}
