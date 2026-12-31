//! Locator orchestration for tiered slab access (#2).
//!
//! A slab's vault-index record names one or more locator URIs. This
//! module turns those URIs into bytes through a scheme-keyed registry:
//!
//! - `file:` — local vault slab files (Hot tier; native ranged reads);
//! - `http:` — the engine's `HttpLocator` ranged-GET transport (Warm);
//! - `glacier:` — a mocked Deep-Archive locator implementing the
//!   archived-object flow: restore request → poll Restore status →
//!   ranged GET. Restore jobs are journaled so a second reader does
//!   not re-pay the retrieval fee.
//!
//! Every fetch is accounted per retrieval tier (requests + bytes), and
//! an optional `--max-retrieval-tier` ceiling rejects anything more
//! expensive than allowed before a single byte is fetched.
//!
//! [`LocatorSlabSource`] wires the registry behind the engine's
//! [`SlabSource`] trait (over [`PagedSlab`] so remote reads stay
//! ranged) with a disk-backed [`HydrationCache`].

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use limnifs_core::drop_record::{DropRecord, NO_DICT};
use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::error::CoreError;
use limnifs_core::fetch::LocatorError;
use limnifs_core::paged_slab::{PagedSlab, PositionedReader};
use limnifs_core::slab_source::SlabSource;
use limnifs_core::vault::VaultIndex;
use limnifs_core::vault_crypto::{DropKeyring, VaultKey};
use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::hydrate::HydrationCache;
use crate::provider_route::{self, ProviderRouter, ProviderUsage};
use crate::tier::{RetrievalCostModel, RetrievalTier};
use crate::tombstone::encode_slab_id;

/// Scheme handled by the mocked Deep-Archive locator.
pub const MOCK_DEEP_ARCHIVE_SCHEME: &str = "glacier";

/// Error from a locator registry or backend operation.
#[derive(Debug)]
pub enum LocateError {
    /// No backend is registered for the URI's scheme.
    UnsupportedScheme(String),
    /// The URI's retrieval tier is above the configured ceiling.
    Ceiling {
        uri: String,
        required: RetrievalTier,
        ceiling: RetrievalTier,
    },
    /// Deleting through the backend failed or is unsupported.
    Delete(String),
    /// The underlying locator failed.
    Locator(LocatorError),
    /// A provider replica route failed (no eligible/configured replica
    /// or every replica attempt failed).
    Provider(String),
}

impl std::fmt::Display for LocateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedScheme(scheme) => {
                write!(f, "no locator registered for scheme `{scheme}`")
            }
            Self::Ceiling {
                uri,
                required,
                ceiling,
            } => write!(
                f,
                "retrieval tier ceiling exceeded: {uri} requires {required} retrieval but the ceiling is {ceiling}"
            ),
            Self::Delete(reason) => write!(f, "delete failed: {reason}"),
            Self::Locator(e) => write!(f, "{e}"),
            Self::Provider(reason) => write!(f, "provider route failed: {reason}"),
        }
    }
}

impl std::error::Error for LocateError {}

impl From<LocatorError> for LocateError {
    fn from(error: LocatorError) -> Self {
        Self::Locator(error)
    }
}

fn scheme_of(uri: &str) -> &str {
    uri.split_once(':').map_or("", |(scheme, _)| scheme)
}

type CoreResult<T> = std::result::Result<T, limnifs_core::error::CoreError>;

/// Decode one sealed drop from a paged slab (engine `PagedSlab` has no
/// vault-key hook): open the AEAD layer with the drop's key, then
/// decompress the payload inside it. Mirrors the engine `SlabStore`
/// error contract — every failure names the offending slab id.
///
/// A per-drop key envelope (#498) takes precedence when the ring holds
/// the drop: vault-level master-sealed and per-drop-sealed drops can
/// coexist, and an erased drop (absent from the ring) fails closed even
/// when a vault master key is attached.
#[allow(clippy::too_many_lines)]
fn decode_sealed_drop(
    slab_id: &SlabId,
    paged: &PagedSlab,
    record: &DropRecord,
    vault_key: Option<&VaultKey>,
    drop_keyring: Option<&DropKeyring>,
) -> CoreResult<Vec<u8>> {
    let slab_text = encode_slab_id(slab_id);
    let drop_text = record.drop_id.to_text();
    let ring_key = drop_keyring.and_then(|ring| ring.key_for(record.drop_id.as_bytes()));
    if ring_key.is_none() && drop_keyring.is_some() && vault_key.is_none() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "slab {slab_text}: sealed drop {drop_text} has no per-drop key envelope (erased, or this identity holds none)"
            ),
        });
    }
    if ring_key.is_none() && drop_keyring.is_none() && vault_key.is_none() {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "slab {slab_text}: sealed drop {drop_text} (AEAD 0x{:02X}) requires a vault key",
                record.representation.aead
            ),
        });
    }
    let start = paged
        .solid_window_offset()
        .checked_add(u64::from(record.offset_in_window))
        .ok_or_else(|| CoreError::Corrupt {
            reason: format!("slab {slab_text}: drop range overflow"),
        })?;
    let len = usize::try_from(record.len_in_window).map_err(|_| CoreError::Corrupt {
        reason: format!("slab {slab_text}: drop length exceeds usize"),
    })?;
    let end = start
        .checked_add(u64::from(record.len_in_window))
        .ok_or_else(|| CoreError::Corrupt {
            reason: format!("slab {slab_text}: drop range overflow"),
        })?;
    if end > paged.byte_len() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "slab {slab_text}: drop range [{start}..{end}] extends past slab length {}",
                paged.byte_len()
            ),
        });
    }
    let raw = paged.read_at(start, len).map_err(|e| CoreError::Corrupt {
        reason: format!("slab {slab_text}: {e}"),
    })?;
    if raw.len() != len {
        return Err(CoreError::Corrupt {
            reason: format!(
                "slab {slab_text}: drop bytes truncated: {} of {len} bytes at slab offset {start}",
                raw.len()
            ),
        });
    }
    let key = ring_key.or(vault_key).expect("key presence checked above");
    let plain = match limnifs_core::vault_crypto::open_drop(
        key,
        record.representation.aead,
        record.drop_id.as_bytes(),
        &raw,
    ) {
        Ok(plain) => plain,
        Err(_) if ring_key.is_none() && drop_keyring.is_some() => {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "slab {slab_text}: sealed drop {drop_text} has no per-drop key envelope (erased, or this identity holds none)"
                ),
            });
        }
        Err(e) => {
            return Err(CoreError::Corrupt {
                reason: format!("slab {slab_text}: sealed drop {drop_text} failed to open: {e}"),
            });
        }
    };
    if record.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE != 0 {
        if record.dict_id != NO_DICT {
            return Err(CoreError::UnsupportedFeature {
                feature: "seekable drop with trained dictionary (not combinable)".into(),
            });
        }
        return limnifs_core::seekable::decode_seekable(
            record.representation.codec,
            &plain,
            record.plaintext_len,
        );
    }
    if record.solid_window_index != 0 {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "solid_window_index {} (only single-window slabs supported in v0.1)",
                record.solid_window_index
            ),
        });
    }
    if record.dict_id == NO_DICT {
        limnifs_core::codec::decompress(record.representation.codec, &plain, record.plaintext_len)
            .map_err(|e| CoreError::Corrupt {
                reason: format!("slab {slab_text}: sealed drop {drop_text} decode failed: {e}"),
            })
    } else {
        Err(CoreError::Corrupt {
            reason: format!(
                "slab {slab_text}: drop references dict_id 0x{:02X} but no dictionary_section provided",
                record.dict_id
            ),
        })
    }
}

fn to_core(error: &LocateError) -> limnifs_core::error::CoreError {
    limnifs_core::error::CoreError::Corrupt {
        reason: error.to_string(),
    }
}

/// A tier-capable locator backend: the engine's fetch surface plus
/// length and delete metadata used for accounting and GC.
pub trait TieredLocator: Send + Sync {
    /// URI scheme this locator handles (e.g. `"file"`).
    fn scheme(&self) -> &'static str;
    /// Fetch the whole resource.
    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError>;
    /// Fetch `[offset, offset + length)`.
    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError>;
    /// Resource length in bytes when cheaply known (no data read).
    fn length(&self, uri: &str) -> std::result::Result<Option<u64>, LocatorError> {
        let _ = uri;
        Ok(None)
    }
    /// Delete the resource (idempotent; missing is success).
    fn delete(&self, _uri: &str) -> std::result::Result<(), LocatorError> {
        Err(LocatorError::UnsupportedScheme {
            scheme: self.scheme().to_string(),
        })
    }
}

/// Local `file:` locator with native ranged reads (seek + read), so
/// restoring a page of a local slab does not re-read the whole slab.
pub struct LocalFileLocator {
    base_dir: PathBuf,
}

impl LocalFileLocator {
    /// Root the locator at the vault directory.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }

    fn resolve(&self, uri: &str) -> std::result::Result<PathBuf, LocatorError> {
        let name = limnifs_core::locator::local_sidecar_name(uri).map_err(|e| {
            LocatorError::InvalidUri {
                reason: e.to_string(),
            }
        })?;
        Ok(self.base_dir.join(name))
    }
}

impl TieredLocator for LocalFileLocator {
    fn scheme(&self) -> &'static str {
        "file"
    }

    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        let path = self.resolve(uri)?;
        std::fs::read(path).map_err(LocatorError::from)
    }

    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        let path = self.resolve(uri)?;
        let mut file = std::fs::File::open(path)?;
        let total = file.metadata()?.len();
        if offset >= total || length == 0 {
            return Ok(Vec::new());
        }
        let avail = total - offset;
        let want = length.min(avail);
        let want_usize = usize::try_from(want).map_err(|_| LocatorError::InvalidUri {
            reason: format!("range length {want} exceeds usize"),
        })?;
        file.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0u8; want_usize];
        file.read_exact(&mut out)?;
        Ok(out)
    }

    fn length(&self, uri: &str) -> std::result::Result<Option<u64>, LocatorError> {
        let path = self.resolve(uri)?;
        Ok(Some(std::fs::metadata(path)?.len()))
    }

    fn delete(&self, uri: &str) -> std::result::Result<(), LocatorError> {
        let path = self.resolve(uri)?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// `http:` ranged-GET locator backed by the engine's `HttpLocator`
/// (limnifs-core's `http` feature, enabled in the workspace manifest).
pub struct HttpRangeLocator {
    inner: limnifs_core::http_locator::HttpLocator,
}

impl HttpRangeLocator {
    /// Create with the engine's default user agent.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: limnifs_core::http_locator::HttpLocator::new(),
        }
    }
}

impl Default for HttpRangeLocator {
    fn default() -> Self {
        Self::new()
    }
}

impl TieredLocator for HttpRangeLocator {
    fn scheme(&self) -> &'static str {
        "http"
    }

    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        use limnifs_core::fetch::Locator as _;
        self.inner.fetch(uri)
    }

    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        use limnifs_core::fetch::Locator as _;
        self.inner.fetch_range(uri, offset, length)
    }
}

/// Per-tier access counters (requests + bytes actually fetched).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LocatorStatsSnapshot {
    pub requests: [u64; 4],
    pub bytes: [u64; 4],
}

impl LocatorStatsSnapshot {
    /// Requests recorded for `tier`.
    #[must_use]
    pub const fn requests_for(&self, tier: RetrievalTier) -> u64 {
        self.requests[tier.index()]
    }

    /// Bytes recorded for `tier`.
    #[must_use]
    pub const fn bytes_for(&self, tier: RetrievalTier) -> u64 {
        self.bytes[tier.index()]
    }
}

#[derive(Default)]
struct LocatorStatsInner {
    requests: [AtomicU64; 4],
    bytes: [AtomicU64; 4],
}

impl LocatorStatsInner {
    fn record(&self, tier: RetrievalTier, requests: u64, bytes: u64) {
        let index = tier.index();
        self.requests[index].fetch_add(requests, Ordering::Relaxed);
        self.bytes[index].fetch_add(bytes, Ordering::Relaxed);
    }

    fn snapshot(&self) -> LocatorStatsSnapshot {
        let mut out = LocatorStatsSnapshot::default();
        for index in 0..RetrievalTier::ALL.len() {
            out.requests[index] = self.requests[index].load(Ordering::Relaxed);
            out.bytes[index] = self.bytes[index].load(Ordering::Relaxed);
        }
        out
    }
}

#[derive(Clone)]
struct RegistryEntry {
    scheme: String,
    tier: RetrievalTier,
    backend: Arc<dyn TieredLocator>,
}

/// Scheme-keyed locator registry with per-tier accounting and an
/// optional retrieval-tier ceiling.
#[derive(Clone)]
pub struct LocatorRegistry {
    entries: Vec<RegistryEntry>,
    stats: Arc<LocatorStatsInner>,
    cost_model: RetrievalCostModel,
    ceiling: Option<RetrievalTier>,
    provider_route: ProviderRouter,
}

impl Default for LocatorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl LocatorRegistry {
    /// Empty registry with the standard retrieval cost model.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            stats: Arc::new(LocatorStatsInner::default()),
            cost_model: RetrievalCostModel::standard(),
            ceiling: None,
            provider_route: ProviderRouter::new(crate::cost::PriceBook::default_2026()),
        }
    }

    /// The default vault registry: local `file:` (Hot) + `http:` (Warm)
    /// plus the vault's configured provider endpoints (`providers.json`)
    /// over its price book (`cost.json`, default 2026 list prices).
    #[must_use]
    pub fn for_vault(vault_dir: &Path) -> Self {
        let mut registry = Self::new();
        registry.register(
            Arc::new(LocalFileLocator::new(vault_dir)),
            RetrievalTier::Hot,
        );
        registry.register(Arc::new(HttpRangeLocator::new()), RetrievalTier::Warm);
        let config = provider_route::ProviderConfig::load(vault_dir).unwrap_or_default();
        let book = crate::cost::CostConfig::load(vault_dir).map_or_else(
            |_| crate::cost::PriceBook::default_2026(),
            |config| config.price_book(),
        );
        if let Ok(router) = ProviderRouter::from_config(vault_dir, &config, &book) {
            let _ = router.load_usage(vault_dir);
            registry.provider_route = router;
        }
        registry
    }

    /// Register a backend under its reported scheme.
    pub fn register(&mut self, backend: Arc<dyn TieredLocator>, tier: RetrievalTier) {
        self.entries
            .retain(|entry| entry.scheme != backend.scheme());
        self.entries.push(RegistryEntry {
            scheme: backend.scheme().to_string(),
            tier,
            backend,
        });
    }

    /// Install (or clear) the retrieval ceiling.
    pub fn set_ceiling(&mut self, ceiling: Option<RetrievalTier>) {
        self.ceiling = ceiling;
    }

    /// Attach shared transfer bandwidth limits / pause windows to the
    /// provider router (#97).
    pub fn set_provider_limiter(&mut self, limiter: Arc<crate::ratelimit::RateLimiter>) {
        self.provider_route.set_limiter(limiter);
    }

    /// Replace the provider router (after a provider config change).
    pub fn set_provider_router(&mut self, router: ProviderRouter) {
        self.provider_route = router;
    }

    /// The provider router backing `provider:<id>/<name>` locators
    /// (clones share the same live usage state). Used to build the
    /// engine [`limnifs_core::fetch::Locator`] adapter
    /// ([`crate::remote_read::ProviderLocator`]).
    #[must_use]
    pub const fn provider_router(&self) -> &ProviderRouter {
        &self.provider_route
    }

    /// Register an in-process provider transport (`SlabProvider`).
    pub fn register_provider(&mut self, provider: Arc<dyn crate::cost::SlabProvider>) {
        self.provider_route.register_custom(provider, 0, None);
    }

    /// Per-provider routed-read counters.
    #[must_use]
    pub fn provider_stats(&self) -> BTreeMap<String, ProviderUsage> {
        self.provider_route.stats()
    }

    /// Month-to-date provider egress ledger snapshot.
    #[must_use]
    pub fn provider_ledger(&self) -> crate::cost::EgressLedger {
        self.provider_route.ledger()
    }

    /// Replace the stored-bytes base of the free-egress allowance.
    pub fn set_provider_stored_bytes(&self, stored: BTreeMap<String, u64>) {
        self.provider_route.set_stored_bytes(stored);
    }

    /// Persist provider ledger + routed-read counters.
    pub fn save_provider_usage(&self, vault_dir: &Path) -> Result<()> {
        self.provider_route.save_usage(vault_dir)
    }

    /// Write a provider object (placement path).
    pub fn write_provider_object(
        &self,
        provider_id: &str,
        name: &str,
        bytes: &[u8],
    ) -> std::result::Result<(), LocateError> {
        self.provider_route.write_object(provider_id, name, bytes)
    }

    /// Read a provider object directly from the named provider
    /// transport (no replica ranking/fallback), recording the read in
    /// the provider usage ledger.
    pub fn read_provider_object(
        &self,
        provider_id: &str,
        name: &str,
    ) -> std::result::Result<Vec<u8>, LocateError> {
        self.provider_route.read_object(provider_id, name)
    }

    /// List objects on a provider transport under `prefix`.
    pub fn list_provider_objects(
        &self,
        provider_id: &str,
        prefix: &str,
    ) -> std::result::Result<Vec<provider_route::ProviderObject>, LocateError> {
        self.provider_route.list_objects(provider_id, prefix)
    }

    /// True when the provider id has a configured/registered transport.
    #[must_use]
    pub fn has_provider(&self, provider_id: &str) -> bool {
        self.provider_route.has_provider(provider_id)
    }

    fn provider_allow_archive(&self) -> bool {
        self.ceiling
            .is_some_and(|ceiling| ceiling >= RetrievalTier::Cold)
    }

    /// Current retrieval ceiling.
    #[must_use]
    pub const fn ceiling(&self) -> Option<RetrievalTier> {
        self.ceiling
    }

    /// The retrieval cost model used for projections.
    #[must_use]
    pub const fn cost_model(&self) -> &RetrievalCostModel {
        &self.cost_model
    }

    /// Tier assigned to `uri`'s scheme, if registered. Provider
    /// replica locators (`provider:<id>/<name>`) take the provider's
    /// routing retrieval tier.
    #[must_use]
    pub fn tier_of(&self, uri: &str) -> Option<RetrievalTier> {
        if let Some((provider, _)) = provider_route::parse_provider_locator(uri) {
            return self.provider_route.retrieval_tier(provider);
        }
        let scheme = scheme_of(uri);
        self.entries
            .iter()
            .find(|entry| entry.scheme == scheme)
            .map(|entry| entry.tier)
    }

    /// True when the URI's scheme is registered.
    #[must_use]
    pub fn supports(&self, uri: &str) -> bool {
        self.tier_of(uri).is_some()
    }

    /// Pick the cheapest resolvable locator from a slab's URI list.
    /// Ties keep declaration order (deterministic).
    #[must_use]
    pub fn pick_locator(&self, locators: &[String]) -> Option<(String, RetrievalTier)> {
        let mut best: Option<(String, RetrievalTier)> = None;
        for uri in locators {
            let Some(tier) = self.tier_of(uri) else {
                continue;
            };
            let cheaper = best.as_ref().is_none_or(|(_, best_tier)| tier < *best_tier);
            if cheaper {
                best = Some((uri.clone(), tier));
            }
        }
        best
    }

    /// Per-tier access counters.
    #[must_use]
    pub fn stats(&self) -> LocatorStatsSnapshot {
        self.stats.snapshot()
    }

    fn entry_for(&self, uri: &str) -> std::result::Result<&RegistryEntry, LocateError> {
        let scheme = scheme_of(uri);
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.scheme == scheme)
            .ok_or_else(|| LocateError::UnsupportedScheme(scheme.to_string()))?;
        if let Some(ceiling) = self.ceiling {
            if entry.tier > ceiling {
                return Err(LocateError::Ceiling {
                    uri: uri.to_string(),
                    required: entry.tier,
                    ceiling,
                });
            }
        }
        Ok(entry)
    }

    fn entry_ignoring_ceiling(
        &self,
        uri: &str,
    ) -> std::result::Result<&RegistryEntry, LocateError> {
        let scheme = scheme_of(uri);
        self.entries
            .iter()
            .find(|entry| entry.scheme == scheme)
            .ok_or_else(|| LocateError::UnsupportedScheme(scheme.to_string()))
    }

    fn fetch_scheme(
        &self,
        uri: &str,
        spec: FetchSpec,
    ) -> std::result::Result<Vec<u8>, LocateError> {
        let entry = self.entry_for(uri)?;
        let bytes = match spec {
            FetchSpec::Full => entry.backend.fetch(uri)?,
            FetchSpec::Range(offset, length) => entry.backend.fetch_range(uri, offset, length)?,
        };
        self.stats.record(
            entry.tier,
            1,
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        );
        Ok(bytes)
    }

    /// Fetch the whole resource at `uri`.
    pub fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocateError> {
        if provider_route::parse_provider_locator(uri).is_some() {
            let locators = [uri.to_string()];
            return self
                .fetch_slab_uris(&locators, FetchSpec::Full)
                .map(|(bytes, _)| bytes);
        }
        self.fetch_scheme(uri, FetchSpec::Full)
    }

    /// Fetch `[offset, offset + length)` at `uri`.
    pub fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocateError> {
        if provider_route::parse_provider_locator(uri).is_some() {
            let locators = [uri.to_string()];
            return self
                .fetch_slab_uris(&locators, FetchSpec::Range(offset, length))
                .map(|(bytes, _)| bytes);
        }
        self.fetch_scheme(uri, FetchSpec::Range(offset, length))
    }

    /// Fetch a slab's locators through provider routing: provider
    /// replicas (`provider:<id>/<name>`) are ranked by effective read
    /// cost with fallback on failure; other scheme locators are tried
    /// cheapest-tier-first as a fallback.
    pub fn fetch_slab_uris(
        &self,
        locators: &[String],
        spec: FetchSpec,
    ) -> std::result::Result<(Vec<u8>, RetrievalTier), LocateError> {
        let (provider_uris, scheme_uris) = split_provider_locators(locators);
        let mut provider_err = None;
        if !provider_uris.is_empty() {
            let range = match spec {
                FetchSpec::Full => None,
                FetchSpec::Range(offset, length) => Some((offset, length)),
            };
            match self.provider_route.fetch(
                &provider_uris,
                range,
                self.ceiling,
                self.provider_allow_archive(),
            ) {
                Ok(Some(fetch)) => {
                    let tier = self
                        .provider_route
                        .retrieval_tier(&fetch.provider)
                        .unwrap_or(RetrievalTier::Warm);
                    self.stats.record(
                        tier,
                        1,
                        u64::try_from(fetch.bytes.len()).unwrap_or(u64::MAX),
                    );
                    return Ok((fetch.bytes, tier));
                }
                Ok(None) => {}
                Err(error) => provider_err = Some(error),
            }
        }
        self.fetch_scheme_fallback(&scheme_uris, spec, provider_err)
    }

    fn fetch_scheme_fallback(
        &self,
        scheme_uris: &[String],
        spec: FetchSpec,
        provider_err: Option<LocateError>,
    ) -> std::result::Result<(Vec<u8>, RetrievalTier), LocateError> {
        let mut ranked: Vec<(usize, String, RetrievalTier)> = scheme_uris
            .iter()
            .enumerate()
            .filter_map(|(index, uri)| self.tier_of(uri).map(|tier| (index, uri.clone(), tier)))
            .collect();
        ranked.sort_by_key(|(index, _, tier)| (tier.index(), *index));
        if ranked.is_empty() {
            if let Some(error) = provider_err {
                return Err(error);
            }
            let scheme = scheme_uris
                .first()
                .map_or("", |uri| scheme_of(uri))
                .to_string();
            return Err(LocateError::UnsupportedScheme(scheme));
        }
        let mut last_err = None;
        for (_, uri, tier) in ranked {
            match self.fetch_scheme(&uri, spec) {
                Ok(bytes) => return Ok((bytes, tier)),
                Err(LocateError::Ceiling {
                    uri,
                    required,
                    ceiling,
                }) if provider_err.is_none() => {
                    return Err(LocateError::Ceiling {
                        uri,
                        required,
                        ceiling,
                    });
                }
                Err(error) => last_err = Some(error),
            }
        }
        provider_err
            .or(last_err)
            .map_or_else(|| Err(LocateError::UnsupportedScheme(String::new())), Err)
    }

    /// Fetch a slab range from its full locator list.
    pub fn fetch_locators_range(
        &self,
        locators: &[String],
        offset: u64,
        length: u64,
    ) -> std::result::Result<(Vec<u8>, RetrievalTier), LocateError> {
        self.fetch_slab_uris(locators, FetchSpec::Range(offset, length))
    }

    /// Fetch a whole slab from its full locator list.
    pub fn fetch_locators(
        &self,
        locators: &[String],
    ) -> std::result::Result<(Vec<u8>, RetrievalTier), LocateError> {
        self.fetch_slab_uris(locators, FetchSpec::Full)
    }

    /// First cheaply-known length among a slab's locators.
    #[must_use]
    pub fn slab_length(&self, locators: &[String]) -> Option<u64> {
        locators
            .iter()
            .find_map(|uri| self.length(uri).ok().flatten())
    }

    /// Retrieval tier governing caching for a slab's locator list:
    /// provider replicas are remote (never Hot) even when a local
    /// fallback copy is also listed.
    #[must_use]
    pub fn route_tier(&self, locators: &[String]) -> Option<RetrievalTier> {
        let provider_tier = locators
            .iter()
            .filter(|uri| provider_route::parse_provider_locator(uri).is_some())
            .filter_map(|uri| self.tier_of(uri))
            .min();
        provider_tier.or_else(|| self.pick_locator(locators).map(|(_, tier)| tier))
    }

    /// Resource length when the backend knows it without a data read.
    pub fn length(&self, uri: &str) -> std::result::Result<Option<u64>, LocateError> {
        if let Some((provider, name)) = provider_route::parse_provider_locator(uri) {
            return self.provider_route.length(provider, name);
        }
        let entry = self.entry_ignoring_ceiling(uri)?;
        Ok(entry.backend.length(uri)?)
    }

    /// Delete the resource at `uri` (GC path; deletion is not a
    /// retrieval and is not blocked by the retrieval ceiling).
    pub fn delete(&self, uri: &str) -> std::result::Result<(), LocateError> {
        if let Some((provider, name)) = provider_route::parse_provider_locator(uri) {
            return self.provider_route.delete_object(provider, name);
        }
        let entry = self.entry_ignoring_ceiling(uri)?;
        entry
            .backend
            .delete(uri)
            .map_err(|e| LocateError::Delete(format!("{uri}: {e}")))
    }
}

#[derive(Clone, Copy)]
pub enum FetchSpec {
    Full,
    Range(u64, u64),
}

fn split_provider_locators(locators: &[String]) -> (Vec<String>, Vec<String>) {
    let mut provider = Vec::new();
    let mut scheme = Vec::new();
    for uri in locators {
        if provider_route::parse_provider_locator(uri).is_some() {
            provider.push(uri.clone());
        } else {
            scheme.push(uri.clone());
        }
    }
    (provider, scheme)
}

/// State of a journaled archive restore job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestoreJobState {
    Pending,
    Available,
}

/// One archive restore job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreJournalEntry {
    pub uri: String,
    pub tier: RetrievalTier,
    pub state: RestoreJobState,
    pub requested_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct JournalFile {
    version: u32,
    jobs: BTreeMap<String, RestoreJournalEntry>,
}

impl Default for JournalFile {
    fn default() -> Self {
        Self {
            version: 1,
            jobs: BTreeMap::new(),
        }
    }
}

/// Durable (or in-memory) journal of archive restore jobs: the first
/// reader requests the restore, later readers see the recorded job and
/// skip re-requesting (no second retrieval fee).
#[derive(Clone)]
pub struct RestoreJournal {
    path: Option<PathBuf>,
    jobs: Arc<Mutex<JournalFile>>,
}

impl RestoreJournal {
    /// In-memory journal (tests, ephemeral locators).
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            jobs: Arc::new(Mutex::new(JournalFile::default())),
        }
    }

    /// Open (or create) a JSON-file-backed journal.
    pub fn open(path: &Path) -> Result<Self> {
        let file = if path.exists() {
            let text = std::fs::read_to_string(path)?;
            serde_json::from_str(&text)?
        } else {
            JournalFile::default()
        };
        Ok(Self {
            path: Some(path.to_path_buf()),
            jobs: Arc::new(Mutex::new(file)),
        })
    }

    /// Look up a job.
    #[must_use]
    pub fn get(&self, uri: &str) -> Option<RestoreJournalEntry> {
        self.jobs
            .lock()
            .expect("restore journal lock")
            .jobs
            .get(uri)
            .cloned()
    }

    /// True when the object is already restored and readable.
    #[must_use]
    pub fn is_available(&self, uri: &str) -> bool {
        self.get(uri)
            .is_some_and(|entry| entry.state == RestoreJobState::Available)
    }

    /// Number of journaled jobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.jobs.lock().expect("restore journal lock").jobs.len()
    }

    /// True when no job is journaled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Record a restore request. Returns `true` when this call created
    /// the job (the caller should pay/issue the request), `false` when
    /// a job already exists (pending or available) — never re-pay.
    pub fn record_request(&self, uri: &str, tier: RetrievalTier, now_ms: u64) -> Result<bool> {
        let mut file = self.jobs.lock().expect("restore journal lock");
        if file.jobs.contains_key(uri) {
            return Ok(false);
        }
        file.jobs.insert(
            uri.to_string(),
            RestoreJournalEntry {
                uri: uri.to_string(),
                tier,
                state: RestoreJobState::Pending,
                requested_at_ms: now_ms,
            },
        );
        drop(file);
        self.save()?;
        Ok(true)
    }

    /// Mark a pending job available.
    pub fn mark_available(&self, uri: &str) -> Result<()> {
        let mut file = self.jobs.lock().expect("restore journal lock");
        if let Some(entry) = file.jobs.get_mut(uri) {
            entry.state = RestoreJobState::Available;
        }
        drop(file);
        self.save()
    }

    /// Forget a job (after the object is deleted).
    pub fn remove(&self, uri: &str) -> Result<()> {
        let mut file = self.jobs.lock().expect("restore journal lock");
        let removed = file.jobs.remove(uri).is_some();
        drop(file);
        if removed {
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = self.jobs.lock().expect("restore journal lock");
        let text = serde_json::to_string_pretty(&*file)?;
        crate::vault::atomic_write(path, text.as_bytes())
    }
}

fn journal_error(error: &VaultError) -> LocatorError {
    LocatorError::Io(std::io::Error::other(error.to_string()))
}

#[derive(Default)]
struct MockDeepState {
    objects: BTreeMap<String, Vec<u8>>,
    polls: BTreeMap<String, u32>,
    restore_requests: u64,
    polls_total: u64,
    ranged_gets: u64,
    bytes_served: u64,
}

/// Counters exposed by the mocked deep archive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MockDeepArchiveStats {
    pub restore_requests: u64,
    pub polls: u64,
    pub ranged_gets: u64,
    pub bytes_served: u64,
    pub objects: usize,
}

/// Mocked Deep-Archive locator (`glacier:`): restore request → poll
/// Restore status → ranged GET, with a restore-job journal so a second
/// reader never pays the retrieval fee twice.
#[derive(Clone)]
pub struct MockDeepArchiveLocator {
    state: Arc<Mutex<MockDeepState>>,
    journal: RestoreJournal,
    polls_required: Arc<AtomicU64>,
}

impl MockDeepArchiveLocator {
    /// Fresh locator with an in-memory journal and 1 poll per restore.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockDeepState::default())),
            journal: RestoreJournal::in_memory(),
            polls_required: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Locator sharing an existing journal (e.g. a file-backed journal
    /// under the vault so a reopened process does not re-pay).
    #[must_use]
    pub fn with_journal(journal: RestoreJournal) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockDeepState::default())),
            journal,
            polls_required: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Number of Restore-status polls needed before the object is
    /// available (default 1).
    #[must_use]
    pub fn with_polls_required(mut self, polls: u64) -> Self {
        self.polls_required = Arc::new(AtomicU64::new(polls.max(1)));
        self
    }

    /// Store an object (the "archived" bytes).
    pub fn put_object(&self, uri: &str, bytes: Vec<u8>) {
        self.state
            .lock()
            .expect("mock deep lock")
            .objects
            .insert(uri.to_string(), bytes);
    }

    /// Read back an object's bytes (tests / diagnostics).
    #[must_use]
    pub fn object(&self, uri: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("mock deep lock")
            .objects
            .get(uri)
            .cloned()
    }

    /// Shared restore journal.
    #[must_use]
    pub fn journal(&self) -> RestoreJournal {
        self.journal.clone()
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> MockDeepArchiveStats {
        let state = self.state.lock().expect("mock deep lock");
        MockDeepArchiveStats {
            restore_requests: state.restore_requests,
            polls: state.polls_total,
            ranged_gets: state.ranged_gets,
            bytes_served: state.bytes_served,
            objects: state.objects.len(),
        }
    }

    fn ensure_restored(&self, uri: &str) -> std::result::Result<(), LocatorError> {
        if let Some(entry) = self.journal.get(uri) {
            if entry.state == RestoreJobState::Available {
                return Ok(());
            }
        } else {
            let now = crate::vault::now_ms();
            let fresh = self
                .journal
                .record_request(uri, RetrievalTier::Deep, now)
                .map_err(|e| journal_error(&e))?;
            if fresh {
                self.state.lock().expect("mock deep lock").restore_requests += 1;
            }
        }
        let required = self.polls_required.load(Ordering::Relaxed).max(1);
        loop {
            let done = {
                let mut state = self.state.lock().expect("mock deep lock");
                let polls = {
                    let polls = state.polls.entry(uri.to_string()).or_insert(0);
                    *polls += 1;
                    u64::from(*polls)
                };
                state.polls_total += 1;
                polls >= required
            };
            if done {
                self.journal
                    .mark_available(uri)
                    .map_err(|e| journal_error(&e))?;
                return Ok(());
            }
        }
    }

    fn ranged_get(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        let mut state = self.state.lock().expect("mock deep lock");
        let Some(object) = state.objects.get(uri) else {
            return Err(LocatorError::NotFound);
        };
        let total = u64::try_from(object.len()).unwrap_or(u64::MAX);
        let start = offset.min(total);
        let end = offset.saturating_add(length).min(total);
        let start_us = usize::try_from(start).unwrap_or(usize::MAX);
        let end_us = usize::try_from(end).unwrap_or(usize::MAX);
        let bytes = object.get(start_us..end_us).unwrap_or(&[]).to_vec();
        let served = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        state.ranged_gets += 1;
        state.bytes_served += served;
        Ok(bytes)
    }
}

impl Default for MockDeepArchiveLocator {
    fn default() -> Self {
        Self::new()
    }
}

impl TieredLocator for MockDeepArchiveLocator {
    fn scheme(&self) -> &'static str {
        MOCK_DEEP_ARCHIVE_SCHEME
    }

    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        self.ensure_restored(uri)?;
        let mut state = self.state.lock().expect("mock deep lock");
        let Some(object) = state.objects.get(uri) else {
            return Err(LocatorError::NotFound);
        };
        let bytes = object.clone();
        let served = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        state.ranged_gets += 1;
        state.bytes_served += served;
        Ok(bytes)
    }

    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        self.ensure_restored(uri)?;
        self.ranged_get(uri, offset, length)
    }

    fn length(&self, uri: &str) -> std::result::Result<Option<u64>, LocatorError> {
        let state = self.state.lock().expect("mock deep lock");
        Ok(state
            .objects
            .get(uri)
            .map(|object| u64::try_from(object.len()).unwrap_or(u64::MAX)))
    }

    fn delete(&self, uri: &str) -> std::result::Result<(), LocatorError> {
        let mut state = self.state.lock().expect("mock deep lock");
        state.objects.remove(uri);
        state.polls.remove(uri);
        drop(state);
        self.journal.remove(uri).map_err(|e| journal_error(&e))
    }
}

/// `SlabSource` backed by the locator registry, engine
/// [`PagedSlab`] decoding (ranged reads over any locator) and the
/// disk-backed [`HydrationCache`].
pub struct LocatorSlabSource {
    index: Arc<VaultIndex>,
    registry: Arc<LocatorRegistry>,
    hydration: Arc<HydrationCache>,
    paged: Mutex<BTreeMap<SlabId, Arc<PagedSlab>>>,
    /// Vault key for sealed drops (#5); `None` fails closed on sealed
    /// drops with an error naming the slab.
    vault_key: Option<VaultKey>,
    /// Per-drop key ring for drops sealed with per-drop key envelopes
    /// (#498, #201). Checked before the vault master key.
    drop_keyring: Option<DropKeyring>,
}

impl LocatorSlabSource {
    /// Build over a shared vault index, a locator registry and a
    /// hydration cache.
    #[must_use]
    pub fn new(
        index: Arc<VaultIndex>,
        registry: Arc<LocatorRegistry>,
        hydration: Arc<HydrationCache>,
    ) -> Self {
        Self {
            index,
            registry,
            hydration,
            paged: Mutex::new(BTreeMap::new()),
            vault_key: None,
            drop_keyring: None,
        }
    }

    /// Attach the vault master key so sealed drops decrypt on read.
    #[must_use]
    pub fn with_master_key(mut self, key: VaultKey) -> Self {
        self.vault_key = Some(key);
        self
    }

    /// Attach the per-drop key ring so drops sealed with per-drop key
    /// envelopes decrypt on read; takes precedence over the master key.
    #[must_use]
    pub fn with_drop_keyring(mut self, keyring: DropKeyring) -> Self {
        self.drop_keyring = Some(keyring);
        self
    }

    fn plaintext_from_paged(
        &self,
        slab_id: &SlabId,
        paged: &PagedSlab,
        drop_id: &[u8; 32],
    ) -> Option<CoreResult<Vec<u8>>> {
        let record = paged.find_record(drop_id)?;
        if record.representation.aead == 0 {
            return paged.plaintext_for(drop_id);
        }
        Some(decode_sealed_drop(
            slab_id,
            paged,
            record,
            self.vault_key.as_ref(),
            self.drop_keyring.as_ref(),
        ))
    }

    fn locators(&self, slab_id: &SlabId) -> CoreResult<Vec<String>> {
        let record = self.index.slab_record(slab_id).ok_or_else(|| {
            limnifs_core::error::CoreError::Corrupt {
                reason: format!("slab {} not in vault index", encode_slab_id(slab_id)),
            }
        })?;
        if record.locators.is_empty() {
            return Err(limnifs_core::error::CoreError::Corrupt {
                reason: format!("slab {} has no locators", encode_slab_id(slab_id)),
            });
        }
        Ok(record.locators.clone())
    }

    fn cache_enabled(&self, locators: &[String]) -> bool {
        self.registry.route_tier(locators) != Some(RetrievalTier::Hot)
    }

    fn paged_for(&self, slab_id: &SlabId) -> CoreResult<Arc<PagedSlab>> {
        if let Some(existing) = self
            .paged
            .lock()
            .expect("paged slab lock")
            .get(slab_id)
            .cloned()
        {
            return Ok(existing);
        }
        let locators = self.locators(slab_id)?;
        // Local hot-tier reads are cheap and may change in place (repair,
        // corruption), so the hydration cache only fronts remote tiers.
        let cache_enabled = self.cache_enabled(&locators);
        let registry = Arc::clone(&self.registry);
        let hydration = Arc::clone(&self.hydration);
        let slab = *slab_id;
        let locator_display = reader_locators_display(&locators);
        let reader_locators = locators;
        let reader: Arc<dyn PositionedReader> =
            Arc::new(move |offset: u64, len: usize| -> CoreResult<Vec<u8>> {
                let length = u64::try_from(len).unwrap_or(u64::MAX);
                if cache_enabled {
                    if let Some(bytes) = hydration.get(&slab, offset, length) {
                        return Ok(bytes);
                    }
                }
                let (bytes, _) = registry
                    .fetch_locators_range(&reader_locators, offset, length)
                    .map_err(|e| to_core(&e))?;
                if cache_enabled {
                    let _ = hydration.put(&slab, offset, &bytes);
                }
                Ok(bytes)
            });
        let slab_view =
            PagedSlab::open(reader).map_err(|error| limnifs_core::error::CoreError::Corrupt {
                reason: format!(
                    "slab {} ({locator_display}): {error}",
                    encode_slab_id(slab_id)
                ),
            })?;
        let shared = Arc::new(slab_view);
        self.paged
            .lock()
            .expect("paged slab lock")
            .insert(*slab_id, Arc::clone(&shared));
        Ok(shared)
    }

    fn maybe_prefetch_neighbors(&self, slab_id: &SlabId) {
        if self.hydration.prefetch_neighbors() == 0 {
            return;
        }
        let ordered = self.index.slab_ids();
        let _ = self
            .hydration
            .prefetch_slabs(slab_id, &ordered, |neighbor| {
                let record = self.index.slab_record(neighbor)?;
                let (bytes, _) = self.registry.fetch_locators(&record.locators).ok()?;
                Some(bytes)
            });
    }

    /// Read a raw slab window `[offset, offset + length)` through the
    /// registry and hydration cache (exact ranged GET on the wire).
    pub fn read_window(&self, slab_id: &SlabId, offset: u64, length: u64) -> CoreResult<Vec<u8>> {
        let locators = self.locators(slab_id)?;
        let cache_enabled = self.cache_enabled(&locators);
        if cache_enabled {
            if let Some(bytes) = self.hydration.get(slab_id, offset, length) {
                return Ok(bytes);
            }
        }
        let (bytes, _) = self
            .registry
            .fetch_locators_range(&locators, offset, length)
            .map_err(|e| to_core(&e))?;
        if cache_enabled {
            let _ = self.hydration.put(slab_id, offset, &bytes);
            self.maybe_prefetch_neighbors(slab_id);
        }
        Ok(bytes)
    }

    /// Fetch the complete slab container bytes via the best locator.
    pub fn fetch_slab_full(&self, slab_id: &SlabId) -> CoreResult<Vec<u8>> {
        let locators = self.locators(slab_id)?;
        if let Some(length) = self.registry.slab_length(&locators) {
            return self.read_window(slab_id, 0, length);
        }
        let (bytes, tier) = self
            .registry
            .fetch_locators(&locators)
            .map_err(|e| to_core(&e))?;
        if tier != RetrievalTier::Hot {
            let _ = self.hydration.put(slab_id, 0, &bytes);
            self.maybe_prefetch_neighbors(slab_id);
        }
        Ok(bytes)
    }
}

fn reader_locators_display(locators: &[String]) -> String {
    locators.first().cloned().unwrap_or_default()
}

impl SlabSource for LocatorSlabSource {
    fn plaintext_for(
        &self,
        drop_id: &[u8; 32],
    ) -> Option<std::result::Result<Vec<u8>, limnifs_core::error::CoreError>> {
        let slab_id = DropRegistry::slab_of(&*self.index, drop_id)?;
        match self.paged_for(&slab_id) {
            Ok(paged) => {
                let result = self.plaintext_from_paged(&slab_id, &paged, drop_id);
                self.maybe_prefetch_neighbors(&slab_id);
                result
            }
            Err(error) => Some(Err(error)),
        }
    }

    fn slab_count(&self) -> usize {
        self.index.slab_count()
    }

    fn drop_count(&self) -> usize {
        DropRegistry::drop_count(&*self.index)
    }

    fn read_range(
        &self,
        slab_id: &SlabId,
        off: u64,
        len: usize,
    ) -> Option<std::result::Result<Vec<u8>, limnifs_core::error::CoreError>> {
        self.index.slab_record(slab_id)?;
        let length = u64::try_from(len).unwrap_or(u64::MAX);
        Some(self.read_window(slab_id, off, length))
    }

    fn storage_class(&self, slab_id: &SlabId) -> Option<u8> {
        self.index.slab_record(slab_id)?.storage_class
    }
}

/// Minimal HTTP/1.1 range server used by the locator tests (loopback
/// only, one request).
#[cfg(test)]
fn spawn_range_server(body: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = std::thread::spawn(move || {
        use std::io::Write as _;
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8_lossy(&buf).to_string();
        let range = request.lines().find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower.strip_prefix("range: bytes=").map(str::to_string)
        });
        let has_range = range.is_some();
        let (start, end) = match range.as_deref().and_then(|r| {
            let (a, b) = r.split_once('-')?;
            Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
        }) {
            Some((a, b)) => (a, (b + 1).min(body.len())),
            None => (0, body.len()),
        };
        let slice = body.get(start..end).unwrap_or(&[]);
        let header = if has_range {
            format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                slice.len()
            )
        } else {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                slice.len()
            )
        };
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(slice);
        let _ = stream.flush();
    });
    (format!("http://{addr}"), handle)
}

/// Test helper: compute a locator's scheme from a URI.
#[must_use]
pub fn uri_scheme(uri: &str) -> &str {
    scheme_of(uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_locator_ranges_and_deletes() {
        let dir =
            std::env::temp_dir().join(format!("limnium-locator-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("slab-0.bin"), b"0123456789").expect("write");
        let locator = LocalFileLocator::new(&dir);
        assert_eq!(locator.scheme(), "file");
        assert_eq!(
            locator.fetch("file:slab-0.bin").expect("fetch"),
            b"0123456789"
        );
        assert_eq!(
            locator.fetch_range("file:slab-0.bin", 3, 4).expect("range"),
            b"3456"
        );
        assert_eq!(
            locator
                .fetch_range("file:slab-0.bin", 99, 4)
                .expect("past eof")
                .len(),
            0
        );
        assert_eq!(locator.length("file:slab-0.bin").expect("len"), Some(10));
        locator.delete("file:slab-0.bin").expect("delete");
        assert!(locator.fetch("file:slab-0.bin").is_err());
        // Traversal is refused by the flat-name gate.
        assert!(locator.fetch("file:../outside.bin").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_locator_does_ranged_get() {
        let body: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let (base, handle) = spawn_range_server(body.clone());
        let uri = format!("{base}/slab-0.bin");
        let locator = HttpRangeLocator::new();
        let range = locator.fetch_range(&uri, 100, 32).expect("ranged get");
        handle.join().expect("server");
        assert_eq!(range, body[100..132]);
        // The wrapper reports the engine scheme.
        assert_eq!(locator.scheme(), "http");
    }

    #[test]
    fn mock_deep_archive_restores_polls_and_journals() {
        let mock = MockDeepArchiveLocator::new().with_polls_required(2);
        mock.put_object("glacier:obj", b"deep-archive-bytes".to_vec());
        let registry = Arc::new({
            let mut reg = LocatorRegistry::new();
            reg.register(Arc::new(mock.clone()), RetrievalTier::Deep);
            reg
        });
        let first = registry
            .fetch_range("glacier:obj", 0, 4)
            .expect("ranged get");
        assert_eq!(first, b"deep");
        let stats = mock.stats();
        assert_eq!(stats.restore_requests, 1);
        assert!(stats.polls >= 2, "polled restore status: {stats:?}");
        assert_eq!(stats.ranged_gets, 1);
        assert_eq!(stats.bytes_served, 4);

        // Second reader does not re-request or re-poll: the journal
        // already marks the object available.
        let second = registry
            .fetch_range("glacier:obj", 5, 4)
            .expect("ranged get");
        assert_eq!(second, b"arch");
        let stats = mock.stats();
        assert_eq!(stats.restore_requests, 1, "restore fee paid once");
        assert_eq!(stats.polls, 2, "available job skips polling");
        assert_eq!(stats.ranged_gets, 2);
    }

    #[test]
    fn registry_ceiling_blocks_deep_before_any_read() {
        let mock = MockDeepArchiveLocator::new();
        mock.put_object("glacier:obj", vec![7u8; 64]);
        let mut registry = LocatorRegistry::new();
        registry.register(Arc::new(mock.clone()), RetrievalTier::Deep);
        registry.set_ceiling(Some(RetrievalTier::Hot));
        let error = registry
            .fetch_range("glacier:obj", 0, 8)
            .expect_err("blocked");
        match error {
            LocateError::Ceiling {
                required, ceiling, ..
            } => {
                assert_eq!(required, RetrievalTier::Deep);
                assert_eq!(ceiling, RetrievalTier::Hot);
            }
            other => panic!("expected ceiling error, got {other:?}"),
        }
        let stats = mock.stats();
        assert_eq!(stats.restore_requests, 0);
        assert_eq!(stats.bytes_served, 0);
        // Deletion is not a retrieval and stays allowed.
        registry.delete("glacier:obj").expect("delete");
        assert!(mock.object("glacier:obj").is_none());
    }

    #[test]
    fn registry_picks_cheapest_locator_and_stats_by_tier() {
        let dir =
            std::env::temp_dir().join(format!("limnium-locator-registry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("slab-0.bin"), b"local-bytes").expect("write");
        let mock = MockDeepArchiveLocator::new();
        mock.put_object("glacier:cold.bin", b"deep-bytes".to_vec());
        let mut registry = LocatorRegistry::for_vault(&dir);
        registry.register(Arc::new(mock), RetrievalTier::Deep);
        let best = registry
            .pick_locator(&[
                "glacier:cold.bin".to_string(),
                "file:slab-0.bin".to_string(),
            ])
            .expect("pick");
        assert_eq!(best.0, "file:slab-0.bin");
        assert_eq!(best.1, RetrievalTier::Hot);
        let bytes = registry.fetch_range("file:slab-0.bin", 0, 5).expect("read");
        assert_eq!(bytes, b"local");
        let stats = registry.stats();
        assert_eq!(stats.requests_for(RetrievalTier::Hot), 1);
        assert_eq!(stats.bytes_for(RetrievalTier::Hot), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
