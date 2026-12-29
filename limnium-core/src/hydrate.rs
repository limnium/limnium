//! Disk-backed hydration cache for fetched slab ranges (#2, #256).
//!
//! Restores are locality-shaped: a ranged read of one slab is usually
//! followed by reads of nearby ranges or neighbouring slabs. The
//! cache keeps fetched ranges as files under `<vault>/hydration/`
//! with a JSON LRU index:
//!
//! - keyed by `(slab id, offset, len)`; a cached larger range covers a
//!   smaller request;
//! - bounded by a byte capacity with deterministic LRU eviction;
//! - survives restarts (index + range files reload on open);
//! - optional slab-granularity prefetch of neighbouring slabs
//!   (`prefetch_neighbors`).
//! - owner-only filesystem permissions (0700 directory, 0600 files on
//!   Unix);
//! - optional AEAD sealing of cached ranges with a key derived from the
//!   vault master key (`set_seal_key`); tampered entries are treated as
//!   misses and never returned as data;
//! - purge (`purge` / `clear`) and optional wipe-on-drop for ephemeral
//!   read-only handlers (`set_wipe_on_close`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::tombstone::{decode_slab_id, encode_slab_id};

const INDEX_FILE: &str = "index.json";
const INDEX_VERSION: u32 = 1;
const CACHE_EXT: &str = "cache";
const SEALED_MAGIC: &[u8; 4] = b"LHSC";
const SEALED_VERSION: u8 = 1;
const SEALED_NONCE_LEN: usize = 24;
const SEALED_HEADER_LEN: usize = 4 + 1 + SEALED_NONCE_LEN;
const SEAL_KEY_CONTEXT: &[u8] = b"limnium-hydration-cache-v1";

/// Report from [`HydrationCache::purge`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HydrationPurgeReport {
    pub entries_removed: u64,
    pub bytes_freed: u64,
    pub files_removed: u64,
}

/// Public description of one cached range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HydrationEntry {
    pub slab_id: SlabId,
    pub offset: u64,
    pub len: u64,
    pub last_used: u64,
}

/// Cache counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HydrationStats {
    pub hits: u64,
    pub misses: u64,
    pub prefetched: u64,
    pub entries: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CacheEntry {
    slab_id: String,
    offset: u64,
    len: u64,
    file: String,
    last_used: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CacheIndex {
    version: u32,
    clock: u64,
    entries: Vec<CacheEntry>,
}

/// Disk-backed LRU cache of fetched slab ranges.
pub struct HydrationCache {
    dir: PathBuf,
    capacity_bytes: u64,
    prefetch_neighbors: usize,
    state: Mutex<CacheIndex>,
    /// Derived AEAD subkey for cached ranges (present when unlocked on
    /// an encrypted vault).
    seal_key: Mutex<Option<[u8; 32]>>,
    /// Purge every cached range when this handle is dropped.
    wipe_on_close: AtomicBool,
    hits: AtomicU64,
    misses: AtomicU64,
    prefetched: AtomicU64,
}

fn derive_cache_seal_key(master_key: &[u8; 32]) -> [u8; 32] {
    use hmac::{Hmac, Mac as _};
    use sha2::Sha256;

    let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(master_key)
        .expect("HMAC-SHA256 accepts keys of any length");
    hmac::Mac::update(&mut mac, SEAL_KEY_CONTEXT);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

fn range_aad(slab_key: &str, offset: u64, len: u64) -> Vec<u8> {
    format!("limnium-hydration-range-v1:{slab_key}:{offset}:{len}").into_bytes()
}

fn seal_range(
    key: &[u8; 32],
    slab_key: &str,
    offset: u64,
    len: u64,
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; SEALED_NONCE_LEN];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| VaultError::Corrupt(format!("hydration cache: csprng: {e}")))?;
    let aad = range_aad(slab_key, offset, len);
    let sealed = limnifs_core::crypto::seal(AEAD_XCHACHA20_POLY1305, key, &nonce, data, &aad)?;
    let mut out = Vec::with_capacity(SEALED_HEADER_LEN + sealed.len());
    out.extend_from_slice(SEALED_MAGIC);
    out.push(SEALED_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open_range(
    key: &[u8; 32],
    slab_key: &str,
    offset: u64,
    len: u64,
    raw: &[u8],
) -> Option<Vec<u8>> {
    if raw.len() < SEALED_HEADER_LEN + 16 || &raw[..4] != SEALED_MAGIC || raw[4] != SEALED_VERSION {
        return None;
    }
    let nonce = &raw[5..SEALED_HEADER_LEN];
    let ciphertext = &raw[SEALED_HEADER_LEN..];
    let aad = range_aad(slab_key, offset, len);
    let plain =
        limnifs_core::crypto::open(AEAD_XCHACHA20_POLY1305, key, nonce, ciphertext, &aad).ok()?;
    if plain.len() != usize::try_from(len).ok()? {
        return None;
    }
    Some(plain)
}

#[cfg(unix)]
fn restrict_cache_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    if dir.exists() {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn restrict_cache_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

fn write_cache_file(path: &Path, bytes: &[u8]) -> Result<()> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{}.{seq}.tmp", std::process::id()));
    let tmp = PathBuf::from(name);
    {
        let mut options = fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        use std::io::Write as _;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    Ok(())
}

impl HydrationCache {
    /// Open (or create) the cache rooted at `dir` with a byte capacity.
    pub fn open(dir: &Path, capacity_bytes: u64) -> Result<Self> {
        fs::create_dir_all(dir)?;
        restrict_cache_dir(dir)?;
        let index_path = dir.join(INDEX_FILE);
        let index = if index_path.exists() {
            let text = fs::read_to_string(&index_path)?;
            let parsed: CacheIndex = serde_json::from_str(&text)?;
            if parsed.version != INDEX_VERSION {
                return Err(VaultError::Corrupt(format!(
                    "hydration cache index version {} (supported: {INDEX_VERSION})",
                    parsed.version
                )));
            }
            parsed
        } else {
            CacheIndex {
                version: INDEX_VERSION,
                clock: 0,
                entries: Vec::new(),
            }
        };
        let mut index = index;
        index.entries.retain(|entry| dir.join(&entry.file).exists());
        let cache = Self {
            dir: dir.to_path_buf(),
            capacity_bytes,
            prefetch_neighbors: 0,
            state: Mutex::new(index),
            seal_key: Mutex::new(None),
            wipe_on_close: AtomicBool::new(false),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prefetched: AtomicU64::new(0),
        };
        cache.persist()?;
        Ok(cache)
    }

    /// An in-memory, capacity-zero cache that never touches disk.
    ///
    /// Used by read-only views (the `WebDAV` snapshot bridge) that must
    /// not write into the vault directory; local hot-tier reads bypass
    /// the cache anyway.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            dir: PathBuf::new(),
            capacity_bytes: 0,
            prefetch_neighbors: 0,
            state: Mutex::new(CacheIndex {
                version: INDEX_VERSION,
                clock: 0,
                entries: Vec::new(),
            }),
            seal_key: Mutex::new(None),
            wipe_on_close: AtomicBool::new(false),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prefetched: AtomicU64::new(0),
        }
    }

    /// Install (or clear) the AEAD sealing key derived from the vault
    /// master key. While a key is installed, every range written is
    /// sealed and reads require a valid sealed envelope; plaintext
    /// entries from an earlier unsealed session are treated as misses.
    pub fn set_seal_key(&self, master_key: Option<&[u8; 32]>) {
        let mut guard = self.seal_key.lock().expect("hydration seal lock");
        *guard = master_key.map(derive_cache_seal_key);
    }

    /// Whether cached ranges are sealed with a vault-derived key.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.seal_key.lock().expect("hydration seal lock").is_some()
    }

    /// Enable or disable purging every cached range when this handle is
    /// dropped (used by ephemeral read-only handlers).
    pub fn set_wipe_on_close(&self, enabled: bool) {
        self.wipe_on_close.store(enabled, Ordering::Relaxed);
    }

    /// Builder form of [`Self::set_wipe_on_close`].
    #[must_use]
    pub fn with_wipe_on_close(self, enabled: bool) -> Self {
        self.set_wipe_on_close(enabled);
        self
    }

    /// Configure how many neighbouring slabs each side to prefetch.
    #[must_use]
    pub fn with_prefetch_neighbors(mut self, neighbors: usize) -> Self {
        self.prefetch_neighbors = neighbors;
        self
    }

    /// Configured neighbour prefetch radius (0 = disabled).
    #[must_use]
    pub const fn prefetch_neighbors(&self) -> usize {
        self.prefetch_neighbors
    }

    /// Byte capacity of the cache.
    #[must_use]
    pub const fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// Cache directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Read a cached range covering `[offset, offset + length)`.
    ///
    /// Returns `None` on a miss (or when the backing file vanished);
    /// a hit updates the LRU order.
    pub fn get(&self, slab_id: &SlabId, offset: u64, length: u64) -> Option<Vec<u8>> {
        if length == 0 {
            return Some(Vec::new());
        }
        let key = encode_slab_id(slab_id);
        let want_end = offset.checked_add(length)?;
        let mut state = self.state.lock().expect("hydration lock");
        let found = state
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                entry.slab_id == key
                    && entry.offset <= offset
                    && entry
                        .offset
                        .checked_add(entry.len)
                        .is_some_and(|end| end >= want_end)
            })
            .min_by_key(|(_, entry)| (entry.len, entry.offset))
            .map(|(index, entry)| (index, entry.file.clone()));
        let Some((index, file)) = found else {
            drop(state);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let Ok(raw) = fs::read(self.dir.join(&file)) else {
            state.entries.remove(index);
            let _ = self.persist_locked(&state);
            drop(state);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let entry_key = state.entries[index].slab_id.clone();
        let entry_offset = state.entries[index].offset;
        let entry_len = state.entries[index].len;
        let seal = self
            .seal_key
            .lock()
            .expect("hydration seal lock")
            .as_ref()
            .copied();
        let bytes = if let Some(seal) = seal {
            let Some(plain) = open_range(&seal, &entry_key, entry_offset, entry_len, &raw) else {
                // Tampered, truncated, or legacy plaintext bytes under
                // a sealed cache: never serve them as data.
                state.entries.remove(index);
                let _ = self.persist_locked(&state);
                drop(state);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            plain
        } else {
            if raw.starts_with(SEALED_MAGIC) {
                // Sealed range while locked: not readable without the key.
                drop(state);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            raw
        };
        let rel = usize::try_from(offset - entry_offset).ok();
        let len = usize::try_from(length).ok();
        let slice = match (rel, len) {
            (Some(rel), Some(len)) => bytes.get(rel..rel + len).map(<[u8]>::to_vec),
            _ => None,
        };
        let clock = state.clock;
        state.clock = state.clock.saturating_add(1);
        if let Some(entry) = state.entries.get_mut(index) {
            entry.last_used = clock;
        }
        let _ = self.persist_locked(&state);
        drop(state);
        if slice.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        slice
    }

    /// Store `data` as the range starting at `offset` for `slab_id`.
    ///
    /// Entries larger than the whole cache capacity are not cached
    /// (a no-op, not an error).
    pub fn put(&self, slab_id: &SlabId, offset: u64, data: &[u8]) -> Result<()> {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if len == 0 || self.capacity_bytes == 0 || len > self.capacity_bytes {
            return Ok(());
        }
        let key = encode_slab_id(slab_id);
        let file = format!("{key}-{offset}-{len}.{CACHE_EXT}");
        let seal = self
            .seal_key
            .lock()
            .expect("hydration seal lock")
            .as_ref()
            .copied();
        let bytes = match seal {
            Some(seal_key) => seal_range(&seal_key, &key, offset, len, data)?,
            None => data.to_vec(),
        };
        write_cache_file(&self.dir.join(&file), &bytes)?;
        let mut state = self.state.lock().expect("hydration lock");
        let clock = state.clock;
        state.clock = state.clock.saturating_add(1);
        if let Some(existing) = state
            .entries
            .iter_mut()
            .find(|entry| entry.slab_id == key && entry.offset == offset && entry.len == len)
        {
            existing.last_used = clock;
            existing.file = file;
        } else {
            state.entries.push(CacheEntry {
                slab_id: key,
                offset,
                len,
                file,
                last_used: clock,
            });
        }
        self.evict_locked(&mut state);
        self.persist_locked(&state)
    }

    /// Total bytes currently cached.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        let state = self.state.lock().expect("hydration lock");
        state.entries.iter().map(|entry| entry.len).sum()
    }

    /// Snapshot of the cache entries, ordered by `(slab id, offset)`.
    #[must_use]
    pub fn entries(&self) -> Vec<HydrationEntry> {
        let state = self.state.lock().expect("hydration lock");
        let mut entries: Vec<HydrationEntry> = state
            .entries
            .iter()
            .filter_map(|entry| {
                Some(HydrationEntry {
                    slab_id: decode_slab_id(&entry.slab_id).ok()?,
                    offset: entry.offset,
                    len: entry.len,
                    last_used: entry.last_used,
                })
            })
            .collect();
        entries.sort_by_key(|entry| (entry.slab_id, entry.offset, entry.len));
        entries
    }

    /// Cache counters.
    #[must_use]
    pub fn stats(&self) -> HydrationStats {
        let state = self.state.lock().expect("hydration lock");
        HydrationStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            prefetched: self.prefetched.load(Ordering::Relaxed),
            entries: state.entries.len(),
            bytes: state.entries.iter().map(|entry| entry.len).sum(),
        }
    }

    /// Drop every cached range and its backing files. Called after an
    /// in-place slab repair so stale pre-repair bytes are never served.
    pub fn clear(&self) -> Result<()> {
        let _ = self.purge()?;
        Ok(())
    }

    /// Delete every cached range, orphaned `.cache` files, and reset the
    /// index. Returns what was removed (entries and logical bytes in the
    /// index, plus the count of files deleted).
    pub fn purge(&self) -> Result<HydrationPurgeReport> {
        let mut state = self.state.lock().expect("hydration lock");
        let entries: Vec<CacheEntry> = std::mem::take(&mut state.entries);
        let entries_removed = entries.len() as u64;
        let bytes_freed: u64 = entries.iter().map(|entry| entry.len).sum();
        let mut files_removed = 0u64;
        for entry in &entries {
            if fs::remove_file(self.dir.join(&entry.file)).is_ok() {
                files_removed += 1;
            }
        }
        if !self.dir.as_os_str().is_empty() {
            if let Ok(read_dir) = fs::read_dir(&self.dir) {
                for entry in read_dir.flatten() {
                    let path = entry.path();
                    let is_cache_file = entry.file_type().is_ok_and(|kind| kind.is_file())
                        && path
                            .extension()
                            .is_some_and(|ext| ext == CACHE_EXT || ext == "tmp");
                    if is_cache_file && fs::remove_file(&path).is_ok() {
                        files_removed += 1;
                    }
                }
            }
        }
        state.clock = 0;
        self.persist_locked(&state)?;
        Ok(HydrationPurgeReport {
            entries_removed,
            bytes_freed,
            files_removed,
        })
    }

    /// True when any range of `slab_id` is cached.
    #[must_use]
    pub fn has_slab(&self, slab_id: &SlabId) -> bool {
        let key = encode_slab_id(slab_id);
        self.state
            .lock()
            .expect("hydration lock")
            .entries
            .iter()
            .any(|entry| entry.slab_id == key)
    }

    /// Slab-granularity prefetch: fetch whole neighbour slabs within
    /// `prefetch_neighbors` positions of `center` in `ordered` (the
    /// vault's deterministic slab order) and cache them.
    ///
    /// `fetch` returns the full slab bytes, or `None` when the slab
    /// cannot be fetched (best-effort prefetch never fails the read
    /// that triggered it). Returns how many slabs were newly cached.
    pub fn prefetch_slabs<F>(&self, center: &SlabId, ordered: &[SlabId], fetch: F) -> usize
    where
        F: Fn(&SlabId) -> Option<Vec<u8>>,
    {
        let radius = self.prefetch_neighbors;
        if radius == 0 {
            return 0;
        }
        let Some(pos) = ordered.iter().position(|id| id == center) else {
            return 0;
        };
        let lo = pos.saturating_sub(radius);
        let hi = (pos.saturating_add(radius).saturating_add(1)).min(ordered.len());
        let mut cached = 0usize;
        for id in &ordered[lo..hi] {
            if id == center || self.has_slab(id) {
                continue;
            }
            let Some(bytes) = fetch(id) else {
                continue;
            };
            if self.put(id, 0, &bytes).is_ok() {
                self.prefetched.fetch_add(1, Ordering::Relaxed);
                cached += 1;
            }
        }
        cached
    }

    fn evict_locked(&self, state: &mut CacheIndex) {
        loop {
            let total: u64 = state.entries.iter().map(|entry| entry.len).sum();
            if total <= self.capacity_bytes {
                break;
            }
            let Some((index, _)) = state
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(index, entry)| (entry.last_used, *index))
            else {
                break;
            };
            let removed = state.entries.remove(index);
            let _ = fs::remove_file(self.dir.join(&removed.file));
        }
    }

    fn persist(&self) -> Result<()> {
        let state = self.state.lock().expect("hydration lock");
        self.persist_locked(&state)
    }

    fn persist_locked(&self, state: &CacheIndex) -> Result<()> {
        if self.dir.as_os_str().is_empty() {
            return Ok(());
        }
        let mut sorted = state.clone();
        sorted
            .entries
            .sort_by(|a, b| (&a.slab_id, a.offset, a.len).cmp(&(&b.slab_id, b.offset, b.len)));
        let text = serde_json::to_string_pretty(&sorted)?;
        write_cache_file(&self.dir.join(INDEX_FILE), text.as_bytes())
    }
}

impl Drop for HydrationCache {
    fn drop(&mut self) {
        if self.wipe_on_close.load(Ordering::Relaxed) && !self.dir.as_os_str().is_empty() {
            let _ = self.purge();
        }
    }
}

/// Group cached entries by slab id — helper for tests/diagnostics.
#[must_use]
pub fn entries_by_slab(entries: &[HydrationEntry]) -> BTreeMap<SlabId, u64> {
    let mut map = BTreeMap::new();
    for entry in entries {
        *map.entry(entry.slab_id).or_insert(0) += entry.len;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slab(ordinal: u64) -> SlabId {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&ordinal.to_le_bytes());
        SlabId::new(ordinal, hash)
    }

    fn tempdir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("limnium-hydrate-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn put_get_covers_and_lru_evicts() {
        let dir = tempdir("lru");
        let cache = HydrationCache::open(&dir, 10).expect("open");
        let s0 = slab(0);
        let s1 = slab(1);
        cache.put(&s0, 0, b"0123456789").expect("put");
        assert_eq!(cache.get(&s0, 2, 4).expect("hit"), b"2345");
        assert_eq!(cache.total_bytes(), 10);

        // A second slab at full capacity evicts the least recently used
        // (the just-read s0 range is more recent than nothing else, so
        // putting s1 evicts s0).
        cache.put(&s1, 0, b"abcdefghij").expect("put");
        assert_eq!(cache.total_bytes(), 10);
        assert_eq!(cache.entries().len(), 1);
        assert_eq!(cache.entries()[0].slab_id, s1);
        assert!(cache.get(&s0, 0, 10).is_none());
        assert_eq!(cache.get(&s1, 0, 10).expect("hit"), b"abcdefghij");
        let stats = cache.stats();
        assert_eq!(stats.hits, 2);
        assert!(stats.misses >= 1);
    }

    #[test]
    fn survives_reopen_and_prefetches_neighbours() {
        let dir = tempdir("persist");
        let ordered = vec![slab(0), slab(1), slab(2), slab(3)];
        {
            let cache = HydrationCache::open(&dir, 1024).expect("open");
            let cache = cache.with_prefetch_neighbors(1);
            assert_eq!(cache.prefetch_neighbors(), 1);
            cache.put(&ordered[1], 0, b"one").expect("put");
            let fetched = |id: &SlabId| -> Option<Vec<u8>> {
                Some(format!("neighbour-{}", id.ordinal).into_bytes())
            };
            let count = cache.prefetch_slabs(&ordered[1], &ordered, fetched);
            assert_eq!(count, 2, "both neighbours of slab 1 prefetched");
            assert!(cache.has_slab(&ordered[0]));
            assert!(cache.has_slab(&ordered[1]));
            assert!(cache.has_slab(&ordered[2]));
            assert!(!cache.has_slab(&ordered[3]), "radius 1 stops at 2");
            assert_eq!(cache.stats().prefetched, 2);
        }
        let reopened = HydrationCache::open(&dir, 1024).expect("reopen");
        assert!(reopened.has_slab(&ordered[0]));
        assert_eq!(reopened.get(&ordered[1], 0, 3).expect("hit"), b"one");
    }

    #[test]
    fn clear_drops_entries_and_files() {
        let dir = tempdir("clear");
        let cache = HydrationCache::open(&dir, 1024).expect("open");
        let s = slab(0);
        cache.put(&s, 0, b"data").expect("put");
        assert!(cache.has_slab(&s));
        cache.clear().expect("clear");
        assert!(!cache.has_slab(&s));
        assert_eq!(cache.total_bytes(), 0);
        assert!(cache.get(&s, 0, 4).is_none());
    }

    #[test]
    fn entry_larger_than_capacity_is_skipped() {
        let dir = tempdir("skip");
        let cache = HydrationCache::open(&dir, 4).expect("open");
        let s = slab(0);
        cache.put(&s, 0, b"12345").expect("skip large");
        assert_eq!(cache.total_bytes(), 0);
        assert!(!cache.has_slab(&s));
    }

    #[test]
    fn cache_files_are_owner_only() {
        let dir = tempdir("perms");
        let cache = HydrationCache::open(&dir, 1024).expect("open");
        cache.put(&slab(0), 0, b"secret-range").expect("put");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path| fs::metadata(path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700, "cache dir 0700");
            assert_eq!(mode(&dir.join(INDEX_FILE)), 0o600, "index 0600");
            let cache_files: Vec<PathBuf> = fs::read_dir(&dir)
                .expect("read dir")
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == CACHE_EXT))
                .collect();
            assert_eq!(cache_files.len(), 1);
            assert_eq!(mode(&cache_files[0]), 0o600, "range file 0600");
        }
        // An externally loosened directory is tightened again on open.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("loosen");
            let reopened = HydrationCache::open(&dir, 1024).expect("reopen");
            drop(reopened);
            let mode = fs::metadata(&dir).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn sealed_ranges_roundtrip_and_tamper_is_a_miss() {
        let dir = tempdir("sealed");
        let key = [0x5Au8; 32];
        let wrong_key = [0xA5u8; 32];
        let s = slab(1);
        {
            let cache = HydrationCache::open(&dir, 1024).expect("open");
            assert!(!cache.is_sealed());
            cache.set_seal_key(Some(&key));
            assert!(cache.is_sealed());
            cache.put(&s, 4, b"top secret range").expect("put");
            assert_eq!(cache.get(&s, 4, 7).expect("hit"), b"top sec");
            let cache_file = fs::read_dir(&dir)
                .expect("dir")
                .flatten()
                .map(|entry| entry.path())
                .find(|path| path.extension().is_some_and(|ext| ext == CACHE_EXT))
                .expect("cache file");
            let raw = fs::read(&cache_file).expect("raw");
            assert!(raw.starts_with(SEALED_MAGIC), "sealed envelope written");
            assert!(
                !raw.windows(6).any(|window| window == b"secret"),
                "plaintext must not appear on disk"
            );

            // A locked cache (no seal key) never serves sealed bytes as data.
            let locked = HydrationCache::open(&dir, 1024).expect("open locked");
            assert!(locked.get(&s, 4, 7).is_none());

            // Wrong key fails closed and drops the entry.
            let wrong = HydrationCache::open(&dir, 1024).expect("open wrong");
            wrong.set_seal_key(Some(&wrong_key));
            assert!(wrong.get(&s, 4, 7).is_none());
            assert!(!wrong.has_slab(&s));
        }
        // Re-put, reopen with the right key, and confirm the range survives.
        {
            let cache = HydrationCache::open(&dir, 1024).expect("open");
            cache.set_seal_key(Some(&key));
            cache.put(&s, 4, b"top secret range").expect("put");
        }
        let reopened = HydrationCache::open(&dir, 1024).expect("reopen");
        reopened.set_seal_key(Some(&key));
        assert_eq!(reopened.get(&s, 4, 16).expect("hit"), b"top secret range");

        // Tampering with the ciphertext is detected and never returned.
        let cache_file = fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|ext| ext == CACHE_EXT))
            .expect("cache file");
        let mut raw = fs::read(&cache_file).expect("raw");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&cache_file, raw).expect("tamper");
        assert!(reopened.get(&s, 4, 16).is_none());
        assert!(!reopened.has_slab(&s));
    }

    #[test]
    fn purge_reports_reclaimed_bytes_and_removes_orphans() {
        let dir = tempdir("purge");
        let cache = HydrationCache::open(&dir, 1024).expect("open");
        let s = slab(0);
        cache.put(&s, 0, b"0123456789").expect("put one");
        cache.put(&s, 10, b"abcdef").expect("put two");
        let orphan = dir.join("orphan.cache");
        fs::write(&orphan, b"stale").expect("orphan");
        let report = cache.purge().expect("purge");
        assert_eq!(report.entries_removed, 2);
        assert_eq!(report.bytes_freed, 16);
        assert_eq!(report.files_removed, 3);
        assert!(!orphan.exists());
        assert_eq!(cache.total_bytes(), 0);
        assert_eq!(cache.entries(), Vec::new());
        let remaining_cache_files = fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == CACHE_EXT))
            .count();
        assert_eq!(remaining_cache_files, 0);
    }

    #[test]
    fn wipe_on_close_purges_cached_ranges_on_drop() {
        let dir = tempdir("wipe");
        {
            let cache = HydrationCache::open(&dir, 1024).expect("open");
            cache.set_wipe_on_close(true);
            cache.put(&slab(0), 0, b"ephemeral").expect("put");
            assert!(cache.has_slab(&slab(0)));
        }
        let reopened = HydrationCache::open(&dir, 1024).expect("reopen");
        assert_eq!(reopened.total_bytes(), 0);
        assert!(!reopened.has_slab(&slab(0)));
        let cache_files = fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == CACHE_EXT))
            .count();
        assert_eq!(cache_files, 0);
    }
}
