//! Disk-backed hydration cache for fetched slab ranges (#2).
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

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::tombstone::{decode_slab_id, encode_slab_id};

const INDEX_FILE: &str = "index.json";
const INDEX_VERSION: u32 = 1;
const CACHE_EXT: &str = "cache";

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
    hits: AtomicU64,
    misses: AtomicU64,
    prefetched: AtomicU64,
}

impl HydrationCache {
    /// Open (or create) the cache rooted at `dir` with a byte capacity.
    pub fn open(dir: &Path, capacity_bytes: u64) -> Result<Self> {
        fs::create_dir_all(dir)?;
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
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prefetched: AtomicU64::new(0),
        }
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
            .map(|(index, entry)| (index, entry.file.clone(), entry.offset));
        let Some((index, file, entry_offset)) = found else {
            drop(state);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let Ok(bytes) = fs::read(self.dir.join(&file)) else {
            state.entries.remove(index);
            let _ = self.persist_locked(&state);
            drop(state);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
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
        fs::write(self.dir.join(&file), data)?;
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
        let mut state = self.state.lock().expect("hydration lock");
        let entries: Vec<CacheEntry> = std::mem::take(&mut state.entries);
        for entry in entries {
            let _ = fs::remove_file(self.dir.join(&entry.file));
        }
        state.clock = 0;
        self.persist_locked(&state)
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
        crate::vault::atomic_write(&self.dir.join(INDEX_FILE), text.as_bytes())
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
}
