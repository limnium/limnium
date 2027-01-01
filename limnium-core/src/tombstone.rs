//! Tier-aware deferred deletion tombstones (#3).
//!
//! Cold storage classes carry a minimum billable duration. Pruning a
//! snapshot that is the last reference to a cold slab therefore does
//! not delete the slab immediately: it emits a tombstone recording the
//! slab id, storage class, and the timestamp after which deletion is
//! billable-safe (`eligible_at_ms`). Until then the bytes are
//! "pending reclaim" (reported by `limnium status`); `limnium gc
//! --execute` deletes only due tombstones.
//!
//! The manifest lives at `<vault>/tombstones.json`, uses a stable
//! sorted order, and is rewritten atomically.

use std::path::Path;

use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// File name of the tombstone manifest inside the vault directory.
pub const TOMBSTONE_FILE: &str = "tombstones.json";
/// Current tombstone manifest layout version.
pub const TOMBSTONE_VERSION: u32 = 1;

/// One deferred slab deletion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Slab id, 80-char lowercase hex of the 40-byte `SlabId`.
    pub slab_id: String,
    /// Engine storage class the slab was placed under (`0`/`1`/`2`).
    pub storage_class: u8,
    /// Unix milliseconds after which deletion is billable-safe.
    pub eligible_at_ms: u64,
    /// Slab byte size for pending-reclaim accounting.
    #[serde(default)]
    pub size_bytes: u64,
    /// When the tombstone was emitted.
    #[serde(default)]
    pub created_ms: u64,
    /// Locators that must be deleted when the tombstone comes due.
    #[serde(default)]
    pub locators: Vec<String>,
}

impl Tombstone {
    /// True once deletion is billable-safe at `now_ms`.
    #[must_use]
    pub const fn is_due(&self, now_ms: u64) -> bool {
        self.eligible_at_ms <= now_ms
    }

    /// Decode the slab id back to its typed form.
    pub fn slab_id(&self) -> Result<SlabId> {
        decode_slab_id(&self.slab_id)
    }
}

/// The vault's tombstone manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneManifest {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub tombstones: Vec<Tombstone>,
}

fn default_version() -> u32 {
    TOMBSTONE_VERSION
}

impl Default for TombstoneManifest {
    fn default() -> Self {
        Self {
            version: TOMBSTONE_VERSION,
            tombstones: Vec::new(),
        }
    }
}

impl TombstoneManifest {
    /// Load `<dir>/tombstones.json`; a missing file is an empty
    /// manifest. Rejects unknown versions loudly.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(TOMBSTONE_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        let manifest: Self = serde_json::from_str(&text)?;
        if manifest.version != TOMBSTONE_VERSION {
            return Err(VaultError::Corrupt(format!(
                "tombstone manifest version {} (supported: {TOMBSTONE_VERSION})",
                manifest.version
            )));
        }
        Ok(manifest)
    }

    /// Persist atomically in deterministic slab-id order.
    pub fn save(&self, dir: &Path) -> Result<()> {
        let mut sorted = self.clone();
        sorted.tombstones.sort_by(|a, b| a.slab_id.cmp(&b.slab_id));
        let text = serde_json::to_string_pretty(&sorted)?;
        crate::vault::atomic_write(&dir.join(TOMBSTONE_FILE), text.as_bytes())
    }

    /// Add (or replace) a tombstone, keyed by slab id.
    pub fn insert(&mut self, tombstone: Tombstone) {
        if let Some(existing) = self
            .tombstones
            .iter_mut()
            .find(|t| t.slab_id == tombstone.slab_id)
        {
            *existing = tombstone;
        } else {
            self.tombstones.push(tombstone);
        }
    }

    /// Remove a tombstone by slab id; returns whether it existed.
    pub fn remove(&mut self, slab_id: &str) -> bool {
        let before = self.tombstones.len();
        self.tombstones.retain(|t| t.slab_id != slab_id);
        self.tombstones.len() != before
    }

    /// Total pending-reclaim bytes across every tombstone.
    #[must_use]
    pub fn pending_bytes(&self) -> u64 {
        self.tombstones.iter().map(|t| t.size_bytes).sum()
    }

    /// Tombstones eligible for deletion at `now_ms`, deterministically
    /// ordered by slab id.
    #[must_use]
    pub fn due(&self, now_ms: u64) -> Vec<Tombstone> {
        let mut due: Vec<Tombstone> = self
            .tombstones
            .iter()
            .filter(|t| t.is_due(now_ms))
            .cloned()
            .collect();
        due.sort_by(|a, b| a.slab_id.cmp(&b.slab_id));
        due
    }

    /// Tombstones not yet eligible at `now_ms`.
    #[must_use]
    pub fn pending(&self, now_ms: u64) -> Vec<Tombstone> {
        let mut pending: Vec<Tombstone> = self
            .tombstones
            .iter()
            .filter(|t| !t.is_due(now_ms))
            .cloned()
            .collect();
        pending.sort_by(|a, b| a.slab_id.cmp(&b.slab_id));
        pending
    }
}

/// Encode a [`SlabId`] as 80-char lowercase hex.
#[must_use]
pub fn encode_slab_id(slab_id: &SlabId) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = slab_id.to_bytes();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

/// Decode the 80-char hex form back into a [`SlabId`].
pub fn decode_slab_id(text: &str) -> Result<SlabId> {
    let bytes = text.as_bytes();
    if bytes.len() != 80 {
        return Err(VaultError::Corrupt(format!(
            "slab id hex must be 80 chars, got {}",
            bytes.len()
        )));
    }
    let mut raw = [0u8; 40];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        raw[i] = (hi << 4) | lo;
    }
    Ok(SlabId::from_bytes(&raw))
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(VaultError::Corrupt(format!(
            "invalid slab id hex byte {:?}",
            other as char
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slab(ordinal: u64) -> SlabId {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&ordinal.to_le_bytes());
        SlabId::new(ordinal, hash)
    }

    #[test]
    fn slab_id_hex_roundtrip() {
        let id = slab(7);
        let text = encode_slab_id(&id);
        assert_eq!(text.len(), 80);
        assert_eq!(decode_slab_id(&text).expect("decode"), id);
        assert!(decode_slab_id("zz").is_err());
    }

    #[test]
    fn manifest_persists_sorted_and_partitions_due() {
        let dir = std::env::temp_dir().join(format!("limnium-tomb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let mut manifest = TombstoneManifest::default();
        manifest.insert(Tombstone {
            slab_id: encode_slab_id(&slab(2)),
            storage_class: 2,
            eligible_at_ms: 200,
            size_bytes: 10,
            created_ms: 1,
            locators: vec!["file:slab-0-x.bin".into()],
        });
        manifest.insert(Tombstone {
            slab_id: encode_slab_id(&slab(1)),
            storage_class: 2,
            eligible_at_ms: 100,
            size_bytes: 5,
            created_ms: 1,
            locators: vec![],
        });
        assert_eq!(manifest.pending_bytes(), 15);
        assert_eq!(manifest.due(150).len(), 1);
        assert_eq!(manifest.pending(150).len(), 1);
        manifest.save(&dir).expect("save");
        let loaded = TombstoneManifest::load(&dir).expect("load");
        assert_eq!(loaded.tombstones.len(), 2);
        assert_eq!(loaded.tombstones[0].slab_id, encode_slab_id(&slab(1)));
        assert_eq!(loaded.tombstones[1].slab_id, encode_slab_id(&slab(2)));
        let text = std::fs::read_to_string(dir.join(TOMBSTONE_FILE)).expect("read");
        let first = text.find(&encode_slab_id(&slab(1))).expect("first");
        let second = text.find(&encode_slab_id(&slab(2))).expect("second");
        assert!(first < second, "sorted order is deterministic");
    }
}
