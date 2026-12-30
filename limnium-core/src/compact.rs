//! Slab compaction (repack) for partially-live slabs (#247).
//!
//! `Vault::prune_keep` removes dead drops from the index and deletes
//! only wholly-dead slabs; the bytes of dead drops that share a slab
//! with surviving drops stay in place forever. Compaction rewrites a
//! partially-live slab into a fresh slab that carries only its live
//! drop records and payload bytes, then atomically swaps the index
//! mapping and removes (or tombstones) the old slab.
//!
//! The rewrite copies each surviving drop's stored bytes verbatim —
//! representation, AEAD ciphertext, dictionary id, flags, and the
//! slab crypto hint are all preserved — so drop ids and manifests do
//! not change, and encrypted (sealed) vaults stay sealed without
//! needing the master key in memory.
//!
//! Crash safety is a two-phase journal ([`COMPACT_JOURNAL_FILE`]):
//! the replacement slab is written and fsynced first, the index swap
//! commits through the engine's atomic checkpoint, and only then is
//! the old slab deleted or staged as a billable tombstone. An
//! interrupted run leaves the vault readable (the index points at
//! either the old slab or the complete replacement) and the next
//! `compact` rolls the journal forward (or rolls it back if the
//! replacement file never landed).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use limnifs_core::drop_record::DropRecord;
use limnifs_core::slab::SLAB_HEADER_LEN;
use limnifs_core::{hash_section, parse_slab, SlabView};
use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::tier::{CostEstimate, RetrievalTier};

/// Journal file staging an in-progress compaction under the vault
/// directory. `.json` is metadata, never counted as slab bytes.
pub const COMPACT_JOURNAL_FILE: &str = "compact.journal.json";
/// Layout version of the compaction journal.
pub const COMPACT_JOURNAL_VERSION: u32 = 1;

/// One slab skipped by compaction, with a human-readable reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactSkip {
    pub slab_id: String,
    pub reason: String,
}

/// One rewritten slab in a compaction report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompactSlab {
    pub old_slab_id: String,
    pub new_slab_id: String,
    pub old_bytes: u64,
    pub new_bytes: u64,
    /// Net bytes reclaimed by this rewrite (`old_bytes - new_bytes`).
    pub reclaimed_bytes: u64,
    pub live_drops: u64,
    pub dead_drops: u64,
    pub tier: RetrievalTier,
    /// True when the old slab's deletion was deferred behind a
    /// billable-horizon tombstone instead of being deleted now.
    pub tombstoned: bool,
}

/// Outcome of `Vault::compact` (or its dry-run preview).
#[derive(Clone, Debug, Default, Serialize)]
pub struct CompactReport {
    pub dry_run: bool,
    /// True when an interrupted compaction journal was present.
    pub resume_pending: bool,
    /// Journal entries completed (rolled forward) by this run.
    pub recovered_entries: u64,
    /// Partially-live slabs considered (rewritten + skipped).
    pub candidate_slabs: u64,
    pub compacted_slabs: u64,
    pub skipped_slabs: u64,
    pub skipped: Vec<CompactSkip>,
    pub slabs: Vec<CompactSlab>,
    /// Bytes of the old slabs that were (or would be) rewritten.
    pub before_bytes: u64,
    /// Bytes written to the fresh replacement slabs.
    pub after_bytes: u64,
    /// Net bytes reclaimed: `before_bytes - after_bytes`.
    pub reclaimed_bytes: u64,
    /// Old slabs deferred behind a billable-horizon tombstone.
    pub tombstoned_slabs: u64,
    /// Bytes held by those tombstones until their horizon / GC.
    pub pending_reclaim_bytes: u64,
    /// Projected retrieval cost of hydrating the old slabs.
    pub retrieval: CostEstimate,
}

impl CompactReport {
    /// Fold one rewritten slab into the totals.
    pub(crate) fn record_slab(&mut self, slab: CompactSlab) {
        let old_bytes = slab.old_bytes;
        self.compacted_slabs += 1;
        self.before_bytes = self.before_bytes.saturating_add(slab.old_bytes);
        self.after_bytes = self.after_bytes.saturating_add(slab.new_bytes);
        self.reclaimed_bytes = self.reclaimed_bytes.saturating_add(slab.reclaimed_bytes);
        if slab.tombstoned {
            self.tombstoned_slabs += 1;
            self.pending_reclaim_bytes = self.pending_reclaim_bytes.saturating_add(old_bytes);
        }
        self.slabs.push(slab);
    }

    /// Record a skipped slab.
    pub(crate) fn record_skip(&mut self, slab_id: String, reason: String) {
        self.skipped.push(CompactSkip { slab_id, reason });
    }
}

/// One staged slab rewrite recorded in the compaction journal. All
/// identifiers are hex-encoded so the journal is plain deterministic
/// JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactJournalEntry {
    pub old_slab_id: String,
    pub old_locators: Vec<String>,
    #[serde(default)]
    pub old_storage_class: Option<u8>,
    pub old_size_bytes: u64,
    pub new_slab_id: String,
    pub new_locator: String,
    pub new_size_bytes: u64,
    /// Drop ids that must map to the replacement slab (hex).
    pub live_drop_ids: Vec<String>,
    /// Every drop record id physically present in the old slab (hex).
    pub old_drop_ids: Vec<String>,
}

/// Crash-safe staging journal for in-progress compaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactJournal {
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<CompactJournalEntry>,
}

impl CompactJournal {
    /// Fresh journal carrying one staged entry.
    #[must_use]
    pub fn with_entry(entry: CompactJournalEntry) -> Self {
        Self {
            version: COMPACT_JOURNAL_VERSION,
            entries: vec![entry],
        }
    }
}

/// Load the compaction journal, if one is present. Rejects unknown
/// layout versions loudly.
pub fn load_journal(dir: &Path) -> Result<Option<CompactJournal>> {
    let path = dir.join(COMPACT_JOURNAL_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    let journal: CompactJournal = serde_json::from_str(&text).map_err(|error| {
        VaultError::Corrupt(format!("compact journal {COMPACT_JOURNAL_FILE}: {error}"))
    })?;
    if journal.version != COMPACT_JOURNAL_VERSION {
        return Err(VaultError::Corrupt(format!(
            "compact journal version {} (supported: {COMPACT_JOURNAL_VERSION})",
            journal.version
        )));
    }
    Ok(Some(journal))
}

/// Persist the compaction journal atomically (fsync + rename).
pub fn save_journal(dir: &Path, journal: &CompactJournal) -> Result<()> {
    let text = serde_json::to_string_pretty(journal)?;
    crate::vault::atomic_write(&dir.join(COMPACT_JOURNAL_FILE), text.as_bytes())
}

/// Remove the compaction journal once every staged entry is resolved.
pub fn remove_journal(dir: &Path) -> Result<()> {
    let path = dir.join(COMPACT_JOURNAL_FILE);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Encode a drop id as lowercase hex for journal/report storage.
#[must_use]
pub fn encode_drop_id(drop_id: &[u8; 32]) -> String {
    crate::vault::hex(drop_id)
}

/// Decode a 64-char hex drop id.
pub fn decode_drop_id(text: &str) -> Result<[u8; 32]> {
    let bytes = crate::vault::decode_hex(text)?;
    if bytes.len() != 32 {
        return Err(VaultError::Corrupt(format!(
            "drop id hex must be 64 chars, got {}",
            text.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Outcome of retiring an old slab after its replacement committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OldSlabRemoval {
    Deleted,
    Tombstoned,
    ProtectedWorm,
}

/// Result of rebuilding one slab from its surviving drops.
pub(crate) enum RebuildOutcome {
    /// The slab has no dead drop records — nothing to do.
    NoDeadDrops,
    /// A fresh slab carrying only the surviving drops.
    Built(Box<SlabPlan>),
}

/// A freshly encoded replacement slab.
pub(crate) struct SlabPlan {
    pub new_slab_id: SlabId,
    pub new_locator: String,
    pub bytes: Vec<u8>,
    pub live_drop_ids: Vec<[u8; 32]>,
    pub old_drop_ids: Vec<[u8; 32]>,
    pub dead_drops: u64,
}

/// Validate that `view` is rewrite-safe and return its live records in
/// declaration order.
fn live_records_for_rewrite<'a>(
    view: &'a SlabView<'_>,
    live_ids: &BTreeSet<[u8; 32]>,
) -> std::result::Result<Vec<&'a DropRecord>, String> {
    if view.header().has_erasure_coding() {
        return Err("erasure-coded slab is not rewrite-safe (parity sidecar)".to_string());
    }
    if live_ids.is_empty() {
        return Err("slab has no live drops to preserve".to_string());
    }
    let records = view.drop_records();
    let mut present: BTreeSet<[u8; 32]> = BTreeSet::new();
    for record in records {
        if record.representation.ec != 0 {
            return Err("slab carries EC drop representations".to_string());
        }
        if record.solid_window_index != 0 {
            return Err("multi-window slab is not rewrite-safe".to_string());
        }
        present.insert(*record.drop_id.as_bytes());
    }
    let missing: Vec<String> = live_ids
        .iter()
        .filter(|id| !present.contains(*id))
        .map(encode_drop_id)
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "index maps {} live drop(s) to this slab that are missing from it: {}",
            missing.len(),
            missing.join(",")
        ));
    }
    Ok(records
        .iter()
        .filter(|record| live_ids.contains(record.drop_id.as_bytes()))
        .collect())
}

/// Rebuild `old_bytes` into a fresh slab carrying only the drops in
/// `live_ids`, preserving every surviving drop's stored bytes and
/// record fields verbatim.
///
/// The slab id is recomputed from the new slab content (`hash_section`
/// over drop records + solid window) with the caller-supplied
/// `ordinal`. `Err(reason)` marks a slab that cannot be safely
/// rewritten (erasure-coded, multi-window, corrupt, or an index/slab
/// mismatch); callers report it and leave the slab untouched.
pub(crate) fn rebuild_slab(
    old_bytes: &[u8],
    live_ids: &BTreeSet<[u8; 32]>,
    ordinal: u64,
) -> std::result::Result<RebuildOutcome, String> {
    let view = parse_slab(old_bytes).map_err(|error| format!("unreadable slab: {error}"))?;
    let live_records = live_records_for_rewrite(&view, live_ids)?;
    let records = view.drop_records();
    let dead_drops = records.len().saturating_sub(live_records.len());
    if dead_drops == 0 {
        return Ok(RebuildOutcome::NoDeadDrops);
    }
    let window_start = view.solid_window_offset();

    let mut record_bytes = Vec::with_capacity(live_records.len() * 50);
    let mut window = Vec::new();
    let mut offset_in_window: u32 = 0;
    let mut crypto_hint = 0u8;
    let mut live_drop_ids = Vec::with_capacity(live_records.len());
    for record in &live_records {
        let start = window_start
            .checked_add(usize::try_from(record.offset_in_window).unwrap_or(usize::MAX))
            .ok_or_else(|| "drop window offset overflow".to_string())?;
        let len = usize::try_from(record.len_in_window).unwrap_or(usize::MAX);
        let end = start
            .checked_add(len)
            .ok_or_else(|| "drop window length overflow".to_string())?;
        let payload = old_bytes
            .get(start..end)
            .ok_or_else(|| format!("drop {} window extends past slab end", record.drop_id))?;
        let window_len = u32::try_from(payload.len())
            .map_err(|_| "drop payload exceeds u32 window length".to_string())?;
        record_bytes.extend_from_slice(record.drop_id.as_bytes());
        record_bytes.extend_from_slice(&record.plaintext_len.to_le_bytes());
        record_bytes.extend_from_slice(&record.representation.to_bytes());
        record_bytes.push(0x00); // solid_window_index
        record_bytes.extend_from_slice(&offset_in_window.to_le_bytes());
        record_bytes.extend_from_slice(&window_len.to_le_bytes());
        record_bytes.push(record.dict_id);
        record_bytes.push(record.flags);
        window.extend_from_slice(payload);
        offset_in_window = offset_in_window
            .checked_add(window_len)
            .ok_or_else(|| "slab solid window exceeds u32".to_string())?;
        live_drop_ids.push(*record.drop_id.as_bytes());
        if crypto_hint == 0 && record.representation.aead != 0 {
            crypto_hint = record.representation.aead;
        }
    }

    let mut content = record_bytes;
    content.extend_from_slice(&window);
    let slab_hash = hash_section(&content);
    let new_slab_id = SlabId::new(ordinal, slab_hash);
    let total_length = SLAB_HEADER_LEN
        .checked_add(content.len())
        .ok_or_else(|| "slab total length overflow".to_string())?;
    let total_length_u64 =
        u64::try_from(total_length).map_err(|_| "slab total length exceeds u64".to_string())?;
    let mut bytes = Vec::with_capacity(total_length);
    bytes.extend_from_slice(b"LIM1");
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&new_slab_id.to_bytes());
    bytes.extend_from_slice(&total_length_u64.to_le_bytes());
    bytes.push(0x00); // ec_descriptor
    bytes.push(crypto_hint);
    bytes.extend_from_slice(&content);
    let locator = format!(
        "file:slab-{ordinal}-{}.bin",
        crate::vault::hex(&new_slab_id.hash[..4])
    );
    let old_drop_ids = records
        .iter()
        .map(|record| *record.drop_id.as_bytes())
        .collect();
    Ok(RebuildOutcome::Built(Box::new(SlabPlan {
        new_slab_id,
        new_locator: locator,
        bytes,
        live_drop_ids,
        old_drop_ids,
        dead_drops: dead_drops as u64,
    })))
}

/// Validate a staged replacement slab file against its journal entry:
/// the file parses, its header carries `expected_id`, and every live
/// drop is present in its record table.
pub(crate) fn validate_replacement_slab(
    path: &Path,
    expected_id: &SlabId,
    live_drop_ids: &[[u8; 32]],
) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(view) = parse_slab(&bytes) else {
        return false;
    };
    if view.header().slab_id != *expected_id {
        return false;
    }
    live_drop_ids
        .iter()
        .all(|drop_id| view.find_record(drop_id).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::drop_record::NO_DICT;
    use std::collections::BTreeSet;

    fn live_set(ids: &[[u8; 32]]) -> BTreeSet<[u8; 32]> {
        ids.iter().copied().collect()
    }

    #[test]
    fn decode_drop_id_rejects_wrong_width() {
        assert!(decode_drop_id("abcd").is_err());
        assert!(decode_drop_id(&"zz".repeat(32)).is_err());
        let id = [0xABu8; 32];
        let text = encode_drop_id(&id);
        assert_eq!(text.len(), 64);
        assert_eq!(decode_drop_id(&text).expect("decode"), id);
    }

    #[test]
    fn journal_round_trips_and_rejects_unknown_version() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-compact-journal-{}-{}",
            std::process::id(),
            crate::vault::now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        assert!(load_journal(&dir).expect("absent").is_none());
        let entry = CompactJournalEntry {
            old_slab_id: "00".repeat(40),
            old_locators: vec!["file:slab-0-aaaaaaaa.bin".to_string()],
            old_storage_class: None,
            old_size_bytes: 100,
            new_slab_id: "11".repeat(40),
            new_locator: "file:slab-1-bbbbbbbb.bin".to_string(),
            new_size_bytes: 60,
            live_drop_ids: vec!["aa".repeat(32)],
            old_drop_ids: vec!["aa".repeat(32), "bb".repeat(32)],
        };
        save_journal(&dir, &CompactJournal::with_entry(entry.clone())).expect("save");
        let loaded = load_journal(&dir).expect("load").expect("present");
        assert_eq!(loaded.entries, vec![entry]);
        remove_journal(&dir).expect("remove");
        assert!(load_journal(&dir).expect("absent").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebuild_preserves_drop_bytes_and_flags() {
        // Encode a small plaintext slab by hand in engine wire format.
        let id_a = [0x11u8; 32];
        let id_b = [0x22u8; 32];
        let payload_a = b"dead drop payload".to_vec();
        let payload_b = b"surviving payload bytes".to_vec();
        let mut records = Vec::new();
        let mut window = Vec::new();
        let mut offset = 0u32;
        // 0x02 is an unused flag bit (0x01 marks a seekable container).
        for (id, payload, flags) in [(&id_a, &payload_a, 0u8), (&id_b, &payload_b, 0x02u8)] {
            records.extend_from_slice(id);
            records.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            records.extend_from_slice(&[0x00, 0x00, 0x00]);
            records.push(0x00);
            records.extend_from_slice(&offset.to_le_bytes());
            records.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            records.push(NO_DICT);
            records.push(flags);
            window.extend_from_slice(payload);
            offset += payload.len() as u32;
        }
        let mut content = records.clone();
        content.extend_from_slice(&window);
        let hash = hash_section(&content);
        let old_id = SlabId::new(0, hash);
        let total = SLAB_HEADER_LEN + content.len();
        let mut slab = Vec::new();
        slab.extend_from_slice(b"LIM1");
        slab.extend_from_slice(&1u16.to_le_bytes());
        slab.extend_from_slice(&old_id.to_bytes());
        slab.extend_from_slice(&(total as u64).to_le_bytes());
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&content);

        // Fully live: no change.
        let both = live_set(&[id_a, id_b]);
        assert!(matches!(
            rebuild_slab(&slab, &both, 1).expect("probe"),
            RebuildOutcome::NoDeadDrops
        ));
        // Drop a dead: new slab keeps b verbatim with its flags.
        let live = live_set(&[id_b]);
        let RebuildOutcome::Built(plan) = rebuild_slab(&slab, &live, 1).expect("rebuild") else {
            panic!("expected a rebuilt slab");
        };
        assert_eq!(plan.dead_drops, 1);
        assert_eq!(plan.live_drop_ids, vec![id_b]);
        assert_eq!(plan.new_slab_id.ordinal, 1);
        let view = parse_slab(&plan.bytes).expect("new slab parses");
        assert_eq!(view.drop_records().len(), 1);
        assert_eq!(view.drop_records()[0].flags, 0x02);
        assert_eq!(view.drop_records()[0].drop_id.as_bytes(), &id_b);
        assert_eq!(
            view.plaintext_for(&id_b).expect("present").expect("stored"),
            payload_b
        );
        // Index claims a live drop the slab lacks -> explicit error.
        let bogus = live_set(&[[0x33u8; 32]]);
        assert!(rebuild_slab(&slab, &bogus, 2).is_err());
    }
}
