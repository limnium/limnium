//! PoR-lite spot-check audits (#22): ranged-GET frame challenges over
//! LMSK v2 per-frame BLAKE3 commitments, bound to a hash-only
//! commitment manifest by a Merkle root.
//!
//! ## Mechanism
//!
//! A seekable drop's LMSK v2 container footer carries a 32-byte
//! `BLAKE3(frame plaintext)` commitment per 256 KiB frame. The
//! commitment manifest ([`CommitmentManifest`]) is **hash-only**: per
//! slab and drop it records each frame's absolute byte range in the
//! slab file, its compressed and uncompressed length, and its
//! commitment — no data keys, no plaintext. Its Merkle root commits
//! to every frame commitment (leaf identity binds slab id, drop id,
//! frame index, and commitment), so a sampled frame's commitment is
//! membership-checked against the root before the frame bytes are
//! fetched.
//!
//! An audit challenge picks `k` slabs (a percentage of the manifest's
//! slabs) and [`AuditParams::frames_per_slab`] deterministic random
//! frames per slab, issues one **ranged GET** per frame through a
//! [`RangedLocator`], decompresses only that frame, and checks
//! `BLAKE3(plaintext) == commitment`. Cost equals bytes fetched:
//! `bytes_fetched × price_per_gb`. No decryption key is ever needed —
//! commitments and verification are over the container's frame bytes,
//! and the manifest contains only hashes and offsets.
//!
//! ## Sampling discipline
//!
//! - **Least-recently-verified first**: slabs are ordered by
//!   `(times_audited, last_run)` from the persisted [`AuditHistory`]
//!   (`<vault>/audit-history.json`), so an unverified slab is always
//!   picked before a recently verified one. With `k` slabs sampled per
//!   run this sweeps the whole slab set in `ceil(n / k)` runs.
//! - **Adversarial rotation**: within equal-history tiers, slabs are
//!   ordered by a keyed BLAKE3 permutation of `(seed, run, slab)`, and
//!   frame selection is seeded per `(seed, run, slab)`. An adversary
//!   cannot predict which slabs/frames stay unvisited; a fresh `seed`
//!   rotates the order.
//! - **Multi-file batching**: one audit pass covers every slab in the
//!   manifest — hence every drop and snapshot — in a single challenge.
//!
//! ## Coverage and detection math
//!
//! Under uniform independent sampling of a fraction `p` per run, the
//! probability a given slab is never sampled after `T` runs is
//! `(1 - p)^T ≈ e^{-pT}`; `T ≥ ln(1/α) / ln(1 - p)` gives `(1-α)`
//! coverage ([`coverage_runs`]: 1%/run needs 459 runs for 99%
//! coverage, 299 for 95%). Covering all `n` items drawing one per run
//! takes `n·H_n ≈ n ln n` draws in expectation (coupon collector).
//!
//! For a single corrupted frame among `M` frames with `m` frames
//! sampled per run (uniformly), the per-run detection probability is
//! `m / M`, so `T ≥ ln(α) / ln(1 - m/M)` runs detect it with
//! probability `≥ 1 - α` ([`detection_bound_runs`]). With least-
//! recently-verified-first slab selection, every slab is visited
//! within `ceil(n/k)` runs, so the bound additionally holds per slab
//! tier by tier.
//!
//! ## Third-party auditor
//!
//! `limnium audit --export FILE` writes the hash-only commitment
//! manifest. Any third party can run `limnium audit --manifest FILE`
//! with `--root SLAB_DIR` against raw container bytes with the
//! manifest alone — no vault, no key material. The report (JSON or
//! Markdown) states the root, sampled slabs/frames, bytes fetched, and
//! the estimated retrieval cost.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result as VaultResult, VaultError};

/// Manifest format version.
pub const MANIFEST_VERSION: u32 = 1;
/// Default audit manifest file name under the vault directory.
pub const AUDIT_MANIFEST_FILE: &str = "audit-manifest.json";
/// Persisted audit history file name under the vault directory.
pub const AUDIT_HISTORY_FILE: &str = "audit-history.json";

const LEAF_DOMAIN: &[u8] = b"limnium-por-leaf-v1";
const NODE_DOMAIN: &[u8] = b"limnium-por-node-v1";
const EMPTY_DOMAIN: &[u8] = b"limnium-por-empty-v1";
const ROTATE_DOMAIN: &[u8] = b"limnium-por-rotate-v1";
const FRAME_SEED_DOMAIN: &[u8] = b"limnium-por-frame-seed-v1";

/// One frame's commitment and byte range inside a slab file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrameCommitment {
    /// Frame index in the LMSK v2 container footer.
    pub index: u32,
    /// Absolute byte offset of the frame's compressed bytes in the
    /// slab file (the ranged-GET offset).
    pub start: u64,
    /// Compressed byte length (bytes fetched by the ranged GET).
    pub len: u32,
    /// Uncompressed frame length (expected decode length).
    pub uncomp_len: u32,
    /// Hex `BLAKE3(frame plaintext)` from the LMSK v2 footer.
    pub hash: String,
}

/// A seekable, frame-auditable drop.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DropCommitments {
    pub drop_id: String,
    pub codec: u8,
    pub container_start: u64,
    pub container_len: u64,
    pub frames: Vec<FrameCommitment>,
}

/// Per-slab commitments (hash-only).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlabCommitments {
    /// Flat slab file name — the locator / object key.
    pub file: String,
    /// Lowercase hex of the 40-byte `SlabId`.
    pub slab_id: String,
    /// Slab file length in bytes.
    pub len: u64,
    #[serde(default)]
    pub drops: Vec<DropCommitments>,
}

/// Hash-only audit commitment manifest. Safe to hand to a third-party
/// auditor: it carries no keys and no plaintext.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitmentManifest {
    pub version: u32,
    /// Hex Merkle root over every frame-commitment leaf.
    pub root: String,
    /// Sum of `slabs[*].len` (the fetched-byte denominator).
    pub total_bytes: u64,
    pub slabs: Vec<SlabCommitments>,
}

/// One Merkle proof step (sibling hash hex + which side it is on).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofStep {
    pub sibling: String,
    /// True when the sibling is the left child of the pair.
    pub sibling_left: bool,
}

/// Binary Merkle tree over frame-commitment leaves with odd-node
/// promotion.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    levels: Vec<Vec<[u8; 32]>>,
    leaf_count: usize,
}

impl MerkleTree {
    /// Build a tree over `leaves` (order is the manifest order).
    #[must_use]
    pub fn new(leaves: Vec<[u8; 32]>) -> Self {
        let leaf_count = leaves.len();
        if leaves.is_empty() {
            return Self {
                levels: Vec::new(),
                leaf_count: 0,
            };
        }
        let mut levels = vec![leaves];
        while levels.last().is_some_and(|level| level.len() > 1) {
            let cur = levels.last().expect("level exists");
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            let mut i = 0;
            while i < cur.len() {
                if i + 1 < cur.len() {
                    next.push(node_hash(&cur[i], &cur[i + 1]));
                } else {
                    next.push(cur[i]);
                }
                i += 2;
            }
            levels.push(next);
        }
        Self { levels, leaf_count }
    }

    /// The Merkle root.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or_else(empty_root)
    }

    /// Membership proof for leaf `index`, or `None` when out of range.
    #[must_use]
    pub fn proof(&self, index: usize) -> Option<Vec<ProofStep>> {
        if index >= self.leaf_count {
            return None;
        }
        let mut steps = Vec::new();
        let mut idx = index;
        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            if idx % 2 == 0 {
                if idx + 1 < level.len() {
                    steps.push(ProofStep {
                        sibling: hex32(&level[idx + 1]),
                        sibling_left: false,
                    });
                }
            } else {
                steps.push(ProofStep {
                    sibling: hex32(&level[idx - 1]),
                    sibling_left: true,
                });
            }
            idx /= 2;
        }
        Some(steps)
    }
}

/// Verify a leaf's membership proof against `root`.
#[must_use]
pub fn verify_proof(leaf: &[u8; 32], proof: &[ProofStep], root: &[u8; 32]) -> bool {
    let mut hash = *leaf;
    for step in proof {
        let Some(sibling) = parse_hash32(&step.sibling) else {
            return false;
        };
        hash = if step.sibling_left {
            node_hash(&sibling, &hash)
        } else {
            node_hash(&hash, &sibling)
        };
    }
    &hash == root
}

fn empty_root() -> [u8; 32] {
    limnifs_core::merkle::hash_section(EMPTY_DOMAIN)
}

fn leaf_hash(slab_id: &str, drop_id: &str, frame_index: u32, commitment: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(64 + slab_id.len() + drop_id.len());
    input.extend_from_slice(LEAF_DOMAIN);
    input.push(0);
    input.extend_from_slice(slab_id.as_bytes());
    input.push(0);
    input.extend_from_slice(drop_id.as_bytes());
    input.push(0);
    input.extend_from_slice(&frame_index.to_le_bytes());
    input.extend_from_slice(commitment);
    limnifs_core::merkle::hash_section(&input)
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(NODE_DOMAIN.len() + 64);
    input.extend_from_slice(NODE_DOMAIN);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    limnifs_core::merkle::hash_section(&input)
}

fn hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hash32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = nibble(bytes[2 * i])?;
        let lo = nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

struct LeafEntry<'a> {
    leaf_index: usize,
    leaf: [u8; 32],
    commitment: [u8; 32],
    slab: &'a SlabCommitments,
    drop: &'a DropCommitments,
    frame: &'a FrameCommitment,
}

fn collect_leaves(manifest: &CommitmentManifest) -> VaultResult<Vec<LeafEntry<'_>>> {
    let mut out = Vec::new();
    for slab in &manifest.slabs {
        for drop in &slab.drops {
            for frame in &drop.frames {
                let Some(commitment) = parse_hash32(&frame.hash) else {
                    return Err(VaultError::Corrupt(format!(
                        "audit manifest: malformed frame hash for {} {}/{}",
                        slab.file, drop.drop_id, frame.index
                    )));
                };
                let leaf = leaf_hash(&slab.slab_id, &drop.drop_id, frame.index, &commitment);
                out.push(LeafEntry {
                    leaf_index: out.len(),
                    leaf,
                    commitment,
                    slab,
                    drop,
                    frame,
                });
            }
        }
    }
    Ok(out)
}

/// Recompute the Merkle root over a manifest's frame commitments.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on a malformed frame commitment hash.
pub fn compute_manifest_root(manifest: &CommitmentManifest) -> VaultResult<[u8; 32]> {
    let leaves = collect_leaves(manifest)?;
    Ok(MerkleTree::new(leaves.into_iter().map(|e| e.leaf).collect()).root())
}

/// Set `version`, `total_bytes`, and the Merkle `root` on a manifest.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on a malformed frame commitment hash.
pub fn finalize_manifest(manifest: &mut CommitmentManifest) -> VaultResult<()> {
    manifest.version = MANIFEST_VERSION;
    manifest.total_bytes = manifest.slabs.iter().map(|s| s.len).sum();
    let root = compute_manifest_root(manifest)?;
    manifest.root = hex32(&root);
    Ok(())
}

/// Outcome of building a commitment manifest from a vault's slabs.
#[derive(Clone, Debug, Serialize)]
pub struct ManifestBuildReport {
    pub manifest: CommitmentManifest,
    pub auditable_slabs: usize,
    pub not_auditable_slabs: usize,
    pub not_auditable_drops: usize,
    pub frames: usize,
}

fn frame_commitments(container: &[u8], container_start: usize) -> Option<Vec<FrameCommitment>> {
    use limnifs_core::seekable::{parse_seek_footer, SEEKABLE_VERSION_V2};
    let footer = parse_seek_footer(container).ok()?;
    if footer.version < SEEKABLE_VERSION_V2 {
        return None;
    }
    let mut frames = Vec::with_capacity(footer.frame_count());
    for i in 0..footer.frame_count() {
        let hash = footer.frame_hash(i)?;
        let comp_len = *footer.comp_lens.get(i)?;
        let uncomp_len = *footer.uncomp_lens.get(i)?;
        let offset = footer.compressed_offset_of(i);
        frames.push(FrameCommitment {
            index: u32::try_from(i).expect("frame index fits u32"),
            start: u64::try_from(container_start).expect("offset fits u64") + offset as u64,
            len: comp_len,
            uncomp_len,
            hash: hex32(hash),
        });
    }
    if frames.is_empty() {
        None
    } else {
        Some(frames)
    }
}

/// Build a hash-only commitment manifest from local slab files.
///
/// Reads the slabs once (local, trusted side): every seekable LMSK v2
/// drop contributes its frame commitments and byte ranges; v1 or
/// monolithic drops are counted as not frame-auditable, never silently
/// dropped.
///
/// # Errors
///
/// Propagates I/O errors and slab parse failures.
pub fn build_manifest(slabs: &[(SlabId, PathBuf)]) -> VaultResult<ManifestBuildReport> {
    let mut ordered: Vec<&(SlabId, PathBuf)> = slabs.iter().collect();
    ordered.sort_by(|a, b| a.1.file_name().cmp(&b.1.file_name()));
    let mut entries = Vec::with_capacity(ordered.len());
    let mut auditable_slabs = 0usize;
    let mut not_auditable_slabs = 0usize;
    let mut not_auditable_drops = 0usize;
    let mut frames_total = 0usize;
    for (slab_id, path) in ordered {
        let bytes = fs::read(path)?;
        let file = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().to_string());
        let drops = extract_drops(&bytes, &file, &mut not_auditable_drops, &mut frames_total)?;
        if drops.is_empty() {
            not_auditable_slabs += 1;
        } else {
            auditable_slabs += 1;
        }
        entries.push(SlabCommitments {
            file,
            slab_id: crate::redundancy::slab_key(slab_id),
            len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            drops,
        });
    }
    let mut manifest = CommitmentManifest {
        version: MANIFEST_VERSION,
        root: String::new(),
        total_bytes: 0,
        slabs: entries,
    };
    finalize_manifest(&mut manifest)?;
    Ok(ManifestBuildReport {
        manifest,
        auditable_slabs,
        not_auditable_slabs,
        not_auditable_drops,
        frames: frames_total,
    })
}

fn extract_drops(
    bytes: &[u8],
    file: &str,
    not_auditable_drops: &mut usize,
    frames_total: &mut usize,
) -> VaultResult<Vec<DropCommitments>> {
    let view = limnifs_core::slab_reader::parse_slab(bytes)
        .map_err(|e| VaultError::Corrupt(format!("slab {file}: {e}")))?;
    let solid = view.solid_window_offset();
    let mut drops = Vec::new();
    for record in view.drop_records() {
        if record.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE == 0 {
            *not_auditable_drops += 1;
            continue;
        }
        let start = solid + record.offset_in_window as usize;
        let end = start + record.len_in_window as usize;
        let Some(container) = bytes.get(start..end) else {
            *not_auditable_drops += 1;
            continue;
        };
        let Some(frames) = frame_commitments(container, start) else {
            *not_auditable_drops += 1;
            continue;
        };
        *frames_total += frames.len();
        drops.push(DropCommitments {
            drop_id: record.drop_id.to_text(),
            codec: record.representation.codec,
            container_start: u64::try_from(start).unwrap_or(u64::MAX),
            container_len: u64::from(record.len_in_window),
            frames,
        });
    }
    drops.sort_by(|a, b| a.drop_id.cmp(&b.drop_id));
    Ok(drops)
}

/// Abstract ranged byte locator: object-store ranged GETs or local file
/// slices, with byte/GET accounting for cost honesty.
pub trait RangedLocator {
    /// Fetch exactly `len` bytes at absolute offset `offset` of the
    /// slab file `file`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error when the key is invalid, the
    /// range is unreadable, or the transport fails.
    fn get_range(&mut self, file: &str, offset: u64, len: u32) -> Result<Vec<u8>, String>;
    /// Bytes fetched so far (the audit cost driver).
    fn bytes_fetched(&self) -> u64;
    /// Ranged GET / read requests issued so far.
    fn gets(&self) -> u64;
}

/// Ranged file-slice locator over a flat slab directory. Reads only the
/// requested byte range from each slab file — never the whole file.
#[derive(Clone, Debug)]
pub struct LocalSlabLocator {
    root: PathBuf,
    gets: u64,
    bytes_fetched: u64,
}

impl LocalSlabLocator {
    /// Locate slab files under `root`.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            gets: 0,
            bytes_fetched: 0,
        }
    }
}

impl RangedLocator for LocalSlabLocator {
    fn get_range(&mut self, file: &str, offset: u64, len: u32) -> Result<Vec<u8>, String> {
        let uri = format!("file:{file}");
        let flat = limnifs_core::locator::local_sidecar_name(&uri)
            .map_err(|e| format!("slab key {file:?}: {e}"))?;
        self.gets += 1;
        let mut handle =
            fs::File::open(self.root.join(flat)).map_err(|e| format!("open {file}: {e}"))?;
        handle
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek {file}@{offset}: {e}"))?;
        let mut buf = vec![0u8; usize::try_from(len).map_err(|_| "length overflow".to_string())?];
        handle
            .read_exact(&mut buf)
            .map_err(|e| format!("read {file}@{offset}+{len}: {e}"))?;
        self.bytes_fetched += u64::from(len);
        Ok(buf)
    }

    fn bytes_fetched(&self) -> u64 {
        self.bytes_fetched
    }

    fn gets(&self) -> u64 {
        self.gets
    }
}

/// Per-slab audit history record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabAuditRecord {
    pub times_audited: u64,
    pub last_run: u64,
    pub frames_verified: u64,
    pub frames_failed: u64,
}

/// Persisted PoR-lite audit history (`<vault>/audit-history.json`):
/// drives least-recently-verified-first weighting and adversarial
/// rotation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHistory {
    #[serde(default)]
    pub runs: u64,
    #[serde(default)]
    pub updated_ms: u64,
    #[serde(default)]
    pub slabs: BTreeMap<String, SlabAuditRecord>,
}

/// History file path under a vault directory.
#[must_use]
pub fn history_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(AUDIT_HISTORY_FILE)
}

/// Default manifest file path under a vault directory.
#[must_use]
pub fn manifest_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(AUDIT_MANIFEST_FILE)
}

/// Load an audit history file (missing file → empty history).
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn load_history(path: &Path) -> VaultResult<AuditHistory> {
    if !path.exists() {
        return Ok(AuditHistory::default());
    }
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// Persist an audit history atomically (temp + rename).
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn save_history(path: &Path, history: &AuditHistory) -> VaultResult<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_string_pretty(history)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Load a commitment manifest from a JSON file.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn load_manifest(path: &Path) -> VaultResult<CommitmentManifest> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// Write an audit report/manifest JSON structure to a file atomically.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn write_json_file<T: Serialize>(path: &Path, value: &T) -> VaultResult<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_string_pretty(value)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Audit challenge parameters.
#[derive(Clone, Debug)]
pub struct AuditParams {
    /// Percentage of the manifest's slabs to sample per audit run.
    pub percent: f64,
    /// Deterministic seed (same seed + manifest + history → same plan).
    pub seed: u64,
    /// Frames challenge-sampled per selected slab.
    pub frames_per_slab: usize,
    /// Retrieval price in USD per GB, for the honest cost estimate.
    pub price_per_gb: f64,
}

impl Default for AuditParams {
    fn default() -> Self {
        Self {
            percent: 1.0,
            seed: 42,
            frames_per_slab: 8,
            price_per_gb: 0.01,
        }
    }
}

/// Outcome of one PoR-lite audit pass.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct AuditReport {
    pub seed: u64,
    pub run: u64,
    pub percent: f64,
    pub root: String,
    pub root_ok: bool,
    pub slabs_in_manifest: usize,
    pub slabs_not_auditable: usize,
    pub slabs_sampled: usize,
    pub frames_in_manifest: usize,
    pub frames_sampled: usize,
    pub frames_verified: usize,
    pub merkle_verified: usize,
    pub failed: Vec<String>,
    pub bytes_total: u64,
    pub bytes_fetched: u64,
    pub gets: u64,
    pub fraction_fetched: f64,
    pub estimated_cost_usd: f64,
    pub sampled_slabs: Vec<String>,
}

struct SlabPool<'a> {
    file: &'a str,
    leaf_indices: Vec<usize>,
}

fn rotation_key(seed: u64, run: u64, file: &str) -> u64 {
    let mut input = Vec::with_capacity(ROTATE_DOMAIN.len() + 16 + file.len());
    input.extend_from_slice(ROTATE_DOMAIN);
    input.extend_from_slice(&seed.to_le_bytes());
    input.extend_from_slice(&run.to_le_bytes());
    input.extend_from_slice(file.as_bytes());
    let h = limnifs_core::merkle::hash_section(&input);
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

fn frame_seed(seed: u64, run: u64, file: &str) -> u64 {
    let mut input = Vec::with_capacity(FRAME_SEED_DOMAIN.len() + 16 + file.len());
    input.extend_from_slice(FRAME_SEED_DOMAIN);
    input.extend_from_slice(&seed.to_le_bytes());
    input.extend_from_slice(&run.to_le_bytes());
    input.extend_from_slice(file.as_bytes());
    let h = limnifs_core::merkle::hash_section(&input);
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

fn slab_pools<'a>(leaves: &[LeafEntry<'a>]) -> BTreeMap<&'a str, SlabPool<'a>> {
    let mut pools: BTreeMap<&str, SlabPool> = BTreeMap::new();
    for entry in leaves {
        pools
            .entry(entry.slab.file.as_str())
            .or_insert_with(|| SlabPool {
                file: entry.slab.file.as_str(),
                leaf_indices: Vec::new(),
            })
            .leaf_indices
            .push(entry.leaf_index);
    }
    pools
}

fn select_slabs<'a>(
    pools: &'a BTreeMap<&str, SlabPool<'a>>,
    history: &AuditHistory,
    params: &AuditParams,
    run: u64,
) -> Vec<&'a SlabPool<'a>> {
    let count = pools.len();
    if count == 0 || params.frames_per_slab == 0 || params.percent <= 0.0 {
        return Vec::new();
    }
    let fraction = params.percent.min(100.0) / 100.0;
    let k = ((count as f64) * fraction).ceil() as usize;
    let k = k.clamp(1, count);
    let mut ordered: Vec<&SlabPool> = pools.values().collect();
    ordered.sort_by(|a, b| {
        let ha = history
            .slabs
            .get(a.file)
            .map_or((0, 0), |r| (r.times_audited, r.last_run));
        let hb = history
            .slabs
            .get(b.file)
            .map_or((0, 0), |r| (r.times_audited, r.last_run));
        ha.cmp(&hb)
            .then_with(|| {
                rotation_key(params.seed, run, a.file).cmp(&rotation_key(params.seed, run, b.file))
            })
            .then_with(|| a.file.cmp(b.file))
    });
    ordered.truncate(k);
    ordered
}

fn check_frame(
    entry: &LeafEntry<'_>,
    tree: &MerkleTree,
    anchor: &[u8; 32],
    locator: &mut dyn RangedLocator,
) -> (bool, Result<(), String>) {
    let Some(proof) = tree.proof(entry.leaf_index) else {
        return (false, Err("no merkle proof for leaf".to_string()));
    };
    if !verify_proof(&entry.leaf, &proof, anchor) {
        return (false, Err("merkle membership failed".to_string()));
    }
    let frame = entry.frame;
    let bytes = match locator.get_range(&entry.slab.file, frame.start, frame.len) {
        Ok(bytes) => bytes,
        Err(e) => return (true, Err(format!("ranged GET failed: {e}"))),
    };
    let plaintext =
        match limnifs_core::codec::decompress(entry.drop.codec, &bytes, frame.uncomp_len) {
            Ok(plaintext) => plaintext,
            Err(e) => return (true, Err(format!("frame decode failed: {e}"))),
        };
    let actual = limnifs_core::merkle::hash_section(&plaintext);
    if actual == entry.commitment {
        (true, Ok(()))
    } else {
        (true, Err("BLAKE3 commitment mismatch".to_string()))
    }
}

struct ChallengeCtx<'a> {
    tree: &'a MerkleTree,
    anchor: &'a [u8; 32],
    params: &'a AuditParams,
    run: u64,
}

struct ChallengeOutcome {
    sampled_slabs: Vec<String>,
    frames_sampled: usize,
    frames_verified: usize,
    merkle_verified: usize,
    failed: Vec<String>,
}

fn run_challenge(
    leaves: &[LeafEntry<'_>],
    ctx: &ChallengeCtx<'_>,
    selected: &[&SlabPool<'_>],
    locator: &mut dyn RangedLocator,
    history: &mut AuditHistory,
) -> ChallengeOutcome {
    let mut outcome = ChallengeOutcome {
        sampled_slabs: Vec::new(),
        frames_sampled: 0,
        frames_verified: 0,
        merkle_verified: 0,
        failed: Vec::new(),
    };
    for pool in selected {
        outcome.sampled_slabs.push(pool.file.to_string());
        let seed = frame_seed(ctx.params.seed, ctx.run, pool.file);
        let plan = limnifs_core::verify::sample_plan(
            seed,
            pool.leaf_indices.len(),
            ctx.params.frames_per_slab,
        );
        let mut verified_here = 0u64;
        let mut failed_here = 0u64;
        for pos in plan {
            let entry = &leaves[pool.leaf_indices[pos]];
            outcome.frames_sampled += 1;
            let (membership, result) = check_frame(entry, ctx.tree, ctx.anchor, locator);
            if membership {
                outcome.merkle_verified += 1;
            }
            match result {
                Ok(()) => {
                    outcome.frames_verified += 1;
                    verified_here += 1;
                }
                Err(reason) => {
                    failed_here += 1;
                    outcome.failed.push(format!(
                        "{}:{}:{}: {reason}",
                        entry.slab.file, entry.drop.drop_id, entry.frame.index
                    ));
                }
            }
        }
        let record = history.slabs.entry(pool.file.to_string()).or_default();
        record.times_audited += 1;
        record.last_run = ctx.run;
        record.frames_verified += verified_here;
        record.frames_failed += failed_here;
    }
    outcome
}

/// Run one deterministic PoR-lite audit pass.
///
/// Samples `ceil(percent% × slabs)` slabs (least-recently-verified
/// first, seeded adversarial rotation within tiers), challenges
/// `frames_per_slab` frames per slab through ranged GETs, verifies
/// Merkle membership and the per-frame BLAKE3 commitment, and updates
/// `history` in place.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the manifest contains a
/// malformed hash.
pub fn audit(
    manifest: &CommitmentManifest,
    locator: &mut dyn RangedLocator,
    params: &AuditParams,
    history: &mut AuditHistory,
) -> VaultResult<AuditReport> {
    let leaves = collect_leaves(manifest)?;
    let tree = MerkleTree::new(leaves.iter().map(|e| e.leaf).collect());
    let computed_root = tree.root();
    let declared_root = parse_hash32(&manifest.root);
    let root_ok = declared_root == Some(computed_root);
    let anchor = declared_root.unwrap_or(computed_root);
    let run = history.runs + 1;

    let pools = slab_pools(&leaves);
    let selected = select_slabs(&pools, history, params, run);
    let ctx = ChallengeCtx {
        tree: &tree,
        anchor: &anchor,
        params,
        run,
    };
    let mut outcome = run_challenge(&leaves, &ctx, &selected, locator, history);
    if !root_ok {
        outcome
            .failed
            .push("manifest: declared root does not match the frame commitments".to_string());
    }
    history.runs = run;
    history.updated_ms = crate::vault::now_ms();

    let bytes_total: u64 = manifest.slabs.iter().map(|s| s.len).sum();
    let bytes_fetched = locator.bytes_fetched();
    let fraction_fetched = if bytes_total > 0 {
        bytes_fetched as f64 / bytes_total as f64
    } else {
        0.0
    };
    let estimated_cost_usd = bytes_fetched as f64 / 1_000_000_000.0 * params.price_per_gb.max(0.0);
    outcome.failed.sort();
    outcome.sampled_slabs.sort();
    Ok(AuditReport {
        seed: params.seed,
        run,
        percent: params.percent,
        root: hex32(&computed_root),
        root_ok,
        slabs_in_manifest: manifest.slabs.len(),
        slabs_not_auditable: manifest.slabs.len() - pools.len(),
        slabs_sampled: selected.len(),
        frames_in_manifest: leaves.len(),
        frames_sampled: outcome.frames_sampled,
        frames_verified: outcome.frames_verified,
        merkle_verified: outcome.merkle_verified,
        failed: outcome.failed,
        bytes_total,
        bytes_fetched,
        gets: locator.gets(),
        fraction_fetched,
        estimated_cost_usd,
        sampled_slabs: outcome.sampled_slabs,
    })
}

/// Runs needed for a slab to be covered with probability `>= 1 - alpha`
/// when each run independently samples a fraction `percent/100` of
/// slabs: `ceil(ln(alpha) / ln(1 - p))`.
#[must_use]
pub fn coverage_runs(percent: f64, alpha: f64) -> u64 {
    let p = (percent / 100.0).clamp(0.0, 1.0);
    if p >= 1.0 {
        return 1;
    }
    if p <= 0.0 {
        return 0;
    }
    let alpha = alpha.clamp(f64::MIN_POSITIVE, 1.0);
    (alpha.ln() / (1.0 - p).ln()).ceil().max(1.0) as u64
}

/// Runs needed to detect a single corrupted frame among `total_frames`
/// when each run samples `frames_per_run` frames, with probability
/// `>= 1 - alpha`: `ceil(ln(alpha) / ln(1 - m/M))`.
#[must_use]
pub fn detection_bound_runs(total_frames: usize, frames_per_run: usize, alpha: f64) -> u64 {
    if total_frames == 0 || frames_per_run == 0 {
        return 0;
    }
    if frames_per_run >= total_frames {
        return 1;
    }
    let p = frames_per_run as f64 / total_frames as f64;
    let alpha = alpha.clamp(f64::MIN_POSITIVE, 1.0);
    (alpha.ln() / (1.0 - p).ln()).ceil().max(1.0) as u64
}

/// Render an [`AuditReport`] as Markdown (deterministic; no clock).
#[must_use]
pub fn render_markdown(report: &AuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Limnium PoR-lite audit report");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Seed: {}", report.seed);
    let _ = writeln!(out, "- Run: {}", report.run);
    let _ = writeln!(out, "- Percent sampled: {}", report.percent);
    let _ = writeln!(out, "- Manifest root: {}", report.root);
    let _ = writeln!(out, "- Root consistent: {}", report.root_ok);
    let _ = writeln!(out, "- Slabs in manifest: {}", report.slabs_in_manifest);
    let _ = writeln!(out, "- Slabs sampled: {}", report.slabs_sampled);
    let _ = writeln!(
        out,
        "- Slabs not frame-auditable: {}",
        report.slabs_not_auditable
    );
    let _ = writeln!(out, "- Frames in manifest: {}", report.frames_in_manifest);
    let _ = writeln!(out, "- Frames sampled: {}", report.frames_sampled);
    let _ = writeln!(out, "- Frames verified: {}", report.frames_verified);
    let _ = writeln!(out, "- Merkle proofs verified: {}", report.merkle_verified);
    let _ = writeln!(out, "- Bytes fetched: {}", report.bytes_fetched);
    let _ = writeln!(out, "- Ranged GETs: {}", report.gets);
    let _ = writeln!(
        out,
        "- Fraction of vault fetched: {:.6}",
        report.fraction_fetched
    );
    let _ = writeln!(
        out,
        "- Estimated retrieval cost: ${:.4}",
        report.estimated_cost_usd
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Failures ({})", report.failed.len());
    if report.failed.is_empty() {
        let _ = writeln!(out, "None.");
    } else {
        for failure in &report.failed {
            let _ = writeln!(out, "- {failure}");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Sampled slabs");
    if report.sampled_slabs.is_empty() {
        let _ = writeln!(out, "None.");
    } else {
        for slab in &report.sampled_slabs {
            let _ = writeln!(out, "- {slab}");
        }
    }
    out
}

/// Lowercase hex of arbitrary bytes (used by tests and reports).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Unique key helper for callers that only have a slab id text.
#[must_use]
pub fn slab_id_hex(id: &SlabId) -> String {
    crate::redundancy::slab_key(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::codec::CODEC_LZ4;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn workdir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-por-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 31 + usize::from(seed) * 7 + 3) % 251) as u8)
            .collect()
    }

    struct MockLocator {
        frame: Vec<u8>,
        corrupt_offset: Option<u64>,
        gets: u64,
        bytes_fetched: u64,
    }

    impl MockLocator {
        fn new(frame: Vec<u8>, corrupt_offset: Option<u64>) -> Self {
            Self {
                frame,
                corrupt_offset,
                gets: 0,
                bytes_fetched: 0,
            }
        }
    }

    impl RangedLocator for MockLocator {
        fn get_range(&mut self, _file: &str, offset: u64, len: u32) -> Result<Vec<u8>, String> {
            self.gets += 1;
            if usize::try_from(len).ok() != Some(self.frame.len()) {
                return Err(format!("unexpected frame length {len}"));
            }
            self.bytes_fetched += u64::from(len);
            let mut bytes = self.frame.clone();
            if self.corrupt_offset == Some(offset) {
                bytes[0] ^= 0xFF;
            }
            Ok(bytes)
        }

        fn bytes_fetched(&self) -> u64 {
            self.bytes_fetched
        }

        fn gets(&self) -> u64 {
            self.gets
        }
    }

    fn synthetic_manifest(
        slab_count: usize,
        frames_per_slab: usize,
        slab_len: u64,
    ) -> (CommitmentManifest, Vec<u8>) {
        let plaintext = pattern(262_144, 11);
        let compressed = limnifs_core::codec::compress(CODEC_LZ4, &plaintext).expect("compress");
        let hash = hex32(&limnifs_core::merkle::hash_section(&plaintext));
        let mut slabs = Vec::new();
        for s in 0..slab_count {
            let mut frames = Vec::new();
            for f in 0..frames_per_slab {
                let start = 2_000_000u64 + (s as u64) * 1_000_000 + (f as u64) * 300_000;
                frames.push(FrameCommitment {
                    index: u32::try_from(f).expect("frame index"),
                    start,
                    len: u32::try_from(compressed.len()).expect("compressed len"),
                    uncomp_len: u32::try_from(plaintext.len()).expect("plaintext len"),
                    hash: hash.clone(),
                });
            }
            let id = SlabId::new(s as u64, [s as u8; 32]);
            slabs.push(SlabCommitments {
                file: format!("slab-{s:03}.bin"),
                slab_id: slab_id_hex(&id),
                len: slab_len,
                drops: vec![DropCommitments {
                    drop_id: format!("drop-{s:03}"),
                    codec: CODEC_LZ4,
                    container_start: 0,
                    container_len: 0,
                    frames,
                }],
            });
        }
        let mut manifest = CommitmentManifest {
            version: MANIFEST_VERSION,
            root: String::new(),
            total_bytes: 0,
            slabs,
        };
        finalize_manifest(&mut manifest).expect("finalize");
        (manifest, compressed)
    }

    #[test]
    fn merkle_proofs_verify_and_tamper_is_detected() {
        for count in [0usize, 1, 2, 3, 5, 8, 17] {
            let leaves: Vec<[u8; 32]> = (0..count)
                .map(|i| limnifs_core::merkle::hash_section(&(i as u64).to_le_bytes()))
                .collect();
            let tree = MerkleTree::new(leaves.clone());
            let root = tree.root();
            for (i, leaf) in leaves.iter().enumerate() {
                let proof = tree.proof(i).expect("proof");
                assert!(verify_proof(leaf, &proof, &root), "leaf {i}");
                let mut bad = *leaf;
                bad[0] ^= 1;
                assert!(!verify_proof(&bad, &proof, &root), "tampered leaf {i}");
            }
            assert!(tree.proof(count).is_none());
        }
    }

    #[test]
    fn real_vault_frames_audit_by_ranged_local_reads() {
        let work = workdir("vault");
        let vault_dir = work.join("vault");
        let src = work.join("src");
        fs::create_dir_all(&src).expect("src");
        // >256 KiB compressible text drop with a large average chunk →
        // LMSK v2 seekable container (the classifier routes
        // high-entropy synthetic bytes to STORE, which is not a
        // seekable codec).
        let line = b"line the quick brown limnium fox jumps over the lazy lake 0123456789\n";
        let text: Vec<u8> = line.iter().copied().cycle().take(3_000_000).collect();
        fs::write(src.join("big.txt"), &text).expect("write");
        let mut vault = crate::vault::Vault::open(&vault_dir).expect("open");
        let opts = crate::vault::SnapshotOptions {
            avg_chunk_size: Some(4 * 1024 * 1024),
            profile: Some("max-speed".to_string()),
            ..crate::vault::SnapshotOptions::default()
        };
        vault.snapshot(&src, "por", &opts).expect("snapshot");
        let slabs = vault.slab_paths().expect("slabs");

        let built = build_manifest(&slabs).expect("manifest");
        assert!(built.frames >= 2, "expected LMSK v2 frames, got {built:?}");
        assert_eq!(built.not_auditable_drops, 0, "{built:?}");
        let manifest = built.manifest;
        let json_text = serde_json::to_string(&manifest).expect("json");
        let lower = json_text.to_lowercase();
        for needle in ["\"key\"", "secret", "passphrase", "private_key"] {
            assert!(
                !lower.contains(needle),
                "hash-only manifest must not carry key material ({needle})"
            );
        }

        // Third-party style: manifest + raw slab dir + ranged local
        // reads; no vault opened for the audit pass.
        drop(vault);
        let mut locator = LocalSlabLocator::new(&vault_dir);
        let params = AuditParams {
            percent: 100.0,
            seed: 9,
            frames_per_slab: 2,
            price_per_gb: 0.01,
        };
        let mut history = AuditHistory::default();
        let report = audit(&manifest, &mut locator, &params, &mut history).expect("audit");
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert!(report.root_ok);
        assert!(report.frames_sampled >= 2, "{report:?}");
        assert_eq!(report.frames_verified, report.frames_sampled);
        assert_eq!(report.merkle_verified, report.frames_sampled);
        assert_eq!(report.gets, report.frames_sampled as u64);
        assert!(report.bytes_fetched > 0);
        assert!(report.bytes_fetched < report.bytes_total);
        assert!(report.fraction_fetched > 0.0 && report.fraction_fetched <= 1.0);
        assert!(report.estimated_cost_usd >= 0.0);
        assert_eq!(history.runs, 1);
        assert_eq!(history.slabs.len(), report.slabs_sampled);

        // Deterministic: same seed + same history → identical report.
        let mut locator2 = LocalSlabLocator::new(&vault_dir);
        let mut history_copy = history.clone();
        let mut history_reset = AuditHistory::default();
        let report2 =
            audit(&manifest, &mut locator2, &params, &mut history_reset).expect("audit 2");
        assert_eq!(report, report2);
        // History roundtrip persists the audit record.
        let history_file = history_path(&vault_dir);
        save_history(&history_file, &history_copy).expect("save");
        let loaded = load_history(&history_file).expect("load");
        history_copy.runs = 1;
        assert_eq!(loaded, history_copy);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn one_percent_audit_of_ten_tb_mock_vault_is_cheap() {
        // 100 slabs × 100 GB = 10 TB (decimal) in the manifest; the
        // mocked locator serves only the sampled frames' bytes.
        let (manifest, compressed) = synthetic_manifest(100, 16, 100_000_000_000);
        assert_eq!(manifest.total_bytes, 10_000_000_000_000);
        let params = AuditParams {
            percent: 1.0,
            seed: 7,
            frames_per_slab: 4,
            price_per_gb: 0.01,
        };
        let mut history = AuditHistory::default();
        let mut locator = MockLocator::new(compressed.clone(), None);
        let report = audit(&manifest, &mut locator, &params, &mut history).expect("audit");
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(report.slabs_sampled, 1, "1% of 100 slabs");
        assert_eq!(report.frames_sampled, 4);
        assert_eq!(report.frames_verified, 4);
        assert_eq!(report.gets, 4);
        assert_eq!(
            report.bytes_fetched,
            4 * u64::try_from(compressed.len()).expect("len")
        );
        assert!(
            report.bytes_fetched * 100 <= report.bytes_total,
            "≤ 1% of vault bytes: {} / {}",
            report.bytes_fetched,
            report.bytes_total
        );
        assert!(
            report.fraction_fetched <= 0.01,
            "fraction: {}",
            report.fraction_fetched
        );
        assert!(
            report.estimated_cost_usd < 0.50,
            "estimated retrieval ${} must be < $0.50",
            report.estimated_cost_usd
        );

        // Same seed + same history → identical deterministic report.
        let mut history_b = AuditHistory::default();
        let mut locator_b = MockLocator::new(compressed, None);
        let report_b = audit(&manifest, &mut locator_b, &params, &mut history_b).expect("audit b");
        assert_eq!(report, report_b);
    }

    #[test]
    fn injected_corrupted_frame_caught_within_sampling_bound() {
        let (manifest, compressed) = synthetic_manifest(8, 8, 100_000_000);
        let corrupt_offset = manifest.slabs[3].drops[0].frames[5].start;
        let total_frames = 8 * 8;
        let frames_per_run = 8; // all 8 slabs × 1 frame
        let bound = detection_bound_runs(total_frames, frames_per_run, 0.01);
        assert!(bound >= 2, "bound {bound}");
        let mut history = AuditHistory::default();
        let mut caught_at = None;
        for seed in 0..bound {
            let params = AuditParams {
                percent: 100.0,
                seed,
                frames_per_slab: 1,
                price_per_gb: 0.01,
            };
            let mut locator = MockLocator::new(compressed.clone(), Some(corrupt_offset));
            let report = audit(&manifest, &mut locator, &params, &mut history).expect("audit");
            if !report.failed.is_empty() {
                assert!(
                    report.failed.iter().any(|f| f.contains("slab-003.bin")),
                    "{:?}",
                    report.failed
                );
                assert_eq!(
                    report.frames_verified + report.failed.len(),
                    report.frames_sampled
                );
                caught_at = Some(seed + 1);
                break;
            }
        }
        let caught_at = caught_at.expect("corrupted frame must be caught within bound");
        assert!(
            caught_at <= bound,
            "caught at run {caught_at}, documented bound {bound}"
        );
    }

    #[test]
    fn least_recently_verified_first_sweeps_all_slabs() {
        let (manifest, compressed) = synthetic_manifest(8, 4, 100_000_000);
        let params = AuditParams {
            percent: 25.0,
            seed: 3,
            frames_per_slab: 1,
            price_per_gb: 0.0,
        };
        let mut history = AuditHistory::default();
        let mut union: BTreeSet<String> = BTreeSet::new();
        for run_index in 0..4 {
            let mut locator = MockLocator::new(compressed.clone(), None);
            let p = AuditParams {
                seed: params.seed + run_index,
                ..params.clone()
            };
            let report = audit(&manifest, &mut locator, &p, &mut history).expect("audit");
            assert_eq!(report.slabs_sampled, 2);
            union.extend(report.sampled_slabs.iter().cloned());
        }
        assert_eq!(union.len(), 8, "LRV-first sweeps every slab: {union:?}");
        // Every slab now has equal history; a fresh tier rotates by seed.
        assert!(history.slabs.values().all(|r| r.times_audited == 1));
    }

    #[test]
    fn tampered_manifest_commitment_fails_merkle_membership() {
        let (mut manifest, compressed) = synthetic_manifest(4, 4, 100_000_000);
        let good_root = manifest.root.clone();
        // Tamper one frame commitment, leaving the declared root old.
        manifest.slabs[1].drops[0].frames[2].hash = hex32(&[0xAB; 32]);
        assert_eq!(manifest.root, good_root);
        let params = AuditParams {
            percent: 100.0,
            seed: 5,
            frames_per_slab: 4,
            price_per_gb: 0.0,
        };
        let mut history = AuditHistory::default();
        let mut locator = MockLocator::new(compressed, None);
        let report = audit(&manifest, &mut locator, &params, &mut history).expect("audit");
        assert!(!report.root_ok);
        assert_ne!(report.failed.len(), 0);
        assert!(
            report
                .failed
                .iter()
                .any(|f| f.contains("manifest: declared root") || f.contains("merkle membership")),
            "{:?}",
            report.failed
        );
    }

    #[test]
    fn coverage_math_bounds() {
        assert_eq!(coverage_runs(100.0, 0.01), 1);
        assert_eq!(coverage_runs(0.0, 0.01), 0);
        // 1% per run: T ≥ ln(0.01)/ln(0.99) ≈ 459.
        let t99 = coverage_runs(1.0, 0.01);
        assert!((458..=460).contains(&t99), "{t99}");
        // 1% per run gives 95% coverage in ~299 runs.
        let t95 = coverage_runs(1.0, 0.05);
        assert!((298..=300).contains(&t95), "{t95}");
        // Single frame out of 64, 8 sampled per run: 95% in ~23.
        let det = detection_bound_runs(64, 8, 0.05);
        assert!((22..=24).contains(&det), "{det}");
        assert_eq!(detection_bound_runs(10, 10, 0.01), 1);
        assert_eq!(detection_bound_runs(10, 0, 0.01), 0);
    }
}
