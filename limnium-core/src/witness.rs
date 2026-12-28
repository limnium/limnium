//! External transparency witness for catalog anchors (#216).
//!
//! A signed catalog anchor detects rollback of `catalog.json`, but the
//! anchor lives with the vault (or an offsite copy the attacker may
//! also control). A witness — an append-only Merkle log on a host the
//! attacker does not control — commits each anchor digest as a leaf
//! and returns a signed receipt (leaf index, signed tree head, Merkle
//! inclusion proof). `limnium anchor witness --url <https://witness>`
//! submits the current anchor and stores the receipt in
//! `<vault>/catalog.anchor.receipts.json`; `limnium anchor verify
//! --witness <dir|url>` checks those receipts against the witness's
//! current signed tree head and consistency proofs, and compares the
//! vault's anchor with the latest witnessed anchor:
//!
//! * a rollback of the catalog *and* the local anchor together is
//!   caught because the vault anchor is behind the witnessed anchor
//!   (witness status `rollback`);
//! * a witness that rewrites history (shrunken tree, a different root
//!   for the same tree size, or an inconsistent consistency proof) is
//!   caught as `split_view`;
//! * a receipt whose signature or inclusion proof does not verify, or
//!   a witness key that does not match the pinned key, is `invalid`.
//!
//! Trees follow RFC 6962: `SHA-256(0x00 || data)` leaves,
//! `SHA-256(0x01 || left || right)` nodes, signed tree heads in the
//! same `.limsig` Ed25519 bundle format as anchors and manifests.
//! [`WitnessLog`] is the append-only store the `limnium-witness` server
//! wraps; [`UrlWitness`] and [`DirWitness`] are the two views
//! `limnium anchor verify --witness` accepts.

use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::signing::{self, SignatureBundle};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalog_anchor::CatalogAnchor;
use crate::error::{Result, VaultError};
use crate::http::{HttpClient, HttpResponse};
use crate::vaultkeys::{self, SigningIdentity};

/// Receipts file inside the vault directory.
pub const WITNESS_RECEIPTS_FILE: &str = "catalog.anchor.receipts.json";
/// Witness protocol / receipt schema version.
pub const WITNESS_VERSION: u32 = 1;
/// Witness signing key file inside a witness data directory.
pub const WITNESS_KEY_FILE: &str = "witness.key";
/// Append-only leaf list inside a witness data directory.
pub const WITNESS_LEAVES_FILE: &str = "leaves.json";
/// Witness metadata (public key) inside a witness data directory.
pub const WITNESS_META_FILE: &str = "witness.json";
/// Server name reported in witness info.
pub const WITNESS_NAME: &str = "limnium-witness";

/// A 32-byte SHA-256 Merkle tree hash.
pub type Hash32 = [u8; 32];

// ---------------------------------------------------------------- Merkle

fn sha256_parts(parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// RFC 6962 leaf hash: `SHA-256(0x00 || data)`.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> Hash32 {
    sha256_parts(&[&[0x00], data])
}

fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    sha256_parts(&[&[0x01], left, right])
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// RFC 6962 Merkle tree hash over leaf hashes (`SHA-256()` for empty).
#[must_use]
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return sha256_parts(&[]);
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let left = merkle_root(&leaves[..k]);
    let right = merkle_root(&leaves[k..]);
    node_hash(&left, &right)
}

/// RFC 6962 leaf-to-root inclusion proof (audit path) for `index`.
///
/// # Errors
///
/// Returns an error when `index` is outside `leaves`.
pub fn inclusion_proof(leaves: &[Hash32], index: usize) -> Result<Vec<Hash32>> {
    if index >= leaves.len() {
        return Err(VaultError::InvalidInput(format!(
            "leaf index {index} out of range (tree size {})",
            leaves.len()
        )));
    }
    Ok(inclusion_path(index, leaves))
}

fn inclusion_path(index: usize, leaves: &[Hash32]) -> Vec<Hash32> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let mut path = if index < k {
        inclusion_path(index, &leaves[..k])
    } else {
        inclusion_path(index - k, &leaves[k..])
    };
    if index < k {
        path.push(merkle_root(&leaves[k..]));
    } else {
        path.push(merkle_root(&leaves[..k]));
    }
    path
}

/// Verify an inclusion proof for `leaf` at `index` in a tree of
/// `tree_size` leaves with root `root`.
#[must_use]
pub fn verify_inclusion(
    leaf: &Hash32,
    index: u64,
    tree_size: u64,
    proof: &[Hash32],
    root: &Hash32,
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ != 0 && fn_ & 1 == 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

/// RFC 6962 consistency proof from a tree of `first` leaves to a tree
/// of `second` leaves (the first `second` leaves of `leaves`).
///
/// # Errors
///
/// Returns an error when `first > second` or `second` exceeds
/// `leaves.len()`.
pub fn consistency_proof(leaves: &[Hash32], first: u64, second: u64) -> Result<Vec<Hash32>> {
    if first > second {
        return Err(VaultError::InvalidInput(format!(
            "consistency range is empty: first {first} > second {second}"
        )));
    }
    let Ok(second_len) = usize::try_from(second) else {
        return Err(VaultError::InvalidInput(format!(
            "tree size {second} is out of range"
        )));
    };
    if second_len > leaves.len() {
        return Err(VaultError::InvalidInput(format!(
            "consistency tree size {second} exceeds the available {second_len} leaves"
        )));
    }
    let Ok(first_len) = usize::try_from(first) else {
        return Err(VaultError::InvalidInput(format!(
            "tree size {first} is out of range"
        )));
    };
    if first_len == 0 || first_len == second_len {
        return Ok(Vec::new());
    }
    Ok(consistency_subproof(first_len, &leaves[..second_len], true))
}

fn consistency_subproof(m: usize, leaves: &[Hash32], complete: bool) -> Vec<Hash32> {
    let n = leaves.len();
    if m == n {
        if complete {
            return Vec::new();
        }
        return vec![merkle_root(leaves)];
    }
    let k = largest_power_of_two_less_than(n);
    let mut out = if m <= k {
        consistency_subproof(m, &leaves[..k], complete)
    } else {
        consistency_subproof(m - k, &leaves[k..], false)
    };
    if m <= k {
        out.push(merkle_root(&leaves[k..]));
    } else {
        out.push(merkle_root(&leaves[..k]));
    }
    out
}

/// Verify a consistency proof between two tree heads.
#[must_use]
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &Hash32,
    second_root: &Hash32,
    proof: &[Hash32],
) -> bool {
    if first > second {
        return false;
    }
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    if first == 0 {
        return proof.is_empty();
    }
    if proof.is_empty() {
        return false;
    }
    let mut fn_ = first - 1;
    let mut sn = second - 1;
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr, start) = if first.is_power_of_two() {
        (*first_root, *first_root, 0)
    } else {
        (proof[0], proof[0], 1)
    };
    for c in &proof[start..] {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fn_ != 0 && fn_ & 1 == 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && fr == *first_root && sr == *second_root
}

fn hex_of(hash: &Hash32) -> String {
    vaultkeys::hex_encode(hash)
}

fn hex_hashes(hashes: &[Hash32]) -> Vec<String> {
    hashes.iter().map(hex_of).collect()
}

fn parse_hash(text: &str) -> Result<Hash32> {
    let bytes = vaultkeys::hex_decode(text.trim())?;
    if bytes.len() != 32 {
        return Err(VaultError::Corrupt(format!(
            "expected a 32-byte (64 hex char) digest, got {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hashes(items: &[String]) -> Result<Vec<Hash32>> {
    items.iter().map(|item| parse_hash(item)).collect()
}

/// Canonicalize an anchor digest: 32-byte hex, lowercase.
fn canonical_digest(text: &str) -> Result<Vec<u8>> {
    let bytes = vaultkeys::hex_decode(text.trim())?;
    if bytes.len() != 32 {
        return Err(VaultError::InvalidInput(format!(
            "anchor digest must be 32 hex-encoded bytes, got {} bytes",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn canonical_digest_hex(text: &str) -> Result<String> {
    Ok(vaultkeys::hex_encode(&canonical_digest(text)?))
}

fn leaf_data_hash(anchor_digest: &str) -> Result<Hash32> {
    Ok(leaf_hash(&canonical_digest(anchor_digest)?))
}

// --------------------------------------------------------- Signed heads

/// A signed tree head from a witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    pub version: u32,
    pub tree_size: u64,
    /// Hex SHA-256 Merkle root over the first `tree_size` leaves.
    pub root_hash: String,
    /// Signing time (unix milliseconds).
    pub timestamp_ms: u64,
    /// Hex `.limsig` Ed25519 bundle over this tree head without `signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

fn tree_head_payload(sth: &SignedTreeHead) -> Result<Vec<u8>> {
    let mut unsigned = sth.clone();
    unsigned.signature = None;
    Ok(serde_json::to_vec(&unsigned)?)
}

fn sign_tree_head(
    identity: &SigningIdentity,
    tree_size: u64,
    root: &Hash32,
    timestamp_ms: u64,
) -> Result<SignedTreeHead> {
    let mut sth = SignedTreeHead {
        version: WITNESS_VERSION,
        tree_size,
        root_hash: hex_of(root),
        timestamp_ms,
        signature: None,
    };
    let payload = tree_head_payload(&sth)?;
    let bundle = vaultkeys::sign_manifest(identity, &payload)?;
    sth.signature = Some(vaultkeys::hex_encode(&bundle.to_limsig()));
    Ok(sth)
}

/// Verify a signed tree head's Ed25519 signature and return the
/// witness public key that signed it.
///
/// # Errors
///
/// Returns an error when the head is unsigned, the signature is
/// malformed or invalid, or it does not cover this tree head.
pub fn verify_tree_head(sth: &SignedTreeHead) -> Result<Hash32> {
    if sth.version != WITNESS_VERSION {
        return Err(VaultError::Corrupt(format!(
            "unsupported witness tree head version {} (expected {WITNESS_VERSION})",
            sth.version
        )));
    }
    let sig_hex = sth
        .signature
        .as_deref()
        .ok_or_else(|| VaultError::Corrupt("witness tree head is unsigned".to_string()))?;
    let sig_bytes = vaultkeys::hex_decode(sig_hex)?;
    let bundle = SignatureBundle::from_limsig(&sig_bytes)
        .map_err(|error| VaultError::Corrupt(format!("witness tree head signature: {error}")))?;
    signing::verify(&bundle).map_err(|error| {
        VaultError::Corrupt(format!(
            "witness tree head signature verification failed: {error}"
        ))
    })?;
    let payload = tree_head_payload(sth)?;
    if bundle.manifest_root != limnifs_core::hash_section(&payload) {
        return Err(VaultError::Corrupt(
            "witness tree head signature does not cover this tree head".to_string(),
        ));
    }
    // The root hash must be a valid 32-byte digest.
    let _ = parse_hash(&sth.root_hash)?;
    Ok(bundle.public_key)
}

// -------------------------------------------------------------- Receipt

/// A witness receipt: proof that `anchor_digest` is leaf `leaf_index`
/// of the tree whose signed head is `sth`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessReceipt {
    pub version: u32,
    /// Anchor digest committed as the leaf (lowercase hex).
    pub anchor_digest: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub sth: SignedTreeHead,
    /// Hex SHA-256 inclusion proof (audit path) from the leaf to the root.
    pub inclusion_proof: Vec<String>,
    pub submitted_ms: u64,
}

/// Verify a receipt end to end (signed tree head, inclusion proof,
/// leaf binding) and return the witness public key that signed it.
///
/// # Errors
///
/// Returns an error when the receipt version or bounds are wrong, the
/// tree head signature is invalid, or the inclusion proof fails.
pub fn verify_receipt(receipt: &WitnessReceipt) -> Result<Hash32> {
    if receipt.version != WITNESS_VERSION {
        return Err(VaultError::Corrupt(format!(
            "unsupported witness receipt version {} (expected {WITNESS_VERSION})",
            receipt.version
        )));
    }
    if receipt.sth.tree_size != receipt.tree_size {
        return Err(VaultError::Corrupt(format!(
            "witness receipt tree size {} does not match its tree head {}",
            receipt.tree_size, receipt.sth.tree_size
        )));
    }
    if receipt.tree_size == 0 || receipt.leaf_index >= receipt.tree_size {
        return Err(VaultError::Corrupt(format!(
            "witness receipt leaf index {} out of range for tree size {}",
            receipt.leaf_index, receipt.tree_size
        )));
    }
    let signer = verify_tree_head(&receipt.sth)?;
    let root = parse_hash(&receipt.sth.root_hash)?;
    let leaf = leaf_data_hash(&receipt.anchor_digest)?;
    let proof = parse_hashes(&receipt.inclusion_proof)?;
    if !verify_inclusion(&leaf, receipt.leaf_index, receipt.tree_size, &proof, &root) {
        return Err(VaultError::Corrupt(format!(
            "witness receipt inclusion proof failed for leaf {} of tree size {}",
            receipt.leaf_index, receipt.tree_size
        )));
    }
    Ok(signer)
}

/// A consistency proof between two tree sizes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub first: u64,
    pub second: u64,
    /// Hex SHA-256 consistency proof nodes (RFC 6962 order).
    pub proof: Vec<String>,
}

/// Public description of a witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessInfo {
    pub version: u32,
    pub name: String,
    pub tree_size: u64,
    /// Hex SHA-256 root over all current leaves.
    pub root_hash: String,
    /// Hex Ed25519 public key of the witness.
    pub public_key: String,
}

/// Witness metadata persisted in a witness data directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessMeta {
    pub version: u32,
    pub name: String,
    /// Hex Ed25519 public key of the witness.
    pub public_key: String,
    pub created_ms: u64,
}

// ----------------------------------------------------------- WitnessLog

/// The append-only witness log (leaves + signing key) stored on disk.
pub struct WitnessLog {
    dir: PathBuf,
    identity: SigningIdentity,
    leaves: Vec<String>,
}

impl WitnessLog {
    /// Open (creating when absent) a witness data directory: loads the
    /// signing key from `witness.key` (generating one on first use) and
    /// the leaf list from `leaves.json`.
    ///
    /// # Errors
    ///
    /// Returns an error when the key or leaf list is unreadable or
    /// malformed, or when the metadata public key does not match the key.
    pub fn open(dir: &Path) -> Result<Self> {
        let identity = load_or_create_identity(dir)?;
        let mut log = Self {
            dir: dir.to_path_buf(),
            identity,
            leaves: Vec::new(),
        };
        log.load_leaves()?;
        log.ensure_meta()?;
        Ok(log)
    }

    /// Open a witness directory with a caller-provided signing identity
    /// (deterministic keys for tests); generates nothing except the
    /// leaf list and metadata.
    ///
    /// # Errors
    ///
    /// Returns an error when the leaf list or metadata is malformed or
    /// the metadata key does not match `identity`.
    pub fn open_with_identity(dir: &Path, identity: SigningIdentity) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let mut log = Self {
            dir: dir.to_path_buf(),
            identity,
            leaves: Vec::new(),
        };
        log.load_leaves()?;
        log.ensure_meta()?;
        Ok(log)
    }

    fn load_leaves(&mut self) -> Result<()> {
        let path = self.dir.join(WITNESS_LEAVES_FILE);
        if !path.exists() {
            return Ok(());
        }
        let text = fs::read_to_string(&path)?;
        let digests: Vec<String> = serde_json::from_str(&text).map_err(|error| {
            VaultError::Corrupt(format!("witness leaves {}: {error}", path.display()))
        })?;
        let mut leaves = Vec::with_capacity(digests.len());
        for digest in &digests {
            leaves.push(canonical_digest_hex(digest).map_err(|error| {
                VaultError::Corrupt(format!(
                    "witness leaves {}: invalid digest: {error}",
                    path.display()
                ))
            })?);
        }
        self.leaves = leaves;
        Ok(())
    }

    fn ensure_meta(&mut self) -> Result<()> {
        let path = self.dir.join(WITNESS_META_FILE);
        let public_key = self.identity.public_key_hex();
        if path.exists() {
            let text = fs::read_to_string(&path)?;
            let meta: WitnessMeta = serde_json::from_str(&text).map_err(|error| {
                VaultError::Corrupt(format!("witness meta {}: {error}", path.display()))
            })?;
            if !meta.public_key.eq_ignore_ascii_case(&public_key) {
                return Err(VaultError::Corrupt(format!(
                    "witness meta {}: public key {} does not match witness.key ({public_key})",
                    path.display(),
                    meta.public_key
                )));
            }
            return Ok(());
        }
        let meta = WitnessMeta {
            version: WITNESS_VERSION,
            name: WITNESS_NAME.to_string(),
            public_key,
            created_ms: crate::now_ms(),
        };
        let text = serde_json::to_string_pretty(&meta)?;
        crate::vault::atomic_write(&path, text.as_bytes())?;
        Ok(())
    }

    fn leaf_hashes(&self) -> Result<Vec<Hash32>> {
        self.leaves
            .iter()
            .map(|digest| leaf_data_hash(digest))
            .collect()
    }

    /// Persist the leaf list (atomic replace; the log only ever grows
    /// or dedups without reordering existing leaves).
    fn persist_leaves(&self) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.leaves)?;
        crate::vault::atomic_write(&self.dir.join(WITNESS_LEAVES_FILE), text.as_bytes())?;
        Ok(())
    }

    /// Witness public key (hex).
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        self.identity.public_key_hex()
    }

    /// Number of leaves in the log.
    #[must_use]
    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    /// Current signed tree head over all leaves.
    ///
    /// # Errors
    ///
    /// Returns an error when signing fails.
    pub fn signed_tree_head(&self, now_ms: u64) -> Result<SignedTreeHead> {
        let hashes = self.leaf_hashes()?;
        sign_tree_head(
            &self.identity,
            hashes.len() as u64,
            &merkle_root(&hashes),
            now_ms,
        )
    }

    /// Public witness info over the current tree.
    ///
    /// # Errors
    ///
    /// Returns an error when a stored digest cannot be parsed.
    pub fn info(&self) -> Result<WitnessInfo> {
        let hashes = self.leaf_hashes()?;
        Ok(WitnessInfo {
            version: WITNESS_VERSION,
            name: WITNESS_NAME.to_string(),
            tree_size: hashes.len() as u64,
            root_hash: hex_of(&merkle_root(&hashes)),
            public_key: self.public_key_hex(),
        })
    }

    /// Append `anchor_digest` (deduplicating an identical existing
    /// leaf) and return its signed receipt.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed digest or a persistence failure.
    pub fn append(&mut self, anchor_digest: &str, now_ms: u64) -> Result<WitnessReceipt> {
        let digest = canonical_digest_hex(anchor_digest)?;
        let index = if let Some(index) = self.leaves.iter().position(|leaf| leaf == &digest) {
            index as u64
        } else {
            self.leaves.push(digest);
            self.persist_leaves()?;
            (self.leaves.len() - 1) as u64
        };
        self.receipt_for(index, now_ms)
    }

    /// Build a receipt for leaf `index` against the current tree head.
    ///
    /// # Errors
    ///
    /// Returns an error when `index` is out of range or signing fails.
    pub fn receipt_for(&self, index: u64, now_ms: u64) -> Result<WitnessReceipt> {
        let hashes = self.leaf_hashes()?;
        let index_usize = usize::try_from(index)
            .map_err(|_| VaultError::InvalidInput(format!("leaf index {index} out of range")))?;
        if index_usize >= hashes.len() {
            return Err(VaultError::InvalidInput(format!(
                "leaf index {index} out of range (tree size {})",
                hashes.len()
            )));
        }
        let root = merkle_root(&hashes);
        let sth = sign_tree_head(&self.identity, hashes.len() as u64, &root, now_ms)?;
        let proof = inclusion_proof(&hashes, index_usize)?;
        Ok(WitnessReceipt {
            version: WITNESS_VERSION,
            anchor_digest: self.leaves[index_usize].clone(),
            leaf_index: index,
            tree_size: hashes.len() as u64,
            sth,
            inclusion_proof: hex_hashes(&proof),
            submitted_ms: now_ms,
        })
    }

    /// Consistency proof between tree sizes `first` and `second`.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is invalid or exceeds the log.
    pub fn consistency(&self, first: u64, second: u64) -> Result<ConsistencyProof> {
        let hashes = self.leaf_hashes()?;
        let proof = consistency_proof(&hashes, first, second)?;
        Ok(ConsistencyProof {
            first,
            second,
            proof: hex_hashes(&proof),
        })
    }
}

fn load_or_create_identity(dir: &Path) -> Result<SigningIdentity> {
    fs::create_dir_all(dir)?;
    let path = dir.join(WITNESS_KEY_FILE);
    if path.exists() {
        return SigningIdentity::load(&path);
    }
    let identity = SigningIdentity::generate()?;
    identity.save_pem(&path)?;
    Ok(identity)
}

// ---------------------------------------------------- Stored receipts

/// One receipt stored in the vault, with the anchor context it witnessed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredReceipt {
    pub receipt: WitnessReceipt,
    /// Witness the receipt came from (URL or directory path).
    #[serde(default)]
    pub witness_source: Option<String>,
    /// Hex witness public key (pinned from the receipt's signed head).
    #[serde(default)]
    pub witness_public_key: String,
    /// Anchor snapshot count when witnessed.
    pub snapshots: u64,
    /// Anchor highest sequence number when witnessed.
    pub max_seq: u64,
    pub anchor_created_ms: u64,
}

/// The vault's persisted witness receipts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessReceipts {
    #[serde(default = "default_witness_version")]
    pub version: u32,
    #[serde(default)]
    pub receipts: Vec<StoredReceipt>,
}

fn default_witness_version() -> u32 {
    WITNESS_VERSION
}

/// Path of the receipts file inside the vault.
#[must_use]
pub fn receipts_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(WITNESS_RECEIPTS_FILE)
}

/// Load the vault's witness receipts (`[]` when none exist yet).
///
/// # Errors
///
/// Returns an error when the file exists but is unreadable or malformed.
pub fn load_receipts(vault_dir: &Path) -> Result<WitnessReceipts> {
    let path = receipts_path(vault_dir);
    if !path.exists() {
        return Ok(WitnessReceipts {
            version: WITNESS_VERSION,
            receipts: Vec::new(),
        });
    }
    let text = fs::read_to_string(&path)?;
    serde_json::from_str(&text).map_err(|error| {
        VaultError::Corrupt(format!("witness receipts {}: {error}", path.display()))
    })
}

/// Persist the vault's witness receipts.
///
/// # Errors
///
/// Returns an error when serialization or the atomic write fails.
pub fn save_receipts(vault_dir: &Path, receipts: &WitnessReceipts) -> Result<()> {
    let text = serde_json::to_string_pretty(receipts)?;
    crate::vault::atomic_write(&receipts_path(vault_dir), text.as_bytes())?;
    Ok(())
}

// ------------------------------------------------------------- Sources

/// What a witness source currently commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessHead {
    pub source: String,
    pub tree_size: u64,
    pub root_hash: Hash32,
    /// Hex Ed25519 public key the source presents, when known.
    pub public_key: Option<String>,
}

/// A source `limnium anchor verify --witness` can check receipts against.
pub trait WitnessSource {
    /// Human-readable source (URL or directory).
    fn describe(&self) -> String;
    /// Current tree head and presented witness key.
    fn head(&self) -> Result<WitnessHead>;
    /// Consistency proof between two tree sizes, when the source serves
    /// proofs (HTTP witness); `None` when the source can recompute
    /// prefix roots directly from its leaves (directory).
    fn consistency(&self, first: u64, second: u64) -> Result<Option<Vec<Hash32>>>;
    /// Merkle root of the first `size` leaves, when the source holds
    /// the leaves (directory); `None` for remote witnesses.
    fn root_at(&self, size: u64) -> Result<Option<Hash32>>;
}

/// Live witness reached over HTTP (`http://` or `https://`).
pub struct UrlWitness {
    source: String,
    client: HttpClient,
}

impl UrlWitness {
    /// Build a client for a witness at `url`.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed URL or TLS setup failure.
    pub fn new(url: &str) -> Result<Self> {
        let source = url.trim().trim_end_matches('/').to_string();
        let client = HttpClient::new(&source, None)?;
        Ok(Self { source, client })
    }
}

fn response_json(response: &HttpResponse, what: &str) -> Result<serde_json::Value> {
    if response.status != 200 {
        let text = String::from_utf8_lossy(&response.body);
        let snippet: String = text.chars().take(200).collect();
        return Err(VaultError::Corrupt(format!(
            "witness {what} returned HTTP {}: {snippet}",
            response.status
        )));
    }
    serde_json::from_slice(&response.body)
        .map_err(|error| VaultError::Corrupt(format!("witness {what} reply: {error}")))
}

impl WitnessSource for UrlWitness {
    fn describe(&self) -> String {
        self.source.clone()
    }

    fn head(&self) -> Result<WitnessHead> {
        let response = self.client.get("/sth")?;
        let sth: SignedTreeHead = serde_json::from_value(response_json(&response, "GET /sth")?)?;
        let signer = verify_tree_head(&sth)?;
        Ok(WitnessHead {
            source: self.source.clone(),
            tree_size: sth.tree_size,
            root_hash: parse_hash(&sth.root_hash)?,
            public_key: Some(vaultkeys::hex_encode(&signer)),
        })
    }

    fn consistency(&self, first: u64, second: u64) -> Result<Option<Vec<Hash32>>> {
        let response = self
            .client
            .get(&format!("/consistency?first={first}&second={second}"))?;
        let proof: ConsistencyProof =
            serde_json::from_value(response_json(&response, "GET /consistency")?)?;
        if proof.first != first || proof.second != second {
            return Err(VaultError::Corrupt(format!(
                "witness consistency proof covers {first}..={second} but was asked for {first}..={second}"
            )));
        }
        Ok(Some(parse_hashes(&proof.proof)?))
    }

    fn root_at(&self, _size: u64) -> Result<Option<Hash32>> {
        Ok(None)
    }
}

/// A witness data directory (mounted, synced, or copied off the witness
/// host): verification recomputes prefix roots from its leaves.
pub struct DirWitness {
    source: String,
    leaves: Vec<Hash32>,
    public_key: Option<String>,
}

impl DirWitness {
    /// Open a witness data directory read-only (never creates or writes).
    ///
    /// # Errors
    ///
    /// Returns an error when `leaves.json` is missing or malformed.
    pub fn open(dir: &Path) -> Result<Self> {
        let source = dir.to_string_lossy().to_string();
        let leaves_path = dir.join(WITNESS_LEAVES_FILE);
        let digests: Vec<String> = if leaves_path.exists() {
            let text = fs::read_to_string(&leaves_path).map_err(|error| {
                VaultError::Corrupt(format!(
                    "witness directory {}: cannot read {}: {error}",
                    dir.display(),
                    WITNESS_LEAVES_FILE
                ))
            })?;
            serde_json::from_str(&text)
                .map_err(|error| VaultError::Corrupt(format!("witness leaves: {error}")))?
        } else {
            if !dir.is_dir() {
                return Err(VaultError::Corrupt(format!(
                    "witness directory {}: not a directory",
                    dir.display()
                )));
            }
            Vec::new()
        };
        let leaves = digests
            .iter()
            .map(|digest| leaf_data_hash(digest))
            .collect::<Result<Vec<_>>>()?;
        let public_key = fs::read_to_string(dir.join(WITNESS_META_FILE))
            .ok()
            .and_then(|meta| serde_json::from_str::<WitnessMeta>(&meta).ok())
            .map(|meta| meta.public_key);
        Ok(Self {
            source,
            leaves,
            public_key,
        })
    }
}

impl WitnessSource for DirWitness {
    fn describe(&self) -> String {
        self.source.clone()
    }

    fn head(&self) -> Result<WitnessHead> {
        Ok(WitnessHead {
            source: self.source.clone(),
            tree_size: self.leaves.len() as u64,
            root_hash: merkle_root(&self.leaves),
            public_key: self.public_key.clone(),
        })
    }

    fn consistency(&self, _first: u64, _second: u64) -> Result<Option<Vec<Hash32>>> {
        Ok(None)
    }

    fn root_at(&self, size: u64) -> Result<Option<Hash32>> {
        let count = usize::try_from(size)
            .map_err(|_| VaultError::Corrupt(format!("tree size {size} is out of range")))?;
        if count > self.leaves.len() {
            return Err(VaultError::Corrupt(format!(
                "witness directory has {} leaves; cannot recompute the root for tree size {size}",
                self.leaves.len()
            )));
        }
        Ok(Some(merkle_root(&self.leaves[..count])))
    }
}

/// Resolve a `--witness` argument: `http://`/`https://` is a live
/// witness URL, anything else is a witness data directory.
///
/// # Errors
///
/// Returns an error when a URL is malformed/TLS-invalid or a directory
/// has no readable leaf list.
pub fn open_witness(arg: &str) -> Result<Box<dyn WitnessSource>> {
    let trimmed = arg.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(Box::new(UrlWitness::new(trimmed)?))
    } else {
        Ok(Box::new(DirWitness::open(Path::new(trimmed))?))
    }
}

// --------------------------------------------------------- Submission

/// Outcome of `limnium anchor witness`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorWitnessReport {
    pub anchor_digest: String,
    pub snapshots: u64,
    pub max_seq: u64,
    /// Witness URL or directory the anchor was submitted to.
    pub source: String,
    pub witness_public_key: String,
    /// Total receipts now recorded in the vault.
    pub receipts_total: usize,
    pub receipt: WitnessReceipt,
}

fn require_verifying_anchor(vault_dir: &Path) -> Result<CatalogAnchor> {
    let anchor = crate::catalog_anchor::load_catalog_anchor(vault_dir)?.ok_or_else(|| {
        VaultError::Corrupt("no catalog anchor found; run `limnium anchor sign`".to_string())
    })?;
    let verification = crate::catalog_anchor::verify_catalog_anchor(vault_dir, &anchor)?;
    if !verification.ok {
        return Err(VaultError::Corrupt(format!(
            "catalog anchor does not verify (status {:?}): {}; run `limnium anchor sign` first",
            verification.status,
            verification.errors.join("; ")
        )));
    }
    Ok(anchor)
}

fn finish_submission(
    vault_dir: &Path,
    anchor: &CatalogAnchor,
    receipt: WitnessReceipt,
    source: String,
) -> Result<AnchorWitnessReport> {
    let signer = verify_receipt(&receipt)?;
    if !receipt
        .anchor_digest
        .eq_ignore_ascii_case(&anchor.catalog_digest)
    {
        return Err(VaultError::Corrupt(
            "witness receipt covers a different anchor digest than the vault anchor".to_string(),
        ));
    }
    let public_key = vaultkeys::hex_encode(&signer);
    let stored = StoredReceipt {
        receipt: receipt.clone(),
        witness_source: Some(source.clone()),
        witness_public_key: public_key.clone(),
        snapshots: anchor.snapshots,
        max_seq: anchor.max_seq,
        anchor_created_ms: anchor.created_ms,
    };
    let mut receipts = load_receipts(vault_dir)?;
    receipts.receipts.retain(|existing| {
        !(existing
            .receipt
            .anchor_digest
            .eq_ignore_ascii_case(&receipt.anchor_digest)
            && existing
                .witness_public_key
                .eq_ignore_ascii_case(&public_key))
    });
    receipts.receipts.push(stored);
    save_receipts(vault_dir, &receipts)?;
    Ok(AnchorWitnessReport {
        anchor_digest: anchor.catalog_digest.clone(),
        snapshots: anchor.snapshots,
        max_seq: anchor.max_seq,
        source,
        witness_public_key: public_key,
        receipts_total: receipts.receipts.len(),
        receipt,
    })
}

/// Submit the vault's current catalog anchor to a witness at `url` and
/// store the signed receipt in the vault.
///
/// # Errors
///
/// Returns an error when the anchor is missing or does not verify, the
/// witness is unreachable or refuses the submission, the receipt does
/// not verify, or the receipts file cannot be written.
pub fn submit_to_url(vault_dir: &Path, url: &str) -> Result<AnchorWitnessReport> {
    let anchor = require_verifying_anchor(vault_dir)?;
    let source = url.trim().trim_end_matches('/').to_string();
    let client = HttpClient::new(&source, None)?;
    let body = serde_json::json!({ "anchor_digest": anchor.catalog_digest });
    let response = client.post_json("/submit", &serde_json::to_vec(&body)?)?;
    let receipt: WitnessReceipt =
        serde_json::from_value(response_json(&response, "POST /submit")?)?;
    finish_submission(vault_dir, &anchor, receipt, source)
}

/// Append the vault's current catalog anchor directly to a witness data
/// directory (local or synced second-host witness) and store the
/// receipt.
///
/// # Errors
///
/// Returns an error when the anchor is missing or does not verify, the
/// witness directory cannot be opened, or the receipt does not verify.
pub fn submit_to_dir(vault_dir: &Path, dir: &Path, now_ms: u64) -> Result<AnchorWitnessReport> {
    let anchor = require_verifying_anchor(vault_dir)?;
    let mut log = WitnessLog::open(dir)?;
    let receipt = log.append(&anchor.catalog_digest, now_ms)?;
    finish_submission(
        vault_dir,
        &anchor,
        receipt,
        dir.to_string_lossy().to_string(),
    )
}

// ------------------------------------------------------- Verification

/// Overall outcome of witness verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessStatus {
    /// Receipts verify and the vault anchor matches the witnessed anchor.
    Ok,
    /// Receipts verify and the vault anchor has advanced past the last
    /// witnessed anchor (not yet a rollback; witness the new anchor).
    Ahead,
    /// The vault anchor is behind the latest witnessed anchor: catalog
    /// and anchor were rolled back together.
    Rollback,
    /// The witness (or the anchor) contradicts previously signed state:
    /// a shrunken tree, a different root for the same tree size, a
    /// failed consistency proof, or a different anchor at the same seq.
    SplitView,
    /// No receipts recorded yet.
    NoReceipts,
    /// A receipt, signature, key pin, or witness head failed to verify.
    Invalid,
}

/// The vault anchor (or `--file` anchor) under verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorState {
    pub catalog_digest: String,
    pub snapshots: u64,
    pub max_seq: u64,
    pub created_ms: u64,
}

/// The latest anchor a witness receipt committed to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessedAnchor {
    pub anchor_digest: String,
    pub snapshots: u64,
    pub max_seq: u64,
    pub leaf_index: u64,
    pub tree_size: u64,
}

/// Result of checking vault receipts against a witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessReport {
    pub ok: bool,
    pub status: WitnessStatus,
    /// Witness URL or directory checked.
    pub source: String,
    /// Receipts checked against the witness.
    pub receipts: usize,
    /// Current tree size presented by the witness.
    pub witness_tree_size: Option<u64>,
    /// Hex witness public key the witness presented.
    pub witness_public_key: Option<String>,
    /// Latest witnessed anchor among the vault's receipts.
    pub latest_witnessed: Option<WitnessedAnchor>,
    /// The vault (or `--file`) anchor compared against the witness.
    pub anchor: Option<AnchorState>,
    pub errors: Vec<String>,
}

/// Check the vault's stored receipts against `source` and compare
/// `anchor` (when given) with the latest witnessed anchor.
///
/// # Errors
///
/// Returns an error for malformed receipts or witness replies; witness
/// failures and verification findings are reported in the returned
/// [`WitnessReport`].
#[allow(clippy::too_many_lines)]
pub fn verify_witness(
    vault_dir: &Path,
    source: &dyn WitnessSource,
    anchor: Option<&CatalogAnchor>,
    expected_key: Option<&str>,
) -> Result<WitnessReport> {
    let receipts = load_receipts(vault_dir)?.receipts;
    let mut report = WitnessReport {
        ok: false,
        status: WitnessStatus::NoReceipts,
        source: source.describe(),
        receipts: receipts.len(),
        witness_tree_size: None,
        witness_public_key: None,
        latest_witnessed: None,
        anchor: anchor.map(|anchor| AnchorState {
            catalog_digest: anchor.catalog_digest.clone(),
            snapshots: anchor.snapshots,
            max_seq: anchor.max_seq,
            created_ms: anchor.created_ms,
        }),
        errors: Vec::new(),
    };
    let expected_key = match expected_key {
        Some(key) => {
            let normalized = key.trim().to_ascii_lowercase();
            let bytes = vaultkeys::hex_decode(&normalized).map_err(|_| {
                VaultError::InvalidInput(
                    "--witness-key must be a 64-character hex Ed25519 public key".to_string(),
                )
            })?;
            if bytes.len() != 32 {
                return Err(VaultError::InvalidInput(
                    "--witness-key must be a 64-character hex Ed25519 public key".to_string(),
                ));
            }
            Some(normalized)
        }
        None => None,
    };
    let head = match source.head() {
        Ok(head) => head,
        Err(error) => {
            report.errors.push(format!("witness unreachable: {error}"));
            report.status = WitnessStatus::Invalid;
            return Ok(report);
        }
    };
    report.witness_tree_size = Some(head.tree_size);
    report.witness_public_key.clone_from(&head.public_key);
    if let (Some(expected), Some(actual)) = (&expected_key, &head.public_key) {
        if !actual.eq_ignore_ascii_case(expected) {
            report.errors.push(format!(
                "witness presents public key {actual}, which does not match the pinned key {expected}"
            ));
        }
    }
    if receipts.is_empty() {
        report.errors.push(
            "no witness receipts recorded in this vault; run `limnium anchor witness --url <witness>` first"
                .to_string(),
        );
        report.status = WitnessStatus::NoReceipts;
        return Ok(report);
    }

    let mut split_view = false;
    let mut rollback = false;
    let mut considered = 0usize;
    let mut witnesses: Option<String> = None;
    let mut latest_key: Option<(u64, u64, u64, u64)> = None;
    for stored in &receipts {
        let receipt = &stored.receipt;
        let signer = match verify_receipt(receipt) {
            Ok(key) => vaultkeys::hex_encode(&key),
            Err(error) => {
                report.errors.push(format!(
                    "receipt for anchor {}: {error}",
                    short_digest(&receipt.anchor_digest)
                ));
                continue;
            }
        };
        // Receipts signed by another witness key belong to a different
        // witness and are not checked against this one.
        if let Some(actual) = &head.public_key {
            if !signer.eq_ignore_ascii_case(actual) {
                continue;
            }
        }
        if let Some(expected) = &expected_key {
            if !signer.eq_ignore_ascii_case(expected) {
                report.errors.push(format!(
                    "receipt for anchor {} is signed by {signer}, not the pinned key {expected}",
                    short_digest(&receipt.anchor_digest)
                ));
            }
        }
        considered += 1;
        let recorded = stored.witness_public_key.trim();
        if !recorded.is_empty() && !recorded.eq_ignore_ascii_case(&signer) {
            report.errors.push(format!(
                "receipt for anchor {} records witness key {recorded} but is signed by {signer}",
                short_digest(&receipt.anchor_digest)
            ));
        }
        match &witnesses {
            None => witnesses = Some(signer.clone()),
            Some(known) if !known.eq_ignore_ascii_case(&signer) => {
                report.errors.push(format!(
                    "receipts are signed by different witness keys ({known} and {signer})"
                ));
            }
            Some(_) => {}
        }
        match head.tree_size.cmp(&receipt.tree_size) {
            std::cmp::Ordering::Less => {
                report.errors.push(format!(
                    "witness tree head shrank from {} to {} leaves (history rewritten)",
                    receipt.tree_size, head.tree_size
                ));
                split_view = true;
            }
            std::cmp::Ordering::Equal => {
                if !receipt
                    .sth
                    .root_hash
                    .eq_ignore_ascii_case(&hex_of(&head.root_hash))
                {
                    report.errors.push(format!(
                        "witness signed two different roots for tree size {} (split view or rewritten history)",
                        head.tree_size
                    ));
                    split_view = true;
                }
            }
            std::cmp::Ordering::Greater => {
                let receipt_root = parse_hash(&receipt.sth.root_hash)?;
                let consistent = if let Some(prefix) = source.root_at(receipt.tree_size)? {
                    Some(prefix == receipt_root)
                } else if let Some(proof) = source.consistency(receipt.tree_size, head.tree_size)? {
                    Some(verify_consistency(
                        receipt.tree_size,
                        head.tree_size,
                        &receipt_root,
                        &head.root_hash,
                        &proof,
                    ))
                } else {
                    None
                };
                match consistent {
                    Some(true) => {}
                    Some(false) => {
                        report.errors.push(format!(
                            "witness head at size {} is inconsistent with the receipt tree head at size {} (rewritten history or split view)",
                            head.tree_size, receipt.tree_size
                        ));
                        split_view = true;
                    }
                    None => report.errors.push(format!(
                        "witness cannot prove consistency from tree size {} to {} (no leaves and no consistency proof)",
                        receipt.tree_size, head.tree_size
                    )),
                }
            }
        }
        let key = (
            stored.max_seq,
            stored.snapshots,
            stored.anchor_created_ms,
            receipt.tree_size,
        );
        if latest_key.is_none_or(|current| key > current) {
            latest_key = Some(key);
            report.latest_witnessed = Some(WitnessedAnchor {
                anchor_digest: receipt.anchor_digest.clone(),
                snapshots: stored.snapshots,
                max_seq: stored.max_seq,
                leaf_index: receipt.leaf_index,
                tree_size: receipt.tree_size,
            });
        }
    }

    report.receipts = considered;
    if considered == 0 {
        report.errors.push(format!(
            "no witness receipts from the witness at {} (key {}) are recorded in this vault",
            head.source,
            head.public_key.as_deref().unwrap_or("unknown")
        ));
        report.status = WitnessStatus::NoReceipts;
        return Ok(report);
    }

    let mut ahead = false;
    if let (Some(anchor), Some(latest)) = (anchor, &report.latest_witnessed) {
        if anchor.max_seq < latest.max_seq || anchor.snapshots < latest.snapshots {
            report.errors.push(format!(
                "vault anchor is behind the witness: anchor max seq {} ({} snapshots) is older than witnessed max seq {} ({} snapshots) — catalog and anchor were rolled back",
                anchor.max_seq, anchor.snapshots, latest.max_seq, latest.snapshots
            ));
            rollback = true;
        } else if anchor.max_seq == latest.max_seq && anchor.snapshots == latest.snapshots {
            if !anchor
                .catalog_digest
                .eq_ignore_ascii_case(&latest.anchor_digest)
            {
                report.errors.push(format!(
                    "vault anchor differs from the witnessed anchor at the same sequence (max seq {})",
                    anchor.max_seq
                ));
                split_view = true;
            }
        } else {
            ahead = true;
        }
    }

    report.status = if split_view {
        WitnessStatus::SplitView
    } else if rollback {
        WitnessStatus::Rollback
    } else if !report.errors.is_empty() {
        WitnessStatus::Invalid
    } else if ahead {
        WitnessStatus::Ahead
    } else {
        WitnessStatus::Ok
    };
    report.ok = report.errors.is_empty();
    Ok(report)
}

fn short_digest(digest: &str) -> String {
    if digest.len() <= 16 {
        digest.to_string()
    } else {
        format!("{}…", &digest[..16])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash32> {
        (0..n)
            .map(|index| leaf_hash(format!("leaf-{index}").as_bytes()))
            .collect()
    }

    #[test]
    fn merkle_shape_and_domain_separation() {
        assert_eq!(merkle_root(&[]), sha256_parts(&[]));
        let two = leaves(2);
        assert_eq!(merkle_root(&two), node_hash(&two[0], &two[1]));
        let three = leaves(3);
        let left = merkle_root(&three[..2]);
        let right = three[2];
        assert_eq!(merkle_root(&three), node_hash(&left, &right));
        // A leaf hash is domain-separated from a node hash.
        let a = leaf_hash(b"a");
        let b = leaf_hash(b"b");
        assert_ne!(node_hash(&a, &b), leaf_hash(&[a, b].concat()));
    }

    #[test]
    fn inclusion_proofs_verify_for_every_index_and_size() {
        for size in 1..=17 {
            let tree = leaves(size);
            let root = merkle_root(&tree);
            for index in 0..size {
                let proof = inclusion_proof(&tree, index).expect("proof");
                assert!(
                    verify_inclusion(&tree[index], index as u64, size as u64, &proof, &root),
                    "size {size} index {index}"
                );
                // Wrong leaf, wrong index, wrong root, or truncated proof fail.
                let mut wrong = tree[index];
                wrong[0] ^= 0xff;
                assert!(!verify_inclusion(
                    &wrong,
                    index as u64,
                    size as u64,
                    &proof,
                    &root
                ));
                if index + 1 < size {
                    assert!(!verify_inclusion(
                        &tree[index],
                        (index + 1) as u64,
                        size as u64,
                        &proof,
                        &root
                    ));
                }
                if let Some((first, rest)) = proof.split_first() {
                    let mut tampered = rest.to_vec();
                    tampered.insert(0, {
                        let mut bad = *first;
                        bad[0] ^= 0x01;
                        bad
                    });
                    assert!(!verify_inclusion(
                        &tree[index],
                        index as u64,
                        size as u64,
                        &tampered,
                        &root
                    ));
                }
                let mut bad_root = root;
                bad_root[31] ^= 0x80;
                assert!(!verify_inclusion(
                    &tree[index],
                    index as u64,
                    size as u64,
                    &proof,
                    &bad_root
                ));
            }
            assert!(inclusion_proof(&tree, size).is_err());
        }
    }

    #[test]
    fn consistency_proofs_verify_for_every_range() {
        for second in 1..=17 {
            let tree = leaves(second);
            let second_root = merkle_root(&tree);
            for first in 0..=second {
                let first_root = merkle_root(&tree[..first]);
                let proof = consistency_proof(&tree, first as u64, second as u64).expect("proof");
                assert!(
                    verify_consistency(
                        first as u64,
                        second as u64,
                        &first_root,
                        &second_root,
                        &proof
                    ),
                    "first {first} second {second}"
                );
                if first == 0 || first == second {
                    assert!(proof.is_empty(), "first {first} second {second}");
                }
                if first > 0 && first < second {
                    // A different first root fails against the same proof.
                    let mut other_root = first_root;
                    other_root[0] ^= 0xff;
                    assert!(!verify_consistency(
                        first as u64,
                        second as u64,
                        &other_root,
                        &second_root,
                        &proof
                    ));
                    // A tampered proof fails.
                    let mut tampered = proof.clone();
                    tampered[0][0] ^= 0x01;
                    assert!(!verify_consistency(
                        first as u64,
                        second as u64,
                        &first_root,
                        &second_root,
                        &tampered
                    ));
                }
            }
        }
    }

    #[test]
    fn rewritten_history_fails_consistency() {
        let original: Vec<Hash32> = (0..4)
            .map(|i| leaf_hash(format!("original-{i}").as_bytes()))
            .collect();
        let rewritten: Vec<Hash32> = (0..4)
            .map(|i| leaf_hash(format!("rewritten-{i}").as_bytes()))
            .collect();
        let proof = consistency_proof(&original, 2, 4).expect("proof");
        assert!(verify_consistency(
            2,
            4,
            &merkle_root(&original[..2]),
            &merkle_root(&original),
            &proof
        ));
        // The old proof does not certify the rewritten tree.
        assert!(!verify_consistency(
            2,
            4,
            &merkle_root(&original[..2]),
            &merkle_root(&rewritten),
            &proof
        ));
        assert!(!verify_consistency(
            2,
            4,
            &merkle_root(&rewritten[..2]),
            &merkle_root(&rewritten),
            &proof
        ));
    }

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-witness-core-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn witness_log_appends_dedups_and_signs_receipts() {
        let dir = temp_dir("log");
        let identity = SigningIdentity::generate().expect("identity");
        let mut log = WitnessLog::open_with_identity(&dir, identity.clone()).expect("open");
        assert_eq!(log.leaf_count(), 0);

        let digest_a = "aa".repeat(32);
        let digest_b = "bb".repeat(32);
        let receipt = log.append(&digest_a, 1_000).expect("append");
        assert_eq!(receipt.leaf_index, 0);
        assert_eq!(receipt.tree_size, 1);
        assert_eq!(receipt.anchor_digest, digest_a);
        let signer = verify_receipt(&receipt).expect("receipt verifies");
        assert_eq!(signer, identity.public_key());

        let again = log.append(&digest_a, 2_000).expect("dedup");
        assert_eq!(again.leaf_index, 0);
        assert_eq!(log.leaf_count(), 1);
        log.append(&digest_b, 3_000).expect("append b");
        assert_eq!(log.leaf_count(), 2);

        let head = log.signed_tree_head(4_000).expect("head");
        assert_eq!(head.tree_size, 2);
        assert_eq!(
            verify_tree_head(&head).expect("head verifies"),
            identity.public_key()
        );

        let proof = log.consistency(1, 2).expect("consistency");
        let first_root = leaf_hash(&canonical_digest(&digest_a).expect("digest"));
        let second_root = merkle_root(&[
            first_root,
            leaf_hash(&canonical_digest(&digest_b).expect("digest")),
        ]);
        assert!(verify_consistency(
            1,
            2,
            &first_root,
            &second_root,
            &parse_hashes(&proof.proof).expect("proof")
        ));

        // Reopening loads the same leaves and key.
        let reopened = WitnessLog::open_with_identity(&dir, identity.clone()).expect("reopen");
        assert_eq!(reopened.leaf_count(), 2);
        assert_eq!(reopened.public_key_hex(), identity.public_key_hex());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dir_source_recomputes_roots_and_detects_rewrite() {
        let dir = temp_dir("dir");
        let identity = SigningIdentity::generate().expect("identity");
        let mut log = WitnessLog::open_with_identity(&dir, identity.clone()).expect("open");
        let receipt = log.append(&"cc".repeat(32), 1_000).expect("append");
        log.append(&"dd".repeat(32), 2_000).expect("append");

        let source = DirWitness::open(&dir).expect("open dir");
        let head = source.head().expect("head");
        assert_eq!(head.tree_size, 2);
        assert_eq!(
            head.public_key.as_deref(),
            Some(identity.public_key_hex().as_str())
        );
        let root_at_one = source
            .root_at(1)
            .expect("root")
            .expect("dir root available");
        assert_eq!(
            root_at_one,
            parse_hash(&receipt.sth.root_hash).expect("root")
        );
        assert!(source.consistency(1, 2).expect("consistency").is_none());

        // Rewriting the leaf list changes the prefix root.
        let leaves_path = dir.join(WITNESS_LEAVES_FILE);
        let original = fs::read_to_string(&leaves_path).expect("leaves");
        let rewritten = original.replace(&"cc".repeat(32), &"ee".repeat(32));
        fs::write(&leaves_path, rewritten).expect("rewrite");
        let tampered = DirWitness::open(&dir).expect("open tampered");
        let prefix = tampered.root_at(1).expect("root").expect("root");
        assert_ne!(prefix, root_at_one);
        // Rewriting to a shorter list shrinks the tree head.
        fs::write(&leaves_path, "[]").expect("truncate");
        let truncated = DirWitness::open(&dir).expect("open truncated");
        assert_eq!(truncated.head().expect("head").tree_size, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_witness_reports_ok_ahead_rollback_and_split_view() {
        let work = temp_dir("verify");
        let vault_dir = work.join("vault");
        fs::create_dir_all(&vault_dir).expect("vault dir");
        let witness_dir = work.join("witness");
        let identity = SigningIdentity::generate().expect("identity");
        let mut log =
            WitnessLog::open_with_identity(&witness_dir, identity.clone()).expect("witness");
        let source = DirWitness::open(&witness_dir).expect("source");

        // No receipts yet.
        let report = verify_witness(&vault_dir, &source, None, None).expect("verify");
        assert!(!report.ok);
        assert_eq!(report.status, WitnessStatus::NoReceipts);

        // Record a receipt for anchor state A.
        let anchor_a = CatalogAnchor {
            version: 1,
            catalog_digest: "11".repeat(32),
            snapshots: 1,
            max_seq: 1,
            created_ms: 100,
            signature: None,
        };
        let receipt_a = log.append(&anchor_a.catalog_digest, 200).expect("append");
        let signer = verify_receipt(&receipt_a).expect("verify receipt");
        let stored = StoredReceipt {
            receipt: receipt_a,
            witness_source: None,
            witness_public_key: vaultkeys::hex_encode(&signer),
            snapshots: anchor_a.snapshots,
            max_seq: anchor_a.max_seq,
            anchor_created_ms: anchor_a.created_ms,
        };
        let receipts = WitnessReceipts {
            version: WITNESS_VERSION,
            receipts: vec![stored],
        };
        save_receipts(&vault_dir, &receipts).expect("save");
        let source = DirWitness::open(&witness_dir).expect("source");
        let report = verify_witness(&vault_dir, &source, Some(&anchor_a), None).expect("verify");
        assert!(report.ok, "{report:?}");
        assert_eq!(report.status, WitnessStatus::Ok);
        assert_eq!(report.latest_witnessed.as_ref().expect("latest").max_seq, 1);

        // An anchor ahead of the witnessed one is not a rollback.
        let anchor_b = CatalogAnchor {
            catalog_digest: "22".repeat(32),
            snapshots: 2,
            max_seq: 2,
            ..anchor_a.clone()
        };
        let report = verify_witness(&vault_dir, &source, Some(&anchor_b), None).expect("verify");
        assert!(report.ok, "{report:?}");
        assert_eq!(report.status, WitnessStatus::Ahead);

        // Rolling the anchor back behind the witness is detected.
        let mut log =
            WitnessLog::open_with_identity(&witness_dir, identity.clone()).expect("reopen witness");
        let receipt_b = log.append(&anchor_b.catalog_digest, 300).expect("append b");
        assert_eq!(receipt_b.leaf_index, 1);
        let mut receipts = load_receipts(&vault_dir).expect("load");
        let signer_b = verify_receipt(&receipt_b).expect("verify b");
        receipts.receipts.push(StoredReceipt {
            receipt: receipt_b,
            witness_source: None,
            witness_public_key: vaultkeys::hex_encode(&signer_b),
            snapshots: anchor_b.snapshots,
            max_seq: anchor_b.max_seq,
            anchor_created_ms: anchor_b.created_ms,
        });
        save_receipts(&vault_dir, &receipts).expect("save");
        let source = DirWitness::open(&witness_dir).expect("source");
        let report = verify_witness(&vault_dir, &source, Some(&anchor_a), None).expect("verify");
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.status, WitnessStatus::Rollback);
        assert!(report
            .errors
            .iter()
            .any(|error| error.contains("rolled back")));

        // Rewriting the witness leaves (keeping its key) is a split view.
        let leaves_path = witness_dir.join(WITNESS_LEAVES_FILE);
        let text = fs::read_to_string(&leaves_path).expect("leaves");
        fs::write(
            &leaves_path,
            text.replace(&"11".repeat(32), &"33".repeat(32)),
        )
        .expect("rewrite");
        let source = DirWitness::open(&witness_dir).expect("source");
        let report = verify_witness(&vault_dir, &source, Some(&anchor_b), None).expect("verify");
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.status, WitnessStatus::SplitView);

        // A pinned witness key mismatch is invalid.
        let source = DirWitness::open(&witness_dir).expect("source");
        let report = verify_witness(&vault_dir, &source, Some(&anchor_b), Some(&"ff".repeat(32)))
            .expect("verify");
        assert!(!report.ok);
        assert!(report
            .errors
            .iter()
            .any(|error| error.contains("pinned key")));
        let _ = std::fs::remove_dir_all(&work);
    }
}
