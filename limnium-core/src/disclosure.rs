//! Engine 0.4 selective-disclosure proofs and timestamp anchors (#201).
//!
//! Limnium wrappers over `limnifs_core::prove` and
//! `limnifs_core::anchor`:
//!
//! * [`prove_snapshot`] produces a membership proof (or a predicate
//!   proof for `size<=N` / `hash-prefix=<hex>` predicates) for a file
//!   in a snapshot, bound to the snapshot manifest's Merkle root;
//! * [`verify_proof_document`] verifies a serialized proof against an
//!   expected manifest root and reports the disclosed statement;
//! * [`storage_anchor`] builds an OpenTimestamps-compatible pending
//!   anchor proof for a snapshot manifest root, and
//!   [`verify_storage_anchor`] verifies a proof document (JSON or
//!   `.ots` bytes) against an expected root and optional Bitcoin block
//!   header.
//!
//! The proof documents are plain serde JSON of the engine types
//! (derived serialization only); the anchor document is the engine's
//! `limnifs-anchor-v1` JSON or OTS binary form.

use std::path::Path;

use limnifs_core::anchor::{
    AnchorAttestation, AnchorProof, AnchorStatus, BitcoinHeader, DEFAULT_OTS_CALENDAR,
};
use limnifs_core::cursor::ManifestCursor;
use limnifs_core::prove::{self, Predicate, Proof, VerifiedProof};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::vault::Vault;
use crate::vaultkeys;

/// Schema version of Limnium's proof envelope document.
pub const PROVE_DOCUMENT_VERSION: u32 = 1;

/// A serialized proof document: the manifest root the proof binds to
/// plus the engine proof (membership or predicate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveDocument {
    pub version: u32,
    /// Manifest Merkle root as 64-character lowercase hex.
    pub root: String,
    /// Snapshot sequence number the proof was generated from (advisory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub proof: Proof,
}

/// Outcome of [`prove_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveReport {
    #[serde(flatten)]
    pub document: ProveDocument,
    /// Snapshot-relative path proven.
    pub path: String,
    /// `membership` or `predicate`.
    pub proof_type: String,
    /// `BLAKE3(content)` hex when the proof discloses a digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    /// Predicate descriptions (`size<=N`, `hash-prefix=<hex>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub predicates: Vec<String>,
}

/// Result of verifying a proof document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveVerification {
    pub ok: bool,
    /// Root the proof was verified against (hex).
    pub root: String,
    /// `membership` or `predicate`.
    pub proof_type: String,
    pub path: String,
    pub inode_number: u64,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub predicates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drop_ids: Vec<String>,
}

/// Outcome of [`storage_anchor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAnchorReport {
    /// Snapshot sequence the anchor covers.
    pub seq: u64,
    /// Manifest root (hex) the anchor commits to.
    pub root: String,
    /// The engine anchor proof (serialized as `limnifs-anchor-v1` JSON).
    pub proof: serde_json::Value,
}

/// Result of verifying a storage anchor proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAnchorVerification {
    pub ok: bool,
    /// Anchor status: `pending`, `path_verified`, or `verified`.
    pub status: String,
    /// Anchored digest (hex).
    pub digest: String,
    /// Root the proof was checked against (hex).
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
}

/// Raw uncompressed metadata blob bytes from an inline-metadata
/// manifest (the input `prove_membership` requires).
///
/// # Errors
///
/// Returns an error when the manifest is malformed or carries external
/// metadata instead of an inline blob.
pub fn manifest_metadata_blob(manifest: &[u8]) -> Result<Vec<u8>> {
    let mut cursor = ManifestCursor::new(manifest);
    limnifs_core::parse_manifest_header(&mut cursor)?;
    limnifs_core::parse_feature_flags_section(&mut cursor)?;
    let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor)?;
    meta_ref.inline_metadata.ok_or_else(|| {
        VaultError::Corrupt(
            "manifest carries external metadata; proving requires an inline metadata blob"
                .to_string(),
        )
    })
}

fn parse_content_hash(text: Option<&str>) -> Result<Option<[u8; 32]>> {
    let Some(text) = text else {
        return Ok(None);
    };
    let bytes = vaultkeys::hex_decode(text.trim())
        .map_err(|e| VaultError::InvalidInput(format!("--content-hash: {e}")))?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        VaultError::InvalidInput(format!(
            "--content-hash must be 32 bytes of hex, got {} bytes",
            v.len()
        ))
    })?;
    Ok(Some(bytes))
}

/// Generate a selective-disclosure proof for `path` in snapshot `seq`.
///
/// Without predicates this is a membership proof; with predicates
/// (`size<=N`, `hash-prefix=<hex>`) it is a predicate proof. A
/// predicate that does not hold is refused by the engine generator.
///
/// # Errors
///
/// Returns an error for an unknown snapshot, an unreadable manifest, a
/// malformed predicate or content hash, a path that is not a regular
/// file, or any engine proving failure.
pub fn prove_snapshot(
    vault: &Vault,
    seq: u64,
    path: &str,
    predicates: &[String],
    content_hash: Option<&str>,
) -> Result<ProveReport> {
    let manifest = vault.manifest_bytes(seq)?;
    let blob = manifest_metadata_blob(&manifest)?;
    let root = limnifs_core::verify::manifest_root(&manifest)?.root;
    let root_hex = vaultkeys::hex_encode(root.as_bytes());
    let parsed_predicates: Vec<Predicate> = predicates
        .iter()
        .map(|text| Predicate::parse(text))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let content_digest = parse_content_hash(content_hash)?;
    let proof = if parsed_predicates.is_empty() {
        Proof::Membership(prove::prove_membership(&manifest, &blob, path)?)
    } else {
        Proof::Predicate(prove::prove_predicate(
            &manifest,
            &blob,
            path,
            &parsed_predicates,
            content_digest,
        )?)
    };
    let proof_type = if parsed_predicates.is_empty() {
        "membership"
    } else {
        "predicate"
    };
    let digest_hex = match &proof {
        Proof::Membership(membership) => match &membership.inode.content {
            prove::ContentStatement::Inline { digest, .. } => Some(digest.to_string()),
            prove::ContentStatement::Slices { .. } => {
                content_digest.map(|d| vaultkeys::hex_encode(&d))
            }
        },
        Proof::Predicate(predicate) => predicate.content_hash.map(|hash| hash.to_string()),
    };
    Ok(ProveReport {
        document: ProveDocument {
            version: PROVE_DOCUMENT_VERSION,
            root: root_hex.clone(),
            seq: Some(seq),
            proof,
        },
        path: path.to_string(),
        proof_type: proof_type.to_string(),
        content_digest: digest_hex,
        predicates: parsed_predicates.iter().map(Predicate::describe).collect(),
    })
}

/// Verify a serialized proof document (Limnium envelope or bare engine
/// `Proof`) against `expected_root`, or against the proof's declared
/// root when no expected root is supplied.
///
/// # Errors
///
/// Returns an error for malformed JSON, a malformed root, or any
/// engine verification failure.
pub fn verify_proof_document(
    document: &[u8],
    expected_root: Option<&str>,
) -> Result<ProveVerification> {
    let (declared_root, proof) =
        if let Ok(envelope) = serde_json::from_slice::<ProveDocument>(document) {
            (Some(envelope.root), envelope.proof)
        } else {
            let proof: Proof = serde_json::from_slice(document)?;
            (None, proof)
        };
    let root = match expected_root {
        Some(text) => prove::parse_root_text(text)?,
        None => match declared_root.as_deref() {
            Some(text) => prove::parse_root_text(text)?,
            None => proof.declared_root(),
        },
    };
    let root_hex = vaultkeys::hex_encode(root.as_bytes());
    let verified = prove::verify(root, &proof)?;
    let (membership, proof_type, predicates) = match verified {
        VerifiedProof::Membership(membership) => (membership, "membership", Vec::new()),
        VerifiedProof::Predicate(predicate) => (
            predicate.membership,
            "predicate",
            predicate
                .predicates
                .iter()
                .map(Predicate::describe)
                .collect(),
        ),
    };
    Ok(ProveVerification {
        ok: true,
        root: root_hex,
        proof_type: proof_type.to_string(),
        path: membership.path,
        inode_number: membership.inode_number,
        size: membership.size,
        content_digest: membership.content_digest.map(|hash| hash.to_string()),
        predicates,
        drop_ids: membership
            .drop_ids
            .iter()
            .map(|id| vaultkeys::hex_encode(id.as_bytes()))
            .collect(),
    })
}

/// Build a pending OpenTimestamps-compatible storage anchor proof for
/// a snapshot's manifest root (default: the latest snapshot).
///
/// # Errors
///
/// Returns an error for an unknown snapshot, an unreadable manifest, a
/// malformed calendar URI, or engine serialization failure.
pub fn storage_anchor(
    vault: &Vault,
    seq: Option<u64>,
    calendar: Option<&str>,
    created_unix: u64,
) -> Result<StorageAnchorReport> {
    let seq = seq
        .or_else(|| vault.latest().map(|entry| entry.seq))
        .ok_or_else(|| VaultError::Corrupt("vault has no snapshots to anchor".to_string()))?;
    let manifest = vault.manifest_bytes(seq)?;
    let root = limnifs_core::verify::manifest_root(&manifest)?.root;
    let digest = *root.as_bytes();
    let uri = calendar.unwrap_or(DEFAULT_OTS_CALENDAR).trim().to_string();
    let proof = AnchorProof {
        digest,
        created: Some(created_unix),
        ops: Vec::new(),
        attestation: AnchorAttestation::Pending { uri },
        header: None,
    };
    let json = proof
        .to_json()
        .map_err(|error| VaultError::InvalidInput(error.to_string()))?;
    let value: serde_json::Value = serde_json::from_str(&json)?;
    Ok(StorageAnchorReport {
        seq,
        root: vaultkeys::hex_encode(&digest),
        proof: value,
    })
}

/// Write a storage anchor proof as `.ots` binary bytes.
///
/// # Errors
///
/// Returns an error for an invalid calendar URI or engine encoding
/// failure.
pub fn storage_anchor_ots(proof: &StorageAnchorReport) -> Result<Vec<u8>> {
    let anchor = AnchorProof::from_json(&serde_json::to_string(&proof.proof)?)
        .map_err(|error| VaultError::Corrupt(error.to_string()))?;
    anchor
        .to_ots_bytes()
        .map_err(|error| VaultError::Corrupt(error.to_string()))
}

/// Parse an anchor proof from JSON text or `.ots` bytes.
///
/// # Errors
///
/// Returns an error for a malformed proof document.
pub fn parse_storage_anchor(document: &[u8]) -> Result<AnchorProof> {
    if let Ok(text) = std::str::from_utf8(document) {
        let trimmed = text.trim_start();
        if trimmed.starts_with('{') {
            return AnchorProof::from_json(trimmed)
                .map_err(|error| VaultError::Corrupt(error.to_string()));
        }
    }
    AnchorProof::from_ots_bytes(document).map_err(|error| VaultError::Corrupt(error.to_string()))
}

/// Read an anchor proof from a JSON or `.ots` file.
///
/// # Errors
///
/// Returns an error when the file cannot be read or parsed.
pub fn load_storage_anchor(path: &Path) -> Result<AnchorProof> {
    parse_storage_anchor(&std::fs::read(path)?)
}

fn parse_bitcoin_header(
    header: Option<&[u8]>,
    header_hex: Option<&str>,
) -> Result<Option<BitcoinHeader>> {
    if let Some(hex) = header_hex {
        return BitcoinHeader::from_hex(hex.trim())
            .map(Some)
            .map_err(|error| VaultError::InvalidInput(format!("--header: {error}")));
    }
    match header {
        Some(bytes) => BitcoinHeader::parse(bytes)
            .map(Some)
            .map_err(|error| VaultError::InvalidInput(format!("--header-file: {error}"))),
        None => Ok(None),
    }
}

/// Verify a storage anchor proof against `expected_root` (default: the
/// proof's own digest) and an optional Bitcoin block header.
///
/// # Errors
///
/// Returns an error for a malformed `--root` or header, or any engine
/// anchor verification failure (digest mismatch, bad proof, merkle
/// root mismatch, header conflict).
pub fn verify_storage_anchor(
    proof: &AnchorProof,
    expected_root: Option<&str>,
    header: Option<&[u8]>,
    header_hex: Option<&str>,
) -> Result<StorageAnchorVerification> {
    let root = match expected_root {
        Some(text) => prove::parse_root_text(text)?,
        None => limnifs_format::ManifestRoot::from_bytes(proof.digest),
    };
    let header = parse_bitcoin_header(header, header_hex)?;
    let report = proof
        .verify(root.as_bytes(), header.as_ref())
        .map_err(|error| VaultError::Corrupt(error.to_string()))?;
    let (status, block_height, block_time, merkle_root) = match report.status {
        AnchorStatus::Pending => ("pending".to_string(), None, None, None),
        AnchorStatus::PathVerified { merkle_root } => (
            "path_verified".to_string(),
            None,
            None,
            Some(vaultkeys::hex_encode(&merkle_root)),
        ),
        AnchorStatus::Verified {
            merkle_root,
            block_height,
            block_time,
        } => (
            "verified".to_string(),
            Some(block_height),
            Some(block_time),
            Some(vaultkeys::hex_encode(&merkle_root)),
        ),
    };
    Ok(StorageAnchorVerification {
        ok: true,
        status,
        digest: vaultkeys::hex_encode(&report.digest),
        root: vaultkeys::hex_encode(root.as_bytes()),
        block_height,
        block_time,
        merkle_root,
    })
}
