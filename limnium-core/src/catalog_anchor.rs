//! Signed catalog anchor — Ed25519 attestation of the snapshot
//! catalog head (`catalog.json`) and rollback detection.
//!
//! Threat-model follow-up (`docs/security/threat-model.md`, "Catalog/index
//! are not themselves signed" and "Rollback"): `catalog.json` is plaintext
//! mutable state, so an attacker with vault write access can delete or
//! roll back snapshot listings even when every manifest is signed. A
//! signed anchor records the catalog digest, snapshot count, and highest
//! sequence number at signing time:
//!
//! * `<vault>/catalog.anchor.json` — the anchor document. Its canonical
//!   payload (the JSON with `signature` removed) is signed with the
//!   vault's Ed25519 signing identity; the signature is the hex-encoded
//!   `.limsig` bundle (the same format as manifest signatures) and the
//!   signer is pinned in `keys/signers.json`. Every signed snapshot
//!   (`limnium backup --signing-key …`) refreshes the anchor
//!   automatically.
//! * Verification checks the signature against the pinned trusted
//!   signers and compares the anchor with the live catalog: `fresh`
//!   (digest match), `ahead` (catalog advanced after the last anchor),
//!   `rollback` (catalog behind the anchor — older listings replayed),
//!   `modified` (catalog differs without being behind).
//! * An attacker who controls the vault can roll back the local anchor
//!   together with the catalog. Copy the anchor offsite
//!   (`limnium anchor sign --out <file>`) and verify with
//!   `limnium anchor verify --file <file>` to detect that.

use std::fs;
use std::path::Path;

use limnifs_core::signing::{self, SignatureBundle};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::vaultkeys::{self, SigningIdentity};

/// Anchor document name under the vault root.
pub const CATALOG_ANCHOR_FILE: &str = "catalog.anchor.json";
/// Anchor schema version.
pub const CATALOG_ANCHOR_VERSION: u32 = 1;

/// A signed snapshot of the catalog head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogAnchor {
    /// Anchor schema version.
    pub version: u32,
    /// BLAKE3 digest (hex) of the `catalog.json` bytes at signing time.
    pub catalog_digest: String,
    /// Number of snapshots in the catalog at signing time.
    pub snapshots: u64,
    /// Highest snapshot sequence number at signing time (`0` = empty).
    pub max_seq: u64,
    /// Signing time (unix milliseconds).
    pub created_ms: u64,
    /// Hex-encoded `.limsig` Ed25519 bundle over the unsigned anchor
    /// payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// How the live catalog relates to a verified anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogAnchorStatus {
    /// Current catalog bytes match the anchor digest.
    Fresh,
    /// The catalog advanced past the anchor (newer snapshots since it
    /// was signed).
    Ahead,
    /// The catalog is behind the anchor: older listings replayed or
    /// snapshots removed without re-anchoring.
    Rollback,
    /// The catalog differs from the anchor without being behind it
    /// (e.g. an unanchored edit at the same sequence and count).
    Modified,
}

/// Outcome of verifying a catalog anchor against the live catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogAnchorVerification {
    /// True when the signature verified and the catalog is not behind
    /// or modified relative to the anchor.
    pub ok: bool,
    /// Relationship between the live catalog and the anchor.
    pub status: CatalogAnchorStatus,
    /// True when the anchor's Ed25519 signature verified against a
    /// pinned trusted signer.
    pub signature_valid: bool,
    /// Signer public key (hex) when the signature verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// BLAKE3 digest (hex) of the live `catalog.json` bytes.
    pub catalog_digest: String,
    /// BLAKE3 digest (hex) recorded in the anchor.
    pub anchor_digest: String,
    /// Snapshot count in the live catalog.
    pub snapshots: u64,
    /// Highest sequence number in the live catalog (`0` = empty).
    pub max_seq: u64,
    /// Snapshot count recorded in the anchor.
    pub anchor_snapshots: u64,
    /// Highest sequence number recorded in the anchor.
    pub anchor_max_seq: u64,
    /// Anchor signing time (unix milliseconds).
    pub anchor_created_ms: u64,
    /// Human-readable verification failures, in order.
    #[serde(default)]
    pub errors: Vec<String>,
}

impl CatalogAnchorVerification {
    /// Alias for `ok`.
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.ok
    }
}

/// Read-only view of `<vault>/catalog.json` taken without opening (or
/// locking) the vault: the raw-file digest plus the listed snapshots.
/// Offline evidence gathering such as the compliance report (#210) uses
/// this; a missing catalog is reported as `digest: None` with no
/// snapshots rather than an error.
#[derive(Clone, Debug)]
pub struct CatalogHead {
    /// BLAKE3 digest (hex) of the catalog bytes; `None` when the file
    /// does not exist yet.
    pub digest: Option<String>,
    /// Snapshots listed in the catalog, in sequence order.
    pub snapshots: Vec<crate::vault::SnapshotEntry>,
}

/// Load the catalog head without taking the vault lock.
///
/// # Errors
///
/// Returns an error when `catalog.json` exists but is malformed.
pub fn read_catalog_head(vault_dir: &Path) -> Result<CatalogHead> {
    read_catalog_head_with_key(vault_dir, None)
}

/// Like [`read_catalog_head`], unwrapping a sealed `catalog.json` with
/// `metadata_key` (#253). The returned digest is over the on-disk bytes
/// (ciphertext envelope when sealed) — the exact bytes the anchor
/// covered.
pub fn read_catalog_head_with_key(
    vault_dir: &Path,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<CatalogHead> {
    let path = vault_dir.join(crate::multihost::CATALOG_FILE);
    if !path.exists() {
        return Ok(CatalogHead {
            digest: None,
            snapshots: Vec::new(),
        });
    }
    let bytes = fs::read(&path)?;
    let catalog = crate::multihost::load_catalog_with_key(vault_dir, metadata_key)?;
    Ok(CatalogHead {
        digest: Some(vaultkeys::blake3_hex(&bytes)),
        snapshots: catalog.snapshots,
    })
}

fn catalog_state_with_key(
    vault_dir: &Path,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<(String, u64, u64)> {
    let path = vault_dir.join(crate::multihost::CATALOG_FILE);
    if !path.exists() {
        return Err(VaultError::Corrupt(
            "catalog.json is missing: nothing to anchor".to_string(),
        ));
    }
    let bytes = fs::read(&path)?;
    let catalog = crate::multihost::load_catalog_with_key(vault_dir, metadata_key)?;
    let snapshots = u64::try_from(catalog.snapshots.len()).unwrap_or(u64::MAX);
    let max_seq = catalog.snapshots.iter().map(|e| e.seq).max().unwrap_or(0);
    let digest = vaultkeys::hex_encode(&limnifs_core::hash_section(&bytes));
    Ok((digest, snapshots, max_seq))
}

/// Canonical bytes the anchor signature covers: the anchor with
/// `signature` removed.
fn anchor_payload_bytes(anchor: &CatalogAnchor) -> Result<Vec<u8>> {
    let mut unsigned = anchor.clone();
    unsigned.signature = None;
    Ok(serde_json::to_vec(&unsigned)?)
}

/// Sign the current catalog head and write `<vault>/catalog.anchor.json`.
///
/// The signer public key is pinned in `keys/signers.json` (the same
/// trusted-signer list manifest signatures use) so verification can
/// reject anchors signed by an unknown key.
///
/// # Errors
///
/// Returns an error when `catalog.json` is missing or malformed, the
/// engine signing call fails, or the anchor file cannot be written.
pub fn sign_catalog_anchor(
    vault_dir: &Path,
    identity: &SigningIdentity,
    now_ms: u64,
) -> Result<CatalogAnchor> {
    sign_catalog_anchor_with_key(vault_dir, identity, now_ms, None)
}

/// Like [`sign_catalog_anchor`], reading a sealed catalog with
/// `metadata_key` (#253). The anchor digest covers the on-disk bytes
/// (the sealed envelope when sealed).
///
/// # Errors
///
/// As [`sign_catalog_anchor`].
pub fn sign_catalog_anchor_with_key(
    vault_dir: &Path,
    identity: &SigningIdentity,
    now_ms: u64,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<CatalogAnchor> {
    let (catalog_digest, snapshots, max_seq) = catalog_state_with_key(vault_dir, metadata_key)?;
    let mut anchor = CatalogAnchor {
        version: CATALOG_ANCHOR_VERSION,
        catalog_digest,
        snapshots,
        max_seq,
        created_ms: now_ms,
        signature: None,
    };
    let payload = anchor_payload_bytes(&anchor)?;
    let bundle = vaultkeys::sign_manifest(identity, &payload)?;
    anchor.signature = Some(vaultkeys::hex_encode(&bundle.to_limsig()));
    vaultkeys::register_signer(vault_dir, &identity.public_key())?;
    let text = serde_json::to_string_pretty(&anchor)?;
    crate::vault::atomic_write(&vault_dir.join(CATALOG_ANCHOR_FILE), text.as_bytes())?;
    Ok(anchor)
}

/// Load `<vault>/catalog.anchor.json`, or `None` when no anchor exists.
///
/// # Errors
///
/// Returns an error when the anchor file exists but is unreadable or
/// malformed.
pub fn load_catalog_anchor(vault_dir: &Path) -> Result<Option<CatalogAnchor>> {
    let path = vault_dir.join(CATALOG_ANCHOR_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path)?;
    Ok(Some(parse_catalog_anchor(&bytes)?))
}

/// Parse an anchor document (e.g. an offsite copy from `--out`).
///
/// # Errors
///
/// Returns an error when the bytes are not a well-formed anchor JSON
/// document.
pub fn parse_catalog_anchor(bytes: &[u8]) -> Result<CatalogAnchor> {
    serde_json::from_slice(bytes).map_err(|e| VaultError::Corrupt(format!("catalog anchor: {e}")))
}

/// Verify an anchor's signature against `trusted` signers and compare
/// it with the live catalog.
///
/// # Errors
///
/// Returns an error when the live `catalog.json` or the trusted-signer
/// list cannot be read. Signature and rollback findings are reported in
/// the returned [`CatalogAnchorVerification`], not as errors.
pub fn verify_catalog_anchor(
    vault_dir: &Path,
    anchor: &CatalogAnchor,
) -> Result<CatalogAnchorVerification> {
    verify_catalog_anchor_with_key(vault_dir, anchor, None)
}

/// Like [`verify_catalog_anchor`], unwrapping a sealed catalog with
/// `metadata_key` (#253).
///
/// # Errors
///
/// As [`verify_catalog_anchor`].
pub fn verify_catalog_anchor_with_key(
    vault_dir: &Path,
    anchor: &CatalogAnchor,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<CatalogAnchorVerification> {
    let (catalog_digest, snapshots, max_seq) = catalog_state_with_key(vault_dir, metadata_key)?;
    let trusted = vaultkeys::trusted_signers(vault_dir)?;
    Ok(verify_anchor_against(
        anchor,
        &catalog_digest,
        snapshots,
        max_seq,
        &trusted,
    ))
}

fn verify_anchor_against(
    anchor: &CatalogAnchor,
    catalog_digest: &str,
    snapshots: u64,
    max_seq: u64,
    trusted: &[[u8; 32]],
) -> CatalogAnchorVerification {
    let mut errors = Vec::new();
    let mut signature_valid = false;
    let mut signer = None;
    if anchor.version != CATALOG_ANCHOR_VERSION {
        errors.push(format!(
            "unsupported anchor version {} (expected {CATALOG_ANCHOR_VERSION})",
            anchor.version
        ));
    }
    match &anchor.signature {
        None => errors.push("catalog anchor is unsigned".to_string()),
        Some(sig_hex) => match verify_anchor_signature(anchor, sig_hex, trusted) {
            Ok(public_key) => {
                signature_valid = true;
                signer = Some(vaultkeys::hex_encode(&public_key));
            }
            Err(error) => errors.push(error.to_string()),
        },
    }
    let status = anchor_status(anchor, catalog_digest, snapshots, max_seq);
    let ok = errors.is_empty()
        && matches!(
            status,
            CatalogAnchorStatus::Fresh | CatalogAnchorStatus::Ahead
        );
    CatalogAnchorVerification {
        ok,
        status,
        signature_valid,
        signer,
        catalog_digest: catalog_digest.to_string(),
        anchor_digest: anchor.catalog_digest.clone(),
        snapshots,
        max_seq,
        anchor_snapshots: anchor.snapshots,
        anchor_max_seq: anchor.max_seq,
        anchor_created_ms: anchor.created_ms,
        errors,
    }
}

fn anchor_status(
    anchor: &CatalogAnchor,
    catalog_digest: &str,
    snapshots: u64,
    max_seq: u64,
) -> CatalogAnchorStatus {
    if catalog_digest.eq_ignore_ascii_case(&anchor.catalog_digest) {
        return CatalogAnchorStatus::Fresh;
    }
    if max_seq > anchor.max_seq || snapshots > anchor.snapshots {
        return CatalogAnchorStatus::Ahead;
    }
    if max_seq < anchor.max_seq || snapshots < anchor.snapshots {
        return CatalogAnchorStatus::Rollback;
    }
    CatalogAnchorStatus::Modified
}

fn verify_anchor_signature(
    anchor: &CatalogAnchor,
    sig_hex: &str,
    trusted: &[[u8; 32]],
) -> Result<[u8; 32]> {
    let sig_bytes = vaultkeys::hex_decode(sig_hex)?;
    let bundle = SignatureBundle::from_limsig(&sig_bytes)
        .map_err(|e| VaultError::Corrupt(format!("catalog anchor signature: {e}")))?;
    signing::verify(&bundle).map_err(|e| {
        VaultError::Corrupt(format!("catalog anchor signature verification failed: {e}"))
    })?;
    let payload = anchor_payload_bytes(anchor)?;
    let digest = limnifs_core::hash_section(&payload);
    if bundle.manifest_root != digest {
        return Err(VaultError::Corrupt(
            "catalog anchor signature does not cover this anchor payload".to_string(),
        ));
    }
    if !trusted.contains(&bundle.public_key) {
        return Err(VaultError::Corrupt(format!(
            "catalog anchor signed by untrusted key {} (not in keys/signers.json)",
            vaultkeys::hex_encode(&bundle.public_key)
        )));
    }
    Ok(bundle.public_key)
}
