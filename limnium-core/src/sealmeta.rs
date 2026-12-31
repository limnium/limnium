//! Path-confidential sealed snapshot metadata (#253).
//!
//! Product-owned snapshot metadata — the thin manifests under
//! `snapshots/*.lim` and the snapshot catalog (`catalog.json`) — is
//! plaintext by default. When a vault opts in to metadata sealing
//! (`limnium key seal-metadata`), those files are wrapped in an AEAD
//! envelope keyed from the vault master key:
//!
//! ```text
//! metadata_key = BLAKE3("limnium vault metadata key v1" || master_key)
//! ```
//!
//! Deriving the metadata key from the master key (rather than storing
//! a second wrapped key) means every existing recipient envelope keeps
//! working: unlocking the vault with any recipient identity yields both
//! the engine [`limnifs_core::vault_crypto::VaultKey`] and the
//! metadata key. Envelope-only rotation (`limnium rewrap` / `key
//! remove`) preserves the master key, so sealed metadata stays readable
//! across rotation without re-sealing any file.
//!
//! Envelope formats:
//!
//! * **Manifest** (`snapshots/*.lim`): binary —
//!   `LMSM` magic (4) ‖ version (1) ‖ AEAD id (1) ‖ nonce (24) ‖
//!   XChaCha20-Poly1305 ciphertext+tag. AAD is the manifest domain
//!   string. Plaintext is padded with a length prefix to a 4 KiB block
//!   so ciphertext length does not reveal the exact file count or
//!   path-list size.
//! * **Catalog** (`catalog.json`): a JSON envelope object carrying
//!   `format: "limnium-sealed-metadata"`, version, AEAD name, nonce and
//!   ciphertext (hex) — no plaintext paths, sizes, tags, or counts.
//!
//! Legacy plaintext manifests and catalogs remain readable unchanged
//! while the vault is unsealed. Once the vault's key state records
//! `metadata_sealed: true`, plaintext metadata is rejected (downgrade
//! guard) and sealed metadata requires the metadata key; a wrong key or
//! tampered envelope fails authentication closed.
//!
//! Signatures cover the **plaintext** manifest bytes: writers seal the
//! manifest file and sign the plaintext; readers decrypt first and
//! verify the Ed25519 signature over the plaintext afterwards.

use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::vaultkeys::{hex_decode, hex_encode};

/// Magic prefix of a sealed manifest envelope (`LMSM`), distinct from
/// the engine manifest magic (`LMFS`).
pub const SEALED_MANIFEST_MAGIC: [u8; 4] = *b"LMSM";
/// `format` marker of a sealed `catalog.json` envelope.
pub const SEALED_METADATA_FORMAT: &str = "limnium-sealed-metadata";
/// Sealed metadata envelope schema version.
pub const ENVELOPE_VERSION: u8 = 1;
/// BLAKE3 derivation context for the metadata key.
pub const METADATA_KEY_CONTEXT: &[u8] = b"limnium vault metadata key v1";
/// AEAD associated data domain for manifest envelopes.
pub const MANIFEST_DOMAIN: &[u8] = b"limnium/metadata/manifest/v1";
/// AEAD associated data domain for catalog envelopes.
pub const CATALOG_DOMAIN: &[u8] = b"limnium/metadata/catalog/v1";
/// Plaintext padding block (bytes) — hides exact path-list/catalog sizes.
pub const PAD_BLOCK: usize = 4096;

const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 4 + 1 + 1 + NONCE_LEN;
const NAME: &str = "xchacha20-poly1305";

/// A 32-byte metadata key derived from the vault master key. `Debug`
/// redacts the key bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MetadataKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for MetadataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetadataKey")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl MetadataKey {
    /// Derive the metadata key from the 32-byte vault master key.
    #[must_use]
    pub fn derive_from_master(master: &[u8; 32]) -> Self {
        let mut material = Vec::with_capacity(METADATA_KEY_CONTEXT.len() + master.len());
        material.extend_from_slice(METADATA_KEY_CONTEXT);
        material.extend_from_slice(master);
        let bytes = limnifs_core::hash_section(&material);
        Self { bytes }
    }

    /// Raw key bytes (for the AEAD operations in this module only).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// A sealed manifest is recognized by its leading magic.
#[must_use]
pub fn is_sealed_manifest(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == SEALED_MANIFEST_MAGIC
}

/// A sealed catalog (`catalog.json`) is a JSON envelope object with the
/// `format` marker.
#[must_use]
pub fn is_sealed_catalog(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    value.get("format").and_then(serde_json::Value::as_str) == Some(SEALED_METADATA_FORMAT)
}

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("sealed metadata: {}", message.into()))
}

/// Error for reading sealed metadata without a metadata key.
#[must_use]
pub fn missing_key_error(what: &str) -> VaultError {
    VaultError::Corrupt(format!(
        "vault metadata is sealed: provide a recipient identity (--identity or $LIMNIUM_IDENTITY) to read {what}"
    ))
}

fn plaintext_downgrade_error(what: &str) -> VaultError {
    VaultError::Corrupt(format!(
        "vault metadata is sealed but {what} is plaintext (tampered or downgraded)"
    ))
}

fn authentication_error(what: &str) -> VaultError {
    VaultError::Corrupt(format!(
        "sealed metadata authentication failed for {what}: wrong key or tampered envelope"
    ))
}

fn random_nonce() -> Result<[u8; NONCE_LEN]> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| corrupt(format!("csprng failed generating metadata nonce: {e}")))?;
    Ok(nonce)
}

/// Pad `plaintext` with a leading u32 length prefix so the sealed
/// envelope (`overhead` bytes of header + AEAD tag around the padded
/// plaintext) is a whole number of 4 KiB blocks (at least one). Sealed
/// sizes therefore reveal only a coarse bucket, not the exact
/// path-list or catalog length.
fn pad_plaintext(plaintext: &[u8], overhead: usize) -> Result<Vec<u8>> {
    let len =
        u32::try_from(plaintext.len()).map_err(|_| corrupt("metadata plaintext exceeds 4 GiB"))?;
    let min_padded = 4usize
        .checked_add(plaintext.len())
        .ok_or_else(|| corrupt("metadata plaintext length overflow"))?;
    let first = (PAD_BLOCK - (overhead % PAD_BLOCK)).max(4);
    let total = if min_padded <= first {
        first
    } else {
        first
            .checked_add(
                (min_padded - first)
                    .div_ceil(PAD_BLOCK)
                    .checked_mul(PAD_BLOCK)
                    .ok_or_else(|| corrupt("metadata padding length overflow"))?,
            )
            .ok_or_else(|| corrupt("metadata padding length overflow"))?
    };
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(plaintext);
    out.resize(total, 0);
    Ok(out)
}

fn unpad_plaintext(padded: &[u8], what: &str) -> Result<Vec<u8>> {
    let Some(prefix) = padded.get(..4) else {
        return Err(corrupt(format!("{what}: padded plaintext is truncated")));
    };
    let len = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
    let end = 4usize
        .checked_add(len)
        .ok_or_else(|| corrupt(format!("{what}: plaintext length overflow")))?;
    if end > padded.len() {
        return Err(corrupt(format!(
            "{what}: plaintext length {len} exceeds decrypted payload"
        )));
    }
    Ok(padded[4..end].to_vec())
}

fn seal_padded(key: &MetadataKey, domain: &[u8], padded: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let nonce = random_nonce()?;
    let ciphertext = limnifs_core::crypto::seal(
        AEAD_XCHACHA20_POLY1305,
        key.as_bytes(),
        &nonce,
        padded,
        domain,
    )
    .map_err(|e| corrupt(format!("encryption failed: {e}")))?;
    Ok((nonce.to_vec(), ciphertext))
}

fn open_padded(
    key: Option<&MetadataKey>,
    domain: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    what: &str,
) -> Result<Vec<u8>> {
    let key = key.ok_or_else(|| missing_key_error(what))?;
    if nonce.len() != NONCE_LEN {
        return Err(corrupt(format!(
            "{what}: nonce must be {NONCE_LEN} bytes, got {}",
            nonce.len()
        )));
    }
    let padded = limnifs_core::crypto::open(
        AEAD_XCHACHA20_POLY1305,
        key.as_bytes(),
        nonce,
        ciphertext,
        domain,
    )
    .map_err(|_| authentication_error(what))?;
    unpad_plaintext(&padded, what)
}

/// Seal thin-manifest plaintext into a binary `LMSM` envelope.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on CSRNG or AEAD failure.
pub fn seal_manifest(key: &MetadataKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    let padded = pad_plaintext(plaintext, HEADER_LEN + 16)?;
    let (nonce, ciphertext) = seal_padded(key, MANIFEST_DOMAIN, &padded)?;
    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&SEALED_MANIFEST_MAGIC);
    out.push(ENVELOPE_VERSION);
    out.push(AEAD_XCHACHA20_POLY1305);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a manifest file's bytes: sealed envelopes are decrypted with
/// `key`; plaintext bytes pass through only while the vault is not in
/// sealed state.
///
/// # Errors
///
/// Returns an error when a sealed envelope is read without a key, when
/// the key is wrong or the envelope was tampered with, or when a sealed
/// vault contains a plaintext manifest (downgrade guard).
pub fn open_manifest(
    key: Option<&MetadataKey>,
    raw: &[u8],
    vault_sealed: bool,
    what: &str,
) -> Result<Vec<u8>> {
    if !is_sealed_manifest(raw) {
        if vault_sealed {
            return Err(plaintext_downgrade_error(what));
        }
        return Ok(raw.to_vec());
    }
    if raw.len() < HEADER_LEN + 16 {
        return Err(corrupt(format!(
            "{what}: sealed manifest envelope is truncated"
        )));
    }
    if raw[4] != ENVELOPE_VERSION {
        return Err(corrupt(format!(
            "{what}: unsupported sealed manifest version {}",
            raw[4]
        )));
    }
    if raw[5] != AEAD_XCHACHA20_POLY1305 {
        return Err(corrupt(format!(
            "{what}: unsupported sealed manifest AEAD id 0x{:02X}",
            raw[5]
        )));
    }
    let nonce = &raw[6..6 + NONCE_LEN];
    let ciphertext = &raw[HEADER_LEN..];
    open_padded(key, MANIFEST_DOMAIN, nonce, ciphertext, what)
}

#[derive(Serialize, Deserialize)]
struct CatalogEnvelope {
    format: String,
    version: u32,
    #[serde(rename = "aead")]
    aead: String,
    nonce: String,
    ciphertext: String,
}

/// Seal catalog plaintext (`catalog.json` body) into a JSON envelope
/// object with no plaintext metadata.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on CSRNG, AEAD, or JSON failure.
pub fn seal_catalog(key: &MetadataKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    let padded = pad_plaintext(plaintext, 0)?;
    let (nonce, ciphertext) = seal_padded(key, CATALOG_DOMAIN, &padded)?;
    let envelope = CatalogEnvelope {
        format: SEALED_METADATA_FORMAT.to_string(),
        version: u32::from(ENVELOPE_VERSION),
        aead: NAME.to_string(),
        nonce: hex_encode(&nonce),
        ciphertext: hex_encode(&ciphertext),
    };
    Ok(serde_json::to_vec(&envelope)?)
}

/// Open `catalog.json` bytes: a sealed envelope is decrypted with `key`;
/// plaintext catalog JSON passes through only while the vault is not in
/// sealed state.
///
/// # Errors
///
/// Returns an error for a malformed envelope, a missing/wrong key, a
/// tampered ciphertext, or plaintext metadata inside a sealed vault.
pub fn open_catalog(key: Option<&MetadataKey>, raw: &[u8], vault_sealed: bool) -> Result<Vec<u8>> {
    if !is_sealed_catalog(raw) {
        if vault_sealed {
            return Err(plaintext_downgrade_error("catalog.json"));
        }
        return Ok(raw.to_vec());
    }
    let envelope: CatalogEnvelope = serde_json::from_slice(raw)
        .map_err(|e| corrupt(format!("catalog.json: malformed sealed envelope: {e}")))?;
    if envelope.format != SEALED_METADATA_FORMAT {
        return Err(corrupt("catalog.json: bad sealed envelope format marker"));
    }
    if envelope.version != u32::from(ENVELOPE_VERSION) {
        return Err(corrupt(format!(
            "catalog.json: unsupported sealed envelope version {}",
            envelope.version
        )));
    }
    if envelope.aead != NAME {
        return Err(corrupt(format!(
            "catalog.json: unsupported sealed envelope AEAD {}",
            envelope.aead
        )));
    }
    let nonce = hex_decode(&envelope.nonce)
        .map_err(|e| corrupt(format!("catalog.json: malformed nonce: {e}")))?;
    let ciphertext = hex_decode(&envelope.ciphertext)
        .map_err(|e| corrupt(format!("catalog.json: malformed ciphertext: {e}")))?;
    open_padded(key, CATALOG_DOMAIN, &nonce, &ciphertext, "catalog.json")
}

/// Encode catalog bytes for persistence: seal when the vault is in
/// sealed state (requires `key`), otherwise store plaintext.
///
/// # Errors
///
/// Returns an error when the vault is sealed and no metadata key was
/// provided, or when sealing fails.
pub fn encode_catalog_for_write(
    key: Option<&MetadataKey>,
    plaintext: &[u8],
    vault_sealed: bool,
) -> Result<Vec<u8>> {
    if !vault_sealed {
        return Ok(plaintext.to_vec());
    }
    let key = key.ok_or_else(|| missing_key_error("catalog.json"))?;
    seal_catalog(key, plaintext)
}

/// Manifest bytes for persistence: seal when the vault is in sealed
/// state (requires `key`), otherwise store plaintext.
///
/// # Errors
///
/// Returns an error when the vault is sealed and no metadata key was
/// provided, or when sealing fails.
pub fn encode_manifest_for_write(
    key: Option<&MetadataKey>,
    plaintext: &[u8],
    vault_sealed: bool,
) -> Result<Vec<u8>> {
    if !vault_sealed {
        return Ok(plaintext.to_vec());
    }
    let key = key.ok_or_else(|| missing_key_error("snapshot manifest"))?;
    seal_manifest(key, plaintext)
}

/// Per-file migration outcome for `limnium key seal-metadata`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct SealMetadataFile {
    /// Vault-relative path (`snapshots/<name>` or `catalog.json`).
    pub file: String,
    /// `sealed` or `unsealed` (the target state for this file).
    pub action: String,
    /// True when the file was already in the target state (resume skip).
    pub skipped: bool,
}

/// Report from sealing or rolling back vault metadata (#253).
#[derive(Clone, Debug, Default, serde::Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SealMetadataReport {
    /// True when the vault is sealed after this operation.
    pub sealed_after: bool,
    /// True when the vault was sealed before this operation.
    pub sealed_before: bool,
    /// Dry run: nothing was written.
    pub dry_run: bool,
    /// Rollback direction (sealed → plaintext).
    pub rollback: bool,
    /// Number of manifest files considered.
    pub manifests_total: usize,
    /// Manifest files that were (or would be) sealed/unsealed now.
    pub manifests_changed: usize,
    /// Manifest files already in the target state.
    pub manifests_skipped: usize,
    /// Whether `catalog.json` was (or would be) changed.
    pub catalog_changed: bool,
    /// Whether the `metadata_sealed` key state flag changed.
    pub state_changed: bool,
    /// Bytes written by this operation (0 on dry run).
    pub bytes_written: u64,
    /// Per-file detail (deterministic order).
    pub files: Vec<SealMetadataFile>,
}

fn list_manifest_files(vault_dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>> {
    let dir = vault_dir.join("snapshots");
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if std::path::Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
        {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

fn relative_file(vault_dir: &std::path::Path, path: &std::path::Path) -> String {
    path.strip_prefix(vault_dir).map_or_else(
        |_| path.to_string_lossy().to_string(),
        |p| p.to_string_lossy().replace('\\', "/"),
    )
}

/// Seal an existing vault's product-owned metadata (#253): wrap every
/// plaintext `snapshots/*.lim` manifest and `catalog.json` in a sealed
/// envelope, then flip `keys/state.json` `metadata_sealed` to true.
///
/// Ordering makes the migration crash-safe and resumable: the sealed
/// flag is written **last**, so a crash mid-migration leaves the vault
/// unsealed-but-mixed, where the transparent reader accepts both
/// plaintext and sealed files. Re-running skips already-sealed files
/// and finishes the rest.
///
/// # Errors
///
/// Returns an error for an unkeyed vault, an identity that cannot
/// unwrap the master key, or any I/O / encryption failure.
#[allow(clippy::too_many_lines)]
pub fn seal_vault_metadata(
    vault_dir: &std::path::Path,
    identity: Option<&crate::vaultkeys::RecipientIdentity>,
    dry_run: bool,
    now_ms: u64,
) -> Result<SealMetadataReport> {
    let _lock = crate::lock::LockGuard::acquire(&vault_dir.join("limnium.lock"))?;
    let store = crate::vaultkeys::VaultKeyStore::new(vault_dir);
    let state = store.state()?.ok_or_else(|| {
        corrupt(
            "vault has no encryption keys; run `limnium key add --recipient` before sealing metadata",
        )
    })?;
    let key = store.derive_metadata_key_optional(identity)?.ok_or_else(|| {
        corrupt(
            "sealing metadata requires --identity (or $LIMNIUM_IDENTITY) unless the vault is hardware-bound",
        )
    })?;
    let mut report = SealMetadataReport {
        sealed_after: state.metadata_sealed,
        sealed_before: state.metadata_sealed,
        dry_run,
        rollback: false,
        ..SealMetadataReport::default()
    };
    for path in list_manifest_files(vault_dir)? {
        report.manifests_total += 1;
        let rel = relative_file(vault_dir, &path);
        let bytes = std::fs::read(&path)?;
        if is_sealed_manifest(&bytes) {
            report.manifests_skipped += 1;
            report.files.push(SealMetadataFile {
                file: rel,
                action: "sealed".to_string(),
                skipped: true,
            });
            continue;
        }
        report.manifests_changed += 1;
        if !dry_run {
            let sealed = seal_manifest(&key, &bytes)?;
            crate::vault::atomic_write(&path, &sealed)?;
            report.bytes_written += sealed.len() as u64;
        }
        report.files.push(SealMetadataFile {
            file: rel,
            action: "sealed".to_string(),
            skipped: false,
        });
    }
    let catalog_path = vault_dir.join("catalog.json");
    if catalog_path.exists() {
        let bytes = std::fs::read(&catalog_path)?;
        if is_sealed_catalog(&bytes) {
            report.files.push(SealMetadataFile {
                file: "catalog.json".to_string(),
                action: "sealed".to_string(),
                skipped: true,
            });
        } else {
            report.catalog_changed = true;
            if !dry_run {
                let sealed = seal_catalog(&key, &bytes)?;
                crate::vault::atomic_write(&catalog_path, &sealed)?;
                report.bytes_written += sealed.len() as u64;
            }
            report.files.push(SealMetadataFile {
                file: "catalog.json".to_string(),
                action: "sealed".to_string(),
                skipped: false,
            });
        }
    }
    if !state.metadata_sealed {
        report.state_changed = true;
        if !dry_run {
            store.set_metadata_sealed(true, now_ms)?;
            report.sealed_after = true;
        }
    }
    Ok(report)
}

/// Roll a sealed vault back to plaintext metadata (#253): decrypt all
/// sealed manifests and the sealed catalog with the key derived from
/// `identity`, then clear `metadata_sealed` in `keys/state.json`.
///
/// Every sealed file is decrypted and authenticated **before** any
/// write, so a wrong key or tampered envelope aborts the rollback with
/// the vault untouched. The sealed flag is cleared first once all
/// files have decrypted; a crash mid-write therefore leaves a mixed
/// unsealed vault that the transparent reader still opens. Re-running
/// resumes the remaining envelopes.
///
/// # Errors
///
/// Returns an error for an unkeyed vault, an identity that cannot
/// unwrap the master key, a wrong key/tampered envelope, or any I/O
/// failure.
#[allow(clippy::too_many_lines)]
pub fn rollback_vault_metadata(
    vault_dir: &std::path::Path,
    identity: Option<&crate::vaultkeys::RecipientIdentity>,
    dry_run: bool,
    now_ms: u64,
) -> Result<SealMetadataReport> {
    let _lock = crate::lock::LockGuard::acquire(&vault_dir.join("limnium.lock"))?;
    let store = crate::vaultkeys::VaultKeyStore::new(vault_dir);
    let state = store.state()?.ok_or_else(|| {
        corrupt(
            "vault has no encryption keys; run `limnium key add --recipient` before unsealing metadata",
        )
    })?;
    let key = store.derive_metadata_key_optional(identity)?.ok_or_else(|| {
        corrupt(
            "rolling back sealed metadata requires --identity (or $LIMNIUM_IDENTITY) unless the vault is hardware-bound",
        )
    })?;
    let mut report = SealMetadataReport {
        sealed_after: state.metadata_sealed,
        sealed_before: state.metadata_sealed,
        dry_run,
        rollback: true,
        ..SealMetadataReport::default()
    };
    // Pass 1: decrypt and authenticate everything before mutating disk.
    let mut pending_manifests: Vec<(std::path::PathBuf, String, Vec<u8>)> = Vec::new();
    let mut skipped_manifests = Vec::new();
    for path in list_manifest_files(vault_dir)? {
        report.manifests_total += 1;
        let rel = relative_file(vault_dir, &path);
        let bytes = std::fs::read(&path)?;
        if !is_sealed_manifest(&bytes) {
            report.manifests_skipped += 1;
            skipped_manifests.push(SealMetadataFile {
                file: rel,
                action: "unsealed".to_string(),
                skipped: true,
            });
            continue;
        }
        let plaintext = open_manifest(Some(&key), &bytes, true, &rel)?;
        report.manifests_changed += 1;
        pending_manifests.push((path, rel, plaintext));
    }
    let catalog_path = vault_dir.join("catalog.json");
    let mut pending_catalog: Option<Vec<u8>> = None;
    if catalog_path.exists() {
        let bytes = std::fs::read(&catalog_path)?;
        if is_sealed_catalog(&bytes) {
            let plaintext = open_catalog(Some(&key), &bytes, true)?;
            report.catalog_changed = true;
            pending_catalog = Some(plaintext);
        } else {
            report.files.push(SealMetadataFile {
                file: "catalog.json".to_string(),
                action: "unsealed".to_string(),
                skipped: true,
            });
        }
    }
    if dry_run {
        for (_, rel, _) in pending_manifests {
            report.files.push(SealMetadataFile {
                file: rel,
                action: "unsealed".to_string(),
                skipped: false,
            });
        }
        if report.catalog_changed {
            report.files.push(SealMetadataFile {
                file: "catalog.json".to_string(),
                action: "unsealed".to_string(),
                skipped: false,
            });
        }
        report.files.extend(skipped_manifests);
        report.files.sort_by(|a, b| a.file.cmp(&b.file));
        if state.metadata_sealed {
            report.state_changed = true;
        }
        return Ok(report);
    }
    // Pass 2: clear the sealed flag first, then write plaintext files.
    if state.metadata_sealed {
        report.state_changed = true;
        store.set_metadata_sealed(false, now_ms)?;
        report.sealed_after = false;
    }
    for (path, rel, plaintext) in pending_manifests {
        report.bytes_written += plaintext.len() as u64;
        crate::vault::atomic_write(&path, &plaintext)?;
        report.files.push(SealMetadataFile {
            file: rel,
            action: "unsealed".to_string(),
            skipped: false,
        });
    }
    if let Some(plaintext) = pending_catalog {
        report.bytes_written += plaintext.len() as u64;
        crate::vault::atomic_write(&catalog_path, &plaintext)?;
        report.files.push(SealMetadataFile {
            file: "catalog.json".to_string(),
            action: "unsealed".to_string(),
            skipped: false,
        });
    }
    report.files.extend(skipped_manifests);
    report.files.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> MetadataKey {
        MetadataKey::derive_from_master(&[byte; 32])
    }

    #[test]
    fn derive_is_deterministic_and_domain_separated() {
        let a = MetadataKey::derive_from_master(&[7u8; 32]);
        let b = MetadataKey::derive_from_master(&[7u8; 32]);
        let c = MetadataKey::derive_from_master(&[8u8; 32]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a.as_bytes(), &[7u8; 32]);
    }

    #[test]
    fn manifest_round_trip_hides_paths_and_pads_size() {
        let key = key(1);
        let plaintext: &[u8] = b"LMFS thin manifest /Users/alice/private/secret.txt 12345 bytes";
        let sealed = seal_manifest(&key, plaintext).expect("seal");
        assert!(is_sealed_manifest(&sealed));
        let text = String::from_utf8_lossy(&sealed);
        assert!(!text.contains("alice"));
        assert!(!text.contains("secret.txt"));
        assert_eq!(sealed.len() % PAD_BLOCK, 0);
        let opened = open_manifest(Some(&key), &sealed, true, "manifest").expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn catalog_round_trip_hides_paths_and_pads_size() {
        let key = key(2);
        let plaintext: &[u8] =
            br#"{"version":1,"snapshots":[{"source":"/Users/alice/secret","logical_bytes":999}]}"#;
        let sealed = seal_catalog(&key, plaintext).expect("seal");
        assert!(is_sealed_catalog(&sealed));
        let text = String::from_utf8_lossy(&sealed);
        assert!(!text.contains("alice"));
        assert!(!text.contains("logical_bytes"));
        assert!(sealed.len() > PAD_BLOCK);
        let opened = open_catalog(Some(&key), &sealed, true).expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn wrong_key_is_rejected_clearly() {
        let sealed = seal_manifest(&key(1), b"LMFS payload").expect("seal");
        let err = open_manifest(Some(&key(9)), &sealed, true, "manifest").unwrap_err();
        assert!(
            format!("{err}").contains("wrong key or tampered envelope"),
            "{err}"
        );
        let sealed_catalog = seal_catalog(&key(1), b"{}").expect("seal");
        let err = open_catalog(Some(&key(9)), &sealed_catalog, true).unwrap_err();
        assert!(
            format!("{err}").contains("wrong key or tampered envelope"),
            "{err}"
        );
    }

    #[test]
    fn tampered_envelope_is_rejected() {
        let mut sealed = seal_manifest(&key(1), b"LMFS payload").expect("seal");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x40;
        let err = open_manifest(Some(&key(1)), &sealed, true, "manifest").unwrap_err();
        assert!(format!("{err}").contains("tampered"), "{err}");
        let mut sealed_catalog = seal_catalog(&key(1), b"{}").expect("seal");
        let last = sealed_catalog.len() - 2;
        sealed_catalog[last] = if sealed_catalog[last] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert!(open_catalog(Some(&key(1)), &sealed_catalog, true).is_err());
    }

    #[test]
    fn cross_domain_envelopes_do_not_interchange() {
        let key = key(3);
        let plaintext: &[u8] = br#"{"version":1,"snapshots":[]}"#;
        let sealed_catalog = seal_catalog(&key, plaintext).expect("seal");
        assert!(!is_sealed_manifest(&sealed_catalog));
        let sealed_manifest = seal_manifest(&key, plaintext).expect("seal");
        assert!(!is_sealed_catalog(&sealed_manifest));
    }

    #[test]
    fn plaintext_legacy_is_readable_only_while_unsealed() {
        let raw: &[u8] = b"LMFS legacy manifest";
        assert_eq!(
            open_manifest(None, raw, false, "manifest").expect("legacy"),
            raw
        );
        assert!(open_manifest(None, raw, true, "manifest").is_err());
        assert_eq!(
            open_catalog(None, b"{}", false).expect("legacy catalog"),
            b"{}".as_slice()
        );
        assert!(open_catalog(None, b"{}", true).is_err());
    }

    #[test]
    fn sealed_metadata_without_key_fails_with_guidance() {
        let sealed = seal_manifest(&key(4), b"LMFS payload").expect("seal");
        let err = open_manifest(None, &sealed, true, "snapshot 1 manifest").unwrap_err();
        let text = format!("{err}");
        assert!(text.contains("provide a recipient identity"), "{text}");
        assert!(text.contains("snapshot 1 manifest"), "{text}");
    }
}
