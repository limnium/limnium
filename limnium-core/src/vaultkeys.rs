//! Vault key model: one 32-byte vault master key wrapped to N X25519
//! recipients, cheap rotation over the tiny envelope files only, and
//! Ed25519 manifest signatures (`limnifs_core::signing`).
//!
//! On-disk layout:
//!
//! ```text
//! vault.key             engine envelope file (`limnifs_core::vault_crypto`):
//!                       LVKE header + one HPKE X25519 envelope per recipient
//! keys/state.json       public metadata: AEAD/key-wrap names, generation, timestamps
//! keys/signers.json     pinned Ed25519 public keys trusted for manifest signatures
//! keys/<recipient>.json legacy per-recipient JSON envelopes (pre-engine layout;
//!                       read for compatibility and migrated to `vault.key`)
//! ```
//!
//! The plaintext vault master key is never written to disk: only
//! wrapped envelope ciphertext. Recipient (and signing) secret keys
//! live in user-held identity files passed via `--identity` /
//! `--signing-key` (or `$LIMNIUM_IDENTITY` / `$LIMNIUM_SIGNING_KEY`),
//! never inside the vault.
//!
//! Rotation (`rewrap`, `key remove`) rewraps only the tiny `vault.key`
//! envelopes — never slab bytes and never the master key itself (the
//! same master key must keep opening previously sealed drops). The
//! generation counter is bumped in `keys/state.json`; removed
//! recipients lose their envelope and can no longer unwrap.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use limnifs_core::key_wrap::{unwrap_key, KeyPair, WrappedKey};
use limnifs_core::signing::{self, SignatureBundle, SigningKeyPair};
use limnifs_core::vault_crypto::{self, VaultKey};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// Length of the vault master key in bytes.
pub const MASTER_KEY_LEN: usize = 32;
/// Length of an X25519 public/secret key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Directory (under the vault root) holding key state and envelopes.
pub const KEYS_DIR: &str = "keys";
/// Envelope/state schema version.
pub const KEY_SCHEMA_VERSION: u32 = 1;
/// AEAD algorithm name recorded in key metadata.
pub const AEAD_ALGORITHM: &str = "xchacha20-poly1305";
/// Key-wrap algorithm name recorded in envelope metadata.
pub const WRAP_ALGORITHM: &str = "x25519-hkdf-sha256-xchacha20-poly1305";

const STATE_FILE: &str = "state.json";
const SIGNERS_FILE: &str = "signers.json";
const RECIPIENT_ID_BYTES: usize = 8;
const ENVELOPE_MAGIC: &[u8; 4] = b"LVKE";
const ENVELOPE_VERSION: u8 = 1;
const ENVELOPE_HEADER_LEN: usize = 4 + 1 + 1 + 4;
const ENVELOPE_RECORD_FIXED: usize = 32 + 32 + 4;
/// Serialized bytes one recipient adds to `vault.key` (public + ephemeral
/// + length + 48-byte wrapped key).
const ENVELOPE_RECORD_LEN: u64 = 116;

/// One recipient envelope parsed from the engine `vault.key` file.
struct EngineEnvelope {
    recipient: [u8; 32],
    wrapped: WrappedKey,
}

/// Parse `<vault>/vault.key` bytes using the engine's documented LVKE
/// layout (checksum verified with BLAKE3). Kept in the product only so
/// recipient listing and `key unwrap` hex output do not need key
/// material; unwrap/write/rewrap go through the engine helpers.
fn parse_engine_vault_key(bytes: &[u8]) -> Result<(u8, Vec<EngineEnvelope>)> {
    if bytes.len() < ENVELOPE_HEADER_LEN + 32 || &bytes[..4] != ENVELOPE_MAGIC {
        return Err(corrupt("vault.key: bad magic or truncated header"));
    }
    if bytes[4] != ENVELOPE_VERSION {
        return Err(corrupt(format!(
            "vault.key: unsupported envelope version {}",
            bytes[4]
        )));
    }
    let body_len = bytes.len() - 32;
    let actual = limnifs_core::hash_section(&bytes[..body_len]);
    if actual.as_slice() != &bytes[body_len..] {
        return Err(corrupt("vault.key: checksum mismatch"));
    }
    let aead_id = bytes[5];
    let count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if count > (body_len - ENVELOPE_HEADER_LEN) / ENVELOPE_RECORD_FIXED {
        return Err(corrupt("vault.key: recipient count exceeds file length"));
    }
    let mut pos = ENVELOPE_HEADER_LEN;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + ENVELOPE_RECORD_FIXED > body_len {
            return Err(corrupt("vault.key: truncated envelope"));
        }
        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let len = usize::try_from(u32::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]))
        .map_err(|_| corrupt("vault.key: wrapped key length exceeds usize"))?;
        pos += 4;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| corrupt("vault.key: wrapped key length overflow"))?;
        if end > body_len {
            return Err(corrupt("vault.key: truncated wrapped key"));
        }
        let ciphertext = bytes[pos..end].to_vec();
        pos = end;
        out.push(EngineEnvelope {
            recipient,
            wrapped: WrappedKey {
                ephemeral_public,
                ciphertext,
            },
        });
    }
    if pos != body_len {
        return Err(corrupt("vault.key: trailing bytes after envelopes"));
    }
    Ok((aead_id, out))
}

fn generate_vault_key() -> Result<VaultKey> {
    VaultKey::generate(|buf| {
        getrandom::getrandom(buf).map_err(|e| limnifs_core::CoreError::Corrupt {
            reason: format!("csprng: {e}"),
        })
    })
    .map_err(VaultError::from)
}

fn random_32() -> Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| corrupt(format!("csprng: {e}")))?;
    Ok(bytes)
}

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("key: {}", message.into()))
}

/// BLAKE3 digest of `bytes` as lowercase hex — the same digest family
/// the catalog anchor and manifest signatures cover.
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> String {
    hex_encode(&limnifs_core::hash_section(bytes))
}

/// Hex-encode bytes (lowercase).
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

/// Hex-decode text (case-insensitive).
pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(corrupt(format!(
            "malformed hex (odd length {})",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(corrupt(format!(
            "malformed hex character {:?}",
            char::from(other)
        ))),
    }
}

/// Parse a recipient public key from hex (an optional `x25519:` prefix
/// is accepted).
pub fn parse_public_key(text: &str) -> Result<[u8; 32]> {
    let trimmed = text.trim();
    let hex_part = trimmed.strip_prefix("x25519:").unwrap_or(trimmed);
    let bytes = hex_decode(hex_part)?;
    if bytes.len() != PUBLIC_KEY_LEN {
        return Err(corrupt(format!(
            "recipient public key must be {PUBLIC_KEY_LEN} bytes ({} hex chars), got {} bytes",
            PUBLIC_KEY_LEN * 2,
            bytes.len()
        )));
    }
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Short display id of a recipient public key (first 8 bytes, hex).
#[must_use]
pub fn recipient_id(public: &[u8; 32]) -> String {
    hex_encode(&public[..RECIPIENT_ID_BYTES])
}

fn temp_sibling(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

/// Write `bytes` to `path` atomically (temp sibling + fsync + rename),
/// with owner-only permissions on Unix.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = temp_sibling(path);
    {
        let mut options = OpenOptions::new();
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
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// X25519 recipient identity: the secret stays with the user.
#[derive(Clone)]
pub struct RecipientIdentity {
    secret: [u8; 32],
}

impl fmt::Debug for RecipientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientIdentity")
            .field("public_key", &self.public_key_hex())
            .finish()
    }
}

/// Serializable identity document (`--out` file contents).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityDocument {
    pub version: u32,
    pub algorithm: String,
    pub public_key: String,
    pub secret_key: String,
}

impl RecipientIdentity {
    /// Generate a fresh X25519 identity from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source fails.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_secret_bytes(random_32()?))
    }

    /// Construct from raw secret bytes.
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        // Normalize through the engine's clamping so the stored bytes
        // are canonical for this key.
        let keypair = KeyPair::from_secret_bytes(secret);
        Self {
            secret: keypair.secret_bytes(),
        }
    }

    /// Raw secret bytes.
    #[must_use]
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret
    }

    /// Raw X25519 public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(KeyPair::from_secret_bytes(self.secret).public().as_bytes());
        out
    }

    /// Public key as lowercase hex — the recipient id printed to users.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex_encode(&self.public_key())
    }

    /// Engine key pair for envelope unwrap / wrap helpers.
    fn keypair(&self) -> KeyPair {
        KeyPair::from_secret_bytes(self.secret)
    }

    /// Serializable identity document.
    #[must_use]
    pub fn document(&self) -> IdentityDocument {
        IdentityDocument {
            version: KEY_SCHEMA_VERSION,
            algorithm: "x25519".to_string(),
            public_key: self.public_key_hex(),
            secret_key: hex_encode(&self.secret),
        }
    }

    /// Persist the identity (secret included) with owner-only file
    /// permissions. This file is user-held; never place it in a vault.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization or the filesystem write fails.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.document())?;
        atomic_write_private(path, text.as_bytes())
    }

    /// Load an identity saved by [`Self::save`].
    ///
    /// # Errors
    ///
    /// Returns an error if the file is unreadable, malformed, or not an
    /// X25519 identity.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let doc: IdentityDocument = serde_json::from_str(&text)?;
        if doc.algorithm != "x25519" {
            return Err(corrupt(format!(
                "identity file {} is not an x25519 identity (algorithm {:?})",
                path.display(),
                doc.algorithm
            )));
        }
        let secret = hex_decode(&doc.secret_key)?;
        if secret.len() != 32 {
            return Err(corrupt(format!(
                "identity file {}: secret key must be 32 bytes, got {}",
                path.display(),
                secret.len()
            )));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&secret);
        let identity = Self::from_secret_bytes(raw);
        if !doc.public_key.is_empty() && identity.public_key_hex() != doc.public_key.to_lowercase()
        {
            return Err(corrupt(format!(
                "identity file {}: public key does not match secret key",
                path.display()
            )));
        }
        Ok(identity)
    }
}

/// Ed25519 manifest-signing identity (secret stays with the user).
#[derive(Clone)]
pub struct SigningIdentity {
    keypair: SigningKeyPair,
}

impl fmt::Debug for SigningIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningIdentity")
            .field("public_key", &hex_encode(&self.public_key()))
            .finish()
    }
}

impl SigningIdentity {
    /// Generate a fresh Ed25519 identity from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source fails.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_seed_bytes(random_32()?))
    }

    /// Construct from a 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_seed_bytes(seed: [u8; 32]) -> Self {
        Self {
            keypair: SigningKeyPair::from_bytes(seed),
        }
    }

    /// The 32-byte seed.
    #[must_use]
    pub fn seed_bytes(&self) -> [u8; 32] {
        self.keypair.to_bytes()
    }

    /// Raw Ed25519 public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(self.keypair.public().as_bytes());
        out
    }

    /// Public key as lowercase hex.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex_encode(&self.public_key())
    }

    /// PKCS#8 PEM encoding of the secret key (engine canonical form).
    #[must_use]
    pub fn to_pem(&self) -> String {
        signing::encode_private_pkcs8_pem(&self.keypair.to_bytes())
    }

    /// Save the signing identity as PKCS#8 PEM with owner-only permissions.
    ///
    /// # Errors
    ///
    /// Returns an error if the filesystem write fails.
    pub fn save_pem(&self, path: &Path) -> Result<()> {
        atomic_write_private(path, self.to_pem().as_bytes())
    }

    /// Load a PKCS#8 PEM signing identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is unreadable or not an Ed25519 PKCS#8 key.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let seed = signing::decode_private_pkcs8_pem(&text)
            .map_err(|e| corrupt(format!("signing key {}: {e}", path.display())))?;
        Ok(Self::from_seed_bytes(seed))
    }

    /// Sign the BLAKE3 digest of the thin manifest bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the engine signing call fails.
    pub fn sign_manifest_bytes(&self, manifest_bytes: &[u8]) -> Result<SignatureBundle> {
        sign_manifest(self, manifest_bytes)
    }
}

/// Sign `manifest_bytes` with `identity`: the engine signs a 32-byte
/// root, so we sign `BLAKE3(manifest_bytes)` (`hash_section`) — any
/// byte change to the manifest changes the signed digest.
///
/// # Errors
///
/// Returns an error if the engine signing call fails.
pub fn sign_manifest(identity: &SigningIdentity, manifest_bytes: &[u8]) -> Result<SignatureBundle> {
    let digest = limnifs_core::hash_section(manifest_bytes);
    signing::sign(&identity.keypair, &digest)
        .map_err(|e| corrupt(format!("manifest signing failed: {e}")))
}

/// Verify a `.limsig` sidecar against `manifest_bytes` and the pinned
/// trusted signer keys. Returns the signer public key on success.
///
/// # Errors
///
/// Returns an error if the sidecar is malformed, the signature is
/// invalid, the signed digest does not cover `manifest_bytes`, or the
/// signer is not in `trusted`.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    trusted: &[[u8; 32]],
) -> Result<[u8; 32]> {
    let bundle = SignatureBundle::from_limsig(sig_bytes)
        .map_err(|e| corrupt(format!("manifest signature: {e}")))?;
    signing::verify(&bundle)
        .map_err(|e| corrupt(format!("manifest signature verification failed: {e}")))?;
    let digest = limnifs_core::hash_section(manifest_bytes);
    if bundle.manifest_root != digest {
        return Err(corrupt(
            "manifest signature does not cover these manifest bytes",
        ));
    }
    if !trusted.contains(&bundle.public_key) {
        return Err(corrupt(format!(
            "manifest signed by untrusted key {} (not in keys/{SIGNERS_FILE})",
            hex_encode(&bundle.public_key)
        )));
    }
    Ok(bundle.public_key)
}

/// Pin `public` as a trusted manifest signer in `<vault>/keys/signers.json`.
///
/// # Errors
///
/// Returns an error if the signer file cannot be serialized or written.
pub fn register_signer(vault_dir: &Path, public: &[u8; 32]) -> Result<()> {
    let dir = vault_dir.join(KEYS_DIR);
    create_private_dir(&dir)?;
    let mut signers = trusted_signers(vault_dir)?;
    if !signers.contains(public) {
        signers.push(*public);
        signers.sort_unstable();
    }
    let document = SignerDocument {
        version: KEY_SCHEMA_VERSION,
        signers: signers.iter().map(|key| hex_encode(key)).collect(),
    };
    let text = serde_json::to_string_pretty(&document)?;
    atomic_write_private(&dir.join(SIGNERS_FILE), text.as_bytes())
}

/// Trusted manifest signer public keys pinned in the vault (empty when
/// none have been registered).
///
/// # Errors
///
/// Returns an error if the signer file exists but is malformed.
pub fn trusted_signers(vault_dir: &Path) -> Result<Vec<[u8; 32]>> {
    let path = vault_dir.join(KEYS_DIR).join(SIGNERS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let document: SignerDocument = serde_json::from_str(&text)?;
    let mut out = Vec::with_capacity(document.signers.len());
    for entry in &document.signers {
        out.push(parse_public_key(entry)?);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SignerDocument {
    version: u32,
    signers: Vec<String>,
}

/// Vault key metadata (`keys/state.json`) — public, carries no key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyState {
    pub version: u32,
    pub aead: String,
    pub key_wrap: String,
    /// Rotation counter: bumped on every `rewrap` / recipient removal.
    pub generation: u64,
    pub created_ms: u64,
    pub updated_ms: u64,
}

/// One recipient's wrapped master-key envelope (`keys/<recipient>.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientEnvelope {
    pub version: u32,
    /// Recipient X25519 public key, hex — the recipient's id.
    pub recipient: String,
    /// Short display id (first 8 bytes of the recipient key, hex).
    pub recipient_id: String,
    /// Unix milliseconds when this envelope was wrapped.
    pub created_ms: u64,
    /// Wrap algorithm (`WRAP_ALGORITHM`).
    pub wrap_algorithm: String,
    /// Master-key generation this envelope unwraps.
    pub generation: u64,
    /// Ephemeral X25519 public key, hex (32 bytes).
    pub ephemeral_public: String,
    /// AEAD ciphertext of the master key, hex (48 bytes for a 32-byte key).
    pub ciphertext: String,
}

impl RecipientEnvelope {
    fn recipient_bytes(&self) -> Result<[u8; 32]> {
        parse_public_key(&self.recipient)
    }

    fn wrapped_key(&self) -> Result<WrappedKey> {
        let ephemeral = hex_decode(&self.ephemeral_public)?;
        if ephemeral.len() != PUBLIC_KEY_LEN {
            return Err(corrupt(format!(
                "envelope {}: ephemeral_public must be {PUBLIC_KEY_LEN} bytes, got {}",
                self.recipient,
                ephemeral.len()
            )));
        }
        let mut eph = [0u8; PUBLIC_KEY_LEN];
        eph.copy_from_slice(&ephemeral);
        Ok(WrappedKey {
            ephemeral_public: eph,
            ciphertext: hex_decode(&self.ciphertext)?,
        })
    }
}

/// An unwrapped vault master key (in memory only).
#[derive(Clone)]
pub struct UnwrappedKey {
    pub master_key: [u8; 32],
    pub recipient: String,
    pub generation: u64,
}

impl fmt::Debug for UnwrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrappedKey")
            .field("recipient", &self.recipient)
            .field("generation", &self.generation)
            .field("master_key", &"<redacted>")
            .finish()
    }
}

impl UnwrappedKey {
    /// The master key as lowercase hex.
    #[must_use]
    pub fn master_key_hex(&self) -> String {
        hex_encode(&self.master_key)
    }
}

/// Outcome of `init` / first `key add`: fresh master key wrapped to
/// the given recipients.
#[derive(Clone, Debug, Serialize)]
pub struct KeyInitReport {
    pub generation: u64,
    pub recipients: Vec<String>,
    /// Total bytes written creating the key state and envelopes.
    pub bytes_written: u64,
    /// Total size of `<vault>/keys/` after the operation.
    pub envelope_bytes: u64,
}

/// Outcome of adding one recipient to an existing (or fresh) key state.
#[derive(Clone, Debug, Serialize)]
pub struct KeyAddReport {
    pub recipient: String,
    pub recipient_id: String,
    pub generation: u64,
    pub recipients: Vec<String>,
    pub bytes_written: u64,
    /// True when the vault had no key state and one was created.
    pub initialized: bool,
}

/// Outcome of `rewrap` / `key remove`: rotation over envelopes only.
#[derive(Clone, Debug, Serialize)]
pub struct KeyRotationReport {
    pub generation: u64,
    pub recipients: Vec<String>,
    /// Total bytes written to `<vault>/keys/` by this rotation — always
    /// tiny, independent of vault size (no slab byte is read or written).
    pub bytes_written: u64,
    /// Total size of `<vault>/keys/` after the rotation.
    pub envelope_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed: Option<String>,
}

/// Metadata for one recipient in a key listing (never key material).
#[derive(Clone, Debug, Serialize)]
pub struct RecipientInfo {
    pub recipient: String,
    pub recipient_id: String,
    pub created_ms: u64,
    pub wrap_algorithm: String,
    pub generation: u64,
    pub envelope_bytes: u64,
}

/// Result of listing the vault's key state.
#[derive(Clone, Debug, Serialize)]
pub struct KeyListing {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aead: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_wrap: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_ms: Option<u64>,
    pub recipients: Vec<RecipientInfo>,
}

fn unwrap_envelope(envelope: &RecipientEnvelope, identity: &RecipientIdentity) -> Result<[u8; 32]> {
    let recipient = envelope.recipient_bytes()?;
    if recipient != identity.public_key() {
        return Err(corrupt(format!(
            "identity {} does not match envelope recipient {}",
            identity.public_key_hex(),
            envelope.recipient
        )));
    }
    let wrapped = envelope.wrapped_key()?;
    let plain = unwrap_key(&identity.secret_bytes(), &wrapped)
        .map_err(|e| corrupt(format!("unwrap failed for {}: {e}", envelope.recipient)))?;
    if plain.len() != MASTER_KEY_LEN {
        return Err(corrupt(format!(
            "unwrapped master key for {} must be {MASTER_KEY_LEN} bytes, got {}",
            envelope.recipient,
            plain.len()
        )));
    }
    let mut master = [0u8; MASTER_KEY_LEN];
    master.copy_from_slice(&plain);
    Ok(master)
}

/// The vault's encrypted key state rooted at `<vault>/keys/`.
pub struct VaultKeyStore {
    vault_dir: PathBuf,
}

impl VaultKeyStore {
    #[must_use]
    pub fn new(vault_dir: &Path) -> Self {
        Self {
            vault_dir: vault_dir.to_path_buf(),
        }
    }

    #[must_use]
    pub fn keys_dir(&self) -> PathBuf {
        self.vault_dir.join(KEYS_DIR)
    }

    #[must_use]
    pub fn state_path(&self) -> PathBuf {
        self.keys_dir().join(STATE_FILE)
    }

    /// Engine envelope file (`<vault>/vault.key`).
    #[must_use]
    pub fn vault_key_path(&self) -> PathBuf {
        self.vault_dir.join(vault_crypto::VAULT_KEY_FILE)
    }

    /// The engine writes `vault.key` with default file permissions;
    /// tighten it to owner-only on Unix. The file carries only wrapped
    /// envelope ciphertext, but it is key material and should not be
    /// world-readable.
    #[cfg(unix)]
    fn restrict_envelope_file(&self) -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let path = self.vault_key_path();
        if path.exists() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Legacy per-recipient JSON envelope path (`keys/<hex>.json`).
    #[must_use]
    pub fn envelope_path(&self, recipient: &[u8; 32]) -> PathBuf {
        self.keys_dir()
            .join(format!("{}.json", hex_encode(recipient)))
    }

    /// The key state, or `None` for an unencrypted (legacy) vault.
    ///
    /// # Errors
    ///
    /// Returns an error if the state file exists but is malformed.
    pub fn state(&self) -> Result<Option<KeyState>> {
        let path = self.state_path();
        if !path.exists() {
            if self.vault_key_path().exists() {
                return Ok(Some(KeyState {
                    version: KEY_SCHEMA_VERSION,
                    aead: AEAD_ALGORITHM.to_string(),
                    key_wrap: WRAP_ALGORITHM.to_string(),
                    generation: 1,
                    created_ms: 0,
                    updated_ms: 0,
                }));
            }
            return Ok(None);
        }
        let text = fs::read_to_string(&path)?;
        let state: KeyState = serde_json::from_str(&text)?;
        if state.version != KEY_SCHEMA_VERSION {
            return Err(corrupt(format!(
                "unsupported key state version {} (supported: {KEY_SCHEMA_VERSION})",
                state.version
            )));
        }
        Ok(Some(state))
    }

    /// Every recipient envelope, sorted by recipient (deterministic
    /// output; no `HashMap` iteration): engine `vault.key` envelopes
    /// when that file exists, otherwise legacy `keys/*.json` files.
    ///
    /// # Errors
    ///
    /// Returns an error if an envelope file is malformed.
    pub fn envelopes(&self) -> Result<Vec<RecipientEnvelope>> {
        if self.vault_key_path().exists() {
            let state = self.state()?;
            let generation = state.as_ref().map_or(1, |s| s.generation);
            let created_ms = state.as_ref().map_or(0, |s| s.created_ms);
            let (_, envelopes) = self.engine_envelopes()?;
            return Ok(envelopes
                .into_iter()
                .map(|envelope| RecipientEnvelope {
                    version: KEY_SCHEMA_VERSION,
                    recipient: hex_encode(&envelope.recipient),
                    recipient_id: recipient_id(&envelope.recipient),
                    created_ms,
                    wrap_algorithm: WRAP_ALGORITHM.to_string(),
                    generation,
                    ephemeral_public: hex_encode(&envelope.wrapped.ephemeral_public),
                    ciphertext: hex_encode(&envelope.wrapped.ciphertext),
                })
                .collect());
        }
        let dir = self.keys_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut files: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name == STATE_FILE
                || name == SIGNERS_FILE
                || !Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                continue;
            }
            files.push(entry.path());
        }
        files.sort();
        let mut out = Vec::with_capacity(files.len());
        for path in files {
            let text = fs::read_to_string(&path)?;
            let envelope: RecipientEnvelope = serde_json::from_str(&text).map_err(|e| {
                corrupt(format!(
                    "envelope {}: {e}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ))
            })?;
            if envelope.version != KEY_SCHEMA_VERSION {
                return Err(corrupt(format!(
                    "envelope {}: unsupported version {}",
                    path.display(),
                    envelope.version
                )));
            }
            out.push(envelope);
        }
        out.sort_by(|a, b| a.recipient.cmp(&b.recipient));
        Ok(out)
    }

    /// Envelopes that unwrap the current master-key generation.
    fn active_envelopes(&self, state: &KeyState) -> Result<Vec<RecipientEnvelope>> {
        let mut out = Vec::new();
        for envelope in self.envelopes()? {
            if envelope.generation == state.generation {
                out.push(envelope);
            }
        }
        Ok(out)
    }

    fn engine_envelopes(&self) -> Result<(u8, Vec<EngineEnvelope>)> {
        let bytes = fs::read(self.vault_key_path())?;
        parse_engine_vault_key(&bytes)
    }

    fn engine_recipients(&self) -> Result<Vec<[u8; 32]>> {
        let (_, envelopes) = self.engine_envelopes()?;
        Ok(envelopes.into_iter().map(|e| e.recipient).collect())
    }

    /// Delete legacy per-recipient JSON envelopes after migrating the
    /// vault to `vault.key`. Leaving stale legacy envelopes behind
    /// would let a later-removed recipient keep unwrapping the master
    /// key.
    fn remove_legacy_envelopes(&self) -> Result<()> {
        let dir = self.keys_dir();
        if !dir.exists() {
            return Ok(());
        }
        let mut paths = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name == STATE_FILE || name == SIGNERS_FILE {
                continue;
            }
            if Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                paths.push(entry.path());
            }
        }
        for path in paths {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }

    /// Write the metadata state file and return its byte size.
    fn write_state(&self, state: &KeyState) -> Result<u64> {
        let state_bytes = serde_json::to_string_pretty(state)?;
        atomic_write_private(&self.state_path(), state_bytes.as_bytes())?;
        Ok(state_bytes.len() as u64)
    }

    /// Total byte size of `vault.key` plus all files under
    /// `<vault>/keys/`.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be read.
    pub fn envelope_bytes(&self) -> Result<u64> {
        let mut total = 0u64;
        let vault_key = self.vault_key_path();
        if vault_key.exists() {
            total += fs::metadata(vault_key)?.len();
        }
        let dir = self.keys_dir();
        if !dir.exists() {
            return Ok(total);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                total += entry.metadata()?.len();
            }
        }
        Ok(total)
    }

    /// Initialize the vault key state: generate a fresh 32-byte master
    /// key and wrap it to each recipient in `<vault>/vault.key`. Error
    /// if keys already exist.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty recipient list, an already-keyed
    /// vault, CSRNG failure, or filesystem failure.
    pub fn init(&self, recipients: &[[u8; 32]], now_ms: u64) -> Result<KeyInitReport> {
        if recipients.is_empty() {
            return Err(corrupt(
                "at least one recipient is required to initialize vault keys",
            ));
        }
        if self.vault_key_path().exists() || self.state_path().exists() {
            return Err(corrupt(
                "vault already has encryption keys; use `limnium key add` or `limnium rewrap`",
            ));
        }
        let mut unique: Vec<[u8; 32]> = recipients.to_vec();
        unique.sort_unstable();
        unique.dedup();

        create_private_dir(&self.keys_dir())?;
        let key = generate_vault_key()?;
        let envelope_len =
            vault_crypto::write_vault_key_envelopes(&self.vault_dir, &key, &unique)? as u64;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let state = KeyState {
            version: KEY_SCHEMA_VERSION,
            aead: AEAD_ALGORITHM.to_string(),
            key_wrap: WRAP_ALGORITHM.to_string(),
            generation: 1,
            created_ms: now_ms,
            updated_ms: now_ms,
        };
        let state_len = self.write_state(&state)?;
        Ok(KeyInitReport {
            generation: state.generation,
            recipients: unique.iter().map(|key| hex_encode(key)).collect(),
            bytes_written: envelope_len + state_len,
            envelope_bytes: self.envelope_bytes()?,
        })
    }

    /// Add a recipient. On an unencrypted vault this initializes key
    /// state with a fresh master key; on an encrypted vault it requires
    /// an existing recipient identity and wraps the same master key to
    /// the new recipient.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is already wrapped to the
    /// recipient, no identity is supplied for an encrypted vault, or
    /// the identity does not unlock the vault.
    pub fn add_recipient(
        &self,
        recipient: &[u8; 32],
        identity: Option<&RecipientIdentity>,
        now_ms: u64,
    ) -> Result<KeyAddReport> {
        if !self.vault_key_path().exists() && !self.state_path().exists() {
            let init = self.init(&[*recipient], now_ms)?;
            return Ok(KeyAddReport {
                recipient: hex_encode(recipient),
                recipient_id: recipient_id(recipient),
                generation: init.generation,
                recipients: init.recipients,
                bytes_written: init.bytes_written,
                initialized: true,
            });
        }
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has encryption keys but no key state"))?;
        let legacy = !self.vault_key_path().exists();
        let identity = identity.ok_or_else(|| {
            corrupt(
                "adding a recipient to an encrypted vault requires --identity (or $LIMNIUM_IDENTITY)",
            )
        })?;
        let (existing, key) = if legacy {
            let active = self.active_envelopes(&state)?;
            let unwrapped = Self::unwrap_with_state(&state, &active, identity)?;
            let existing = active
                .iter()
                .map(RecipientEnvelope::recipient_bytes)
                .collect::<Result<Vec<_>>>()?;
            let key = VaultKey::from_master(unwrapped.master_key, AEAD_XCHACHA20_POLY1305)?;
            (existing, key)
        } else {
            let existing = self.engine_recipients()?;
            let key =
                vault_crypto::load_vault_key_with_identity(&self.vault_dir, &identity.keypair())?;
            (existing, key)
        };
        if existing.iter().any(|r| r == recipient) {
            return Err(corrupt(format!(
                "recipient {} is already wrapped in this vault",
                hex_encode(recipient)
            )));
        }
        let mut recipients = existing;
        recipients.push(*recipient);
        recipients.sort_unstable();
        recipients.dedup();
        let envelope_len =
            vault_crypto::write_vault_key_envelopes(&self.vault_dir, &key, &recipients)? as u64;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        let mut updated = state.clone();
        updated.updated_ms = now_ms;
        let state_len = self.write_state(&updated)?;
        Ok(KeyAddReport {
            recipient: hex_encode(recipient),
            recipient_id: recipient_id(recipient),
            generation: state.generation,
            recipients: recipients.iter().map(|key| hex_encode(key)).collect(),
            bytes_written: envelope_len + state_len,
            initialized: false,
        })
    }

    /// Unwrap the current vault master key with `identity`.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no key state, the identity
    /// is not a current recipient, or the envelope fails to unwrap.
    pub fn unwrap(&self, identity: &RecipientIdentity) -> Result<UnwrappedKey> {
        if self.vault_key_path().exists() {
            let state = self.state()?;
            let generation = state.as_ref().map_or(1, |s| s.generation);
            let (aead_id, envelopes) = self.engine_envelopes()?;
            let public = identity.public_key();
            let envelope = envelopes
                .iter()
                .find(|e| e.recipient == public)
                .ok_or_else(|| {
                    corrupt(format!(
                        "identity {} is not a recipient of this vault",
                        identity.public_key_hex()
                    ))
                })?;
            let plain = unwrap_key(&identity.secret_bytes(), &envelope.wrapped).map_err(|e| {
                corrupt(format!(
                    "unwrap failed for {}: {e}",
                    identity.public_key_hex()
                ))
            })?;
            if plain.len() != MASTER_KEY_LEN {
                return Err(corrupt(format!(
                    "unwrapped master key for {} must be {MASTER_KEY_LEN} bytes, got {}",
                    identity.public_key_hex(),
                    plain.len()
                )));
            }
            let mut master_key = [0u8; MASTER_KEY_LEN];
            master_key.copy_from_slice(&plain);
            // Validate the AEAD id exactly like the engine helper.
            let _ = VaultKey::from_master(master_key, aead_id)?;
            return Ok(UnwrappedKey {
                master_key,
                recipient: identity.public_key_hex(),
                generation,
            });
        }
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys (unencrypted vault)"))?;
        let active = self.active_envelopes(&state)?;
        Self::unwrap_with_state(&state, &active, identity)
    }

    /// Load the engine [`VaultKey`] for an encrypted vault with
    /// `identity`. Uses the engine `vault.key` helper when the engine
    /// envelope file is present; legacy per-recipient JSON envelopes
    /// are read and converted in memory for compatibility.
    ///
    /// # Errors
    ///
    /// Returns an error for an unencrypted vault or an identity that
    /// matches no envelope.
    pub fn load_vault_key(&self, identity: &RecipientIdentity) -> Result<VaultKey> {
        if self.vault_key_path().exists() {
            return vault_crypto::load_vault_key_with_identity(
                &self.vault_dir,
                &identity.keypair(),
            )
            .map_err(VaultError::from);
        }
        if self.state_path().exists() {
            let unwrapped = self.unwrap(identity)?;
            return VaultKey::from_master(unwrapped.master_key, AEAD_XCHACHA20_POLY1305)
                .map_err(VaultError::from);
        }
        Err(corrupt("vault has no encryption keys (unencrypted vault)"))
    }

    fn unwrap_with_state(
        state: &KeyState,
        active: &[RecipientEnvelope],
        identity: &RecipientIdentity,
    ) -> Result<UnwrappedKey> {
        let public = identity.public_key();
        let envelope = active
            .iter()
            .find(|envelope| envelope.recipient_bytes().is_ok_and(|r| r == public))
            .ok_or_else(|| {
                corrupt(format!(
                    "identity {} is not a recipient of this vault",
                    identity.public_key_hex()
                ))
            })?;
        let master_key = unwrap_envelope(envelope, identity)?;
        Ok(UnwrappedKey {
            master_key,
            recipient: identity.public_key_hex(),
            generation: state.generation,
        })
    }

    /// Cheap rotation: rewrap the vault key envelopes to the current
    /// recipients using `identity` to unwrap the existing master key.
    /// The master key itself is preserved (previously sealed drops stay
    /// readable), only the tiny envelope file and metadata change —
    /// never slab bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys or `identity` is not
    /// a current recipient.
    pub fn rewrap(&self, identity: &RecipientIdentity, now_ms: u64) -> Result<KeyRotationReport> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium init --recipient` or `limnium key add`",
            )
        })?;
        let legacy = !self.vault_key_path().exists();
        let (recipients, envelope_len) = if legacy {
            let active = self.active_envelopes(&state)?;
            if active.is_empty() {
                return Err(corrupt("vault key state has no recipient envelopes"));
            }
            let unwrapped = Self::unwrap_with_state(&state, &active, identity)?;
            let mut recipients = active
                .iter()
                .map(RecipientEnvelope::recipient_bytes)
                .collect::<Result<Vec<_>>>()?;
            recipients.sort_unstable();
            recipients.dedup();
            let key = VaultKey::from_master(unwrapped.master_key, AEAD_XCHACHA20_POLY1305)?;
            let len =
                vault_crypto::write_vault_key_envelopes(&self.vault_dir, &key, &recipients)? as u64;
            self.remove_legacy_envelopes()?;
            (recipients, len)
        } else {
            let mut recipients = self.engine_recipients()?;
            if recipients.is_empty() {
                return Err(corrupt("vault key state has no recipient envelopes"));
            }
            recipients.sort_unstable();
            recipients.dedup();
            let len = vault_crypto::rewrap_vault_key_envelopes(
                &self.vault_dir,
                &identity.keypair(),
                &recipients,
            )? as u64;
            (recipients, len)
        };
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        self.finish_rotation(&state, &recipients, now_ms, None, envelope_len)
    }

    /// Remove a recipient and rewrap the remaining envelopes so the
    /// removed recipient can no longer unwrap anything. Rewrites only
    /// the tiny envelope files; refuses to remove the last recipient.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys, the recipient is
    /// absent, `identity` is not a current recipient, or the recipient
    /// is the last one.
    pub fn remove_recipient(
        &self,
        recipient: &[u8; 32],
        identity: &RecipientIdentity,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let legacy = !self.vault_key_path().exists();
        let target = hex_encode(recipient);
        let (active, legacy_master) = if legacy {
            let active = self.active_envelopes(&state)?;
            let unwrapped = Self::unwrap_with_state(&state, &active, identity)?;
            let recipients = active
                .iter()
                .map(RecipientEnvelope::recipient_bytes)
                .collect::<Result<Vec<_>>>()?;
            (recipients, Some(unwrapped.master_key))
        } else {
            let _ =
                vault_crypto::load_vault_key_with_identity(&self.vault_dir, &identity.keypair())?;
            (self.engine_recipients()?, None)
        };
        if !active.iter().any(|key| key == recipient) {
            return Err(corrupt(format!(
                "recipient {target} is not wrapped in this vault"
            )));
        }
        let mut remaining: Vec<[u8; 32]> =
            active.into_iter().filter(|key| key != recipient).collect();
        if remaining.is_empty() {
            return Err(corrupt(
                "refusing to remove the last recipient: the vault master key would be unrecoverable",
            ));
        }
        remaining.sort_unstable();
        remaining.dedup();
        let envelope_len = if let Some(master) = legacy_master {
            let key = VaultKey::from_master(master, AEAD_XCHACHA20_POLY1305)?;
            let len =
                vault_crypto::write_vault_key_envelopes(&self.vault_dir, &key, &remaining)? as u64;
            self.remove_legacy_envelopes()?;
            len
        } else {
            vault_crypto::rewrap_vault_key_envelopes(
                &self.vault_dir,
                &identity.keypair(),
                &remaining,
            )? as u64
        };
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        self.finish_rotation(&state, &remaining, now_ms, Some(target), envelope_len)
    }

    fn finish_rotation(
        &self,
        state: &KeyState,
        recipients: &[[u8; 32]],
        now_ms: u64,
        removed: Option<String>,
        envelope_len: u64,
    ) -> Result<KeyRotationReport> {
        let generation = state.generation + 1;
        let new_state = KeyState {
            version: KEY_SCHEMA_VERSION,
            aead: state.aead.clone(),
            key_wrap: state.key_wrap.clone(),
            generation,
            created_ms: state.created_ms,
            updated_ms: now_ms,
        };
        let state_len = self.write_state(&new_state)?;
        Ok(KeyRotationReport {
            generation,
            recipients: recipients.iter().map(|key| hex_encode(key)).collect(),
            bytes_written: envelope_len + state_len,
            envelope_bytes: self.envelope_bytes()?,
            removed,
        })
    }

    /// Public listing of key metadata (recipients, timestamps, wrap
    /// algorithm, generation) — never key material.
    ///
    /// # Errors
    ///
    /// Returns an error if the key state or an envelope is malformed.
    pub fn list(&self) -> Result<KeyListing> {
        let Some(state) = self.state()? else {
            return Ok(KeyListing {
                enabled: false,
                generation: None,
                aead: None,
                key_wrap: None,
                created_ms: None,
                updated_ms: None,
                recipients: Vec::new(),
            });
        };
        let recipients: Vec<RecipientInfo> = if self.vault_key_path().exists() {
            self.engine_recipients()?
                .into_iter()
                .map(|recipient| RecipientInfo {
                    recipient: hex_encode(&recipient),
                    recipient_id: recipient_id(&recipient),
                    created_ms: state.created_ms,
                    wrap_algorithm: WRAP_ALGORITHM.to_string(),
                    generation: state.generation,
                    envelope_bytes: ENVELOPE_RECORD_LEN,
                })
                .collect()
        } else {
            self.active_envelopes(&state)?
                .iter()
                .map(|envelope| RecipientInfo {
                    recipient: envelope.recipient.clone(),
                    recipient_id: envelope.recipient_id.clone(),
                    created_ms: envelope.created_ms,
                    wrap_algorithm: envelope.wrap_algorithm.clone(),
                    generation: envelope.generation,
                    envelope_bytes: serde_json::to_string_pretty(envelope)
                        .map_or(0, |text| text.len() as u64),
                })
                .collect()
        };
        Ok(KeyListing {
            enabled: true,
            generation: Some(state.generation),
            aead: Some(state.aead),
            key_wrap: Some(state.key_wrap),
            created_ms: Some(state.created_ms),
            updated_ms: Some(state.updated_ms),
            recipients,
        })
    }
}
