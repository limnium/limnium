//! Vault key model: one 32-byte vault master key wrapped to N
//! recipients (X25519 or hybrid `MLKEM768-X25519`), cheap rotation over
//! the tiny envelope files only, and manifest signatures (Ed25519
//! default; opt-in ML-DSA-65 profile, #218).
//!
//! On-disk layout:
//!
//! ```text
//! vault.key             engine envelope file (`limnifs_core::vault_crypto`):
//!                       LVKE header + one record per recipient, version 1
//!                       (X25519), 2 (hybrid X25519+ML-KEM-768) or 3 (mixed)
//! keys/state.json       public metadata: AEAD/key-wrap names, generation, timestamps
//! keys/signers.json     pinned signer public keys (Ed25519 bare hex; ML-DSA
//!                       scheme-prefixed `ml-dsa-65:<hex>`) trusted for signatures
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
//! Rotation (`rewrap`, `key remove`, `key rotate --pq`) rewraps only
//! the tiny `vault.key` envelopes — never slab bytes and never the
//! master key itself (the same master key must keep opening previously
//! sealed drops). The generation counter is bumped in
//! `keys/state.json`; removed recipients lose their envelope and can no
//! longer unwrap.
//!
//! Post-quantum envelopes (#218): hybrid recipients use the engine's
//! `MLKEM768-X25519` KEM (envelope version 2, all-hybrid; version 3
//! mixes classical X25519 and hybrid recipients in one file). A
//! version-2/3 hybrid envelope is rejected with a clean version error
//! by an X25519-only identity or an old reader; defaults stay v1
//! X25519 until the operator runs `limnium key rotate --pq`.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use limnifs_core::external_key::{
    ExternalKeyAlgorithm, ExternalKeyHandle as _, ExternalKeyRecipient, KEY_REFERENCE_MAX_LEN,
};
use limnifs_core::key_wrap::{unwrap_key, KeyPair, WrappedKey};
use limnifs_core::key_wrap_pq::{
    unwrap_key_hybrid, HybridKeyPair, HybridPublicKey, HybridWrappedKey, HYBRID_ENCAPS_KEY_LEN,
    HYBRID_KEM_CIPHERTEXT_LEN,
};
use limnifs_core::signing::{
    self, ManifestSignature, PrivateKeyMaterial, SignScheme, SigningKeyPair,
};
use limnifs_core::vault_crypto::{self, VaultKey};
use serde::{Deserialize, Serialize};

use crate::cnsa2::{self, Cnsa2Record, MlKem1024KeyPair};
use crate::error::{Result, VaultError};
use crate::externalkeys::ExternalSignerRecord;
use crate::keycustody::{
    self, CustodyHandle, CustodyState, HardwareKeyBackend, HardwareProvider, SOFTWARE_PROVIDER,
};

/// Length of the vault master key in bytes.
pub const MASTER_KEY_LEN: usize = 32;
/// Length of an X25519 public/secret key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of a hybrid `MLKEM768-X25519` encapsulation key
/// (`ek_PQ || ek_T`, 1216 bytes).
pub const HYBRID_PUBLIC_KEY_LEN: usize = HYBRID_ENCAPS_KEY_LEN;
/// Directory (under the vault root) holding key state and envelopes.
pub const KEYS_DIR: &str = "keys";
/// Envelope/state schema version.
pub const KEY_SCHEMA_VERSION: u32 = 1;
/// AEAD algorithm name recorded in key metadata.
pub const AEAD_ALGORITHM: &str = "xchacha20-poly1305";
/// Key-wrap algorithm name recorded in envelope metadata for v1 X25519
/// envelopes.
pub const WRAP_ALGORITHM: &str = "x25519-hkdf-sha256-xchacha20-poly1305";
/// Key-wrap algorithm name for hybrid X25519 + ML-KEM-768 (v2) envelopes.
pub const PQ_WRAP_ALGORITHM: &str = "mlkem768-x25519-hkdf-sha256-xchacha20-poly1305";
/// Key-wrap algorithm name for mixed v3 envelopes (X25519 and hybrid
/// recipients in one `vault.key`).
pub const MIXED_WRAP_ALGORITHM: &str = "mixed-x25519-mlkem768-hkdf-sha256-xchacha20-poly1305";
/// Identity-file algorithm name for X25519 recipients.
pub const IDENTITY_ALGORITHM_X25519: &str = "x25519";
/// Identity-file algorithm name for hybrid `MLKEM768-X25519` recipients.
pub const IDENTITY_ALGORITHM_HYBRID: &str = "mlkem768-x25519";

/// Recovery guidance included in custody status reports.
const CUSTODY_RECOVERY_NOTE: &str =
    "threshold recovery shares restore the master key without the hardware; re-run `limnium keys bind` after recovery";

const STATE_FILE: &str = "state.json";
const SIGNERS_FILE: &str = "signers.json";
const RECIPIENT_ID_BYTES: usize = 8;
const ENVELOPE_MAGIC: &[u8; 4] = b"LVKE";
/// Envelope-file version byte: X25519-only (v1) envelopes.
const ENVELOPE_VERSION_V1: u8 = 1;
/// Envelope-file version byte: hybrid X25519 + ML-KEM-768 (v2) envelopes.
const ENVELOPE_VERSION_HYBRID: u8 = 2;
/// Envelope-file version byte: mixed-algorithm (v3) envelopes.
const ENVELOPE_VERSION_MIXED: u8 = 3;
/// Envelope-file version byte: CNSA 2.0 ML-KEM-1024 (v4) envelopes.
const ENVELOPE_VERSION_CNSA2: u8 = cnsa2::CNSA2_ENVELOPE_VERSION;
const ENVELOPE_HEADER_LEN: usize = 4 + 1 + 1 + 4;
const ENVELOPE_RECORD_FIXED: usize = 32 + 32 + 4;
/// Recipient key-wrap algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RecipientAlgorithm {
    /// Classical X25519 (v1 envelopes).
    X25519,
    /// Hybrid `MLKEM768-X25519` (v2 envelopes; FIPS 203 ML-KEM-768 +
    /// X25519 under the `MLKEM768-X25519` combiner).
    MlKem768X25519,
    /// CNSA 2.0 `ML-KEM-1024` (v4 envelopes; FIPS 203 category 5 with
    /// HKDF-SHA-384 and AES-256-GCM).
    MlKem1024,
}

impl RecipientAlgorithm {
    /// Identity-file / metadata algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519 => IDENTITY_ALGORITHM_X25519,
            Self::MlKem768X25519 => IDENTITY_ALGORITHM_HYBRID,
            Self::MlKem1024 => cnsa2::CNSA2_IDENTITY_ALGORITHM,
        }
    }

    /// Wrap algorithm name recorded in key listings.
    #[must_use]
    pub const fn wrap_algorithm(self) -> &'static str {
        match self {
            Self::X25519 => WRAP_ALGORITHM,
            Self::MlKem768X25519 => PQ_WRAP_ALGORITHM,
            Self::MlKem1024 => cnsa2::CNSA2_WRAP_ALGORITHM,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            IDENTITY_ALGORITHM_X25519 => Some(Self::X25519),
            IDENTITY_ALGORITHM_HYBRID => Some(Self::MlKem768X25519),
            cnsa2::CNSA2_IDENTITY_ALGORITHM => Some(Self::MlKem1024),
            _ => None,
        }
    }
}

/// A recipient public key: classical X25519 (32 bytes) or hybrid
/// `MLKEM768-X25519` (1216-byte encapsulation key `ek_PQ || ek_T`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientKey {
    /// Classical X25519 public key.
    X25519([u8; 32]),
    /// Hybrid `MLKEM768-X25519` encapsulation key.
    MlKem768X25519(Box<HybridPublicKey>),
    /// CNSA 2.0 ML-KEM-1024 encapsulation key (1568 bytes).
    MlKem1024(Box<[u8; cnsa2::MLKEM1024_ENCAPS_KEY_LEN]>),
}

impl RecipientKey {
    /// Parse a recipient public key from hex: optional `x25519:` or
    /// `mlkem768-x25519:` prefix, or bare hex classified by length
    /// (32 bytes X25519, 1216 bytes hybrid).
    ///
    /// # Errors
    ///
    /// Returns an error for malformed hex, an unsupported length, or an
    /// invalid ML-KEM-768 encapsulation key.
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let (algorithm, hex_part) = if let Some(rest) = trimmed.strip_prefix("x25519:") {
            (Some(RecipientAlgorithm::X25519), rest)
        } else if let Some(rest) = trimmed.strip_prefix("mlkem768-x25519:") {
            (Some(RecipientAlgorithm::MlKem768X25519), rest)
        } else if let Some(rest) = trimmed.strip_prefix("ml-kem-1024:") {
            (Some(RecipientAlgorithm::MlKem1024), rest)
        } else {
            (None, trimmed)
        };
        let bytes = hex_decode(hex_part)?;
        match (algorithm, bytes.len()) {
            (Some(RecipientAlgorithm::X25519) | None, 32) => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                Ok(Self::X25519(out))
            }
            (Some(RecipientAlgorithm::MlKem768X25519) | None, HYBRID_PUBLIC_KEY_LEN) => {
                let key = HybridPublicKey::from_bytes(&bytes)
                    .map_err(|e| corrupt(format!("hybrid recipient public key: {e}")))?;
                Ok(Self::MlKem768X25519(Box::new(key)))
            }
            (Some(RecipientAlgorithm::MlKem1024) | None, cnsa2::MLKEM1024_ENCAPS_KEY_LEN) => {
                let key = cnsa2::validate_public_key(&bytes)?;
                Ok(Self::MlKem1024(Box::new(key)))
            }
            (_, len) => Err(corrupt(format!(
                "recipient public key must be {PUBLIC_KEY_LEN} bytes (x25519), \
                 {HYBRID_PUBLIC_KEY_LEN} bytes (mlkem768-x25519), or \
                 {} bytes (ml-kem-1024), got {len} bytes",
                cnsa2::MLKEM1024_ENCAPS_KEY_LEN
            ))),
        }
    }

    /// Algorithm of this recipient key.
    #[must_use]
    pub const fn algorithm(&self) -> RecipientAlgorithm {
        match self {
            Self::X25519(_) => RecipientAlgorithm::X25519,
            Self::MlKem768X25519(_) => RecipientAlgorithm::MlKem768X25519,
            Self::MlKem1024(_) => RecipientAlgorithm::MlKem1024,
        }
    }

    /// Raw public-key bytes (`32` X25519, `1216` hybrid).
    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::X25519(key) => key.to_vec(),
            Self::MlKem768X25519(key) => key.to_bytes().to_vec(),
            Self::MlKem1024(key) => key.as_slice().to_vec(),
        }
    }

    /// Lowercase hex of [`Self::public_key_bytes`].
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.public_key_bytes())
    }

    /// Short display id (first 8 bytes of the public key, hex).
    #[must_use]
    pub fn recipient_id(&self) -> String {
        recipient_id(self)
    }

    /// The X25519 public key, when this is a classical recipient.
    #[must_use]
    pub fn x25519_bytes(&self) -> Option<[u8; 32]> {
        match self {
            Self::X25519(key) => Some(*key),
            Self::MlKem768X25519(_) | Self::MlKem1024(_) => None,
        }
    }

    /// The hybrid encapsulation key, when this is a hybrid recipient.
    #[must_use]
    pub fn hybrid(&self) -> Option<&HybridPublicKey> {
        match self {
            Self::X25519(_) | Self::MlKem1024(_) => None,
            Self::MlKem768X25519(key) => Some(key.as_ref()),
        }
    }

    fn sort_key(&self) -> Vec<u8> {
        self.public_key_bytes()
    }
}

/// One wrapped recipient key inside a parsed `vault.key` file.
#[derive(Clone, Debug)]
enum EngineWrap {
    X25519(WrappedKey),
    Hybrid(HybridWrappedKey),
    /// CNSA 2.0 ML-KEM-1024 record (version 4 envelopes, #292).
    Cnsa2(Cnsa2Record),
}

/// One recipient envelope parsed from the engine `vault.key` file (any
/// envelope version).
#[derive(Clone, Debug)]
struct EngineEnvelope {
    recipient: RecipientKey,
    wrapped: EngineWrap,
    /// Non-secret external-key reference (version 3 only; `None` for
    /// product-written vaults).
    key_reference: Option<String>,
    /// True when parsed from a version-3 mixed record (the record
    /// carries the algorithm id and reference length prefix).
    mixed: bool,
}

/// A recipient entry carried through envelope rewrites: the key plus
/// any version-3 external key reference to preserve.
#[derive(Clone, Debug)]
struct RecipientEntry {
    key: RecipientKey,
    key_reference: Option<String>,
}

impl EngineEnvelope {
    fn into_entry(self) -> RecipientEntry {
        RecipientEntry {
            key: self.recipient,
            key_reference: self.key_reference,
        }
    }

    fn algorithm(&self) -> RecipientAlgorithm {
        self.recipient.algorithm()
    }

    /// Serialized size of this recipient record (excluding the 42-byte
    /// header and 32-byte trailing checksum).
    fn record_len(&self) -> u64 {
        let (public_len, transcript_len, wrapped_len, fixed_prefix) = match &self.wrapped {
            EngineWrap::X25519(wrapped) => {
                (PUBLIC_KEY_LEN, PUBLIC_KEY_LEN, wrapped.ciphertext.len(), 4)
            }
            EngineWrap::Hybrid(wrapped) => (
                HYBRID_ENCAPS_KEY_LEN,
                HYBRID_KEM_CIPHERTEXT_LEN,
                wrapped.ciphertext.len(),
                4,
            ),
            EngineWrap::Cnsa2(record) => {
                return record.record_len();
            }
        };
        let ref_len = self.key_reference.as_ref().map_or(0, String::len);
        if self.mixed {
            // Version 3 record: alg(1) + ref_len(2) + ref + public_key +
            // transcript + wrapped_len(4) + wrapped.
            (1 + 2 + ref_len + public_len + transcript_len + 4 + wrapped_len) as u64
        } else {
            // v1/v2 record: public/ek + transcript + len(4) + wrapped.
            (fixed_prefix + public_len + transcript_len + wrapped_len) as u64
        }
    }
}

fn read_le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn read_le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// Parse `<vault>/vault.key` bytes using the engine's documented LVKE
/// layout (versions 1 X25519, 2 hybrid X25519+ML-KEM-768, 3 mixed;
/// checksum verified with BLAKE3). Kept in the product so recipient
/// listing, `key unwrap` hex output, and clean version errors do not
/// need key material; envelope writes go through the engine helpers.
#[allow(clippy::too_many_lines)]
fn parse_engine_vault_key(bytes: &[u8]) -> Result<(u8, u8, Vec<EngineEnvelope>)> {
    if bytes.len() < ENVELOPE_HEADER_LEN + 32 || &bytes[..4] != ENVELOPE_MAGIC {
        return Err(corrupt("vault.key: bad magic or truncated header"));
    }
    let version = bytes[4];
    if !matches!(
        version,
        ENVELOPE_VERSION_V1
            | ENVELOPE_VERSION_HYBRID
            | ENVELOPE_VERSION_MIXED
            | ENVELOPE_VERSION_CNSA2
    ) {
        return Err(corrupt(format!(
            "vault.key: unsupported envelope version {version} (supported: 1 X25519, \
             2 hybrid X25519 + ML-KEM-768, 3 mixed, 4 CNSA 2.0 ML-KEM-1024)"
        )));
    }
    if version == ENVELOPE_VERSION_CNSA2 {
        let (aead_id, records) = cnsa2::parse_vault_key_v4(bytes)?;
        let envelopes = records
            .into_iter()
            .map(|record| {
                let public: [u8; cnsa2::MLKEM1024_ENCAPS_KEY_LEN] = record
                    .public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| corrupt("vault.key: malformed ML-KEM-1024 recipient key"))?;
                Ok(EngineEnvelope {
                    recipient: RecipientKey::MlKem1024(Box::new(public)),
                    key_reference: record.key_reference.clone(),
                    wrapped: EngineWrap::Cnsa2(record),
                    mixed: true,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok((version, aead_id, envelopes));
    }
    let body_len = bytes.len() - 32;
    let actual = limnifs_core::hash_section(&bytes[..body_len]);
    if actual.as_slice() != &bytes[body_len..] {
        return Err(corrupt("vault.key: checksum mismatch"));
    }
    let aead_id = bytes[5];
    let count = read_le_u32(&bytes[6..10]) as usize;
    let min_record = if version == ENVELOPE_VERSION_MIXED {
        1 + 2
    } else {
        ENVELOPE_RECORD_FIXED
    };
    if count > (body_len - ENVELOPE_HEADER_LEN) / min_record {
        return Err(corrupt("vault.key: recipient count exceeds file length"));
    }
    let mut pos = ENVELOPE_HEADER_LEN;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let envelope = match version {
            ENVELOPE_VERSION_V1 => parse_v1_record(bytes, &mut pos, body_len)?,
            ENVELOPE_VERSION_HYBRID => parse_hybrid_record(bytes, &mut pos, body_len)?,
            _ => parse_mixed_record(bytes, &mut pos, body_len)?,
        };
        out.push(envelope);
    }
    if pos != body_len {
        return Err(corrupt("vault.key: trailing bytes after envelopes"));
    }
    Ok((version, aead_id, out))
}

fn take_slice<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    len: usize,
    body_len: usize,
    what: &str,
) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| corrupt(format!("vault.key: {what} length overflow")))?;
    if end > body_len {
        return Err(corrupt(format!("vault.key: truncated {what}")));
    }
    let slice = &bytes[*pos..end];
    *pos = end;
    Ok(slice)
}

fn take_wrapped_len(bytes: &[u8], pos: &mut usize, body_len: usize) -> Result<usize> {
    let raw = take_slice(bytes, pos, 4, body_len, "wrapped key length")?;
    usize::try_from(read_le_u32(raw))
        .map_err(|_| corrupt("vault.key: wrapped key length exceeds usize"))
}

fn parse_v1_record(bytes: &[u8], pos: &mut usize, body_len: usize) -> Result<EngineEnvelope> {
    let recipient_slice = take_slice(bytes, pos, 32, body_len, "envelope")?;
    let mut recipient = [0u8; 32];
    recipient.copy_from_slice(recipient_slice);
    let ephemeral_slice = take_slice(bytes, pos, 32, body_len, "envelope")?;
    let mut ephemeral_public = [0u8; 32];
    ephemeral_public.copy_from_slice(ephemeral_slice);
    let len = take_wrapped_len(bytes, pos, body_len)?;
    let ciphertext = take_slice(bytes, pos, len, body_len, "wrapped key")?.to_vec();
    Ok(EngineEnvelope {
        recipient: RecipientKey::X25519(recipient),
        wrapped: EngineWrap::X25519(WrappedKey {
            ephemeral_public,
            ciphertext,
        }),
        key_reference: None,
        mixed: false,
    })
}

fn parse_hybrid_record(bytes: &[u8], pos: &mut usize, body_len: usize) -> Result<EngineEnvelope> {
    let ek_slice = take_slice(
        bytes,
        pos,
        HYBRID_ENCAPS_KEY_LEN,
        body_len,
        "hybrid envelope",
    )?;
    let recipient = HybridPublicKey::from_bytes(ek_slice)
        .map_err(|e| corrupt(format!("vault.key: hybrid recipient key: {e}")))?;
    let kem_ciphertext = take_slice(
        bytes,
        pos,
        HYBRID_KEM_CIPHERTEXT_LEN,
        body_len,
        "hybrid KEM ciphertext",
    )?
    .to_vec();
    let len = take_wrapped_len(bytes, pos, body_len)?;
    let ciphertext = take_slice(bytes, pos, len, body_len, "wrapped key")?.to_vec();
    Ok(EngineEnvelope {
        recipient: RecipientKey::MlKem768X25519(Box::new(recipient)),
        wrapped: EngineWrap::Hybrid(HybridWrappedKey {
            kem_ciphertext,
            ciphertext,
        }),
        key_reference: None,
        mixed: false,
    })
}

/// Parse one version-3 mixed record:
/// `alg u8 | ref_len u16 LE | ref | public_key | transcript |
/// wrapped_len u32 LE | wrapped`.
fn parse_mixed_record(bytes: &[u8], pos: &mut usize, body_len: usize) -> Result<EngineEnvelope> {
    let alg_slice = take_slice(bytes, pos, 1, body_len, "mixed envelope record")?;
    let algorithm = match alg_slice[0] {
        1 => ExternalKeyAlgorithm::X25519,
        2 => ExternalKeyAlgorithm::MlKem768X25519,
        other => {
            return Err(corrupt(format!(
                "vault.key: mixed envelope record has unknown algorithm id {other}"
            )))
        }
    };
    let ref_len_slice = take_slice(bytes, pos, 2, body_len, "mixed envelope record")?;
    let ref_len = usize::from(read_le_u16(ref_len_slice));
    if ref_len > KEY_REFERENCE_MAX_LEN {
        return Err(corrupt(format!(
            "vault.key: key reference must be at most {KEY_REFERENCE_MAX_LEN} bytes, got {ref_len}"
        )));
    }
    let ref_slice = take_slice(bytes, pos, ref_len, body_len, "mixed envelope record")?;
    let key_reference = if ref_len == 0 {
        None
    } else {
        Some(
            std::str::from_utf8(ref_slice)
                .map_err(|_| corrupt("vault.key: key reference is not valid UTF-8"))?
                .to_owned(),
        )
    };
    match algorithm {
        ExternalKeyAlgorithm::X25519 => {
            let pk = take_slice(bytes, pos, 32, body_len, "mixed envelope record")?;
            let mut recipient = [0u8; 32];
            recipient.copy_from_slice(pk);
            let eph = take_slice(bytes, pos, 32, body_len, "mixed envelope record")?;
            let mut ephemeral_public = [0u8; 32];
            ephemeral_public.copy_from_slice(eph);
            let len = take_wrapped_len(bytes, pos, body_len)?;
            let ciphertext = take_slice(bytes, pos, len, body_len, "wrapped key")?.to_vec();
            Ok(EngineEnvelope {
                recipient: RecipientKey::X25519(recipient),
                wrapped: EngineWrap::X25519(WrappedKey {
                    ephemeral_public,
                    ciphertext,
                }),
                key_reference,
                mixed: true,
            })
        }
        ExternalKeyAlgorithm::MlKem768X25519 => {
            let ek = take_slice(
                bytes,
                pos,
                HYBRID_ENCAPS_KEY_LEN,
                body_len,
                "mixed envelope record",
            )?;
            let recipient = HybridPublicKey::from_bytes(ek)
                .map_err(|e| corrupt(format!("vault.key: hybrid recipient key: {e}")))?;
            let kem_ciphertext = take_slice(
                bytes,
                pos,
                HYBRID_KEM_CIPHERTEXT_LEN,
                body_len,
                "mixed envelope record",
            )?
            .to_vec();
            let len = take_wrapped_len(bytes, pos, body_len)?;
            let ciphertext = take_slice(bytes, pos, len, body_len, "wrapped key")?.to_vec();
            Ok(EngineEnvelope {
                recipient: RecipientKey::MlKem768X25519(Box::new(recipient)),
                wrapped: EngineWrap::Hybrid(HybridWrappedKey {
                    kem_ciphertext,
                    ciphertext,
                }),
                key_reference,
                mixed: true,
            })
        }
        other => Err(corrupt(format!(
            "vault.key: mixed envelope record has unsupported algorithm {}",
            other.name()
        ))),
    }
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

/// Parse a classical X25519 recipient public key from hex (an optional
/// `x25519:` prefix is accepted). Hybrid `mlkem768-x25519` keys are
/// parsed by [`parse_recipient_key`].
///
/// # Errors
///
/// Returns an error for malformed hex or a wrong length.
pub fn parse_public_key(text: &str) -> Result<[u8; 32]> {
    match RecipientKey::parse(text)? {
        RecipientKey::X25519(key) => Ok(key),
        RecipientKey::MlKem768X25519(_) | RecipientKey::MlKem1024(_) => Err(corrupt(format!(
            "recipient public key must be {PUBLIC_KEY_LEN} bytes ({} hex chars); \
             this is a post-quantum recipient key — use `parse_recipient_key`",
            PUBLIC_KEY_LEN * 2
        ))),
    }
}

/// Parse a recipient public key (classical X25519 or hybrid
/// `MLKEM768-X25519`) from hex, with an optional `x25519:` /
/// `mlkem768-x25519:` prefix or bare hex classified by length.
///
/// # Errors
///
/// Returns an error for malformed hex, an unsupported length, or an
/// invalid ML-KEM-768 encapsulation key.
pub fn parse_recipient_key(text: &str) -> Result<RecipientKey> {
    RecipientKey::parse(text)
}

/// Short display id of a recipient public key (first 8 bytes, hex).
#[must_use]
pub fn recipient_id(public: &RecipientKey) -> String {
    let bytes = public.public_key_bytes();
    hex_encode(&bytes[..RECIPIENT_ID_BYTES.min(bytes.len())])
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

#[derive(Clone)]
enum RecipientIdentityInner {
    X25519([u8; 32]),
    MlKem768X25519(Box<HybridKeyPair>),
    MlKem1024(Box<MlKem1024KeyPair>),
}

/// Recipient identity: X25519 (default) or hybrid `MLKEM768-X25519`.
/// The secret stays with the user.
#[derive(Clone)]
pub struct RecipientIdentity {
    inner: RecipientIdentityInner,
}

impl fmt::Debug for RecipientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientIdentity")
            .field("algorithm", &self.algorithm().as_str())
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
    /// Generate a fresh classical X25519 identity from the OS CSPRNG
    /// (the default, unchanged).
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source fails.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_secret_bytes(random_32()?))
    }

    /// Generate a fresh hybrid `MLKEM768-X25519` identity from the OS
    /// CSPRNG (the PQ post-quantum recipient path, `key generate --pq`).
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source fails.
    pub fn generate_pq() -> Result<Self> {
        Self::from_pq_seed(random_32()?)
    }

    /// Generate a fresh CNSA 2.0 ML-KEM-1024 identity from the OS
    /// CSPRNG (`key generate --cnsa2`).
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source or key generation fails.
    pub fn generate_cnsa2() -> Result<Self> {
        Ok(Self {
            inner: RecipientIdentityInner::MlKem1024(Box::new(MlKem1024KeyPair::generate()?)),
        })
    }

    /// Construct an ML-KEM-1024 identity from its 64-byte FIPS 203 seed
    /// (`d || z`).
    ///
    /// # Errors
    ///
    /// Returns an error when the seed is malformed.
    pub fn from_cnsa2_seed(seed: &[u8]) -> Result<Self> {
        Ok(Self {
            inner: RecipientIdentityInner::MlKem1024(Box::new(MlKem1024KeyPair::from_seed(seed)?)),
        })
    }

    /// Construct an X25519 identity from raw secret bytes.
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        // Normalize through the engine's clamping so the stored bytes
        // are canonical for this key.
        let keypair = KeyPair::from_secret_bytes(secret);
        Self {
            inner: RecipientIdentityInner::X25519(keypair.secret_bytes()),
        }
    }

    /// Construct a hybrid `MLKEM768-X25519` identity from its 32-byte
    /// seed (`seed_full = SHAKE256(seed, 96)` derives the ML-KEM-768
    /// and X25519 halves).
    ///
    /// # Errors
    ///
    /// Returns an error when the engine key derivation fails.
    pub fn from_pq_seed(seed: [u8; 32]) -> Result<Self> {
        let keypair = HybridKeyPair::from_seed(&seed)
            .map_err(|e| corrupt(format!("hybrid identity: {e}")))?;
        Ok(Self {
            inner: RecipientIdentityInner::MlKem768X25519(Box::new(keypair)),
        })
    }

    /// Identity algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> RecipientAlgorithm {
        match self.inner {
            RecipientIdentityInner::X25519(_) => RecipientAlgorithm::X25519,
            RecipientIdentityInner::MlKem768X25519(_) => RecipientAlgorithm::MlKem768X25519,
            RecipientIdentityInner::MlKem1024(_) => RecipientAlgorithm::MlKem1024,
        }
    }

    /// Whether this is a post-quantum hybrid identity.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        matches!(
            self.inner,
            RecipientIdentityInner::MlKem768X25519(_) | RecipientIdentityInner::MlKem1024(_)
        )
    }

    /// Whether this is a CNSA 2.0 ML-KEM-1024 identity.
    #[must_use]
    pub const fn is_cnsa2(&self) -> bool {
        matches!(self.inner, RecipientIdentityInner::MlKem1024(_))
    }

    /// Raw secret bytes: the X25519 secret or the hybrid 32-byte seed.
    #[must_use]
    pub fn secret_bytes(&self) -> [u8; 32] {
        match &self.inner {
            RecipientIdentityInner::X25519(secret) => *secret,
            RecipientIdentityInner::MlKem768X25519(keypair) => keypair.seed(),
            RecipientIdentityInner::MlKem1024(keypair) => {
                let seed = keypair.seed_bytes();
                let mut out = [0u8; 32];
                out.copy_from_slice(&seed[..32]);
                out
            }
        }
    }

    /// Raw serialized secret bytes for the identity document: 32 bytes
    /// for X25519 / hybrid seeds, 64 bytes (`d || z`) for ML-KEM-1024.
    #[must_use]
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        match &self.inner {
            RecipientIdentityInner::X25519(secret) => secret.to_vec(),
            RecipientIdentityInner::MlKem768X25519(keypair) => keypair.seed().to_vec(),
            RecipientIdentityInner::MlKem1024(keypair) => keypair.seed_bytes().to_vec(),
        }
    }

    /// The ML-KEM-1024 key pair, when this is a CNSA 2.0 identity.
    pub(crate) fn cnsa2_keypair(&self) -> Option<&MlKem1024KeyPair> {
        match &self.inner {
            RecipientIdentityInner::MlKem1024(keypair) => Some(keypair.as_ref()),
            _ => None,
        }
    }

    /// Recipient public key (X25519 or hybrid `MLKEM768-X25519`).
    #[must_use]
    pub fn public_key(&self) -> RecipientKey {
        match &self.inner {
            RecipientIdentityInner::X25519(secret) => {
                let mut out = [0u8; PUBLIC_KEY_LEN];
                out.copy_from_slice(KeyPair::from_secret_bytes(*secret).public().as_bytes());
                RecipientKey::X25519(out)
            }
            RecipientIdentityInner::MlKem768X25519(keypair) => {
                RecipientKey::MlKem768X25519(Box::new(keypair.public_key()))
            }
            RecipientIdentityInner::MlKem1024(keypair) => {
                RecipientKey::MlKem1024(Box::new(keypair.public_key_bytes()))
            }
        }
    }

    /// Public key as lowercase hex — the recipient id printed to users
    /// (64 chars for X25519, 2432 chars for hybrid).
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        self.public_key().to_hex()
    }

    /// Engine X25519 key pair for classical envelope helpers: the
    /// X25519 secret for a classical identity, or the hybrid key's
    /// X25519 half for a hybrid identity (matching the engine's
    /// cross-version compatibility rule).
    pub(crate) fn keypair(&self) -> KeyPair {
        match &self.inner {
            RecipientIdentityInner::X25519(secret) => KeyPair::from_secret_bytes(*secret),
            RecipientIdentityInner::MlKem768X25519(keypair) => {
                KeyPair::from_secret_bytes(keypair.x25519_secret_bytes())
            }
            // CNSA 2.0 identities never use the engine X25519 path;
            // callers dispatch on `algorithm()` first.
            RecipientIdentityInner::MlKem1024(_) => KeyPair::from_secret_bytes([0u8; 32]),
        }
    }

    /// The engine hybrid key pair, when this is a hybrid identity.
    fn hybrid_keypair(&self) -> Option<&HybridKeyPair> {
        match &self.inner {
            RecipientIdentityInner::X25519(_) | RecipientIdentityInner::MlKem1024(_) => None,
            RecipientIdentityInner::MlKem768X25519(keypair) => Some(keypair.as_ref()),
        }
    }

    /// Serializable identity document.
    #[must_use]
    pub fn document(&self) -> IdentityDocument {
        IdentityDocument {
            version: KEY_SCHEMA_VERSION,
            algorithm: self.algorithm().as_str().to_string(),
            public_key: self.public_key_hex(),
            secret_key: hex_encode(&self.secret_key_bytes()),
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

    /// Load an identity saved by [`Self::save`] (X25519 or hybrid
    /// `MLKEM768-X25519`).
    ///
    /// # Errors
    ///
    /// Returns an error if the file is unreadable, malformed, uses an
    /// unknown algorithm, or its public key does not match the secret.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let doc: IdentityDocument = serde_json::from_str(&text)?;
        let algorithm = RecipientAlgorithm::from_name(&doc.algorithm).ok_or_else(|| {
            corrupt(format!(
                "identity file {} is not an x25519 identity, an mlkem768-x25519 identity, or an ml-kem-1024 identity (algorithm {:?})",
                path.display(),
                doc.algorithm
            ))
        })?;
        let secret = hex_decode(&doc.secret_key)?;
        let expected_len = match algorithm {
            RecipientAlgorithm::MlKem1024 => cnsa2::MLKEM1024_SEED_LEN,
            RecipientAlgorithm::X25519 | RecipientAlgorithm::MlKem768X25519 => 32,
        };
        if secret.len() != expected_len {
            return Err(corrupt(format!(
                "identity file {}: secret key must be {expected_len} bytes, got {}",
                path.display(),
                secret.len()
            )));
        }
        let identity = match algorithm {
            RecipientAlgorithm::X25519 => {
                let mut raw = [0u8; 32];
                raw.copy_from_slice(&secret);
                Self::from_secret_bytes(raw)
            }
            RecipientAlgorithm::MlKem768X25519 => {
                let mut raw = [0u8; 32];
                raw.copy_from_slice(&secret);
                Self::from_pq_seed(raw)?
            }
            RecipientAlgorithm::MlKem1024 => Self::from_cnsa2_seed(&secret)?,
        };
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

/// Manifest signature scheme of a signing identity or pinned signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignerScheme {
    /// Ed25519 (scheme id 1, the default; `.limsig` v1 layout).
    Ed25519,
    /// ML-DSA-65 (FIPS 204, scheme id 2; `.limsig` v2 layout).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, scheme id 3; `.limsig` v2 layout).
    MlDsa87,
}

impl SignerScheme {
    /// Scheme name used in `keys/signers.json` prefixes and metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    /// Raw public-key length in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => PUBLIC_KEY_LEN,
            Self::MlDsa65 => SignScheme::MlDsa65.public_key_len(),
            Self::MlDsa87 => SignScheme::MlDsa87.public_key_len(),
        }
    }

    /// Whether this is a post-quantum (ML-DSA) scheme.
    #[must_use]
    pub const fn is_pq(self) -> bool {
        !matches!(self, Self::Ed25519)
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "ed25519" => Some(Self::Ed25519),
            "ml-dsa-65" => Some(Self::MlDsa65),
            "ml-dsa-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    fn from_engine(scheme: SignScheme) -> Self {
        match scheme {
            SignScheme::Ed25519 => Self::Ed25519,
            SignScheme::MlDsa65 => Self::MlDsa65,
            SignScheme::MlDsa87 => Self::MlDsa87,
        }
    }
}

/// A pinned manifest signer public key: scheme plus raw scheme-sized
/// public-key bytes (Ed25519 32, ML-DSA-65 1952, ML-DSA-87 2592).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignerKey {
    scheme: SignerScheme,
    public_key: Vec<u8>,
}

impl SignerKey {
    /// The signer's scheme.
    #[must_use]
    pub const fn scheme(&self) -> SignerScheme {
        self.scheme
    }

    /// Raw scheme-specific public-key bytes.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    /// Public key as lowercase hex.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex_encode(&self.public_key)
    }

    /// Build a signer key from a verified engine [`ManifestSignature`].
    ///
    /// # Errors
    ///
    /// Returns an error when the signature's public-key length does not
    /// match its scheme.
    pub fn from_manifest_signature(signature: &ManifestSignature) -> Result<Self> {
        let scheme = SignerScheme::from_engine(signature.scheme);
        if signature.public_key.len() != scheme.public_key_len() {
            return Err(corrupt(format!(
                "manifest signature: {} public key must be {} bytes, got {}",
                scheme.as_str(),
                scheme.public_key_len(),
                signature.public_key.len()
            )));
        }
        Ok(Self {
            scheme,
            public_key: signature.public_key.clone(),
        })
    }

    /// Wire form in `keys/signers.json`: bare 64-char hex for Ed25519
    /// (unchanged legacy form) and `<scheme>:<hex>` for ML-DSA.
    #[must_use]
    pub fn to_wire(&self) -> String {
        match self.scheme {
            SignerScheme::Ed25519 => self.public_key_hex(),
            _ => format!("{}:{}", self.scheme.as_str(), self.public_key_hex()),
        }
    }

    /// Parse a `keys/signers.json` entry (bare Ed25519 hex or
    /// `<scheme>:<hex>`).
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown scheme, malformed hex, or a
    /// wrong key length.
    pub fn parse_wire(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let (scheme, hex_part) = if let Some((scheme_name, rest)) = trimmed.split_once(':') {
            let scheme = SignerScheme::from_name(scheme_name).ok_or_else(|| {
                corrupt(format!(
                    "signers: unknown signature scheme `{scheme_name}` (supported: ed25519, ml-dsa-65, ml-dsa-87)"
                ))
            })?;
            (scheme, rest)
        } else {
            (SignerScheme::Ed25519, trimmed)
        };
        let bytes = hex_decode(hex_part)?;
        if bytes.len() != scheme.public_key_len() {
            return Err(corrupt(format!(
                "signers: {} public key must be {} bytes, got {}",
                scheme.as_str(),
                scheme.public_key_len(),
                bytes.len()
            )));
        }
        Ok(Self {
            scheme,
            public_key: bytes,
        })
    }
}

#[derive(Clone)]
enum SigningKeyMaterial {
    Ed25519(Box<SigningKeyPair>),
    MlDsa(Box<signing::MlDsaKeyPair>),
}

/// Manifest-signing identity (secret stays with the user). Defaults to
/// Ed25519; the ML-DSA-65 profile is opt-in (`key generate-signing
/// --ml-dsa`, `--ml-dsa` / `signing.mldsa = true`).
#[derive(Clone)]
pub struct SigningIdentity {
    inner: SigningKeyMaterial,
}

impl fmt::Debug for SigningIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningIdentity")
            .field("scheme", &self.scheme().as_str())
            .field("public_key", &self.public_key_hex())
            .finish()
    }
}

impl SigningIdentity {
    /// Generate a fresh Ed25519 identity from the OS CSPRNG (the
    /// default, unchanged).
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source fails.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_seed_bytes(random_32()?))
    }

    /// Generate a fresh ML-DSA-65 signing identity (FIPS 204, pure Rust
    /// via the engine's `signing-mldsa` feature) from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source or key generation fails.
    pub fn generate_pq() -> Result<Self> {
        let seed = random_32()?;
        Self::from_mldsa_seed(&seed)
    }

    /// Generate a fresh CNSA 2.0 **ML-DSA-87** (FIPS 204, security
    /// category 5) signing identity from the OS CSPRNG
    /// (`key generate-signing --ml-dsa-87`).
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source or key generation fails.
    pub fn generate_cnsa2() -> Result<Self> {
        let seed = random_32()?;
        Self::from_mldsa87_seed(&seed)
    }

    /// Construct an ML-DSA-87 identity from a 32-byte FIPS 204 seed.
    ///
    /// # Errors
    ///
    /// Returns an error if the engine key derivation fails.
    pub fn from_mldsa87_seed(seed: &[u8; 32]) -> Result<Self> {
        let keypair = signing::MlDsaKeyPair::from_seed(SignScheme::MlDsa87, seed)
            .map_err(|e| corrupt(format!("ML-DSA-87 signing key: {e}")))?;
        Ok(Self {
            inner: SigningKeyMaterial::MlDsa(Box::new(keypair)),
        })
    }

    /// Construct from a 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_seed_bytes(seed: [u8; 32]) -> Self {
        Self {
            inner: SigningKeyMaterial::Ed25519(Box::new(SigningKeyPair::from_bytes(seed))),
        }
    }

    /// Construct an ML-DSA-65 identity from a 32-byte FIPS 204 seed.
    ///
    /// # Errors
    ///
    /// Returns an error if the engine key derivation fails.
    pub fn from_mldsa_seed(seed: &[u8; 32]) -> Result<Self> {
        let keypair = signing::MlDsaKeyPair::from_seed(SignScheme::MlDsa65, seed)
            .map_err(|e| corrupt(format!("ML-DSA-65 signing key: {e}")))?;
        Ok(Self {
            inner: SigningKeyMaterial::MlDsa(Box::new(keypair)),
        })
    }

    /// Signature scheme of this identity.
    #[must_use]
    pub fn scheme(&self) -> SignerScheme {
        match &self.inner {
            SigningKeyMaterial::Ed25519(_) => SignerScheme::Ed25519,
            SigningKeyMaterial::MlDsa(keypair) => SignerScheme::from_engine(keypair.scheme()),
        }
    }

    /// Whether this identity signs with a post-quantum (ML-DSA) scheme.
    #[must_use]
    pub fn is_pq(&self) -> bool {
        self.scheme().is_pq()
    }

    /// The 32-byte Ed25519 seed (`None` for ML-DSA identities, which
    /// serialize as their FIPS 204 private key).
    #[must_use]
    pub fn seed_bytes(&self) -> Option<[u8; 32]> {
        match &self.inner {
            SigningKeyMaterial::Ed25519(keypair) => Some(keypair.to_bytes()),
            SigningKeyMaterial::MlDsa(_) => None,
        }
    }

    /// Raw scheme-specific public-key bytes (32 Ed25519, 1952 ML-DSA-65).
    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match &self.inner {
            SigningKeyMaterial::Ed25519(keypair) => keypair.public().as_bytes().to_vec(),
            SigningKeyMaterial::MlDsa(keypair) => keypair.public_bytes(),
        }
    }

    /// Public key as lowercase hex (64 chars Ed25519; 3904 ML-DSA-65).
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex_encode(&self.public_key_bytes())
    }

    /// The pinned-signer form of this identity's public key.
    #[must_use]
    pub fn signer_key(&self) -> SignerKey {
        SignerKey {
            scheme: self.scheme(),
            public_key: self.public_key_bytes(),
        }
    }

    /// PEM encoding of the secret key (Ed25519 PKCS#8, or the
    /// scheme-tagged `ML-DSA-65 PRIVATE KEY` form).
    ///
    /// # Errors
    ///
    /// Returns an error if the engine PEM encoding fails.
    pub fn to_pem(&self) -> Result<String> {
        match &self.inner {
            SigningKeyMaterial::Ed25519(keypair) => {
                Ok(signing::encode_private_pkcs8_pem(&keypair.to_bytes()))
            }
            SigningKeyMaterial::MlDsa(keypair) => Ok(signing::encode_private_key_pem(
                keypair.scheme(),
                &keypair.to_bytes(),
            )
            .map_err(|e| corrupt(format!("signing key PEM: {e}")))?),
        }
    }

    /// Save the signing identity as PEM with owner-only permissions.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding or the filesystem write fails.
    pub fn save_pem(&self, path: &Path) -> Result<()> {
        let pem = self.to_pem()?;
        atomic_write_private(path, pem.as_bytes())
    }

    /// Load a PEM signing identity (Ed25519 PKCS#8 or scheme-tagged
    /// ML-DSA-65/87).
    ///
    /// # Errors
    ///
    /// Returns an error if the file is unreadable or not a supported
    /// signing key.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let material = signing::decode_private_key_pem(&text)
            .map_err(|e| corrupt(format!("signing key {}: {e}", path.display())))?;
        match material {
            PrivateKeyMaterial::Ed25519(seed) => Ok(Self::from_seed_bytes(seed)),
            PrivateKeyMaterial::MlDsa { scheme, bytes } => {
                let keypair = signing::MlDsaKeyPair::from_bytes(scheme, &bytes)
                    .map_err(|e| corrupt(format!("signing key {}: {e}", path.display())))?;
                Ok(Self {
                    inner: SigningKeyMaterial::MlDsa(Box::new(keypair)),
                })
            }
        }
    }

    /// Sign the BLAKE3 digest of the thin manifest bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the engine signing call fails.
    pub fn sign_manifest_bytes(&self, manifest_bytes: &[u8]) -> Result<ManifestSignature> {
        sign_manifest(self, manifest_bytes)
    }
}

/// Enforce the opt-in ML-DSA manifest profile policy (#218): the
/// default profile signs with Ed25519; `signing.mldsa = true` /
/// `--ml-dsa` requires an ML-DSA signing key, and an ML-DSA signing
/// key requires the opt-in.
///
/// # Errors
///
/// Returns an error describing how to opt in (or how to generate the
/// matching key).
pub fn validate_signing_profile(identity: &SigningIdentity, mldsa_enabled: bool) -> Result<()> {
    match (identity.is_pq(), mldsa_enabled) {
        (false, false) | (true, true) => Ok(()),
        (true, false) => Err(corrupt(format!(
            "{} signing requires the opt-in ML-DSA manifest profile: pass --ml-dsa or set \
             `signing.mldsa = true` in vault.toml (default stays Ed25519)",
            identity.scheme().as_str()
        ))),
        (false, true) => Err(corrupt(format!(
            "the ML-DSA manifest profile requires an ML-DSA-65 signing key, but the supplied \
             signing key is {}; generate one with `limnium key generate-signing --ml-dsa`",
            identity.scheme().as_str()
        ))),
    }
}

/// Sign `manifest_bytes` with `identity`: the engine signs a 32-byte
/// root, so we sign `BLAKE3(manifest_bytes)` (`hash_section`) — any
/// byte change to the manifest changes the signed digest. Ed25519
/// identities produce the byte-exact legacy v1 `.limsig`; ML-DSA
/// identities produce the scheme-tagged v2 `.limsig`.
///
/// # Errors
///
/// Returns an error if the engine signing call fails.
pub fn sign_manifest(
    identity: &SigningIdentity,
    manifest_bytes: &[u8],
) -> Result<ManifestSignature> {
    let digest = limnifs_core::hash_section(manifest_bytes);
    match &identity.inner {
        SigningKeyMaterial::Ed25519(keypair) => signing::sign(keypair, &digest)
            .map(ManifestSignature::from)
            .map_err(|e| corrupt(format!("manifest signing failed: {e}"))),
        SigningKeyMaterial::MlDsa(keypair) => signing::sign_mldsa(keypair, &digest)
            .map_err(|e| corrupt(format!("manifest signing failed: {e}"))),
    }
}

/// Decode and cryptographically verify one `.limsig` sidecar — legacy
/// v1 Ed25519 or scheme-tagged v2 ML-DSA — without checking the signed
/// digest or trust pinning. Anchors, witness tree heads, and WORM
/// audit entries share this verifier.
///
/// # Errors
///
/// Returns an error if the sidecar is malformed, uses an unsupported
/// scheme (or a build without `signing-mldsa`), or the signature is
/// invalid.
pub fn verify_limsig(sig_bytes: &[u8]) -> Result<ManifestSignature> {
    let signature =
        signing::decode_limsig(sig_bytes).map_err(|e| corrupt(format!("signature: {e}")))?;
    signing::verify_manifest_signature(&signature)
        .map_err(|e| corrupt(format!("signature verification failed: {e}")))?;
    Ok(signature)
}

/// Length in bytes of the `.limsig` blob starting at `bytes`, based on
/// its version and scheme framing (used to split dual-signature
/// sidecars, which are concatenated `.limsig` blobs).
///
/// # Errors
///
/// Returns an error for a truncated or unknown header.
pub fn limsig_blob_len(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 6 || bytes[..4] != signing::LIMSIG_MAGIC {
        return Err(corrupt("signature: bad .limsig magic or truncated header"));
    }
    match bytes[4] {
        signing::LIMSIG_VERSION_V1 => Ok(signing::LIMSIG_LEN),
        signing::LIMSIG_VERSION_V2 | signing::LIMSIG_VERSION_V3 => {
            let scheme =
                SignScheme::from_id(bytes[5]).map_err(|e| corrupt(format!("signature: {e}")))?;
            let base = 4 + 1 + 1 + 1 + 32 + scheme.public_key_len() + scheme.signature_len();
            if bytes[4] == signing::LIMSIG_VERSION_V2 {
                Ok(base)
            } else {
                let len_end = base + 2;
                if bytes.len() < len_end {
                    return Err(corrupt("signature: truncated v3 key-reference length"));
                }
                let ref_len = u16::from_le_bytes([bytes[base], bytes[base + 1]]) as usize;
                Ok(len_end + ref_len)
            }
        }
        other => Err(corrupt(format!(
            "signature: unknown .limsig version {other}"
        ))),
    }
}

/// Split a sidecar into one or more concatenated `.limsig` blobs
/// (dual-signature transition sidecars carry both an old Ed25519 and a
/// new ML-DSA signature over the same manifest bytes).
///
/// # Errors
///
/// Returns an error for a malformed or truncated sidecar.
pub fn split_limsig_blobs(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    if bytes.is_empty() {
        return Err(corrupt("signature: empty signature sidecar"));
    }
    let mut blobs = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let rest = &bytes[offset..];
        let len = limsig_blob_len(rest)?;
        if offset + len > bytes.len() {
            return Err(corrupt("signature: truncated .limsig blob"));
        }
        blobs.push(&bytes[offset..offset + len]);
        offset += len;
    }
    Ok(blobs)
}

/// Sign `manifest_bytes` with `primary` and optionally a second
/// transition identity, returning concatenated `.limsig` sidecar bytes
/// (dual-signature transition window, #292: e.g. existing Ed25519 plus
/// new ML-DSA-87 over the same manifest).
///
/// # Errors
///
/// Returns an error if signing fails or the two identities use the
/// same scheme (a dual signature must span schemes).
pub fn sign_manifest_dual(
    primary: &SigningIdentity,
    transition: &SigningIdentity,
    manifest_bytes: &[u8],
) -> Result<Vec<u8>> {
    if primary.scheme() == transition.scheme() {
        return Err(corrupt(format!(
            "dual signature requires two different schemes, both are {}",
            primary.scheme().as_str()
        )));
    }
    let first = sign_manifest(primary, manifest_bytes)?;
    let second = sign_manifest(transition, manifest_bytes)?;
    let mut out = first.to_limsig();
    out.extend_from_slice(&second.to_limsig());
    Ok(out)
}

/// Verify a `.limsig` sidecar against `manifest_bytes` and the pinned
/// trusted signer keys. Accepts single legacy Ed25519 v1 / ML-DSA
/// sidecars and dual-signature sidecars (concatenated `.limsig` blobs
/// over the same manifest bytes: verification succeeds when at least one
/// blob is valid and signed by a trusted key, so the old and new
/// signers both verify during the transition window, #292).
///
/// # Errors
///
/// Returns an error if every blob is malformed, invalid, does not
/// cover `manifest_bytes`, or is signed by an untrusted key.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    trusted: &[SignerKey],
) -> Result<SignerKey> {
    let blobs = split_limsig_blobs(sig_bytes)?;
    let mut last_error: Option<VaultError> = None;
    for blob in blobs {
        match verify_single_manifest_signature(manifest_bytes, blob, trusted) {
            Ok(signer) => return Ok(signer),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| corrupt("signature: no signatures in sidecar")))
}

fn verify_single_manifest_signature(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    trusted: &[SignerKey],
) -> Result<SignerKey> {
    let signature = signing::decode_limsig(sig_bytes)
        .map_err(|e| corrupt(format!("manifest signature: {e}")))?;
    signing::verify_manifest_signature(&signature)
        .map_err(|e| corrupt(format!("manifest signature verification failed: {e}")))?;
    let digest = limnifs_core::hash_section(manifest_bytes);
    if signature.manifest_root != digest {
        return Err(corrupt(
            "manifest signature does not cover these manifest bytes",
        ));
    }
    let signer = SignerKey::from_manifest_signature(&signature)?;
    if !trusted.contains(&signer) {
        return Err(corrupt(format!(
            "manifest signed by untrusted key {} (not in keys/{SIGNERS_FILE})",
            signer.public_key_hex()
        )));
    }
    Ok(signer)
}

/// Pin `signer` as a trusted manifest signer in
/// `<vault>/keys/signers.json`.
///
/// # Errors
///
/// Returns an error if the signer file cannot be serialized or written.
pub fn register_signer(vault_dir: &Path, signer: &SignerKey) -> Result<()> {
    let dir = vault_dir.join(KEYS_DIR);
    create_private_dir(&dir)?;
    let mut signers = trusted_signers(vault_dir)?;
    if !signers.contains(signer) {
        signers.push(signer.clone());
        signers.sort();
        signers.dedup();
    }
    let document = SignerDocument {
        version: KEY_SCHEMA_VERSION,
        signers: signers.iter().map(SignerKey::to_wire).collect(),
    };
    let text = serde_json::to_string_pretty(&document)?;
    atomic_write_private(&dir.join(SIGNERS_FILE), text.as_bytes())
}

/// Pin the public key of an external (KMS-held) ML-DSA-87 signer in
/// `<vault>/keys/signers.json` (#293). Only the public key is stored.
///
/// # Errors
///
/// Returns an error when the record's public key is malformed or the
/// signer file cannot be written.
pub fn register_external_signer(vault_dir: &Path, record: &ExternalSignerRecord) -> Result<()> {
    let public_key = record.public_key_bytes().map_err(VaultError::from)?;
    let signer = SignerKey {
        scheme: SignerScheme::MlDsa87,
        public_key,
    };
    register_signer(vault_dir, &signer)
}

/// Trusted manifest signer public keys pinned in the vault (empty when
/// none have been registered). Legacy bare-hex entries are Ed25519.
///
/// # Errors
///
/// Returns an error if the signer file exists but is malformed.
pub fn trusted_signers(vault_dir: &Path) -> Result<Vec<SignerKey>> {
    let path = vault_dir.join(KEYS_DIR).join(SIGNERS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let document: SignerDocument = serde_json::from_str(&text)?;
    let mut out = Vec::with_capacity(document.signers.len());
    for entry in &document.signers {
        out.push(SignerKey::parse_wire(entry)?);
    }
    out.sort();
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
    /// Opt-in path-confidential metadata sealing (#253): thin manifests
    /// and `catalog.json` are stored as AEAD envelopes under the
    /// master-key-derived metadata key. Omitted from legacy state files
    /// (defaults to `false`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub metadata_sealed: bool,
    /// Opt-in per-drop key envelopes (#498, #201): new snapshots seal
    /// every brand-new drop with its own random key wrapped to the
    /// vault's recipients at `<vault>/drop-keys/<xx>/<id>.lkey`. That
    /// makes `limnium erase --drops <ids>` (key destruction) meaningful
    /// while every other drop stays readable. Omitted from legacy state
    /// files (defaults to `false`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub per_drop_keys: bool,
    /// Hardware-backed or external-key custody binding (#204, #293),
    /// when bound. `None` for software identity-file custody (the
    /// default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<CustodyState>,
    /// Custody policy (#293): require external custody for vault
    /// unlock/signing. Omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_policy: Option<CustodyPolicy>,
    /// Bound external signing key (#293): ML-DSA-87 held by an external
    /// KMS; only the public key, provider and non-secret reference are
    /// stored. Omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_signer: Option<ExternalSignerRecord>,
    /// Crypto-agility profile policy (#292): `classical`, `transition`,
    /// or `cnsa2`. When set, envelope writes that would weaken the
    /// profile (for example a classical v1 envelope on a `cnsa2` vault)
    /// are rejected fail-closed. Omitted for legacy state files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_profile: Option<String>,
}

/// Custody policy (#293): fail-closed requirements for external custody.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustodyPolicy {
    /// Vault unlock/rotate must use an external/hardware custody key
    /// (software identities are refused, including as fallback).
    #[serde(default)]
    pub require_external: bool,
    /// Manifest signing must use the bound external signing key; file
    /// based signing keys and unsigned snapshots are refused.
    #[serde(default)]
    pub require_external_signing: bool,
}

impl CustodyPolicy {
    /// Whether no policy flag is set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.require_external && !self.require_external_signing
    }
}

/// Report from setting the custody policy (#293).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustodyPolicyReport {
    /// Whether external custody is required for unlock.
    pub require_external: bool,
    /// Whether external custody is required for signing.
    pub require_external_signing: bool,
    /// Current key generation.
    pub generation: u64,
    /// Update timestamp (unix ms).
    pub updated_ms: u64,
    /// Bytes written to key state.
    pub bytes_written: u64,
}

/// Report from binding or rotating an external signing key (#293).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExternalSignerBindingReport {
    /// Bound signer descriptor (no secrets).
    pub signer: ExternalSignerRecord,
    /// Whether the signer public key is now pinned in
    /// `keys/signers.json`.
    pub pinned: bool,
    /// Pinned signer public key (hex).
    pub public_key: String,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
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
    /// Per-drop key envelopes rewrapped to include the new recipient
    /// (`0` when the vault has no per-drop envelopes).
    #[serde(default)]
    pub drop_envelopes_rewrapped: u64,
    /// True when the vault had no key state and one was created.
    pub initialized: bool,
}

/// Outcome of `rewrap` / `key remove`: rotation over envelopes only.
#[derive(Clone, Debug, Serialize)]
pub struct KeyRotationReport {
    pub generation: u64,
    pub recipients: Vec<String>,
    /// Total bytes written to `<vault>/keys/` by this rotation —
    /// independent of vault size (no slab byte is read or written).
    pub bytes_written: u64,
    /// Total size of `<vault>/keys/` after the rotation.
    pub envelope_bytes: u64,
    /// Per-drop key envelopes rewrapped by this rotation (one tiny file
    /// per sealed drop in a per-drop-key vault; `0` otherwise).
    #[serde(default)]
    pub drop_envelopes_rewrapped: u64,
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
    /// Recipient key algorithm: `x25519` or `mlkem768-x25519`.
    pub algorithm: String,
    pub generation: u64,
    pub envelope_bytes: u64,
    /// Backend key reference recorded in a version-3 external-key
    /// record (hardware custody, #204); `None` for software recipients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_reference: Option<String>,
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
    /// `vault.key` envelope version byte (`1` X25519, `2` hybrid
    /// X25519+ML-KEM-768, `3` mixed); absent for legacy JSON envelopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_ms: Option<u64>,
    pub recipients: Vec<RecipientInfo>,
    /// Whether new snapshots seal drops with per-drop key envelopes
    /// (opt-in; `limnium init --recipient --per-drop-keys` or
    /// `limnium key per-drop`).
    #[serde(default)]
    pub per_drop_keys: bool,
}

/// Outcome of `limnium keys bind`: the vault master key is now wrapped
/// to a non-exportable hardware key.
#[derive(Clone, Debug, Serialize)]
pub struct KeyCustodyReport {
    pub bound: bool,
    pub provider: String,
    pub key_reference: String,
    /// Always `false`: the hardware key is non-exportable.
    pub exportable: bool,
    /// X25519 recipient public key (hex) wrapped in `vault.key` v3.
    pub recipient: String,
    pub recipient_id: String,
    /// Hardware P-256 public key (hex, uncompressed SEC1).
    pub hardware_public_key: String,
    pub generation: u64,
    pub recipients: Vec<String>,
    pub bytes_written: u64,
    pub envelope_bytes: u64,
    pub hardware_key_created: bool,
}

/// Outcome of `limnium keys unbind`: hardware custody released and the
/// master key re-wrapped to a software recipient identity.
#[derive(Clone, Debug, Serialize)]
pub struct KeyUnbindReport {
    /// Always `false` after unbind.
    pub bound: bool,
    /// Provider that was previously bound.
    pub provider: String,
    /// `true`: software identity files are exportable key material.
    pub exportable: bool,
    pub recipient: String,
    pub recipient_id: String,
    pub generation: u64,
    pub recipients: Vec<String>,
    pub bytes_written: u64,
    pub envelope_bytes: u64,
    /// Whether the backend confirmed deletion of the hardware key.
    pub hardware_key_deleted: bool,
}

/// Report from setting the crypto-agility profile (#292).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KeyProfileReport {
    /// Profile name now recorded.
    pub profile: String,
    /// Current key generation.
    pub generation: u64,
    /// Update timestamp (unix ms).
    pub updated_ms: u64,
    /// Bytes written to key state.
    pub bytes_written: u64,
}

/// Outcome of `limnium keys status`: current custody and exportability.
#[derive(Clone, Debug, Serialize)]
pub struct KeyCustodyStatus {
    /// Whether the vault has encryption keys at all.
    pub enabled: bool,
    /// `software`, `enclave`, `cng`, `tpm`, or `none` (unencrypted).
    pub provider: String,
    /// Whether the master key is bound to a non-exportable hardware key.
    pub bound: bool,
    /// Whether the custodied key material is exportable (hardware
    /// custody is always `false`; software identity files are `true`).
    pub exportable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_public_key: Option<String>,
    /// X25519 recipient public key (hex) of the custodied binding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_ms: Option<u64>,
    /// Whether the current host can use the bound provider right now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_error: Option<String>,
    /// Hardware custody providers compiled into this build on this
    /// platform (`enclave` on macOS, `cng` on Windows, `tpm` on Linux).
    pub platform_providers: Vec<String>,
    /// Recovery story (unchanged by hardware custody).
    pub recovery: String,
}

/// Prefix of a threshold recovery share token.
pub const THRESHOLD_SHARE_PREFIX: &str = "LIMNIUM-SHARE-V1";
/// Smallest threshold accepted when splitting a recovery secret.
pub const THRESHOLD_MIN_SHARES: u8 = 2;
/// Largest share count accepted when splitting (GF(256) evaluation
/// points `1..=255`).
pub const THRESHOLD_MAX_SHARES: u8 = 255;

const THRESHOLD_VERIFIER_LEN: usize = 16;
const THRESHOLD_CHECKSUM_BYTES: usize = 8;
const THRESHOLD_VERIFY_CONTEXT: &[u8] = b"limnium-threshold-recovery-v1";

/// One parsed threshold recovery share. Shares are secret material
/// (each one leaks no information about the master key on its own).
#[derive(Clone, PartialEq, Eq)]
pub struct ThresholdShare {
    pub vault_id: [u8; 32],
    pub threshold: u8,
    pub shares: u8,
    pub index: u8,
    pub value: [u8; MASTER_KEY_LEN],
    pub verifier: [u8; THRESHOLD_VERIFIER_LEN],
}

impl fmt::Debug for ThresholdShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThresholdShare")
            .field("vault_id", &hex_encode(&self.vault_id))
            .field("threshold", &self.threshold)
            .field("shares", &self.shares)
            .field("index", &self.index)
            .field("value", &"<redacted>")
            .field("verifier", &"<redacted>")
            .finish()
    }
}

/// A master key reconstructed from threshold recovery shares.
#[derive(Clone)]
pub struct RecoveredThresholdKey {
    pub master_key: [u8; MASTER_KEY_LEN],
    pub vault_id: [u8; 32],
    pub threshold: u8,
    pub shares_used: usize,
}

impl fmt::Debug for RecoveredThresholdKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveredThresholdKey")
            .field("vault_id", &hex_encode(&self.vault_id))
            .field("threshold", &self.threshold)
            .field("shares_used", &self.shares_used)
            .field("master_key", &"<redacted>")
            .finish()
    }
}

impl RecoveredThresholdKey {
    /// The recovered master key as lowercase hex.
    #[must_use]
    pub fn master_key_hex(&self) -> String {
        hex_encode(&self.master_key)
    }
}

/// Outcome of `key split`.
#[derive(Clone, Debug, Serialize)]
pub struct ThresholdSplitReport {
    pub vault_id: String,
    pub threshold: u8,
    pub shares_total: u8,
    pub shares: Vec<String>,
}

/// Outcome of `key recover`.
#[derive(Clone, Debug, Serialize)]
pub struct ThresholdRecoverReport {
    pub vault_id: String,
    pub threshold: u8,
    pub shares_used: usize,
    pub recipient: String,
    pub recipient_id: String,
    pub generation: u64,
    pub recipients: Vec<String>,
    pub bytes_written: u64,
}

/// Multiplication in GF(256) with the AES irreducible polynomial
/// `x^8 + x^4 + x^3 + x + 1` (`0x1b` reduction).
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// Multiplicative inverse in GF(256) via `a^254` (`a != 0`).
fn gf256_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(corrupt(
            "threshold share: zero field element has no inverse",
        ));
    }
    let mut result = 1u8;
    let mut base = a;
    let mut exponent = 254u8;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = gf256_mul(result, base);
        }
        base = gf256_mul(base, base);
        exponent >>= 1;
    }
    Ok(result)
}

fn threshold_verifier(
    master_key: &[u8; MASTER_KEY_LEN],
    vault_id: &[u8; 32],
) -> [u8; THRESHOLD_VERIFIER_LEN] {
    use hmac::{Hmac, Mac as _};
    use sha2::Sha256;

    let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(master_key)
        .expect("HMAC-SHA256 accepts keys of any length");
    hmac::Mac::update(&mut mac, THRESHOLD_VERIFY_CONTEXT);
    hmac::Mac::update(&mut mac, vault_id);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; THRESHOLD_VERIFIER_LEN];
    out.copy_from_slice(&full[..THRESHOLD_VERIFIER_LEN]);
    out
}

fn validate_threshold_params(threshold: u8, shares: u8) -> Result<()> {
    if threshold < THRESHOLD_MIN_SHARES {
        return Err(corrupt(format!(
            "threshold must be at least {THRESHOLD_MIN_SHARES}, got {threshold}"
        )));
    }
    if shares < threshold {
        return Err(corrupt(format!(
            "share count {shares} must be at least the threshold {threshold}"
        )));
    }
    Ok(())
}

fn encode_threshold_share(
    vault_id: &[u8; 32],
    threshold: u8,
    shares: u8,
    index: u8,
    value: &[u8; MASTER_KEY_LEN],
    verifier: &[u8; THRESHOLD_VERIFIER_LEN],
) -> String {
    let body = format!(
        "{THRESHOLD_SHARE_PREFIX}:{}:{threshold}:{shares}:{index}:{}:{}",
        hex_encode(vault_id),
        hex_encode(value),
        hex_encode(verifier)
    );
    let checksum = limnifs_core::hash_section(body.as_bytes());
    format!(
        "{body}:{}",
        hex_encode(&checksum[..THRESHOLD_CHECKSUM_BYTES])
    )
}

/// Parse one threshold recovery share token, validating its checksum
/// and field ranges.
///
/// # Errors
///
/// Returns an error for a malformed token, wrong checksum, or
/// out-of-range threshold/index values.
pub fn parse_threshold_share(text: &str) -> Result<ThresholdShare> {
    let text = text.trim();
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 8 || parts[0] != THRESHOLD_SHARE_PREFIX {
        return Err(corrupt(format!(
            "threshold share must have format `{THRESHOLD_SHARE_PREFIX}:<vault-id>:<k>:<n>:<index>:<value>:<verifier>:<checksum>`"
        )));
    }
    let body_end = text
        .rfind(':')
        .ok_or_else(|| corrupt("threshold share: missing checksum"))?;
    let (body, checksum_text) = text.split_at(body_end);
    let checksum = hex_decode(&checksum_text[1..])?;
    if checksum.len() != THRESHOLD_CHECKSUM_BYTES {
        return Err(corrupt("threshold share: checksum must be 8 bytes"));
    }
    let actual = limnifs_core::hash_section(body.as_bytes());
    if actual[..THRESHOLD_CHECKSUM_BYTES] != checksum[..] {
        return Err(corrupt("threshold share: checksum mismatch"));
    }
    let vault_bytes = hex_decode(parts[1])?;
    if vault_bytes.len() != 32 {
        return Err(corrupt("threshold share: vault id must be 32 bytes"));
    }
    let mut vault_id = [0u8; 32];
    vault_id.copy_from_slice(&vault_bytes);
    let parse_u8 = |value: &str, field: &str| -> Result<u8> {
        value
            .parse::<u8>()
            .map_err(|_| corrupt(format!("threshold share: invalid {field} `{value}`")))
    };
    let threshold = parse_u8(parts[2], "threshold")?;
    let shares = parse_u8(parts[3], "share count")?;
    let index = parse_u8(parts[4], "share index")?;
    validate_threshold_params(threshold, shares)?;
    if index == 0 || index > shares {
        return Err(corrupt(format!(
            "threshold share: index {index} outside 1..={shares}"
        )));
    }
    let value_bytes = hex_decode(parts[5])?;
    if value_bytes.len() != MASTER_KEY_LEN {
        return Err(corrupt(format!(
            "threshold share: value must be {MASTER_KEY_LEN} bytes"
        )));
    }
    let mut value = [0u8; MASTER_KEY_LEN];
    value.copy_from_slice(&value_bytes);
    let verifier_bytes = hex_decode(parts[6])?;
    if verifier_bytes.len() != THRESHOLD_VERIFIER_LEN {
        return Err(corrupt(format!(
            "threshold share: verifier must be {THRESHOLD_VERIFIER_LEN} bytes"
        )));
    }
    let mut verifier = [0u8; THRESHOLD_VERIFIER_LEN];
    verifier.copy_from_slice(&verifier_bytes);
    Ok(ThresholdShare {
        vault_id,
        threshold,
        shares,
        index,
        value,
        verifier,
    })
}

fn split_secret_with_coefficients(
    secret: &[u8; MASTER_KEY_LEN],
    vault_id: &[u8; 32],
    threshold: u8,
    shares: u8,
    coefficients: &[[u8; MASTER_KEY_LEN]],
) -> Result<Vec<String>> {
    validate_threshold_params(threshold, shares)?;
    if coefficients.len() != usize::from(threshold) - 1 {
        return Err(corrupt(format!(
            "threshold split needs {} coefficients, got {}",
            threshold - 1,
            coefficients.len()
        )));
    }
    let verifier = threshold_verifier(secret, vault_id);
    let mut out = Vec::with_capacity(usize::from(shares));
    for index in 1..=shares {
        let x = index;
        let mut eval = [0u8; MASTER_KEY_LEN];
        for coeff in coefficients.iter().rev() {
            for (slot, c) in eval.iter_mut().zip(coeff.iter()) {
                *slot = gf256_mul(*slot, x) ^ *c;
            }
        }
        let mut y = [0u8; MASTER_KEY_LEN];
        for ((out_byte, eval_byte), secret_byte) in y.iter_mut().zip(eval.iter()).zip(secret.iter())
        {
            *out_byte = gf256_mul(*eval_byte, x) ^ secret_byte;
        }
        out.push(encode_threshold_share(
            vault_id, threshold, shares, index, &y, &verifier,
        ));
    }
    Ok(out)
}

/// Split a 32-byte master key into `shares` Shamir recovery shares
/// over GF(256) on the AES field, with threshold `threshold`.
///
/// # Errors
///
/// Returns an error for out-of-range parameters or CSRNG failure.
pub fn split_threshold_shares(
    secret: &[u8; MASTER_KEY_LEN],
    vault_id: &[u8; 32],
    threshold: u8,
    shares: u8,
) -> Result<Vec<String>> {
    validate_threshold_params(threshold, shares)?;
    let mut coefficients = Vec::with_capacity(usize::from(threshold) - 1);
    for _ in 0..(threshold - 1) {
        coefficients.push(random_32()?);
    }
    split_secret_with_coefficients(secret, vault_id, threshold, shares, &coefficients)
}

/// Reconstruct the master key from at least its threshold of recovery
/// share tokens.
///
/// # Errors
///
/// Returns an error when fewer than `threshold` distinct shares are
/// supplied, shares disagree on the vault id / threshold / verifier,
/// indices are duplicated, a token is malformed, or the reconstructed
/// key fails verification.
pub fn recover_threshold_key(share_texts: &[String]) -> Result<RecoveredThresholdKey> {
    if share_texts.is_empty() {
        return Err(corrupt("at least one threshold share is required"));
    }
    let mut parsed: Vec<ThresholdShare> = share_texts
        .iter()
        .map(|text| parse_threshold_share(text))
        .collect::<Result<_>>()?;
    parsed.sort_by_key(|share| share.index);
    for pair in parsed.windows(2) {
        if pair[0].index == pair[1].index {
            return Err(corrupt(format!(
                "duplicate threshold share index {}",
                pair[0].index
            )));
        }
    }
    let first = &parsed[0];
    for share in &parsed[1..] {
        if share.vault_id != first.vault_id {
            return Err(corrupt("threshold shares belong to different vaults"));
        }
        if share.threshold != first.threshold || share.shares != first.shares {
            return Err(corrupt(format!(
                "threshold shares disagree on parameters: {} of {} vs {} of {}",
                share.threshold, share.shares, first.threshold, first.shares
            )));
        }
        if share.verifier != first.verifier {
            return Err(corrupt("threshold shares disagree on their key verifier"));
        }
    }
    let needed = usize::from(first.threshold);
    if parsed.len() < needed {
        return Err(corrupt(format!(
            "{} distinct shares supplied, threshold is {needed}",
            parsed.len()
        )));
    }
    let used = &parsed[..needed];
    // Lagrange interpolation at x = 0 over GF(256); in characteristic 2
    // subtraction equals XOR, so the basis is prod_{j != i} x_j / (x_i ^ x_j).
    let mut basis = Vec::with_capacity(needed);
    for (i, share_i) in used.iter().enumerate() {
        let mut coefficient = 1u8;
        for (j, share_j) in used.iter().enumerate() {
            if i == j {
                continue;
            }
            let numerator = share_j.index;
            let denominator_inv = gf256_inv(share_i.index ^ share_j.index)?;
            coefficient = gf256_mul(coefficient, gf256_mul(numerator, denominator_inv));
        }
        basis.push(coefficient);
    }
    let mut master_key = [0u8; MASTER_KEY_LEN];
    for (slot, share) in used.iter().enumerate() {
        let coefficient = basis[slot];
        for (out_byte, share_byte) in master_key.iter_mut().zip(share.value.iter()) {
            *out_byte ^= gf256_mul(coefficient, *share_byte);
        }
    }
    let expected = threshold_verifier(&master_key, &first.vault_id);
    if expected != first.verifier {
        return Err(corrupt(
            "recovered key failed verification: shares are corrupt or from different splits",
        ));
    }
    Ok(RecoveredThresholdKey {
        master_key,
        vault_id: first.vault_id,
        threshold: first.threshold,
        shares_used: needed,
    })
}

fn unwrap_envelope(envelope: &RecipientEnvelope, identity: &RecipientIdentity) -> Result<[u8; 32]> {
    let recipient = envelope.recipient_bytes()?;
    let keypair = identity.keypair();
    if keypair.public().as_bytes() != &recipient {
        return Err(corrupt(format!(
            "identity {} does not match envelope recipient {}",
            identity.public_key_hex(),
            envelope.recipient
        )));
    }
    let wrapped = envelope.wrapped_key()?;
    let plain = unwrap_key(&keypair.secret_bytes(), &wrapped)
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

/// On-disk `vault.key` format chosen by the recipient set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnvelopeFormat {
    /// Version 1: X25519-only envelopes (the default, unchanged).
    V1,
    /// Version 2: all-hybrid `MLKEM768-X25519` envelopes.
    HybridV2,
    /// Version 3: mixed X25519 + hybrid records in one file.
    MixedV3,
    /// Version 4: CNSA 2.0 ML-KEM-1024 records (#292).
    CnsaV4,
}

impl EnvelopeFormat {
    fn version(self) -> u8 {
        match self {
            Self::V1 => ENVELOPE_VERSION_V1,
            Self::HybridV2 => ENVELOPE_VERSION_HYBRID,
            Self::MixedV3 => ENVELOPE_VERSION_MIXED,
            Self::CnsaV4 => ENVELOPE_VERSION_CNSA2,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::V1 => "x25519",
            Self::HybridV2 => "hybrid x25519 + ml-kem-768",
            Self::MixedV3 => "mixed x25519 + ml-kem-768",
            Self::CnsaV4 => "cnsa2 ml-kem-1024",
        }
    }

    fn wrap_algorithm(self) -> &'static str {
        match self {
            Self::V1 => WRAP_ALGORITHM,
            Self::HybridV2 => PQ_WRAP_ALGORITHM,
            Self::MixedV3 => MIXED_WRAP_ALGORITHM,
            Self::CnsaV4 => cnsa2::CNSA2_WRAP_ALGORITHM,
        }
    }
}

/// Read the crypto profile policy from `<dir>/keys/state.json`, when
/// present and valid.
fn stored_crypto_profile(dir: &Path) -> Result<Option<crate::crypto_agility::CryptoProfile>> {
    let path = dir.join(KEYS_DIR).join(STATE_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    let state: KeyState = serde_json::from_str(&text)?;
    state
        .crypto_profile
        .as_deref()
        .map(crate::crypto_agility::CryptoProfile::parse)
        .transpose()
}

/// Choose the envelope format from the recipient algorithms: all X25519
/// stays v1 (default paths unchanged), all hybrid is v2, and a mix of
/// classical + hybrid readers uses the version-3 mixed format.
fn choose_envelope_format(keys: &[RecipientKey]) -> EnvelopeFormat {
    if !keys.is_empty()
        && keys
            .iter()
            .all(|key| key.algorithm() == RecipientAlgorithm::MlKem1024)
    {
        return EnvelopeFormat::CnsaV4;
    }
    let has_pq = keys
        .iter()
        .any(|key| key.algorithm() == RecipientAlgorithm::MlKem768X25519);
    let has_x25519 = keys
        .iter()
        .any(|key| key.algorithm() == RecipientAlgorithm::X25519);
    match (has_x25519, has_pq) {
        (true, false) => EnvelopeFormat::V1,
        (false, true) => EnvelopeFormat::HybridV2,
        _ => EnvelopeFormat::MixedV3,
    }
}

fn envelope_set_wrap_algorithm(envelopes: &[EngineEnvelope]) -> String {
    let keys: Vec<RecipientKey> = envelopes.iter().map(|e| e.recipient.clone()).collect();
    if keys.is_empty() {
        return MIXED_WRAP_ALGORITHM.to_string();
    }
    choose_envelope_format(&keys).wrap_algorithm().to_string()
}

fn sort_entries(entries: &mut Vec<RecipientEntry>) {
    entries.sort_by_key(|entry| entry.key.sort_key());
    entries.dedup_by(|a, b| a.key == b.key);
}

/// Recursively list every `.lkey` per-drop envelope file under
/// `<vault>/drop-keys/`, in deterministic sorted order.
fn list_drop_envelope_files(vault_dir: &Path) -> Result<Vec<PathBuf>> {
    let root = vault_dir.join(vault_crypto::DROP_KEYS_DIR);
    let mut out = Vec::new();
    if !root.is_dir() {
        return Ok(out);
    }
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("lkey") {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Parse a per-drop `.lkey` envelope of any version (1 X25519, 2 hybrid,
/// 3 mixed, 4 CNSA 2.0 ML-KEM-1024) into `(version, aead_id, drop_id,
/// records)` using the same record codecs as `vault.key`.
fn parse_drop_envelope(bytes: &[u8]) -> Result<(u8, u8, [u8; 32], Vec<EngineEnvelope>)> {
    const HEADER: usize = 4 + 1 + 1 + 32 + 4;
    if bytes.len() < HEADER + 32 || &bytes[..4] != cnsa2::DROP_ENVELOPE_MAGIC {
        return Err(corrupt("drop key envelope: bad magic or truncated header"));
    }
    let version = bytes[4];
    match version {
        ENVELOPE_VERSION_V1 | ENVELOPE_VERSION_HYBRID | ENVELOPE_VERSION_MIXED => {
            let body_len = bytes.len() - 32;
            let actual = limnifs_core::hash_section(&bytes[..body_len]);
            if actual.as_slice() != &bytes[body_len..] {
                return Err(corrupt("drop key envelope: checksum mismatch"));
            }
            let aead_id = bytes[5];
            let mut drop_id = [0u8; 32];
            drop_id.copy_from_slice(&bytes[6..38]);
            let count = read_le_u32(&bytes[38..42]) as usize;
            let min_record = if version == ENVELOPE_VERSION_V1 {
                ENVELOPE_RECORD_FIXED
            } else if version == ENVELOPE_VERSION_HYBRID {
                HYBRID_ENCAPS_KEY_LEN + HYBRID_KEM_CIPHERTEXT_LEN + 4
            } else {
                1 + 2
            };
            if count > (body_len - HEADER) / min_record {
                return Err(corrupt(
                    "drop key envelope: recipient count exceeds file length",
                ));
            }
            let mut pos = HEADER;
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let envelope = match version {
                    ENVELOPE_VERSION_V1 => parse_v1_record(bytes, &mut pos, body_len)?,
                    ENVELOPE_VERSION_HYBRID => parse_hybrid_record(bytes, &mut pos, body_len)?,
                    _ => parse_mixed_record(bytes, &mut pos, body_len)?,
                };
                out.push(envelope);
            }
            if pos != body_len {
                return Err(corrupt("drop key envelope: trailing bytes after envelopes"));
            }
            Ok((version, aead_id, drop_id, out))
        }
        ENVELOPE_VERSION_CNSA2 => {
            let (aead_id, drop_id, records) = cnsa2::parse_drop_envelope_v4(bytes)?;
            let envelopes = records
                .into_iter()
                .map(|record| {
                    let public: [u8; cnsa2::MLKEM1024_ENCAPS_KEY_LEN] =
                        record.public_key.as_slice().try_into().map_err(|_| {
                            corrupt("drop key envelope: malformed ML-KEM-1024 recipient key")
                        })?;
                    Ok(EngineEnvelope {
                        recipient: RecipientKey::MlKem1024(Box::new(public)),
                        key_reference: record.key_reference.clone(),
                        wrapped: EngineWrap::Cnsa2(record),
                        mixed: true,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok((version, aead_id, drop_id, envelopes))
        }
        other => Err(corrupt(format!(
            "drop key envelope: unsupported envelope version {other} (supported: 1 X25519, \
             2 hybrid X25519 + ML-KEM-768, 3 mixed, 4 CNSA 2.0 ML-KEM-1024)"
        ))),
    }
}

/// Open one parsed per-drop envelope with `identity`, returning the
/// 32-byte drop key.
fn open_drop_envelopes_with_identity(
    version: u8,
    aead_id: u8,
    envelopes: &[EngineEnvelope],
    identity: &RecipientIdentity,
) -> Result<[u8; MASTER_KEY_LEN]> {
    let identity_x25519 = *identity.keypair().public().as_bytes();
    let mut tried = false;
    for envelope in envelopes {
        match (&envelope.recipient, &envelope.wrapped) {
            (RecipientKey::X25519(recipient), EngineWrap::X25519(wrapped)) => {
                if *recipient != identity_x25519 {
                    continue;
                }
                tried = true;
                if let Ok(plain) = unwrap_key(&identity.keypair().secret_bytes(), wrapped) {
                    return drop_key_from_plain(&plain, aead_id);
                }
            }
            (RecipientKey::MlKem768X25519(recipient), EngineWrap::Hybrid(wrapped)) => {
                let Some(hybrid) = identity.hybrid_keypair() else {
                    continue;
                };
                if hybrid.public_key() != **recipient {
                    continue;
                }
                tried = true;
                if let Ok(plain) = unwrap_key_hybrid(hybrid, wrapped) {
                    return drop_key_from_plain(&plain, aead_id);
                }
            }
            (RecipientKey::MlKem1024(recipient), EngineWrap::Cnsa2(record)) => {
                let Some(keypair) = identity.cnsa2_keypair() else {
                    continue;
                };
                if keypair.public_key_bytes().as_slice() != recipient.as_slice() {
                    continue;
                }
                tried = true;
                if let Ok(plain) = cnsa2::open_record(keypair, record, recipient.as_slice()) {
                    return drop_key_from_plain(&plain, aead_id);
                }
            }
            _ => {}
        }
    }
    if tried {
        return Err(corrupt(format!(
            "drop key envelope: unwrap failed for {}",
            identity.public_key_hex()
        )));
    }
    if version == ENVELOPE_VERSION_CNSA2 && !identity.is_cnsa2() {
        return Err(corrupt(format!(
            "drop key envelope: version {ENVELOPE_VERSION_CNSA2} (CNSA 2.0 ML-KEM-1024) \
             requires an ml-kem-1024 recipient identity; this identity is {}",
            identity.algorithm().as_str()
        )));
    }
    Err(corrupt(format!(
        "drop key envelope: identity {} is not a recipient of this drop key envelope",
        identity.public_key_hex()
    )))
}

fn drop_key_from_plain(plain: &[u8], aead_id: u8) -> Result<[u8; MASTER_KEY_LEN]> {
    if plain.len() != MASTER_KEY_LEN {
        return Err(corrupt(format!(
            "drop key must be {MASTER_KEY_LEN} bytes, got {}",
            plain.len()
        )));
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(plain);
    let _ = VaultKey::from_master(key, aead_id)?;
    Ok(key)
}

/// Rewrap every per-drop `.lkey` envelope to CNSA 2.0 ML-KEM-1024
/// records in place (version 4), using `identity` to open the existing
/// envelopes.
fn rewrap_drop_envelopes_cnsa2(
    vault_dir: &Path,
    identity: &RecipientIdentity,
    recipients: &[RecipientKey],
) -> Result<(u64, u64)> {
    let mut count = 0u64;
    let mut bytes = 0u64;
    for path in list_drop_envelope_files(vault_dir)? {
        let raw = fs::read(&path)?;
        let (version, aead_id, drop_id, envelopes) = parse_drop_envelope(&raw)?;
        let master = open_drop_envelopes_with_identity(version, aead_id, &envelopes, identity)?;
        let mut rng = rand_core::OsRng;
        let records = recipients
            .iter()
            .map(|recipient| {
                let RecipientKey::MlKem1024(public) = recipient else {
                    return Err(corrupt(
                        "CNSA 2.0 drop envelope requires ml-kem-1024 recipients",
                    ));
                };
                cnsa2::seal_to_recipient(public.as_slice(), None, &master, &mut rng)
            })
            .collect::<Result<Vec<_>>>()?;
        let out = cnsa2::encode_drop_envelope_v4(aead_id, &drop_id, &records);
        atomic_write_private(&path, &out)?;
        count += 1;
        bytes += out.len() as u64;
    }
    Ok((count, bytes))
}

/// Write `vault.key` in the format the recipient set requires, through
/// the engine helpers. Returns the chosen format and bytes written.
#[allow(clippy::too_many_lines)]
fn write_engine_envelopes(
    dir: &Path,
    key: &VaultKey,
    master: &[u8; MASTER_KEY_LEN],
    entries: &[RecipientEntry],
) -> Result<(EnvelopeFormat, u64)> {
    if entries.is_empty() {
        return Err(corrupt("vault.key: at least one recipient is required"));
    }
    let keys: Vec<RecipientKey> = entries.iter().map(|entry| entry.key.clone()).collect();
    let has_cnsa = keys
        .iter()
        .any(|key| key.algorithm() == RecipientAlgorithm::MlKem1024);
    if has_cnsa
        && !keys
            .iter()
            .all(|key| key.algorithm() == RecipientAlgorithm::MlKem1024)
    {
        if let Some(profile) = stored_crypto_profile(dir)? {
            if !profile.allows_envelope_version(ENVELOPE_VERSION_MIXED) {
                return Err(corrupt(format!(
                    "crypto profile `{}` refuses downgrade to {} envelope version {ENVELOPE_VERSION_MIXED} (mixed x25519 + ml-kem-768); \
                     CNSA 2.0 ML-KEM-1024 recipients cannot be mixed with X25519 or MLKEM768-X25519 recipients",
                    profile.as_str(),
                    MIXED_WRAP_ALGORITHM
                )));
            }
        }
        return Err(corrupt(
            "CNSA 2.0 ML-KEM-1024 recipients cannot be mixed with X25519 or MLKEM768-X25519 \
             recipients in one vault.key; rotate the vault to CNSA 2.0 exclusively or keep a \
             separate vault",
        ));
    }
    let mut format = choose_envelope_format(&keys);
    // Preserve external-key reference metadata by keeping the mixed
    // layout whenever a record carries one.
    if entries.iter().any(|entry| entry.key_reference.is_some()) {
        format = EnvelopeFormat::MixedV3;
    }
    // Fail closed on a downgrade relative to the vault's crypto
    // profile (#292): a `cnsa2` vault refuses classical / hybrid
    // envelopes, a `transition` vault refuses v1 X25519 envelopes.
    if let Some(profile) = stored_crypto_profile(dir)? {
        if !profile.allows_envelope_version(format.version()) {
            return Err(corrupt(format!(
                "crypto profile `{}` refuses downgrade to {} envelope version {} ({});                  rotate to a profile-compliant algorithm instead",
                profile.as_str(),
                format.wrap_algorithm(),
                format.version(),
                format.name()
            )));
        }
    }
    let len = match format {
        EnvelopeFormat::V1 => {
            let recipients = keys
                .iter()
                .map(|key| {
                    key.x25519_bytes().ok_or_else(|| {
                        corrupt("vault.key: X25519 envelope requires X25519 recipients")
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            vault_crypto::write_vault_key_envelopes(dir, key, &recipients)?
        }
        EnvelopeFormat::HybridV2 => {
            let recipients = keys
                .iter()
                .map(|key| {
                    key.hybrid().cloned().ok_or_else(|| {
                        corrupt("vault.key: hybrid envelope requires mlkem768-x25519 recipients")
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            vault_crypto::write_vault_key_envelopes_hybrid(dir, key, &recipients)?
        }
        EnvelopeFormat::CnsaV4 => {
            let mut rng = rand_core::OsRng;
            let records = entries
                .iter()
                .map(|entry| {
                    let RecipientKey::MlKem1024(public) = &entry.key else {
                        return Err(corrupt(
                            "vault.key: CNSA 2.0 envelope requires ml-kem-1024 recipients",
                        ));
                    };
                    cnsa2::seal_to_recipient(
                        public.as_slice(),
                        entry.key_reference.as_deref(),
                        master,
                        &mut rng,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let bytes = cnsa2::encode_vault_key_v4(key.aead_id(), &records);
            atomic_write_private(&dir.join(vault_crypto::VAULT_KEY_FILE), &bytes)?;
            bytes.len()
        }
        EnvelopeFormat::MixedV3 => {
            let recipients = entries
                .iter()
                .map(|entry| {
                    let algorithm = match entry.key.algorithm() {
                        RecipientAlgorithm::X25519 => ExternalKeyAlgorithm::X25519,
                        RecipientAlgorithm::MlKem768X25519 => ExternalKeyAlgorithm::MlKem768X25519,
                        RecipientAlgorithm::MlKem1024 => {
                            return Err(corrupt(
                                "vault.key: ML-KEM-1024 recipients use the CNSA 2.0 v4 format",
                            ));
                        }
                    };
                    ExternalKeyRecipient::new(
                        algorithm,
                        entry.key.public_key_bytes(),
                        entry.key_reference.clone(),
                    )
                    .map_err(|e| corrupt(format!("vault.key recipient: {e}")))
                })
                .collect::<Result<Vec<_>>>()?;
            vault_crypto::write_vault_key_envelopes_external(dir, key, &recipients)?
        }
    };
    Ok((format, len as u64))
}

fn finish_unwrapped(
    plain: &[u8],
    aead_id: u8,
    identity: &RecipientIdentity,
    generation: u64,
) -> Result<UnwrappedKey> {
    if plain.len() != MASTER_KEY_LEN {
        return Err(corrupt(format!(
            "unwrapped master key for {} must be {MASTER_KEY_LEN} bytes, got {}",
            identity.public_key_hex(),
            plain.len()
        )));
    }
    let mut master_key = [0u8; MASTER_KEY_LEN];
    master_key.copy_from_slice(plain);
    // Validate the AEAD id exactly like the engine helper.
    let _ = VaultKey::from_master(master_key, aead_id)?;
    Ok(UnwrappedKey {
        master_key,
        recipient: identity.public_key_hex(),
        generation,
    })
}

/// Unwrap the matching recipient record from a parsed `vault.key` with
/// `identity`. An X25519 identity only opens X25519 records; a hybrid
/// identity opens its hybrid record and (matching the engine's
/// cross-version rule) an X25519 record addressed to its X25519 half.
/// A version-2 hybrid file rejected by an X25519 identity fails with a
/// clean version error (old-reader behavior).
#[allow(clippy::too_many_lines)]
fn unwrap_engine_envelopes(
    version: u8,
    aead_id: u8,
    envelopes: &[EngineEnvelope],
    identity: &RecipientIdentity,
    generation: u64,
) -> Result<UnwrappedKey> {
    let mut matched = false;
    let mut last_error: Option<String> = None;
    let identity_x25519 = *identity.keypair().public().as_bytes();
    for envelope in envelopes {
        match (&envelope.recipient, &envelope.wrapped) {
            (RecipientKey::X25519(recipient), EngineWrap::X25519(wrapped)) => {
                if *recipient != identity_x25519 {
                    continue;
                }
                matched = true;
                match unwrap_key(&identity.keypair().secret_bytes(), wrapped) {
                    Ok(plain) => {
                        return finish_unwrapped(&plain, aead_id, identity, generation);
                    }
                    Err(e) => {
                        last_error = Some(format!(
                            "unwrap failed for {}: {e}",
                            identity.public_key_hex()
                        ));
                    }
                }
            }
            (RecipientKey::MlKem768X25519(recipient), EngineWrap::Hybrid(wrapped)) => {
                let Some(hybrid) = identity.hybrid_keypair() else {
                    continue;
                };
                if hybrid.public_key() != **recipient {
                    continue;
                }
                matched = true;
                match unwrap_key_hybrid(hybrid, wrapped) {
                    Ok(plain) => {
                        return finish_unwrapped(&plain, aead_id, identity, generation);
                    }
                    Err(e) => {
                        last_error = Some(format!(
                            "unwrap failed for {}: {e}",
                            identity.public_key_hex()
                        ));
                    }
                }
            }
            (RecipientKey::MlKem1024(recipient), EngineWrap::Cnsa2(record)) => {
                let Some(keypair) = identity.cnsa2_keypair() else {
                    continue;
                };
                if keypair.public_key_bytes().as_slice() != recipient.as_slice() {
                    continue;
                }
                matched = true;
                match cnsa2::open_record(keypair, record, recipient.as_slice()) {
                    Ok(plain) => {
                        return finish_unwrapped(&plain, aead_id, identity, generation);
                    }
                    Err(e) => {
                        last_error = Some(format!(
                            "unwrap failed for {}: {e}",
                            identity.public_key_hex()
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    if matched {
        return Err(corrupt(last_error.unwrap_or_else(|| {
            format!("unwrap failed for {}", identity.public_key_hex())
        })));
    }
    let has_x25519 = envelopes
        .iter()
        .any(|envelope| matches!(envelope.recipient, RecipientKey::X25519(_)));
    match (version, identity.algorithm()) {
        (
            ENVELOPE_VERSION_CNSA2,
            RecipientAlgorithm::X25519 | RecipientAlgorithm::MlKem768X25519,
        ) => Err(corrupt(format!(
            "vault.key: envelope version {ENVELOPE_VERSION_CNSA2} (CNSA 2.0 ML-KEM-1024) \
             requires an ml-kem-1024 recipient identity; this identity is {} (older readers \
             reject version 4 envelopes cleanly)",
            identity.algorithm().as_str()
        ))),
        (ENVELOPE_VERSION_HYBRID, RecipientAlgorithm::X25519) => Err(corrupt(format!(
            "vault.key: envelope version {ENVELOPE_VERSION_HYBRID} (hybrid X25519 + ML-KEM-768) \
             requires a hybrid mlkem768-x25519 recipient identity; this identity is x25519"
        ))),
        (ENVELOPE_VERSION_MIXED, RecipientAlgorithm::X25519) if !has_x25519 => {
            Err(corrupt(format!(
                "vault.key: envelope version {ENVELOPE_VERSION_MIXED} (mixed X25519 + ML-KEM-768) \
                 contains only hybrid recipients and requires a hybrid mlkem768-x25519 identity"
            )))
        }
        _ => Err(corrupt(format!(
            "identity {} is not a recipient of this vault",
            identity.public_key_hex()
        ))),
    }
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
    pub fn envelope_path(&self, recipient: &RecipientKey) -> PathBuf {
        self.keys_dir().join(format!("{}.json", recipient.to_hex()))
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
                let key_wrap = self.engine_state().map_or_else(
                    |_| MIXED_WRAP_ALGORITHM.to_string(),
                    |(_, _, envelopes)| envelope_set_wrap_algorithm(&envelopes),
                );
                return Ok(Some(KeyState {
                    version: KEY_SCHEMA_VERSION,
                    aead: AEAD_ALGORITHM.to_string(),
                    key_wrap,
                    generation: 1,
                    created_ms: 0,
                    updated_ms: 0,
                    metadata_sealed: false,
                    per_drop_keys: false,
                    custody: None,
                    custody_policy: None,
                    external_signer: None,
                    crypto_profile: None,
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
            let (_, _, envelopes) = self.engine_state()?;
            return Ok(envelopes
                .into_iter()
                .map(|envelope| {
                    let (ephemeral_public, ciphertext) = match &envelope.wrapped {
                        EngineWrap::X25519(wrapped) => (
                            hex_encode(&wrapped.ephemeral_public),
                            hex_encode(&wrapped.ciphertext),
                        ),
                        EngineWrap::Hybrid(wrapped) => (
                            hex_encode(&wrapped.kem_ciphertext),
                            hex_encode(&wrapped.ciphertext),
                        ),
                        EngineWrap::Cnsa2(record) => {
                            (hex_encode(&record.nonce), hex_encode(&record.wrapped))
                        }
                    };
                    RecipientEnvelope {
                        version: KEY_SCHEMA_VERSION,
                        recipient: envelope.recipient.to_hex(),
                        recipient_id: envelope.recipient.recipient_id(),
                        created_ms,
                        wrap_algorithm: envelope.algorithm().wrap_algorithm().to_string(),
                        generation,
                        ephemeral_public,
                        ciphertext,
                    }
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

    fn engine_state(&self) -> Result<(u8, u8, Vec<EngineEnvelope>)> {
        let bytes = fs::read(self.vault_key_path())?;
        parse_engine_vault_key(&bytes)
    }

    /// Stable key label for a hardware key: `vault-<16 hex>` derived
    /// from the vault id when `vault.idx` is readable, else random.
    fn key_label(&self) -> Result<String> {
        if let Ok(vault_id) = self.vault_index_id() {
            Ok(format!("vault-{}", &blake3_hex(&vault_id)[..16]))
        } else {
            let random = random_32()?;
            Ok(format!("vault-{}", &hex_encode(&random)[..16]))
        }
    }

    /// Unwrap the current master key with a custody handle and return
    /// the existing recipient entries (preserving key references and
    /// hybrid records) and the engine [`VaultKey`].
    fn custody_entries_and_key(
        &self,
        handle: &CustodyHandle<'_>,
    ) -> Result<(Vec<RecipientEntry>, VaultKey, [u8; MASTER_KEY_LEN])> {
        let (_, aead_id, envelopes) = self.engine_state()?;
        let unwrapped = self.unwrap_with_handle(handle)?;
        let key = VaultKey::from_master(unwrapped.master_key, aead_id)?;
        let entries = envelopes
            .into_iter()
            .map(EngineEnvelope::into_entry)
            .collect();
        Ok((entries, key, unwrapped.master_key))
    }

    /// Unwrap the current master key with `identity`, returning the
    /// existing recipient entries and the engine [`VaultKey`]. Works on
    /// legacy JSON envelopes and v1/v2/v3 `vault.key` files.
    fn master_key_with_identity(
        &self,
        state: &KeyState,
        identity: &RecipientIdentity,
    ) -> Result<(Vec<RecipientEntry>, VaultKey, [u8; MASTER_KEY_LEN])> {
        if self.vault_key_path().exists() {
            let (version, aead_id, envelopes) = self.engine_state()?;
            let unwrapped =
                unwrap_engine_envelopes(version, aead_id, &envelopes, identity, state.generation)?;
            let key = VaultKey::from_master(unwrapped.master_key, aead_id)?;
            let entries = envelopes
                .into_iter()
                .map(EngineEnvelope::into_entry)
                .collect();
            Ok((entries, key, unwrapped.master_key))
        } else {
            let active = self.active_envelopes(state)?;
            if active.is_empty() {
                return Err(corrupt("vault key state has no recipient envelopes"));
            }
            let unwrapped = Self::unwrap_with_state(state, &active, identity)?;
            let entries = active
                .into_iter()
                .map(|envelope| {
                    Ok(RecipientEntry {
                        key: RecipientKey::X25519(envelope.recipient_bytes()?),
                        key_reference: None,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let key = VaultKey::from_master(unwrapped.master_key, AEAD_XCHACHA20_POLY1305)?;
            Ok((entries, key, unwrapped.master_key))
        }
    }

    /// Every recipient key wrapped in `<vault>/vault.key` (or the
    /// legacy JSON envelopes), classical and hybrid alike.
    ///
    /// # Errors
    ///
    /// Returns an error when `vault.key` is missing or malformed.
    pub fn recipient_keys(&self) -> Result<Vec<RecipientKey>> {
        if self.vault_key_path().exists() {
            let (_, _, envelopes) = self.engine_state()?;
            return Ok(envelopes
                .into_iter()
                .map(EngineEnvelope::into_entry)
                .map(|entry| entry.key)
                .collect());
        }
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        self.active_envelopes(&state)?
            .into_iter()
            .map(|envelope| Ok(RecipientKey::X25519(envelope.recipient_bytes()?)))
            .collect()
    }

    /// Every recipient's X25519 public key: classical recipients as-is
    /// and the classical half of hybrid (`MLKEM768-X25519`) recipients,
    /// matching the engine's cross-version compatibility rule.
    ///
    /// # Errors
    ///
    /// Returns an error when `vault.key` is missing or malformed.
    pub fn recipients(&self) -> Result<Vec<[u8; 32]>> {
        Ok(self
            .recipient_keys()?
            .into_iter()
            .filter_map(|key| match key {
                RecipientKey::X25519(public) => Some(public),
                RecipientKey::MlKem768X25519(public) => Some(public.x25519_public()),
                RecipientKey::MlKem1024(_) => None,
            })
            .collect())
    }

    /// Load the per-drop key ring for `identity` from
    /// `<vault>/drop-keys/` (an empty ring when the directory is absent
    /// or empty). Drops whose envelope was destroyed by `erase` are
    /// absent from the ring and fail closed on read.
    ///
    /// # Errors
    ///
    /// Returns an error for a corrupt envelope, a hybrid (version 2)
    /// envelope (not enabled in this build), or an identity that cannot
    /// unwrap an envelope.
    pub fn load_drop_keyring(
        &self,
        identity: &RecipientIdentity,
    ) -> Result<vault_crypto::DropKeyring> {
        if identity.is_cnsa2() {
            let mut ring = vault_crypto::DropKeyring::new();
            for path in list_drop_envelope_files(&self.vault_dir)? {
                let raw = fs::read(&path)?;
                let (version, aead_id, drop_id, envelopes) = parse_drop_envelope(&raw)?;
                let master =
                    open_drop_envelopes_with_identity(version, aead_id, &envelopes, identity)?;
                let key = VaultKey::from_master(master, aead_id)?;
                ring.insert(drop_id, key);
            }
            return Ok(ring);
        }
        let ring = match identity.hybrid_keypair() {
            Some(hybrid) => {
                vault_crypto::load_drop_keyring_with_hybrid_identity(&self.vault_dir, hybrid)
            }
            None => {
                vault_crypto::load_drop_keyring_with_identity(&self.vault_dir, &identity.keypair())
            }
        };
        ring.map_err(|error| corrupt(format!("per-drop key envelopes: {error}")))
    }

    /// Count per-drop `.lkey` envelopes by envelope version
    /// (deterministic map; #292 inventory).
    ///
    /// # Errors
    ///
    /// Returns an error when a `.lkey` file is unreadable or malformed.
    pub fn drop_envelope_versions(&self) -> Result<std::collections::BTreeMap<u8, u64>> {
        let mut counts = std::collections::BTreeMap::new();
        for path in list_drop_envelope_files(&self.vault_dir)? {
            let raw = fs::read(&path)?;
            let (version, _, _, _) = parse_drop_envelope(&raw)?;
            *counts.entry(version).or_insert(0) += 1;
        }
        Ok(counts)
    }

    /// Whether `<vault>/drop-keys/` holds at least one `.lkey` envelope.
    ///
    /// # Errors
    ///
    /// Returns an error on directory I/O failure.
    pub fn has_drop_key_envelopes(&self) -> Result<bool> {
        let root = self.vault_dir.join(vault_crypto::DROP_KEYS_DIR);
        if !root.is_dir() {
            return Ok(false);
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|ext| ext.to_str()) == Some("lkey") {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Rewrap every per-drop `.lkey` envelope to `recipients` using
    /// `identity` to unwrap the existing drop secrets. Returns the
    /// number of envelopes rewritten and the bytes written. No-op when
    /// the vault has no per-drop envelopes.
    #[allow(clippy::too_many_lines)]
    fn rewrap_drop_envelopes(
        &self,
        identity: &RecipientIdentity,
        recipients: &[RecipientKey],
    ) -> Result<(u64, u64)> {
        if !self.has_drop_key_envelopes()? {
            return Ok((0, 0));
        }
        if recipients.is_empty() {
            return Err(corrupt(
                "cannot rewrap per-drop key envelopes with no recipients",
            ));
        }
        let any_cnsa = recipients
            .iter()
            .any(|recipient| recipient.algorithm() == RecipientAlgorithm::MlKem1024);
        if any_cnsa {
            if recipients
                .iter()
                .any(|recipient| recipient.algorithm() != RecipientAlgorithm::MlKem1024)
            {
                return Err(corrupt(
                    "CNSA 2.0 ML-KEM-1024 drop envelopes cannot be mixed with X25519 or                      MLKEM768-X25519 recipients",
                ));
            }
            return rewrap_drop_envelopes_cnsa2(&self.vault_dir, identity, recipients);
        }
        let ring = self.load_drop_keyring(identity)?;
        let classical: Vec<[u8; 32]> = recipients
            .iter()
            .filter_map(RecipientKey::x25519_bytes)
            .collect();
        let all_classical = classical.len() == recipients.len();
        let external: Vec<ExternalKeyRecipient> = if all_classical {
            Vec::new()
        } else {
            recipients
                .iter()
                .map(|recipient| {
                    let algorithm = match recipient {
                        RecipientKey::X25519(_) => ExternalKeyAlgorithm::X25519,
                        RecipientKey::MlKem768X25519(_) => ExternalKeyAlgorithm::MlKem768X25519,
                        RecipientKey::MlKem1024(_) => {
                            return Err(corrupt(
                                "ML-KEM-1024 recipients use CNSA 2.0 v4 drop envelopes",
                            ));
                        }
                    };
                    ExternalKeyRecipient::new(algorithm, recipient.public_key_bytes(), None)
                        .map_err(|error| corrupt(format!("per-drop key recipient: {error}")))
                })
                .collect::<Result<Vec<_>>>()?
        };
        let mut count = 0u64;
        let mut bytes = 0u64;
        for drop_id in ring.drop_ids() {
            let Some(key) = ring.key_for(drop_id) else {
                continue;
            };
            let len = if all_classical {
                vault_crypto::write_drop_key_envelope(&self.vault_dir, drop_id, key, &classical)
            } else {
                vault_crypto::write_drop_key_envelope_external(
                    &self.vault_dir,
                    drop_id,
                    key,
                    &external,
                )
            }
            .map_err(|error| corrupt(format!("rewrap per-drop key envelope: {error}")))?;
            count += 1;
            bytes += len as u64;
        }
        Ok((count, bytes))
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

    /// Whether the vault has opted in to sealed snapshot metadata
    /// (#253). An absent key state (unencrypted legacy vault) is false.
    ///
    /// # Errors
    ///
    /// Returns an error if `keys/state.json` exists but is malformed.
    pub fn metadata_sealed(&self) -> Result<bool> {
        Ok(self.state()?.is_some_and(|state| state.metadata_sealed))
    }

    /// Set or clear the sealed-metadata opt-in flag in `keys/state.json`,
    /// preserving every other field (including on-disk rotation
    /// envelopes). Requires an existing key state — metadata sealing is
    /// keyed from the vault master key.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no encryption keys or the
    /// state file cannot be written.
    pub fn set_metadata_sealed(&self, sealed: bool, now_ms: u64) -> Result<KeyState> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium key add --recipient` before sealing metadata",
            )
        })?;
        if state.metadata_sealed == sealed {
            return Ok(state);
        }
        let mut updated = state;
        updated.metadata_sealed = sealed;
        updated.updated_ms = now_ms;
        self.write_state(&updated)?;
        Ok(updated)
    }

    /// Whether new snapshots seal drops with per-drop key envelopes
    /// (#498, #201). An absent key state (unencrypted vault) is false.
    ///
    /// # Errors
    ///
    /// Returns an error if `keys/state.json` exists but is malformed.
    pub fn per_drop_keys(&self) -> Result<bool> {
        Ok(self.state()?.is_some_and(|state| state.per_drop_keys))
    }

    /// Set or clear the per-drop key envelope mode in `keys/state.json`
    /// without touching existing envelopes or vault.key. Enabling
    /// creates `<vault>/drop-keys/`; disabling leaves existing `.lkey`
    /// files in place so previously written drops stay readable.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no encryption keys or the
    /// state/directory cannot be written.
    pub fn set_per_drop_keys(&self, enabled: bool, now_ms: u64) -> Result<KeyState> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium init --recipient` or `limnium key add` first",
            )
        })?;
        if enabled {
            create_private_dir(&self.vault_dir.join(vault_crypto::DROP_KEYS_DIR))?;
        }
        if state.per_drop_keys == enabled {
            return Ok(state);
        }
        let mut updated = state;
        updated.per_drop_keys = enabled;
        updated.updated_ms = now_ms;
        self.write_state(&updated)?;
        Ok(updated)
    }

    /// Hardware custody binding (#204), when the vault is bound.
    ///
    /// # Errors
    ///
    /// Returns an error if `keys/state.json` is malformed.
    pub fn custody_state(&self) -> Result<Option<CustodyState>> {
        Ok(self.state()?.and_then(|state| state.custody))
    }

    /// Unwrap the master key through a hardware custody handle using
    /// the engine external-key unwrap.
    fn unwrap_with_handle(&self, handle: &CustodyHandle<'_>) -> Result<UnwrappedKey> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let (_, aead_id, envelopes) = self.engine_state()?;
        let public = handle
            .public_key()
            .map_err(|error| corrupt(format!("hardware custody handle: {error}")))?;
        let wrapped = envelopes
            .iter()
            .find_map(|envelope| match (&envelope.recipient, &envelope.wrapped) {
                (RecipientKey::X25519(recipient), EngineWrap::X25519(wrapped))
                    if recipient.as_slice() == public.as_slice() =>
                {
                    Some(wrapped)
                }
                _ => None,
            })
            .ok_or_else(|| {
                corrupt(
                    "hardware custody key is not a recipient of this vault (the device binding is stale; recover from the kit and re-bind)",
                )
            })?;
        let plain = limnifs_core::external_key::unwrap_key_with_external_handle(handle, wrapped)
            .map_err(|error| corrupt(format!("hardware custody unwrap failed: {error}")))?;
        if plain.len() != MASTER_KEY_LEN {
            return Err(corrupt(format!(
                "unwrapped master key for {} must be {MASTER_KEY_LEN} bytes, got {}",
                hex_encode(&public),
                plain.len()
            )));
        }
        let mut master_key = [0u8; MASTER_KEY_LEN];
        master_key.copy_from_slice(&plain);
        let _ = VaultKey::from_master(master_key, aead_id)?;
        Ok(UnwrappedKey {
            master_key,
            recipient: hex_encode(&public),
            generation: state.generation,
        })
    }

    /// Unwrap the vault master key through hardware custody with an
    /// injected backend (tests / custom transports).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound or the
    /// backend cannot unwrap the `vault.key` record.
    pub fn unwrap_with_custody_backend(
        &self,
        backend: &dyn HardwareKeyBackend,
    ) -> Result<UnwrappedKey> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .as_ref()
            .ok_or_else(|| corrupt("vault is not bound to hardware custody"))?;
        let handle = CustodyHandle::from_state(backend, custody)?;
        self.unwrap_with_handle(&handle)
    }

    /// Unwrap the vault master key through the platform hardware key
    /// store bound to this vault.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound or the
    /// hardware key is unavailable to this process/device.
    pub fn unwrap_with_custody(&self) -> Result<UnwrappedKey> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .as_ref()
            .ok_or_else(|| corrupt("vault is not bound to hardware custody"))?;
        let backend = keycustody::system_backend(custody.provider()?)?;
        self.unwrap_with_custody_backend(backend.as_ref())
    }

    /// Unwrap with hardware custody when the vault is bound, else with
    /// the supplied software `identity` (required).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is neither bound nor given a
    /// usable identity.
    pub fn unwrap_optional(&self, identity: Option<&RecipientIdentity>) -> Result<UnwrappedKey> {
        let policy = self.custody_policy()?;
        if self.custody_state()?.is_some() {
            match self.unwrap_with_custody() {
                Ok(unwrapped) => return Ok(unwrapped),
                Err(error) => {
                    if policy.require_external {
                        return Err(error);
                    }
                    if let Some(identity) = identity {
                        if let Ok(unwrapped) = self.unwrap(identity) {
                            return Ok(unwrapped);
                        }
                    }
                    return Err(error);
                }
            }
        }
        if policy.require_external {
            return Err(corrupt(
                "custody policy requires external key custody, but the vault is not bound to \
                 an external/hardware key; run `limnium keys bind --to <provider>`",
            ));
        }
        let identity = identity.ok_or_else(|| {
            corrupt(
                "vault is encrypted: provide a recipient identity (--identity or $LIMNIUM_IDENTITY)",
            )
        })?;
        self.unwrap(identity)
    }

    /// Load the engine [`VaultKey`] through hardware custody with an
    /// injected backend.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound or the
    /// backend cannot unwrap the `vault.key` record.
    pub fn load_vault_key_with_custody_backend(
        &self,
        backend: &dyn HardwareKeyBackend,
    ) -> Result<VaultKey> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .as_ref()
            .ok_or_else(|| corrupt("vault is not bound to hardware custody"))?;
        let handle = CustodyHandle::from_state(backend, custody)?;
        vault_crypto::load_vault_key_with_external_handle(&self.vault_dir, &handle)
            .map_err(VaultError::from)
    }

    /// Load the engine [`VaultKey`] through the platform hardware key
    /// store bound to this vault.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound or the
    /// hardware key is unavailable to this process/device.
    pub fn load_vault_key_with_custody(&self) -> Result<VaultKey> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .as_ref()
            .ok_or_else(|| corrupt("vault is not bound to hardware custody"))?;
        let backend = keycustody::system_backend(custody.provider()?)?;
        self.load_vault_key_with_custody_backend(backend.as_ref())
    }

    /// Load the engine [`VaultKey`] with hardware custody when bound,
    /// else with the supplied software `identity` (required).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is neither bound nor given a
    /// usable identity.
    pub fn load_vault_key_optional(
        &self,
        identity: Option<&RecipientIdentity>,
    ) -> Result<VaultKey> {
        let policy = self.custody_policy()?;
        if self.custody_state()?.is_some() {
            match self.load_vault_key_with_custody() {
                Ok(key) => return Ok(key),
                Err(error) => {
                    if policy.require_external {
                        return Err(error);
                    }
                    if let Some(identity) = identity {
                        if let Ok(key) = self.load_vault_key(identity) {
                            return Ok(key);
                        }
                    }
                    return Err(error);
                }
            }
        }
        if policy.require_external {
            return Err(corrupt(
                "custody policy requires external key custody, but the vault is not bound to \
                 an external/hardware key; run `limnium keys bind --to <provider>`",
            ));
        }
        if !self.vault_key_path().exists() && !self.state_path().exists() {
            return Err(corrupt("vault has no encryption keys (unencrypted vault)"));
        }
        let identity = identity.ok_or_else(|| {
            corrupt(
                "vault is encrypted: provide a recipient identity (--identity or $LIMNIUM_IDENTITY)",
            )
        })?;
        self.load_vault_key(identity)
    }

    /// Derive the metadata sealing key from the hardware-custodied
    /// master key.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound or the
    /// hardware key cannot unwrap the master key.
    pub fn derive_metadata_key_with_custody(&self) -> Result<crate::sealmeta::MetadataKey> {
        let unwrapped = self.unwrap_with_custody()?;
        Ok(crate::sealmeta::MetadataKey::derive_from_master(
            &unwrapped.master_key,
        ))
    }

    /// Derive the metadata sealing key through hardware custody when
    /// bound, else through `identity` (when supplied); `None` when
    /// neither applies.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed state or a wrong/missing
    /// identity when a software key is required.
    pub fn derive_metadata_key_optional(
        &self,
        identity: Option<&RecipientIdentity>,
    ) -> Result<Option<crate::sealmeta::MetadataKey>> {
        let policy = self.custody_policy()?;
        if self.custody_state()?.is_some() {
            match self.derive_metadata_key_with_custody() {
                Ok(key) => return Ok(Some(key)),
                Err(error) => {
                    if policy.require_external {
                        return Err(error);
                    }
                    if let Some(identity) = identity {
                        if let Ok(key) = self.derive_metadata_key(identity) {
                            return Ok(Some(key));
                        }
                    }
                    return Err(error);
                }
            }
        }
        if policy.require_external && identity.is_some() {
            return Err(corrupt(
                "custody policy requires external key custody; software identities are refused",
            ));
        }
        identity
            .map(|identity| self.derive_metadata_key(identity))
            .transpose()
    }

    /// Bind the vault master key to a non-exportable hardware key
    /// through the platform key store for `provider` (#204).
    ///
    /// The master key is unwrapped with `identity` (software recipient,
    /// or legacy JSON envelopes), re-wrapped by the engine to the
    /// hardware-derived X25519 recipient as a version-3 external-key
    /// `vault.key` (carrying the backend key reference), and all
    /// software recipients are removed. `keys/state.json` records the
    /// custody binding; the recovery story is unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys, is already bound,
    /// no identity is supplied, or the hardware backend fails.
    pub fn bind_hardware(
        &self,
        provider: HardwareProvider,
        identity: Option<&RecipientIdentity>,
        now_ms: u64,
    ) -> Result<KeyCustodyReport> {
        if identity.is_none() {
            return Err(corrupt(
                "binding hardware custody requires --identity (or $LIMNIUM_IDENTITY) to unwrap the current master key",
            ));
        }
        let backend = keycustody::system_backend(provider)?;
        self.bind_hardware_with(backend.as_ref(), identity, now_ms)
    }

    /// Bind the vault master key to a hardware key through an injected
    /// backend (tests).
    ///
    /// # Errors
    ///
    /// See [`Self::bind_hardware`].
    pub fn bind_hardware_with(
        &self,
        backend: &dyn HardwareKeyBackend,
        identity: Option<&RecipientIdentity>,
        now_ms: u64,
    ) -> Result<KeyCustodyReport> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium key add --recipient` before binding hardware custody",
            )
        })?;
        if state.custody.is_some() {
            return Err(corrupt(
                "vault is already bound to hardware custody; run `limnium keys unbind --identity <file>` first",
            ));
        }
        if state.per_drop_keys {
            return Err(corrupt(
                "hardware custody binding is not supported while per-drop key envelopes are enabled; run `limnium key per-drop --disable` first",
            ));
        }
        let identity = identity.ok_or_else(|| {
            corrupt(
                "binding hardware custody requires --identity (or $LIMNIUM_IDENTITY) to unwrap the current master key",
            )
        })?;
        let unwrapped = self.unwrap(identity)?;
        let legacy = !self.vault_key_path().exists();
        let aead_id = if legacy {
            AEAD_XCHACHA20_POLY1305
        } else {
            self.engine_state()?.1
        };
        let label = self.key_label()?;
        let binding = keycustody::create_binding(backend, &label)?;
        let key = VaultKey::from_master(unwrapped.master_key, aead_id)?;
        let entries = vec![RecipientEntry {
            key: RecipientKey::X25519(binding.x25519_recipient),
            key_reference: Some(binding.key_reference.clone()),
        }];
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &unwrapped.master_key, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        let generation = state.generation + 1;
        let new_state = KeyState {
            version: KEY_SCHEMA_VERSION,
            aead: state.aead.clone(),
            key_wrap: format.wrap_algorithm().to_string(),
            generation,
            created_ms: state.created_ms,
            updated_ms: now_ms,
            metadata_sealed: state.metadata_sealed,
            per_drop_keys: state.per_drop_keys,
            custody: Some(CustodyState::from_binding(&binding, now_ms)),
            custody_policy: None,
            external_signer: None,
            crypto_profile: state.crypto_profile.clone(),
        };
        let state_len = self.write_state(&new_state)?;
        let recipient_hex = hex_encode(&binding.x25519_recipient);
        let recipient_key = RecipientKey::X25519(binding.x25519_recipient);
        Ok(KeyCustodyReport {
            bound: true,
            provider: binding.provider.as_str().to_string(),
            key_reference: binding.key_reference.clone(),
            exportable: false,
            recipient: recipient_hex.clone(),
            recipient_id: recipient_key.recipient_id(),
            hardware_public_key: hex_encode(&binding.hardware_public_key),
            generation,
            recipients: vec![recipient_hex],
            bytes_written: envelope_len + state_len,
            envelope_bytes: self.envelope_bytes()?,
            hardware_key_created: true,
        })
    }

    /// Release hardware custody and re-wrap the master key to the
    /// software recipient `identity` through the platform backend named
    /// by the custody record.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound, the
    /// hardware key cannot unwrap the master key, or the backend fails.
    pub fn unbind_hardware(
        &self,
        identity: &RecipientIdentity,
        now_ms: u64,
    ) -> Result<KeyUnbindReport> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .ok_or_else(|| corrupt("vault is not bound to hardware custody"))?;
        let backend = keycustody::system_backend(custody.provider()?)?;
        self.unbind_hardware_with(backend.as_ref(), identity, now_ms)
    }

    /// Release hardware custody through an injected backend (tests).
    ///
    /// # Errors
    ///
    /// See [`Self::unbind_hardware`].
    pub fn unbind_hardware_with(
        &self,
        backend: &dyn HardwareKeyBackend,
        identity: &RecipientIdentity,
        now_ms: u64,
    ) -> Result<KeyUnbindReport> {
        if self.custody_policy()?.require_external {
            return Err(corrupt(
                "custody policy requires external/hardware key custody: clear it with \
                 `limnium keys policy clear` before unbinding",
            ));
        }
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .clone()
            .ok_or_else(|| corrupt("vault is not bound to hardware custody"))?;
        let handle = CustodyHandle::from_state(backend, &custody)?;
        let unwrapped = self.unwrap_with_handle(&handle)?;
        let aead_id = self.engine_state()?.1;
        let key = VaultKey::from_master(unwrapped.master_key, aead_id)?;
        let entries = vec![RecipientEntry {
            key: identity.public_key(),
            key_reference: None,
        }];
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &unwrapped.master_key, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let generation = state.generation + 1;
        let new_state = KeyState {
            version: KEY_SCHEMA_VERSION,
            aead: state.aead.clone(),
            key_wrap: format.wrap_algorithm().to_string(),
            generation,
            created_ms: state.created_ms,
            updated_ms: now_ms,
            metadata_sealed: state.metadata_sealed,
            per_drop_keys: state.per_drop_keys,
            custody: None,
            custody_policy: None,
            external_signer: None,
            crypto_profile: state.crypto_profile.clone(),
        };
        let state_len = self.write_state(&new_state)?;
        let hardware_key_deleted = backend.delete_key(&handle.binding().hardware_key()).is_ok();
        let recipient_key = identity.public_key();
        let recipient_hex = recipient_key.to_hex();
        Ok(KeyUnbindReport {
            bound: false,
            provider: custody.provider.clone(),
            exportable: true,
            recipient: recipient_hex.clone(),
            recipient_id: recipient_key.recipient_id(),
            generation,
            recipients: vec![recipient_hex],
            bytes_written: envelope_len + state_len,
            envelope_bytes: self.envelope_bytes()?,
            hardware_key_deleted,
        })
    }

    /// Active custody policy (default: both flags false).
    ///
    /// # Errors
    ///
    /// Returns an error if key state is malformed.
    pub fn custody_policy(&self) -> Result<CustodyPolicy> {
        Ok(self
            .state()?
            .and_then(|state| state.custody_policy)
            .unwrap_or_default())
    }

    /// Record the custody policy in key state (#293).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no key state or the state
    /// cannot be written.
    pub fn set_custody_policy(
        &self,
        policy: CustodyPolicy,
        now_ms: u64,
    ) -> Result<CustodyPolicyReport> {
        let mut state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys; initialize the vault first"))?;
        state.custody_policy = if policy.is_empty() {
            None
        } else {
            Some(policy)
        };
        state.updated_ms = now_ms;
        let bytes_written = self.write_state(&state)?;
        Ok(CustodyPolicyReport {
            require_external: policy.require_external,
            require_external_signing: policy.require_external_signing,
            generation: state.generation,
            updated_ms: now_ms,
            bytes_written,
        })
    }

    /// Bound external signing key descriptor, when configured (#293).
    ///
    /// # Errors
    ///
    /// Returns an error if key state is malformed.
    pub fn external_signer(&self) -> Result<Option<ExternalSignerRecord>> {
        Ok(self.state()?.and_then(|state| state.external_signer))
    }

    /// Bind an external ML-DSA-87 signing key held by `provider`'s KMS
    /// (#293): create it in the backend if needed, record its non-secret
    /// reference and public key in `keys/state.json`, and pin the public
    /// key in `keys/signers.json`. The private key never enters Limnium.
    ///
    /// # Errors
    ///
    /// Returns an error for a local hardware provider, a missing mock
    /// KMS directory, backend failure, or missing key state.
    pub fn bind_external_signer(
        &self,
        provider: HardwareProvider,
        now_ms: u64,
    ) -> Result<ExternalSignerBindingReport> {
        if !provider.is_external() {
            return Err(corrupt(format!(
                "external signing requires an external KMS provider (pkcs11, kmip, aws-kms, \
                 azure-kv, azure-hsm, gcp-kms, vault-transit); `{}` is a local hardware provider",
                provider.as_str()
            )));
        }
        let dir = crate::externalkeys::mock_dir_from_env().ok_or_else(|| {
            corrupt(format!(
                "external signing key creation requires an external KMS backend; set {} for the \
                 in-process mock KMS",
                crate::externalkeys::KMS_MOCK_DIR_ENV
            ))
        })?;
        let record = crate::externalkeys::ensure_mock_signing_key(provider, &dir)
            .map_err(VaultError::from)?;
        let mut state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys; initialize the vault first"))?;
        state.external_signer = Some(record.clone());
        state.updated_ms = now_ms;
        self.write_state(&state)?;
        register_external_signer(&self.vault_dir, &record)?;
        Ok(ExternalSignerBindingReport {
            public_key: record.public_key.clone(),
            signer: record,
            pinned: true,
        })
    }

    /// Remove the external signing key binding (the pinned public key
    /// stays in `keys/signers.json` so existing signatures still verify).
    ///
    /// # Errors
    ///
    /// Returns an error if key state is malformed or cannot be written.
    pub fn unbind_external_signer(&self, now_ms: u64) -> Result<bool> {
        let Some(mut state) = self.state()? else {
            return Ok(false);
        };
        let removed = state.external_signer.take().is_some();
        if removed {
            state.updated_ms = now_ms;
            self.write_state(&state)?;
        }
        Ok(removed)
    }

    /// Rotate the bound custody key to a new backend version (#293):
    /// unwrap the master key with the current custody handle, rotate the
    /// key in the backend, derive a fresh recipient from the new public
    /// key, and rewrite `vault.key` (preserving any software recipients
    /// in mixed vaults). Bumps the generation.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not custody-bound, the backend
    /// is unavailable or refuses rotation, or the state is malformed.
    pub fn rotate_custody_key(&self, now_ms: u64) -> Result<KeyCustodyReport> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .clone()
            .ok_or_else(|| corrupt("vault is not bound to external or hardware custody"))?;
        let backend = keycustody::system_backend(custody.provider()?)?;
        self.rotate_custody_key_with(backend.as_ref(), now_ms)
    }

    /// Rotate the bound custody key through an injected backend (#293).
    ///
    /// # Errors
    ///
    /// See [`Self::rotate_custody_key`].
    pub fn rotate_custody_key_with(
        &self,
        backend: &dyn HardwareKeyBackend,
        now_ms: u64,
    ) -> Result<KeyCustodyReport> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        let custody = state
            .custody
            .clone()
            .ok_or_else(|| corrupt("vault is not bound to external or hardware custody"))?;
        let handle = CustodyHandle::from_state(backend, &custody)?;
        let old_key = handle.binding().hardware_key();
        let old_recipient = custody.recipient_bytes()?;
        let (existing, key, master) = self.custody_entries_and_key(&handle)?;
        let rotated = backend.rotate_key(&old_key)?;
        let rotated_reference = rotated.reference.clone();
        let binding = keycustody::create_binding_from_key(backend, rotated)?;
        let mut entries: Vec<RecipientEntry> = existing
            .into_iter()
            .filter(|entry| entry.key != RecipientKey::X25519(old_recipient))
            .collect();
        entries.push(RecipientEntry {
            key: RecipientKey::X25519(binding.x25519_recipient),
            key_reference: Some(binding.key_reference.clone()),
        });
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        if rotated_reference != old_key.reference {
            let _ = backend.delete_key(&old_key);
        }
        let generation = state.generation + 1;
        let new_state = KeyState {
            version: KEY_SCHEMA_VERSION,
            aead: state.aead.clone(),
            key_wrap: format.wrap_algorithm().to_string(),
            generation,
            created_ms: state.created_ms,
            updated_ms: now_ms,
            metadata_sealed: state.metadata_sealed,
            per_drop_keys: state.per_drop_keys,
            custody: Some(CustodyState::from_binding(&binding, now_ms)),
            custody_policy: state.custody_policy,
            external_signer: state.external_signer.clone(),
            crypto_profile: state.crypto_profile.clone(),
        };
        let state_len = self.write_state(&new_state)?;
        let recipient_hex = hex_encode(&binding.x25519_recipient);
        let recipient_key = RecipientKey::X25519(binding.x25519_recipient);
        Ok(KeyCustodyReport {
            bound: true,
            provider: binding.provider.as_str().to_string(),
            key_reference: binding.key_reference.clone(),
            exportable: false,
            recipient: recipient_hex.clone(),
            recipient_id: recipient_key.recipient_id(),
            hardware_public_key: hex_encode(&binding.hardware_public_key),
            generation,
            recipients: entries.iter().map(|entry| entry.key.to_hex()).collect(),
            bytes_written: envelope_len + state_len,
            envelope_bytes: self.envelope_bytes()?,
            hardware_key_created: true,
        })
    }

    /// Active crypto-agility profile from key state (default
    /// `classical` when unset or unencrypted) (#292).
    ///
    /// # Errors
    ///
    /// Returns an error if key state is malformed or names an unknown
    /// profile.
    pub fn crypto_profile(&self) -> Result<crate::crypto_agility::CryptoProfile> {
        match self.state()?.and_then(|state| state.crypto_profile) {
            Some(name) => crate::crypto_agility::CryptoProfile::parse(&name),
            None => Ok(crate::crypto_agility::CryptoProfile::Classical),
        }
    }

    /// Record the crypto-agility profile policy in key state (#292).
    /// Envelope writes that would weaken the profile are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no key state or the state
    /// cannot be written.
    pub fn set_crypto_profile(
        &self,
        profile: crate::crypto_agility::CryptoProfile,
        now_ms: u64,
    ) -> Result<KeyProfileReport> {
        let mut state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys; initialize the vault first"))?;
        state.crypto_profile = Some(profile.as_str().to_string());
        state.updated_ms = now_ms;
        let bytes_written = self.write_state(&state)?;
        Ok(KeyProfileReport {
            profile: profile.as_str().to_string(),
            generation: state.generation,
            updated_ms: now_ms,
            bytes_written,
        })
    }

    /// Report custody and exportability (`limnium keys status`).
    ///
    /// # Errors
    ///
    /// Returns an error if the key state is malformed.
    pub fn custody_status(&self) -> Result<KeyCustodyStatus> {
        let platform_providers: Vec<String> = HardwareProvider::platform_providers()
            .iter()
            .map(|provider| provider.as_str().to_string())
            .collect();
        let Some(state) = self.state()? else {
            return Ok(KeyCustodyStatus {
                enabled: false,
                provider: "none".to_string(),
                bound: false,
                exportable: false,
                key_reference: None,
                hardware_public_key: None,
                recipient: None,
                bound_ms: None,
                hardware_available: None,
                hardware_error: None,
                platform_providers,
                recovery: CUSTODY_RECOVERY_NOTE.to_string(),
            });
        };
        if let Some(custody) = &state.custody {
            let (hardware_available, hardware_error) =
                match custody.provider().and_then(keycustody::system_backend) {
                    Ok(backend) => match backend.check_available() {
                        Ok(()) => (true, None),
                        Err(error) => (false, Some(error.to_string())),
                    },
                    Err(error) => (false, Some(error.to_string())),
                };
            return Ok(KeyCustodyStatus {
                enabled: true,
                provider: custody.provider.clone(),
                bound: true,
                // Hardware custody keys are non-exportable by design,
                // regardless of what a (tampered) record might claim.
                exportable: false,
                key_reference: Some(custody.key_reference.clone()),
                hardware_public_key: Some(custody.hardware_public_key.clone()),
                recipient: Some(custody.x25519_recipient.clone()),
                bound_ms: Some(custody.bound_ms),
                hardware_available: Some(hardware_available),
                hardware_error,
                platform_providers,
                recovery: CUSTODY_RECOVERY_NOTE.to_string(),
            });
        }
        Ok(KeyCustodyStatus {
            enabled: true,
            provider: SOFTWARE_PROVIDER.to_string(),
            bound: false,
            exportable: true,
            key_reference: None,
            hardware_public_key: None,
            recipient: None,
            bound_ms: None,
            hardware_available: None,
            hardware_error: None,
            platform_providers,
            recovery: CUSTODY_RECOVERY_NOTE.to_string(),
        })
    }

    /// Derive the metadata sealing key (#253) from the master key
    /// unwrapped with `identity`. The metadata key is
    /// `BLAKE3("limnium vault metadata key v1" || master_key)`; it is
    /// never stored on disk.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys or `identity` cannot
    /// unwrap the master key.
    pub fn derive_metadata_key(
        &self,
        identity: &RecipientIdentity,
    ) -> Result<crate::sealmeta::MetadataKey> {
        let unwrapped = self.unwrap(identity)?;
        Ok(crate::sealmeta::MetadataKey::derive_from_master(
            &unwrapped.master_key,
        ))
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
    /// if keys already exist. X25519 recipients write v1 envelopes
    /// (unchanged default); hybrid recipients write v2; a mix writes v3.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty recipient list, an already-keyed
    /// vault, CSRNG failure, or filesystem failure.
    pub fn init(&self, recipients: &[RecipientKey], now_ms: u64) -> Result<KeyInitReport> {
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
        let mut entries: Vec<RecipientEntry> = recipients
            .iter()
            .map(|key| RecipientEntry {
                key: key.clone(),
                key_reference: None,
            })
            .collect();
        sort_entries(&mut entries);

        create_private_dir(&self.keys_dir())?;
        let master = random_32()?;
        let key = VaultKey::from_master(master, AEAD_XCHACHA20_POLY1305)?;
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let state = KeyState {
            version: KEY_SCHEMA_VERSION,
            aead: AEAD_ALGORITHM.to_string(),
            key_wrap: format.wrap_algorithm().to_string(),
            generation: 1,
            created_ms: now_ms,
            updated_ms: now_ms,
            metadata_sealed: false,
            per_drop_keys: false,
            custody: None,
            custody_policy: None,
            external_signer: None,
            crypto_profile: None,
        };
        let state_len = self.write_state(&state)?;
        Ok(KeyInitReport {
            generation: state.generation,
            recipients: entries.iter().map(|entry| entry.key.to_hex()).collect(),
            bytes_written: envelope_len + state_len,
            envelope_bytes: self.envelope_bytes()?,
        })
    }

    /// Add a recipient. On an unencrypted vault this initializes key
    /// state with a fresh master key; on an encrypted vault it requires
    /// an existing recipient identity and wraps the same master key to
    /// the new recipient. Adding a hybrid recipient to an X25519 vault
    /// upgrades `vault.key` to the mixed version-3 layout so old X25519
    /// readers keep working alongside the new PQ reader.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is already wrapped to the
    /// recipient, no identity is supplied for an encrypted vault, or
    /// the identity does not unlock the vault.
    #[allow(clippy::needless_pass_by_value)]
    pub fn add_recipient(
        &self,
        recipient: &RecipientKey,
        identity: Option<&RecipientIdentity>,
        now_ms: u64,
    ) -> Result<KeyAddReport> {
        if !self.vault_key_path().exists() && !self.state_path().exists() {
            let init = self.init(std::slice::from_ref(recipient), now_ms)?;
            return Ok(KeyAddReport {
                recipient: recipient.to_hex(),
                recipient_id: recipient.recipient_id(),
                generation: init.generation,
                recipients: init.recipients,
                bytes_written: init.bytes_written,
                drop_envelopes_rewrapped: 0,
                initialized: true,
            });
        }
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has encryption keys but no key state"))?;
        let legacy = !self.vault_key_path().exists();
        if let Some(custody) = state.custody.clone() {
            let backend = keycustody::system_backend(custody.provider()?)?;
            return self.add_recipient_bound_with(
                backend.as_ref(),
                recipient,
                &state,
                &custody,
                now_ms,
            );
        }
        let identity = identity.ok_or_else(|| {
            corrupt(
                "adding a recipient to an encrypted vault requires --identity (or $LIMNIUM_IDENTITY)",
            )
        })?;
        let (mut entries, key, master) = self.master_key_with_identity(&state, identity)?;
        if entries.iter().any(|entry| entry.key == *recipient) {
            return Err(corrupt(format!(
                "recipient {} is already wrapped in this vault",
                recipient.to_hex()
            )));
        }
        entries.push(RecipientEntry {
            key: recipient.clone(),
            key_reference: None,
        });
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        let drop_recipients: Vec<RecipientKey> =
            entries.iter().map(|entry| entry.key.clone()).collect();
        let (drop_count, drop_bytes) = self.rewrap_drop_envelopes(identity, &drop_recipients)?;
        let mut updated = state.clone();
        updated.updated_ms = now_ms;
        updated.key_wrap = format.wrap_algorithm().to_string();
        let state_len = self.write_state(&updated)?;
        Ok(KeyAddReport {
            recipient: recipient.to_hex(),
            recipient_id: recipient.recipient_id(),
            generation: state.generation,
            recipients: entries.iter().map(|entry| entry.key.to_hex()).collect(),
            bytes_written: envelope_len + drop_bytes + state_len,
            drop_envelopes_rewrapped: drop_count,
            initialized: false,
        })
    }

    /// Add a recipient with an injected hardware backend (tests /
    /// custom transports): uses the hardware path when the vault is
    /// bound, else the normal software path.
    ///
    /// # Errors
    ///
    /// See [`Self::add_recipient`].
    pub fn add_recipient_with_backend(
        &self,
        recipient: &RecipientKey,
        identity: Option<&RecipientIdentity>,
        backend: &dyn HardwareKeyBackend,
        now_ms: u64,
    ) -> Result<KeyAddReport> {
        if let Some(state) = self.state()? {
            if let Some(custody) = state.custody.clone() {
                return self.add_recipient_bound_with(backend, recipient, &state, &custody, now_ms);
            }
        }
        self.add_recipient(recipient, identity, now_ms)
    }

    /// Add a software or hybrid recipient to a hardware-bound vault
    /// (unwraps via the hardware key, rewraps the version-3 envelopes
    /// preserving the hardware key reference).
    fn add_recipient_bound_with(
        &self,
        backend: &dyn HardwareKeyBackend,
        recipient: &RecipientKey,
        state: &KeyState,
        custody: &CustodyState,
        now_ms: u64,
    ) -> Result<KeyAddReport> {
        let handle = CustodyHandle::from_state(backend, custody)?;
        let (mut entries, key, master) = self.custody_entries_and_key(&handle)?;
        if entries.iter().any(|entry| entry.key == *recipient) {
            return Err(corrupt(format!(
                "recipient {} is already wrapped in this vault",
                recipient.to_hex()
            )));
        }
        entries.push(RecipientEntry {
            key: recipient.clone(),
            key_reference: None,
        });
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let mut updated = state.clone();
        updated.updated_ms = now_ms;
        updated.key_wrap = format.wrap_algorithm().to_string();
        let state_len = self.write_state(&updated)?;
        Ok(KeyAddReport {
            recipient: recipient.to_hex(),
            recipient_id: recipient.recipient_id(),
            generation: state.generation,
            recipients: entries.iter().map(|entry| entry.key.to_hex()).collect(),
            bytes_written: envelope_len + state_len,
            drop_envelopes_rewrapped: 0,
            initialized: false,
        })
    }

    /// Unwrap the current vault master key with `identity` (classical
    /// X25519 or hybrid `MLKEM768-X25519`).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no key state, the identity
    /// is not a current recipient, the envelope version requires the
    /// other identity algorithm, or the envelope fails to unwrap.
    pub fn unwrap(&self, identity: &RecipientIdentity) -> Result<UnwrappedKey> {
        if self.vault_key_path().exists() {
            let state = self.state()?;
            let generation = state.as_ref().map_or(1, |s| s.generation);
            let (version, aead_id, envelopes) = self.engine_state()?;
            return unwrap_engine_envelopes(version, aead_id, &envelopes, identity, generation);
        }
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys (unencrypted vault)"))?;
        let active = self.active_envelopes(&state)?;
        Self::unwrap_with_state(&state, &active, identity)
    }

    /// Load the engine [`VaultKey`] for an encrypted vault with
    /// `identity`. Uses the engine `vault.key` helper picked by the
    /// identity algorithm when the engine envelope file is present;
    /// legacy per-recipient JSON envelopes are read and converted in
    /// memory for compatibility.
    ///
    /// # Errors
    ///
    /// Returns an error for an unencrypted vault, an identity that
    /// matches no envelope, or an envelope version the identity cannot
    /// open (clean version error).
    pub fn load_vault_key(&self, identity: &RecipientIdentity) -> Result<VaultKey> {
        if self.vault_key_path().exists() {
            return match identity.algorithm() {
                RecipientAlgorithm::X25519 => {
                    vault_crypto::load_vault_key_with_identity(&self.vault_dir, &identity.keypair())
                        .map_err(VaultError::from)
                }
                RecipientAlgorithm::MlKem768X25519 => {
                    let hybrid = identity.hybrid_keypair().ok_or_else(|| {
                        corrupt("internal: hybrid identity has no hybrid key pair")
                    })?;
                    vault_crypto::load_vault_key_with_hybrid_identity(&self.vault_dir, hybrid)
                        .map_err(VaultError::from)
                }
                RecipientAlgorithm::MlKem1024 => {
                    let (_, aead_id, _) = self.engine_state()?;
                    let unwrapped = self.unwrap(identity)?;
                    VaultKey::from_master(unwrapped.master_key, aead_id).map_err(VaultError::from)
                }
            };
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
        let keypair = identity.keypair();
        let public = keypair.public().as_bytes().to_vec();
        let envelope = active
            .iter()
            .find(|envelope| {
                envelope
                    .recipient_bytes()
                    .is_ok_and(|recipient| recipient.as_slice() == public.as_slice())
            })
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
    /// never slab bytes. Preserves the envelope format: v1 stays v1
    /// (X25519), v2 stays v2 (hybrid), v3 stays mixed.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys or `identity` is not
    /// a current recipient.
    pub fn rewrap(&self, identity: &RecipientIdentity, now_ms: u64) -> Result<KeyRotationReport> {
        self.rewrap_with(Some(identity), now_ms)
    }

    /// Rewrap with hardware custody when the vault is bound (no
    /// identity needed), else with the supplied software `identity`.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys or the supplied
    /// identity is not a current recipient.
    pub fn rewrap_with(
        &self,
        identity: Option<&RecipientIdentity>,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium init --recipient` or `limnium key add`",
            )
        })?;
        let legacy = !self.vault_key_path().exists();
        if !legacy {
            if let Some(custody) = state.custody.clone() {
                let backend = keycustody::system_backend(custody.provider()?)?;
                return self.rewrap_bound_with(backend.as_ref(), &state, &custody, now_ms);
            }
        }
        let identity =
            identity.ok_or_else(|| corrupt("rewrap requires --identity (or $LIMNIUM_IDENTITY)"))?;
        let (mut entries, key, master) = self.master_key_with_identity(&state, identity)?;
        if entries.is_empty() {
            return Err(corrupt("vault key state has no recipient envelopes"));
        }
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let drop_recipients: Vec<RecipientKey> =
            entries.iter().map(|entry| entry.key.clone()).collect();
        let (drop_count, drop_bytes) = self.rewrap_drop_envelopes(identity, &drop_recipients)?;
        self.finish_rotation(
            &state,
            &entries,
            now_ms,
            None,
            envelope_len + drop_bytes,
            format,
            drop_count,
        )
    }

    /// Rewrap a hardware-bound vault with an injected backend (tests):
    /// rewrites the version-3 external envelopes to the current
    /// recipients and bumps the generation.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound.
    pub fn rewrap_with_backend(
        &self,
        backend: &dyn HardwareKeyBackend,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium init --recipient` or `limnium key add`",
            )
        })?;
        let custody = state
            .custody
            .clone()
            .ok_or_else(|| corrupt("vault is not bound to hardware custody"))?;
        self.rewrap_bound_with(backend, &state, &custody, now_ms)
    }

    fn rewrap_bound_with(
        &self,
        backend: &dyn HardwareKeyBackend,
        state: &KeyState,
        custody: &CustodyState,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let handle = CustodyHandle::from_state(backend, custody)?;
        let (mut entries, key, master) = self.custody_entries_and_key(&handle)?;
        if entries.is_empty() {
            return Err(corrupt("vault key state has no recipient envelopes"));
        }
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        self.finish_rotation(state, &entries, now_ms, None, envelope_len, format, 0)
    }

    /// Rotate the vault to hybrid X25519 + ML-KEM-768 (version 2)
    /// envelopes (`limnium key rotate --pq`): every recipient is
    /// re-wrapped with the engine's `MLKEM768-X25519` KEM under a fresh
    /// hybrid `vault.key`, preserving the master key and bumping the
    /// generation. `recipients` are the hybrid encapsulation keys
    /// (`mlkem768-x25519:<hex>`); when empty, the vault's existing
    /// hybrid recipients are reused. X25519-only identities and old
    /// readers fail cleanly with a version error on the rotated file.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys, `identity` cannot
    /// unwrap the current master key, no hybrid recipient is supplied
    /// for a classical-only vault, or a non-hybrid key is passed.
    pub fn rotate_pq(
        &self,
        identity: &RecipientIdentity,
        recipients: &[RecipientKey],
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium init --recipient` or `limnium key add`",
            )
        })?;
        if state.custody.is_some() {
            return Err(corrupt(
                "vault is bound to hardware custody; run `limnium keys unbind --identity <file>` before `key rotate --pq`",
            ));
        }
        let legacy = !self.vault_key_path().exists();
        let (existing, key, master) = self.master_key_with_identity(&state, identity)?;
        let mut hybrid: Vec<RecipientKey> = if recipients.is_empty() {
            let existing_keys: Vec<RecipientKey> =
                existing.iter().map(|entry| entry.key.clone()).collect();
            if existing_keys.is_empty()
                || existing_keys
                    .iter()
                    .any(|key| key.algorithm() != RecipientAlgorithm::MlKem768X25519)
            {
                return Err(corrupt(
                    "vault has no hybrid recipients; pass --recipient <mlkem768-x25519:hex> \
                     for every recipient to rotate to ML-KEM-768 envelopes",
                ));
            }
            existing_keys
        } else {
            recipients.to_vec()
        };
        if hybrid.is_empty() {
            return Err(corrupt(
                "at least one hybrid mlkem768-x25519 recipient key is required",
            ));
        }
        for key in &hybrid {
            if key.algorithm() != RecipientAlgorithm::MlKem768X25519 {
                return Err(corrupt(format!(
                    "recipient {} (id {}) is a {} key; ML-KEM-768 rotation requires \
                     mlkem768-x25519 hybrid recipient keys",
                    key.to_hex(),
                    key.recipient_id(),
                    key.algorithm().as_str()
                )));
            }
        }
        let mut entries: Vec<RecipientEntry> = hybrid
            .drain(..)
            .map(|key| RecipientEntry {
                key,
                key_reference: None,
            })
            .collect();
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let drop_recipients: Vec<RecipientKey> =
            entries.iter().map(|entry| entry.key.clone()).collect();
        let (drop_count, drop_bytes) = self.rewrap_drop_envelopes(identity, &drop_recipients)?;
        self.finish_rotation(
            &state,
            &entries,
            now_ms,
            None,
            envelope_len + drop_bytes,
            format,
            drop_count,
        )
    }

    /// Rotate the vault to the CNSA 2.0 profile (#292): rewrap the
    /// master key to the supplied ML-KEM-1024 recipients as version-4
    /// `vault.key` envelopes (ML-KEM-1024 + HKDF-SHA-384 +
    /// AES-256-GCM) and rewrap every per-drop `.lkey` envelope to the
    /// same recipients. The master key and slab bytes are unchanged, so
    /// old snapshots restore byte-exactly through the new identity.
    ///
    /// Old readers and X25519 / hybrid identities fail closed with a
    /// clean envelope-version-4 error (no silent downgrade).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys, is bound to
    /// hardware custody, uses per-drop key mode, no ML-KEM-1024
    /// recipient is supplied, or a recipient is not ML-KEM-1024.
    #[allow(clippy::too_many_lines)]
    pub fn rotate_cnsa2(
        &self,
        identity: &RecipientIdentity,
        recipients: &[RecipientKey],
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let state = self.state()?.ok_or_else(|| {
            corrupt(
                "vault has no encryption keys; run `limnium init --recipient` or `limnium key add`",
            )
        })?;
        if state.custody.is_some() {
            return Err(corrupt(
                "vault is bound to hardware custody; run `limnium keys unbind --identity <file>` before `key rotate --cnsa2`",
            ));
        }
        if state.per_drop_keys {
            return Err(corrupt(
                "per-drop key mode is not supported with CNSA 2.0 envelopes; run `limnium key per-drop --disable` before `key rotate --cnsa2`",
            ));
        }
        let legacy = !self.vault_key_path().exists();
        let (existing, key, master) = self.master_key_with_identity(&state, identity)?;
        let mut chosen: Vec<RecipientKey> = if recipients.is_empty() {
            let existing_keys: Vec<RecipientKey> =
                existing.iter().map(|entry| entry.key.clone()).collect();
            if existing_keys.is_empty()
                || existing_keys
                    .iter()
                    .any(|key| key.algorithm() != RecipientAlgorithm::MlKem1024)
            {
                return Err(corrupt(
                    "vault has no CNSA 2.0 recipients; pass --recipient <ml-kem-1024:hex> \
                     for every recipient to rotate to ML-KEM-1024 envelopes",
                ));
            }
            existing_keys
        } else {
            recipients.to_vec()
        };
        if chosen.is_empty() {
            return Err(corrupt(
                "at least one ml-kem-1024 recipient key is required",
            ));
        }
        for key in &chosen {
            if key.algorithm() != RecipientAlgorithm::MlKem1024 {
                return Err(corrupt(format!(
                    "recipient id {} is a {} key; CNSA 2.0 rotation requires ml-kem-1024 recipient keys (generate one with `limnium key generate --cnsa2`)",
                    key.recipient_id(),
                    key.algorithm().as_str()
                )));
            }
        }
        let mut entries: Vec<RecipientEntry> = chosen
            .drain(..)
            .map(|key| RecipientEntry {
                key,
                key_reference: None,
            })
            .collect();
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let drop_recipients: Vec<RecipientKey> =
            entries.iter().map(|entry| entry.key.clone()).collect();
        let (drop_count, drop_bytes) = self.rewrap_drop_envelopes(identity, &drop_recipients)?;
        self.finish_rotation(
            &state,
            &entries,
            now_ms,
            None,
            envelope_len + drop_bytes,
            format,
            drop_count,
        )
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
        recipient: &RecipientKey,
        identity: &RecipientIdentity,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        self.remove_recipient_with(recipient, Some(identity), now_ms)
    }

    /// Remove a recipient, unwrapping via hardware custody when the
    /// vault is bound, else through the supplied software `identity`.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault has no keys, the recipient is
    /// absent, no usable unlock is available, or the recipient is the
    /// last one.
    pub fn remove_recipient_with(
        &self,
        recipient: &RecipientKey,
        identity: Option<&RecipientIdentity>,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        if let Some(custody) = state.custody.clone() {
            let backend = keycustody::system_backend(custody.provider()?)?;
            return self.remove_recipient_bound_with(
                backend.as_ref(),
                recipient,
                &state,
                &custody,
                now_ms,
            );
        }
        let legacy = !self.vault_key_path().exists();
        let identity = identity.ok_or_else(|| {
            corrupt("removing a recipient requires --identity (or $LIMNIUM_IDENTITY)")
        })?;
        let target = recipient.to_hex();
        let (mut entries, key, master) = self.master_key_with_identity(&state, identity)?;
        if !entries.iter().any(|entry| entry.key == *recipient) {
            return Err(corrupt(format!(
                "recipient {target} is not wrapped in this vault"
            )));
        }
        entries.retain(|entry| entry.key != *recipient);
        if entries.is_empty() {
            return Err(corrupt(
                "refusing to remove the last recipient: the vault master key would be unrecoverable",
            ));
        }
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        let drop_recipients: Vec<RecipientKey> =
            entries.iter().map(|entry| entry.key.clone()).collect();
        let (drop_count, drop_bytes) = self.rewrap_drop_envelopes(identity, &drop_recipients)?;
        self.finish_rotation(
            &state,
            &entries,
            now_ms,
            Some(target),
            envelope_len + drop_bytes,
            format,
            drop_count,
        )
    }

    /// Remove a recipient with an injected hardware backend (tests):
    /// uses the hardware path when the vault is bound, else the normal
    /// software path.
    ///
    /// # Errors
    ///
    /// See [`Self::remove_recipient`].
    pub fn remove_recipient_with_backend(
        &self,
        recipient: &RecipientKey,
        identity: Option<&RecipientIdentity>,
        backend: &dyn HardwareKeyBackend,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        if let Some(custody) = state.custody.clone() {
            return self.remove_recipient_bound_with(backend, recipient, &state, &custody, now_ms);
        }
        self.remove_recipient_with(recipient, identity, now_ms)
    }

    fn remove_recipient_bound_with(
        &self,
        backend: &dyn HardwareKeyBackend,
        recipient: &RecipientKey,
        state: &KeyState,
        custody: &CustodyState,
        now_ms: u64,
    ) -> Result<KeyRotationReport> {
        let target = recipient.to_hex();
        if let RecipientKey::X25519(hardware) = recipient {
            let custody_recipient = custody.recipient_bytes()?;
            if hardware == &custody_recipient {
                return Err(corrupt(
                    "the hardware custody recipient cannot be removed with `key remove`; run `limnium keys unbind --identity <file>`",
                ));
            }
        }
        let handle = CustodyHandle::from_state(backend, custody)?;
        let (mut entries, key, master) = self.custody_entries_and_key(&handle)?;
        if !entries.iter().any(|entry| entry.key == *recipient) {
            return Err(corrupt(format!(
                "recipient {target} is not wrapped in this vault"
            )));
        }
        entries.retain(|entry| entry.key != *recipient);
        if entries.is_empty() {
            return Err(corrupt(
                "refusing to remove the last recipient: the vault master key would be unrecoverable",
            ));
        }
        sort_entries(&mut entries);
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &master, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        self.finish_rotation(
            state,
            &entries,
            now_ms,
            Some(target),
            envelope_len,
            format,
            0,
        )
    }

    /// The vault identity from `vault.idx` (records the same id as
    /// manifests). Needed to bind recovery shares to this vault.
    fn vault_index_id(&self) -> Result<[u8; 32]> {
        let path = self.vault_dir.join("vault.idx");
        let bytes =
            fs::read(&path).map_err(|e| corrupt(format!("cannot read {}: {e}", path.display())))?;
        let index = limnifs_core::vault::VaultIndex::deserialize(&bytes)?;
        Ok(index.vault_id())
    }

    /// Split the vault master key into `shares` threshold shares that
    /// recover with any `threshold` of them. Requires a current
    /// recipient identity to unwrap the master key (X25519 or hybrid).
    ///
    /// # Errors
    ///
    /// Returns an error when the identity is not a recipient, the
    /// vault index is missing, or the threshold parameters are invalid.
    pub fn split_recovery_shares(
        &self,
        identity: &RecipientIdentity,
        threshold: u8,
        shares: u8,
    ) -> Result<ThresholdSplitReport> {
        self.split_recovery_shares_with(Some(identity), threshold, shares)
    }

    /// Split the vault master key into threshold shares, unwrapping via
    /// hardware custody when the vault is bound, else through the
    /// supplied software `identity`.
    ///
    /// # Errors
    ///
    /// Returns an error when no usable unlock is available, the vault
    /// index is missing, or the threshold parameters are invalid.
    pub fn split_recovery_shares_with(
        &self,
        identity: Option<&RecipientIdentity>,
        threshold: u8,
        shares: u8,
    ) -> Result<ThresholdSplitReport> {
        validate_threshold_params(threshold, shares)?;
        let unwrapped = self.unwrap_optional(identity)?;
        self.split_threshold_report(&unwrapped, threshold, shares)
    }

    /// Split the vault master key into threshold shares, unwrapping via
    /// hardware custody with an injected backend (tests).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault is not hardware-bound, the vault
    /// index is missing, or the threshold parameters are invalid.
    pub fn split_recovery_shares_with_backend(
        &self,
        backend: &dyn HardwareKeyBackend,
        threshold: u8,
        shares: u8,
    ) -> Result<ThresholdSplitReport> {
        validate_threshold_params(threshold, shares)?;
        let unwrapped = self.unwrap_with_custody_backend(backend)?;
        self.split_threshold_report(&unwrapped, threshold, shares)
    }

    fn split_threshold_report(
        &self,
        unwrapped: &UnwrappedKey,
        threshold: u8,
        shares: u8,
    ) -> Result<ThresholdSplitReport> {
        let vault_id = self.vault_index_id()?;
        let share_texts =
            split_threshold_shares(&unwrapped.master_key, &vault_id, threshold, shares)?;
        Ok(ThresholdSplitReport {
            vault_id: hex_encode(&vault_id),
            threshold,
            shares_total: shares,
            shares: share_texts,
        })
    }

    /// Reconstruct the master key from threshold shares and wrap it to
    /// `new_recipient` in addition to the existing recipients, without
    /// needing any existing identity. The share set must belong to this
    /// vault's index id. Preserves the envelope format of the surviving
    /// recipients (v1, v2, or mixed v3 when the new identity has a
    /// different algorithm).
    ///
    /// # Errors
    ///
    /// Returns an error when the shares are insufficient, malformed,
    /// belong to another vault, or the vault has no key state.
    pub fn recover_with_shares(
        &self,
        share_texts: &[String],
        new_recipient: &RecipientKey,
        now_ms: u64,
    ) -> Result<ThresholdRecoverReport> {
        let vault_id = self.vault_index_id()?;
        let recovered = recover_threshold_key(share_texts)?;
        if recovered.vault_id != vault_id {
            return Err(corrupt(format!(
                "recovery shares belong to vault {}, but this vault is {}",
                hex_encode(&recovered.vault_id),
                hex_encode(&vault_id)
            )));
        }
        let state = self
            .state()?
            .ok_or_else(|| corrupt("vault has no encryption keys"))?;
        if self.has_drop_key_envelopes()? {
            return Err(corrupt(
                "vault uses per-drop key envelopes: threshold master-key recovery cannot unwrap them; keep an existing recipient identity to recover drop access",
            ));
        }
        let legacy = !self.vault_key_path().exists();
        let (aead_id, mut entries) = if legacy {
            let active = self.active_envelopes(&state)?;
            let entries = active
                .into_iter()
                .map(|envelope| {
                    Ok(RecipientEntry {
                        key: RecipientKey::X25519(envelope.recipient_bytes()?),
                        key_reference: None,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            (AEAD_XCHACHA20_POLY1305, entries)
        } else {
            let (_, aead_id, envelopes) = self.engine_state()?;
            (
                aead_id,
                envelopes
                    .into_iter()
                    .map(EngineEnvelope::into_entry)
                    .collect(),
            )
        };
        // Recovery preserves existing software recipients (including
        // hybrid records) but drops the old device's hardware binding:
        // the recovery scenario is a lost device, and re-binding is a
        // fresh `keys bind`.
        if let Some(custody) = state.custody.as_ref() {
            let custody_recipient = custody.recipient_bytes()?;
            entries.retain(|entry| {
                !matches!(
                    &entry.key,
                    RecipientKey::X25519(public) if *public == custody_recipient
                ) || entry.key_reference.as_deref() != Some(custody.key_reference.as_str())
            });
        }
        entries.push(RecipientEntry {
            key: new_recipient.clone(),
            key_reference: None,
        });
        sort_entries(&mut entries);
        let key = VaultKey::from_master(recovered.master_key, aead_id)?;
        let (format, envelope_len) =
            write_engine_envelopes(&self.vault_dir, &key, &recovered.master_key, &entries)?;
        #[cfg(unix)]
        self.restrict_envelope_file()?;
        if legacy {
            self.remove_legacy_envelopes()?;
        }
        let mut updated = state;
        updated.updated_ms = now_ms;
        updated.key_wrap = format.wrap_algorithm().to_string();
        // Recovery starts software custody on the new identity; any old
        // hardware binding belongs to the lost device.
        updated.custody = None;
        let state_len = self.write_state(&updated)?;
        Ok(ThresholdRecoverReport {
            vault_id: hex_encode(&vault_id),
            threshold: recovered.threshold,
            shares_used: recovered.shares_used,
            recipient: new_recipient.to_hex(),
            recipient_id: new_recipient.recipient_id(),
            generation: updated.generation,
            recipients: entries.iter().map(|entry| entry.key.to_hex()).collect(),
            bytes_written: envelope_len + state_len,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_rotation(
        &self,
        state: &KeyState,
        entries: &[RecipientEntry],
        now_ms: u64,
        removed: Option<String>,
        envelope_len: u64,
        format: EnvelopeFormat,
        drop_envelopes_rewrapped: u64,
    ) -> Result<KeyRotationReport> {
        let generation = state.generation + 1;
        let new_state = KeyState {
            version: KEY_SCHEMA_VERSION,
            aead: state.aead.clone(),
            key_wrap: format.wrap_algorithm().to_string(),
            generation,
            created_ms: state.created_ms,
            updated_ms: now_ms,
            metadata_sealed: state.metadata_sealed,
            per_drop_keys: state.per_drop_keys,
            custody: state.custody.clone(),
            custody_policy: None,
            external_signer: None,
            crypto_profile: state.crypto_profile.clone(),
        };
        let state_len = self.write_state(&new_state)?;
        Ok(KeyRotationReport {
            generation,
            recipients: entries.iter().map(|entry| entry.key.to_hex()).collect(),
            bytes_written: envelope_len + state_len,
            envelope_bytes: self.envelope_bytes()?,
            drop_envelopes_rewrapped,
            removed,
        })
    }

    /// Public listing of key metadata (recipients, timestamps, wrap
    /// algorithm, generation, envelope version) — never key material.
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
                envelope_version: None,
                created_ms: None,
                updated_ms: None,
                recipients: Vec::new(),
                per_drop_keys: false,
            });
        };
        let mut envelope_version = None;
        let recipients: Vec<RecipientInfo> = if self.vault_key_path().exists() {
            let (version, _, envelopes) = self.engine_state()?;
            envelope_version = Some(version);
            envelopes
                .into_iter()
                .map(|envelope| RecipientInfo {
                    recipient: envelope.recipient.to_hex(),
                    recipient_id: envelope.recipient.recipient_id(),
                    created_ms: state.created_ms,
                    wrap_algorithm: envelope.algorithm().wrap_algorithm().to_string(),
                    algorithm: envelope.algorithm().as_str().to_string(),
                    generation: state.generation,
                    envelope_bytes: envelope.record_len(),
                    key_reference: envelope.key_reference.clone(),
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
                    algorithm: RecipientAlgorithm::X25519.as_str().to_string(),
                    generation: envelope.generation,
                    envelope_bytes: serde_json::to_string_pretty(envelope)
                        .map_or(0, |text| text.len() as u64),
                    key_reference: None,
                })
                .collect()
        };
        Ok(KeyListing {
            enabled: true,
            generation: Some(state.generation),
            aead: Some(state.aead),
            key_wrap: Some(state.key_wrap),
            envelope_version,
            created_ms: Some(state.created_ms),
            updated_ms: Some(state.updated_ms),
            recipients,
            per_drop_keys: state.per_drop_keys,
        })
    }
}

/// Whether `<vault>` has opt-in sealed metadata (`keys/state.json`).
pub fn vault_metadata_sealed(vault_dir: &Path) -> Result<bool> {
    VaultKeyStore::new(vault_dir).metadata_sealed()
}

/// Count per-drop `.lkey` envelopes under `vault_dir` by envelope
/// version (#292 inventory helper).
///
/// # Errors
///
/// Returns an error when a `.lkey` file is unreadable or malformed.
pub fn drop_envelope_inventory(vault_dir: &Path) -> Result<std::collections::BTreeMap<u8, u64>> {
    VaultKeyStore::new(vault_dir).drop_envelope_versions()
}

#[cfg(test)]
mod threshold_tests {
    use super::*;

    #[test]
    fn gf256_mul_matches_aes_field_and_inverse_roundtrips() {
        // FIPS-197 worked example for GF(2^8) with polynomial 0x11b.
        assert_eq!(gf256_mul(0x57, 0x83), 0xc1);
        for value in 1u8..=255 {
            let inverse = gf256_inv(value).expect("inverse");
            assert_eq!(gf256_mul(value, inverse), 1, "inverse of {value}");
        }
        assert!(gf256_inv(0).is_err());
    }

    #[test]
    fn deterministic_split_roundtrips_and_matches_threshold() {
        let secret = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0,
            0xd0, 0xe0, 0xf0, 0x01,
        ];
        let vault_id = [0x42u8; 32];
        let mut coefficients = Vec::new();
        for i in 0..4u8 {
            coefficients.push([i.wrapping_mul(17).wrapping_add(3); MASTER_KEY_LEN]);
        }
        let shares =
            split_secret_with_coefficients(&secret, &vault_id, 5, 7, &coefficients).expect("split");
        assert_eq!(shares.len(), 7);
        for share in &shares {
            let parsed = parse_threshold_share(share).expect("parse");
            assert_eq!(parsed.vault_id, vault_id);
            assert_eq!(parsed.threshold, 5);
            assert_eq!(parsed.shares, 7);
        }
        // Every 5-of-7 combination recovers the exact secret.
        for omit_a in 0..7 {
            for omit_b in (omit_a + 1)..7 {
                let subset: Vec<String> = shares
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != omit_a && *i != omit_b)
                    .map(|(_, s)| s.clone())
                    .collect();
                let recovered = recover_threshold_key(&subset).expect("recover");
                assert_eq!(recovered.master_key, secret);
                assert_eq!(recovered.shares_used, 5);
            }
        }
        // Fewer than the threshold fails.
        let four = &shares[..4];
        assert!(recover_threshold_key(four).is_err());
        // A tampered share fails checksum or reconstruction.
        let mut tampered = shares[0].clone();
        let last = tampered.pop().expect("checksum char");
        tampered.push(if last == '0' { '1' } else { '0' });
        assert!(parse_threshold_share(&tampered).is_err());
        let mut valid_mask = parse_threshold_share(&shares[0]).expect("parse");
        valid_mask.value[0] ^= 0x01;
        let forged = encode_threshold_share(
            &valid_mask.vault_id,
            valid_mask.threshold,
            valid_mask.shares,
            valid_mask.index,
            &valid_mask.value,
            &valid_mask.verifier,
        );
        let forged_set = vec![
            forged,
            shares[1].clone(),
            shares[2].clone(),
            shares[3].clone(),
            shares[4].clone(),
        ];
        assert!(recover_threshold_key(&forged_set).is_err());
    }
}
