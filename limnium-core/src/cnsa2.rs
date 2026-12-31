//! CNSA 2.0 vault key envelope (version 4, #292).
//!
//! The default and hybrid envelope formats come from the engine
//! (`limnifs_core::vault_crypto`, versions 1-3). The CNSA 2.0 profile
//! requires category-5 post-quantum primitives end to end: **ML-KEM-1024**
//! (FIPS 203) for key establishment, **HKDF-SHA-384** for key
//! derivation, and **AES-256-GCM** for the wrapped master-key payload.
//!
//! Version 4 is a product-owned `vault.key` (`LVKE`) layout with the same
//! outer framing as versions 1-3:
//!
//! ```text
//! "LVKE" | 4 | aead_id | count u32 LE
//!   per recipient:
//!     alg u8 (= 6, ML-KEM-1024) | ref_len u16 LE | ref
//!     | public_key [1568] | ciphertext [1568] | nonce [12]
//!     | wrapped_len u32 LE | wrapped (AES-256-GCM ciphertext+tag)
//! | BLAKE3 checksum [32]
//! ```
//!
//! Key derivation: `HKDF-SHA-384(salt, ML-KEM-1024 shared secret, info)`
//! produces the 32-byte AES-256-GCM key; the AEAD associated data binds
//! the algorithm id, key reference, encapsulation key, and ML-KEM
//! ciphertext so a record cannot be transplanted between recipients or
//! vaults. Readers that predate version 4 fail closed on the unknown
//! envelope version — an old X25519/hybrid reader never silently falls
//! back to a weaker envelope.
//!
//! Per-drop key envelopes use the same record encoding under the
//! `LDKE` magic with version byte 4 ([`encode_drop_envelope_v4`]).
//!
//! Pure Rust: `fips203` (ML-KEM, already in the engine's dependency
//! tree), `RustCrypto` `aes-gcm`, `hkdf`/`sha2`, and `blake3`.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand_core::{CryptoRngCore, OsRng, RngCore};
use sha2::Sha384;

use crate::error::{Result, VaultError};

/// Envelope version byte for CNSA 2.0 (ML-KEM-1024) envelopes.
pub const CNSA2_ENVELOPE_VERSION: u8 = 4;
/// Wire algorithm id for an ML-KEM-1024 recipient record.
pub const CNSA2_ALGORITHM_ID: u8 = 6;
/// Identity-file / metadata algorithm name for ML-KEM-1024 recipients.
pub const CNSA2_IDENTITY_ALGORITHM: &str = "ml-kem-1024";
/// Key-wrap algorithm name recorded in key listings.
pub const CNSA2_WRAP_ALGORITHM: &str = "mlkem1024-hkdf-sha384-aes256gcm";
/// ML-KEM-1024 encapsulation (public) key length in bytes.
pub const MLKEM1024_ENCAPS_KEY_LEN: usize = ml_kem_1024::EK_LEN;
/// ML-KEM-1024 ciphertext length in bytes.
pub const MLKEM1024_CIPHERTEXT_LEN: usize = ml_kem_1024::CT_LEN;
/// ML-KEM-1024 seed length in bytes (`d || z`, FIPS 203 key generation).
pub const MLKEM1024_SEED_LEN: usize = 64;
/// AES-256-GCM nonce length.
pub const CNSA2_NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag length (included in `wrapped`).
pub const CNSA2_TAG_LEN: usize = 16;
/// Length of the wrapped 32-byte master key (`ciphertext || tag`).
pub const CNSA2_WRAPPED_LEN: usize = 32 + CNSA2_TAG_LEN;

/// HKDF-SHA-384 salt domain-separating CNSA 2.0 envelope derivation.
pub const CNSA2_KDF_SALT: &[u8] = b"limnium-cnsa2-mlkem1024-envelope-v1";
/// HKDF-SHA-384 info string for the AES-256-GCM wrapping key.
pub const CNSA2_KDF_INFO: &[u8] = b"limnium cnsa2 aes-256-gcm key wrap";
/// AEAD associated-data domain prefix.
pub const CNSA2_AAD_PREFIX: &[u8] = b"limnium-cnsa2-envelope-v1";

/// Magic for `vault.key` v4 envelopes.
pub const VAULT_KEY_MAGIC: &[u8; 4] = b"LVKE";
/// Magic for per-drop `.lkey` v4 envelopes.
pub const DROP_ENVELOPE_MAGIC: &[u8; 4] = b"LDKE";
/// Fixed v4 header length for `vault.key`: magic(4) + version(1) +
/// `aead_id`(1) + count(4).
const VAULT_HEADER_LEN: usize = 10;
/// Fixed v4 header length for drop envelopes: magic(4) + version(1) +
/// `aead_id`(1) + `drop_id`(32) + count(4).
const DROP_HEADER_LEN: usize = 42;
/// Fixed per-record suffix length: public key + ciphertext + nonce +
/// `wrapped_len`.
const RECORD_FIXED_LEN: usize =
    MLKEM1024_ENCAPS_KEY_LEN + MLKEM1024_CIPHERTEXT_LEN + CNSA2_NONCE_LEN + 4;
/// Minimum record size: alg(1) + `ref_len`(2) + fixed.
const MIN_RECORD_LEN: usize = 1 + 2 + RECORD_FIXED_LEN;

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(message.into())
}

/// Validate that `bytes` is a well-formed ML-KEM-1024 encapsulation
/// key.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for a wrong length or an invalid key
/// encoding.
pub fn validate_public_key(bytes: &[u8]) -> Result<[u8; MLKEM1024_ENCAPS_KEY_LEN]> {
    let ek: [u8; MLKEM1024_ENCAPS_KEY_LEN] = bytes.try_into().map_err(|_| {
        corrupt(format!(
            "ML-KEM-1024 encapsulation key must be {MLKEM1024_ENCAPS_KEY_LEN} bytes, got {}",
            bytes.len()
        ))
    })?;
    ml_kem_1024::EncapsKey::try_from_bytes(ek)
        .map_err(|e| corrupt(format!("ML-KEM-1024 encapsulation key: {e}")))?;
    Ok(ek)
}

/// ML-KEM-1024 key pair for a CNSA 2.0 recipient identity.
#[derive(Clone)]
pub struct MlKem1024KeyPair {
    seed: [u8; MLKEM1024_SEED_LEN],
    encaps_bytes: [u8; MLKEM1024_ENCAPS_KEY_LEN],
    decaps: ml_kem_1024::DecapsKey,
}

impl std::fmt::Debug for MlKem1024KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem1024KeyPair")
            .field("public_key_len", &MLKEM1024_ENCAPS_KEY_LEN)
            .finish_non_exhaustive()
    }
}

impl MlKem1024KeyPair {
    /// Derive the key pair deterministically from its 64-byte FIPS 203
    /// seed (`d || z`).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when the seed does not produce a
    /// valid ML-KEM-1024 key pair.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; MLKEM1024_SEED_LEN] = seed.try_into().map_err(|_| {
            corrupt(format!(
                "ML-KEM-1024 seed must be {MLKEM1024_SEED_LEN} bytes, got {}",
                seed.len()
            ))
        })?;
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        let (encaps, decaps) = ml_kem_1024::KG::keygen_from_seed(d, z);
        let encaps_bytes = encaps.into_bytes();
        Ok(Self {
            seed,
            encaps_bytes,
            decaps,
        })
    }

    /// Generate a fresh key pair from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error if the OS random source fails.
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; MLKEM1024_SEED_LEN];
        OsRng
            .try_fill_bytes(&mut seed)
            .map_err(|error| corrupt(format!("ML-KEM-1024 seed generation failed: {error}")))?;
        Self::from_seed(&seed)
    }

    /// The 64-byte seed (`d || z`) that reconstructs this key pair.
    #[must_use]
    pub const fn seed_bytes(&self) -> [u8; MLKEM1024_SEED_LEN] {
        self.seed
    }

    /// The 1568-byte ML-KEM-1024 encapsulation key.
    #[must_use]
    pub const fn public_key_bytes(&self) -> [u8; MLKEM1024_ENCAPS_KEY_LEN] {
        self.encaps_bytes
    }

    /// Decapsulate `ciphertext` and return the 32-byte shared secret.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for a malformed ciphertext.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        let ct: [u8; MLKEM1024_CIPHERTEXT_LEN] = ciphertext.try_into().map_err(|_| {
            corrupt(format!(
                "ML-KEM-1024 ciphertext must be {MLKEM1024_CIPHERTEXT_LEN} bytes, got {}",
                ciphertext.len()
            ))
        })?;
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct)
            .map_err(|e| corrupt(format!("ML-KEM-1024 ciphertext: {e}")))?;
        let shared = self
            .decaps
            .try_decaps(&ct)
            .map_err(|e| corrupt(format!("ML-KEM-1024 decapsulation: {e}")))?;
        Ok(shared.into_bytes())
    }
}

/// Encapsulate to an ML-KEM-1024 encapsulation key using `rng`.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for a malformed encapsulation key or
/// encapsulation failure.
pub fn encapsulate_to(
    encapsulation_key: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<([u8; MLKEM1024_CIPHERTEXT_LEN], [u8; 32])> {
    let ek: [u8; MLKEM1024_ENCAPS_KEY_LEN] = encapsulation_key.try_into().map_err(|_| {
        corrupt(format!(
            "ML-KEM-1024 encapsulation key must be {MLKEM1024_ENCAPS_KEY_LEN} bytes, got {}",
            encapsulation_key.len()
        ))
    })?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek)
        .map_err(|e| corrupt(format!("ML-KEM-1024 encapsulation key: {e}")))?;
    let (shared, ciphertext) = ek
        .try_encaps_with_rng(rng)
        .map_err(|e| corrupt(format!("ML-KEM-1024 encapsulation: {e}")))?;
    Ok((ciphertext.into_bytes(), shared.into_bytes()))
}

/// Derive the AES-256-GCM wrapping key from an ML-KEM-1024 shared
/// secret with HKDF-SHA-384.
fn derive_wrap_key(shared: &[u8; 32]) -> Result<[u8; 32]> {
    let hkdf = Hkdf::<Sha384>::new(Some(CNSA2_KDF_SALT), shared);
    let mut key = [0u8; 32];
    hkdf.expand(CNSA2_KDF_INFO, &mut key)
        .map_err(|_| corrupt("HKDF-SHA-384 key expansion failed"))?;
    Ok(key)
}

/// Associated data binding a record's public metadata to its AEAD
/// ciphertext.
fn record_aad(
    algorithm: u8,
    key_reference: Option<&str>,
    public_key: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        CNSA2_AAD_PREFIX.len()
            + 1
            + 2
            + key_reference.map_or(0, str::len)
            + public_key.len()
            + ciphertext.len(),
    );
    aad.extend_from_slice(CNSA2_AAD_PREFIX);
    aad.push(algorithm);
    let reference = key_reference.unwrap_or("");
    aad.extend_from_slice(
        &u16::try_from(reference.len())
            .expect("key reference length is bounded by KEY_REFERENCE_MAX_LEN")
            .to_le_bytes(),
    );
    aad.extend_from_slice(reference.as_bytes());
    aad.extend_from_slice(public_key);
    aad.extend_from_slice(ciphertext);
    aad
}

/// One ML-KEM-1024 recipient record decoded from a v4 envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cnsa2Record {
    /// Recipient's ML-KEM-1024 encapsulation key (1568 bytes).
    pub public_key: Vec<u8>,
    /// Optional non-secret backend key reference.
    pub key_reference: Option<String>,
    /// ML-KEM-1024 ciphertext (1568 bytes).
    pub ciphertext: Vec<u8>,
    /// AES-256-GCM nonce (12 bytes).
    pub nonce: [u8; CNSA2_NONCE_LEN],
    /// AES-256-GCM wrapped key (`ciphertext || tag`).
    pub wrapped: Vec<u8>,
}

impl Cnsa2Record {
    /// Serialized record length (excluding the header and checksum).
    #[must_use]
    pub fn record_len(&self) -> u64 {
        let ref_len = self.key_reference.as_ref().map_or(0, String::len);
        (1 + 2
            + ref_len
            + self.public_key.len()
            + self.ciphertext.len()
            + CNSA2_NONCE_LEN
            + 4
            + self.wrapped.len()) as u64
    }
}

/// Seal `plaintext` (the 32-byte vault master key or a 32-byte drop
/// key) to an ML-KEM-1024 recipient with `rng` for the nonce and
/// encapsulation randomness.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for a malformed recipient key, an
/// oversized key reference, or an AEAD failure.
pub fn seal_to_recipient(
    recipient_public_key: &[u8],
    key_reference: Option<&str>,
    plaintext: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Cnsa2Record> {
    let reference = key_reference.unwrap_or("");
    if reference.len() > limnifs_core::external_key::KEY_REFERENCE_MAX_LEN {
        return Err(corrupt(format!(
            "CNSA 2.0 key reference is {} bytes (max {})",
            reference.len(),
            limnifs_core::external_key::KEY_REFERENCE_MAX_LEN
        )));
    }
    let (ciphertext, shared) = encapsulate_to(recipient_public_key, rng)?;
    let key = derive_wrap_key(&shared)?;
    let mut nonce = [0u8; CNSA2_NONCE_LEN];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|error| corrupt(format!("CNSA 2.0 nonce generation failed: {error}")))?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| corrupt("AES-256-GCM key setup failed"))?;
    let aad = record_aad(
        CNSA2_ALGORITHM_ID,
        key_reference,
        recipient_public_key,
        &ciphertext,
    );
    let nonce_ref: aes_gcm::aead::Nonce<Aes256Gcm> = nonce.into();
    let wrapped = cipher
        .encrypt(
            &nonce_ref,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| corrupt("CNSA 2.0 AES-256-GCM wrap failed"))?;
    Ok(Cnsa2Record {
        public_key: recipient_public_key.to_vec(),
        key_reference: key_reference.map(str::to_string),
        ciphertext: ciphertext.to_vec(),
        nonce,
        wrapped,
    })
}

/// Open a CNSA 2.0 record with `keypair`, returning the wrapped
/// plaintext. `recipient` is the recipient's public key used as
/// associated data.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for a malformed record, a wrong key,
/// or a tampered ciphertext.
pub fn open_record(
    keypair: &MlKem1024KeyPair,
    record: &Cnsa2Record,
    recipient_public_key: &[u8],
) -> Result<Vec<u8>> {
    if record.public_key.as_slice() != recipient_public_key {
        return Err(corrupt(
            "CNSA 2.0 envelope record does not match this recipient key",
        ));
    }
    if record.wrapped.len() != CNSA2_WRAPPED_LEN {
        return Err(corrupt(format!(
            "CNSA 2.0 wrapped key must be {CNSA2_WRAPPED_LEN} bytes, got {}",
            record.wrapped.len()
        )));
    }
    let shared = keypair.decapsulate(&record.ciphertext)?;
    let key = derive_wrap_key(&shared)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| corrupt("AES-256-GCM key setup failed"))?;
    let aad = record_aad(
        CNSA2_ALGORITHM_ID,
        record.key_reference.as_deref(),
        &record.public_key,
        &record.ciphertext,
    );
    let nonce_ref: aes_gcm::aead::Nonce<Aes256Gcm> = record.nonce.into();
    cipher
        .decrypt(
            &nonce_ref,
            Payload {
                msg: &record.wrapped,
                aad: &aad,
            },
        )
        .map_err(|_| {
            corrupt("CNSA 2.0 envelope authentication failed (wrong key or tampered record)")
        })
}

fn push_record(out: &mut Vec<u8>, record: &Cnsa2Record) {
    let reference = record.key_reference.as_deref().unwrap_or("");
    out.push(CNSA2_ALGORITHM_ID);
    out.extend_from_slice(
        &u16::try_from(reference.len())
            .expect("key reference length fits u16")
            .to_le_bytes(),
    );
    out.extend_from_slice(reference.as_bytes());
    out.extend_from_slice(&record.public_key);
    out.extend_from_slice(&record.ciphertext);
    out.extend_from_slice(&record.nonce);
    out.extend_from_slice(
        &u32::try_from(record.wrapped.len())
            .expect("wrapped length fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(&record.wrapped);
}

#[allow(clippy::too_many_lines)]
fn decode_records(
    bytes: &[u8],
    count: usize,
    mut pos: usize,
    body_len: usize,
) -> Result<Vec<Cnsa2Record>> {
    if count == 0 {
        return Err(corrupt(
            "CNSA 2.0 envelope: at least one recipient is required",
        ));
    }
    let remaining = body_len.saturating_sub(pos);
    if count > remaining / MIN_RECORD_LEN {
        return Err(corrupt(
            "CNSA 2.0 envelope: recipient count exceeds file length",
        ));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 3 > body_len {
            return Err(corrupt("CNSA 2.0 envelope: truncated recipient record"));
        }
        let algorithm = bytes[pos];
        if algorithm != CNSA2_ALGORITHM_ID {
            return Err(corrupt(format!(
                "CNSA 2.0 envelope: unsupported recipient algorithm id {algorithm}"
            )));
        }
        let ref_len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += 3;
        let ref_end = pos
            .checked_add(ref_len)
            .filter(|end| *end <= body_len)
            .ok_or_else(|| corrupt("CNSA 2.0 envelope: truncated key reference"))?;
        let key_reference = if ref_len == 0 {
            None
        } else {
            let text = std::str::from_utf8(&bytes[pos..ref_end])
                .map_err(|_| corrupt("CNSA 2.0 envelope: key reference is not UTF-8"))?;
            Some(text.to_string())
        };
        pos = ref_end;
        if pos + RECORD_FIXED_LEN > body_len {
            return Err(corrupt("CNSA 2.0 envelope: truncated recipient record"));
        }
        let public_key = bytes[pos..pos + MLKEM1024_ENCAPS_KEY_LEN].to_vec();
        pos += MLKEM1024_ENCAPS_KEY_LEN;
        let ciphertext = bytes[pos..pos + MLKEM1024_CIPHERTEXT_LEN].to_vec();
        pos += MLKEM1024_CIPHERTEXT_LEN;
        let mut nonce = [0u8; CNSA2_NONCE_LEN];
        nonce.copy_from_slice(&bytes[pos..pos + CNSA2_NONCE_LEN]);
        pos += CNSA2_NONCE_LEN;
        let wrapped_len =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        pos += 4;
        if wrapped_len != CNSA2_WRAPPED_LEN {
            return Err(corrupt(format!(
                "CNSA 2.0 envelope: wrapped key must be {CNSA2_WRAPPED_LEN} bytes, got {wrapped_len}"
            )));
        }
        let wrapped_end = pos
            .checked_add(wrapped_len)
            .filter(|end| *end <= body_len)
            .ok_or_else(|| corrupt("CNSA 2.0 envelope: truncated wrapped key"))?;
        let wrapped = bytes[pos..wrapped_end].to_vec();
        pos = wrapped_end;
        records.push(Cnsa2Record {
            public_key,
            key_reference,
            ciphertext,
            nonce,
            wrapped,
        });
    }
    if pos != body_len {
        return Err(corrupt(
            "CNSA 2.0 envelope: trailing bytes after recipient records",
        ));
    }
    Ok(records)
}

/// Serialize a version-4 `vault.key` envelope.
#[must_use]
pub fn encode_vault_key_v4(aead_id: u8, records: &[Cnsa2Record]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(VAULT_KEY_MAGIC);
    out.push(CNSA2_ENVELOPE_VERSION);
    out.push(aead_id);
    out.extend_from_slice(
        &u32::try_from(records.len())
            .expect("record count fits u32")
            .to_le_bytes(),
    );
    for record in records {
        push_record(&mut out, record);
    }
    let checksum = limnifs_core::hash_section(&out);
    out.extend_from_slice(checksum.as_slice());
    out
}

/// Parse a version-4 `vault.key` envelope. Returns `(aead_id, records)`.
/// Fails with a clean version error for any other envelope version.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for malformed framing, checksum
/// mismatch, or unsupported versions.
pub fn parse_vault_key_v4(bytes: &[u8]) -> Result<(u8, Vec<Cnsa2Record>)> {
    if bytes.len() < VAULT_HEADER_LEN + 32 || &bytes[..4] != VAULT_KEY_MAGIC {
        return Err(corrupt("vault.key: bad magic or truncated header"));
    }
    let version = bytes[4];
    if version != CNSA2_ENVELOPE_VERSION {
        return Err(corrupt(format!(
            "vault.key: unsupported CNSA 2.0 envelope version {version} (expected 4)"
        )));
    }
    let body_len = bytes.len() - 32;
    let actual = limnifs_core::hash_section(&bytes[..body_len]);
    if actual.as_slice() != &bytes[body_len..] {
        return Err(corrupt("vault.key: checksum mismatch"));
    }
    let aead_id = bytes[5];
    let count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let records = decode_records(bytes, count, VAULT_HEADER_LEN, body_len)?;
    Ok((aead_id, records))
}

/// Serialize a version-4 per-drop `.lkey` envelope.
#[must_use]
pub fn encode_drop_envelope_v4(
    aead_id: u8,
    drop_id: &[u8; 32],
    records: &[Cnsa2Record],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DROP_ENVELOPE_MAGIC);
    out.push(CNSA2_ENVELOPE_VERSION);
    out.push(aead_id);
    out.extend_from_slice(drop_id);
    out.extend_from_slice(
        &u32::try_from(records.len())
            .expect("record count fits u32")
            .to_le_bytes(),
    );
    for record in records {
        push_record(&mut out, record);
    }
    let checksum = limnifs_core::hash_section(&out);
    out.extend_from_slice(checksum.as_slice());
    out
}

/// Parse a version-4 per-drop `.lkey` envelope. Returns
/// `(aead_id, drop_id, records)`.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for malformed framing or checksum
/// mismatch.
pub fn parse_drop_envelope_v4(bytes: &[u8]) -> Result<(u8, [u8; 32], Vec<Cnsa2Record>)> {
    if bytes.len() < DROP_HEADER_LEN + 32 || &bytes[..4] != DROP_ENVELOPE_MAGIC {
        return Err(corrupt("drop key envelope: bad magic or truncated header"));
    }
    let version = bytes[4];
    if version != CNSA2_ENVELOPE_VERSION {
        return Err(corrupt(format!(
            "drop key envelope: unsupported CNSA 2.0 envelope version {version} (expected 4)"
        )));
    }
    let body_len = bytes.len() - 32;
    let actual = limnifs_core::hash_section(&bytes[..body_len]);
    if actual.as_slice() != &bytes[body_len..] {
        return Err(corrupt("drop key envelope: checksum mismatch"));
    }
    let aead_id = bytes[5];
    let mut drop_id = [0u8; 32];
    drop_id.copy_from_slice(&bytes[6..38]);
    let count = u32::from_le_bytes([bytes[38], bytes[39], bytes[40], bytes[41]]) as usize;
    let records = decode_records(bytes, count, DROP_HEADER_LEN, body_len)?;
    Ok((aead_id, drop_id, records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::CryptoRng;

    fn deterministic_rng(seed: u64) -> impl CryptoRngCore {
        struct Rng(u64);
        impl RngCore for Rng {
            fn next_u32(&mut self) -> u32 {
                let bytes = self.next_u64().to_le_bytes();
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            }
            fn next_u64(&mut self) -> u64 {
                // xorshift64* deterministic test stream.
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
            }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                for chunk in dest.chunks_mut(8) {
                    let bytes = self.next_u64().to_le_bytes();
                    let len = chunk.len();
                    chunk.copy_from_slice(&bytes[..len]);
                }
            }
            fn try_fill_bytes(
                &mut self,
                dest: &mut [u8],
            ) -> std::result::Result<(), rand_core::Error> {
                self.fill_bytes(dest);
                Ok(())
            }
        }
        impl CryptoRng for Rng {}
        Rng(seed)
    }

    fn seeded_pair(byte: u8) -> MlKem1024KeyPair {
        let seed = [byte; MLKEM1024_SEED_LEN];
        MlKem1024KeyPair::from_seed(&seed).expect("seeded keypair")
    }

    #[test]
    fn mlkem1024_seal_and_open_roundtrip() {
        let pair = seeded_pair(0x11);
        let master = [0xA5u8; 32];
        let mut rng = deterministic_rng(7);
        let record = seal_to_recipient(
            &pair.public_key_bytes(),
            Some("vault-test"),
            &master,
            &mut rng,
        )
        .expect("seal");
        assert_eq!(record.public_key.len(), MLKEM1024_ENCAPS_KEY_LEN);
        assert_eq!(record.ciphertext.len(), MLKEM1024_CIPHERTEXT_LEN);
        assert_eq!(record.wrapped.len(), CNSA2_WRAPPED_LEN);
        let opened = open_record(&pair, &record, &pair.public_key_bytes()).expect("open");
        assert_eq!(opened.as_slice(), master.as_slice());
        // Wrong key fails closed.
        let other = seeded_pair(0x22);
        assert!(open_record(&other, &record, &other.public_key_bytes()).is_err());
        // Tampered ciphertext fails the AEAD.
        let mut tampered = record.clone();
        tampered.wrapped[0] ^= 0x01;
        assert!(open_record(&pair, &tampered, &pair.public_key_bytes()).is_err());
    }

    #[test]
    fn vault_key_v4_roundtrip_and_tamper_rejection() {
        let alice = seeded_pair(0x31);
        let bob = seeded_pair(0x32);
        let master = [0x5Au8; 32];
        let mut rng = deterministic_rng(99);
        let records = vec![
            seal_to_recipient(&alice.public_key_bytes(), None, &master, &mut rng).expect("alice"),
            seal_to_recipient(
                &bob.public_key_bytes(),
                Some("kms:key-2"),
                &master,
                &mut rng,
            )
            .expect("bob"),
        ];
        let bytes = encode_vault_key_v4(1, &records);
        assert_eq!(&bytes[..5], b"LVKE\x04");
        let (aead_id, parsed) = parse_vault_key_v4(&bytes).expect("parse");
        assert_eq!(aead_id, 1);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].key_reference.as_deref(), Some("kms:key-2"));
        assert_eq!(
            open_record(&alice, &parsed[0], &alice.public_key_bytes()).expect("alice open"),
            master
        );
        assert_eq!(
            open_record(&bob, &parsed[1], &bob.public_key_bytes()).expect("bob open"),
            master
        );
        // Checksum catches a single flipped byte.
        let mut tampered = bytes.clone();
        let last_record_byte = tampered.len() - 33;
        tampered[last_record_byte] ^= 0x80;
        assert!(parse_vault_key_v4(&tampered).is_err());
        // An old reader's parse path rejects the version byte cleanly.
        let mut wrong_version = bytes.clone();
        wrong_version[4] = 3;
        // Recompute checksum so the error is the version check, not the
        // checksum.
        let body_len = wrong_version.len() - 32;
        let checksum = limnifs_core::hash_section(&wrong_version[..body_len]);
        wrong_version[body_len..].copy_from_slice(checksum.as_slice());
        let error = parse_vault_key_v4(&wrong_version).expect_err("reject v3");
        assert!(error.to_string().contains("unsupported"), "{error}");
    }

    #[test]
    fn drop_envelope_v4_roundtrip() {
        let pair = seeded_pair(0x44);
        let drop_id = [0x77u8; 32];
        let key = [0x12u8; 32];
        let mut rng = deterministic_rng(1234);
        let record =
            seal_to_recipient(&pair.public_key_bytes(), None, &key, &mut rng).expect("seal");
        let bytes = encode_drop_envelope_v4(1, &drop_id, &[record]);
        assert_eq!(&bytes[..5], b"LDKE\x04");
        let (aead_id, parsed_drop, records) = parse_drop_envelope_v4(&bytes).expect("parse");
        assert_eq!(aead_id, 1);
        assert_eq!(parsed_drop, drop_id);
        assert_eq!(records.len(), 1);
        assert_eq!(
            open_record(&pair, &records[0], &pair.public_key_bytes())
                .expect("open")
                .as_slice(),
            key.as_slice()
        );
    }
}
