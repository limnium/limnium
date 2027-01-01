#![allow(clippy::case_sensitive_file_extension_comparisons)]

//! Secrets, certificates, ACME configuration, SSH/GPG keys, and KMS key
//! metadata inventory plus deterministic sealing (#298).
//!
//! Secret-bearing configuration sources are never stored in plaintext in
//! the vault mirror: every payload file is sealed with XChaCha20-Poly1305
//! (`limnifs_core::crypto::seal`) under a key derived from the vault
//! metadata key (encrypted vaults, via the recipient identity) or a local
//! owner-only `config/seal.key` (plain vaults). The nonce is derived
//! deterministically from `(key, relative path, plaintext)` so repeated
//! backups of unchanged bytes produce byte-identical sealed files.
//!
//! The inventory carries metadata only: file kind, size, SHA-256/BLAKE3
//! digests, certificate subject/issuer/validity/fingerprint, SSH
//! fingerprints, KMS key id/rotation metadata, and expiry flags. Logs and
//! CLI output never print file contents.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{Result, VaultError};
use crate::vault::Vault;
use crate::vaultkeys::{self, RecipientIdentity, VaultKeyStore};

/// Sealing scheme identifier recorded in inventories.
pub const SEAL_SCHEME: &str = "xchacha20-poly1305-deterministic-nonce";
/// Sealed blob magic.
pub const SEAL_MAGIC: &[u8; 6] = b"LSEAL1";
/// Nonce length (XChaCha20-Poly1305).
pub const SEAL_NONCE_LEN: usize = 24;
/// Default days before expiry at which a certificate is "expiring soon".
pub const EXPIRING_SOON_DAYS: i64 = 30;
/// Local seal key file under `<vault>/config/`.
pub const SEAL_KEY_FILE: &str = "seal.key";

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("config secrets: {}", message.into()))
}

/// Derive a 32-byte sealing key from the vault metadata key (when an
/// identity or hardware custody is available) or from the owner-only
/// `config/seal.key` file (created on first use for plain vaults).
///
/// # Errors
///
/// Returns an error when the vault metadata key cannot be derived or
/// the local key file cannot be read/created.
pub fn seal_key(vault: &mut Vault, identity: Option<&Path>) -> Result<[u8; 32]> {
    let store = VaultKeyStore::new(vault.dir());
    let recipient = identity.map(RecipientIdentity::load).transpose()?;
    if let Some(metadata_key) = store.derive_metadata_key_optional(recipient.as_ref())? {
        let mut material = Vec::new();
        material.extend_from_slice(b"limnium-config-seal-v1");
        material.extend_from_slice(metadata_key.as_bytes());
        return Ok(limnifs_core::hash_section(&material));
    }
    let path = vault
        .dir()
        .join(crate::config_backup::CONFIG_DIR)
        .join(SEAL_KEY_FILE);
    if path.is_file() {
        let bytes = fs::read(&path)?;
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        return Err(corrupt(format!(
            "{} must contain exactly 32 bytes",
            path.display()
        )));
    }
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|error| corrupt(format!("csprng: {error}")))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    vaultkeys::atomic_write_private(&path, &key)?;
    Ok(key)
}

fn sealing_key(root_key: &[u8; 32]) -> [u8; 32] {
    let mut material = Vec::new();
    material.extend_from_slice(b"limnium-config-seal-key-v1");
    material.extend_from_slice(root_key);
    limnifs_core::hash_section(&material)
}

fn nonce_for(key: &[u8; 32], rel_path: &str, plaintext: &[u8]) -> [u8; SEAL_NONCE_LEN] {
    let content_digest = limnifs_core::hash_section(plaintext);
    let mut material = Vec::new();
    material.extend_from_slice(b"limnium-config-nonce-v1");
    material.extend_from_slice(key);
    material.extend_from_slice(rel_path.as_bytes());
    material.extend_from_slice(&content_digest);
    let digest = limnifs_core::hash_section(&material);
    let mut nonce = [0u8; SEAL_NONCE_LEN];
    nonce.copy_from_slice(&digest[..SEAL_NONCE_LEN]);
    nonce
}

fn seal_aad(rel_path: &str) -> Vec<u8> {
    format!("limnium-config-seal:{rel_path}").into_bytes()
}

/// Seal `plaintext` for `rel_path` under the 32-byte sealing key.
///
/// # Errors
///
/// Returns an error when the AEAD call fails.
pub fn seal_bytes(root_key: &[u8; 32], rel_path: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = sealing_key(root_key);
    let nonce = nonce_for(&key, rel_path, plaintext);
    let aad = seal_aad(rel_path);
    let ciphertext =
        limnifs_core::crypto::seal(AEAD_XCHACHA20_POLY1305, &key, &nonce, plaintext, &aad)
            .map_err(|error| corrupt(format!("seal `{rel_path}`: {error}")))?;
    let mut out = Vec::with_capacity(SEAL_MAGIC.len() + SEAL_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(SEAL_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Unseal a sealed payload for `rel_path`.
///
/// # Errors
///
/// Returns an error when the envelope is malformed or authentication
/// fails (wrong key, path, or tampered bytes).
pub fn unseal_bytes(root_key: &[u8; 32], rel_path: &str, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < SEAL_MAGIC.len() + SEAL_NONCE_LEN + 16
        || &blob[..SEAL_MAGIC.len()] != SEAL_MAGIC
    {
        return Err(corrupt(format!("`{rel_path}` is not a sealed payload")));
    }
    let key = sealing_key(root_key);
    let nonce_start = SEAL_MAGIC.len();
    let ciphertext_start = nonce_start + SEAL_NONCE_LEN;
    let aad = seal_aad(rel_path);
    limnifs_core::crypto::open(
        AEAD_XCHACHA20_POLY1305,
        &key,
        &blob[nonce_start..ciphertext_start],
        &blob[ciphertext_start..],
        &aad,
    )
    .map_err(|_| corrupt(format!("unseal `{rel_path}`: authentication failed")))
}

/// SHA-256 hex digest.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parsed X.509 certificate metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_ms: Option<u64>,
    /// SHA-256 fingerprint of the DER certificate (lowercase hex).
    pub fingerprint_sha256: String,
}

/// KMS key metadata (no key material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_period: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_rotation_ms: Option<u64>,
    #[serde(default)]
    pub enabled: bool,
}

/// One inventory entry (metadata only; never plaintext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntry {
    pub path: String,
    pub file_kind: String,
    pub size: u64,
    pub sha256: String,
    pub blake3: String,
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<CertInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_until_expiry: Option<i64>,
    #[serde(default)]
    pub expired: bool,
    #[serde(default)]
    pub expiring_soon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms: Option<KmsMetadata>,
}

/// External key custody context recorded with secret inventories.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalKeyCustody {
    /// Hardware custody provider bound to the vault (`enclave`, `cng`,
    /// `tpm`), or `None` for software-only keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_custody: Option<String>,
    /// Hardware keys are never exportable (`false` when bound).
    #[serde(default)]
    pub exportable: bool,
    pub note: String,
}

/// Secrets/PKI inventory for one config source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretInventory {
    #[serde(default = "default_version")]
    pub version: u32,
    pub source_id: String,
    pub sealed: bool,
    pub seal_scheme: String,
    pub generated_ms: u64,
    pub entries: Vec<SecretEntry>,
    #[serde(default)]
    pub counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub expired: Vec<String>,
    #[serde(default)]
    pub expiring_soon: Vec<String>,
    #[serde(default)]
    pub rotation_runbook: Vec<String>,
    pub external_key_custody: ExternalKeyCustody,
}

fn default_version() -> u32 {
    crate::config_backup::CONFIG_MANIFEST_VERSION
}

// ---------------------------------------------------------------------------
// Minimal DER / X.509 parsing
// ---------------------------------------------------------------------------

struct Der<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.bytes.get(self.pos)?;
        self.pos += 1;
        let first = *self.bytes.get(self.pos)?;
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let mut value = 0usize;
            for _ in 0..count {
                let byte = *self.bytes.get(self.pos)?;
                self.pos += 1;
                value = (value << 8) | usize::from(byte);
            }
            value
        };
        let end = self.pos.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        let value = &self.bytes[self.pos..end];
        self.pos = end;
        Some((tag, value))
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_der_time(tag: u8, bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    let digits: String = text
        .trim_end_matches('Z')
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (year, rest) = match tag {
        0x17 => {
            if digits.len() < 12 {
                return None;
            }
            let yy: i64 = digits[..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &digits[2..])
        }
        0x18 => {
            if digits.len() < 14 {
                return None;
            }
            let year: i64 = digits[..4].parse().ok()?;
            (year, &digits[4..])
        }
        _ => return None,
    };
    if rest.len() < 10 {
        return None;
    }
    let month: i64 = rest[..2].parse().ok()?;
    let day: i64 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let minute: i64 = rest[6..8].parse().ok()?;
    let second: i64 = rest[8..10].parse().ok()?;
    let days = days_from_civil(year, month, day);
    let secs = days.checked_mul(86_400)? + hour * 3_600 + minute * 60 + second;
    u64::try_from(secs.checked_mul(1_000)?).ok()
}

fn parse_name_oid_cn(name: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rdns = Der::new(name);
    while let Some((_, set)) = rdns.read_tlv() {
        let mut set_reader = Der::new(set);
        while let Some((_, seq)) = set_reader.read_tlv() {
            let mut attr = Der::new(seq);
            let Some((_, oid)) = attr.read_tlv() else {
                continue;
            };
            let Some((tag, value)) = attr.read_tlv() else {
                continue;
            };
            let oid_name = match oid {
                [0x55, 0x04, 0x03] => "CN",
                [0x55, 0x04, 0x06] => "C",
                [0x55, 0x04, 0x07] => "L",
                [0x55, 0x04, 0x08] => "ST",
                [0x55, 0x04, 0x0a] => "O",
                [0x55, 0x04, 0x0b] => "OU",
                _ => "OID",
            };
            let text = if tag == 0x1e {
                let units: Vec<u16> = value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                String::from_utf8_lossy(value).to_string()
            };
            out.push((oid_name.to_string(), text));
        }
    }
    out
}

fn format_name(parts: &[(String, String)]) -> String {
    if parts.is_empty() {
        return String::new();
    }
    let mut ordered: Vec<String> = Vec::new();
    for preferred in ["CN", "OU", "O", "L", "ST", "C"] {
        for (name, value) in parts {
            if name == preferred {
                ordered.push(format!("{name}={value}"));
            }
        }
    }
    ordered.join(", ")
}

/// Parse one DER X.509 certificate: subject, issuer, serial, validity,
/// SHA-256 fingerprint.
#[must_use]
pub fn parse_certificate_der(der: &[u8]) -> Option<CertInfo> {
    let fingerprint_sha256 = sha256_hex(der);
    let mut outer = Der::new(der);
    let (tag, content) = outer.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut cert = Der::new(content);
    let (tbs_tag, tbs) = cert.read_tlv()?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut reader = Der::new(tbs);
    let mut field = reader.read_tlv()?;
    if field.0 == 0xa0 {
        // explicit version
        field = reader.read_tlv()?;
    }
    // field is serialNumber INTEGER
    let mut serial = String::new();
    for byte in field.1 {
        use std::fmt::Write as _;
        let _ = write!(serial, "{byte:02x}");
    }
    let _sig_alg = reader.read_tlv()?;
    let (_, issuer_bytes) = reader.read_tlv()?;
    let issuer = format_name(&parse_name_oid_cn(issuer_bytes));
    let (validity_tag, validity) = reader.read_tlv()?;
    if validity_tag != 0x30 {
        return None;
    }
    let mut v_reader = Der::new(validity);
    let (tag_before, before) = v_reader.read_tlv()?;
    let (tag_after, after) = v_reader.read_tlv()?;
    let (_, subject_bytes) = reader.read_tlv()?;
    let subject = format_name(&parse_name_oid_cn(subject_bytes));
    Some(CertInfo {
        subject,
        issuer,
        serial: if serial.is_empty() {
            None
        } else {
            Some(serial)
        },
        not_before_ms: parse_der_time(tag_before, before),
        not_after_ms: parse_der_time(tag_after, after),
        fingerprint_sha256,
    })
}

fn pem_certificates(bytes: &[u8]) -> Vec<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            break;
        };
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(body) {
            certs.push(decoded);
        }
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    certs
}

/// Extract certificate metadata from PEM or DER bytes (first certificate).
#[must_use]
pub fn certificate_info(bytes: &[u8]) -> Option<CertInfo> {
    let pem = pem_certificates(bytes);
    if let Some(first) = pem.first() {
        return parse_certificate_der(first);
    }
    parse_certificate_der(bytes)
}

// ---------------------------------------------------------------------------
// File classification
// ---------------------------------------------------------------------------

fn looks_like_ssh_public(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let first = text.lines().next().unwrap_or("");
    first.starts_with("ssh-")
        || first.starts_with("ecdsa-sha2-")
        || first.starts_with("sk-ssh-")
        || first.starts_with("sk-ecdsa-")
}

fn looks_like_ssh_private(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let head: String = text.lines().next().unwrap_or("").to_string();
    head.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        || head.starts_with("-----BEGIN RSA PRIVATE KEY-----")
        || head.starts_with("-----BEGIN EC PRIVATE KEY-----")
        || head.starts_with("-----BEGIN DSA PRIVATE KEY-----")
        || head.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        || head.starts_with("-----BEGIN PRIVATE KEY-----")
}

/// SSH public-key fingerprint (`SHA256:<base64-no-pad>` of the key blob).
#[must_use]
pub fn ssh_public_fingerprint(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let key_type = parts.next()?;
    if !key_type.starts_with("ssh-")
        && !key_type.starts_with("ecdsa-")
        && !key_type.starts_with("sk-")
    {
        return None;
    }
    let blob_b64 = parts.next()?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(blob_b64)
        .ok()?;
    let digest = Sha256::digest(&blob);
    Some(format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    ))
}

fn parse_kms_metadata(bytes: &[u8]) -> Option<KmsMetadata> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let object = value.as_object()?;
    let key_id = ["keyId", "key_id", "keyName", "key_name", "name", "id"]
        .iter()
        .find_map(|key| object.get(*key).and_then(serde_json::Value::as_str))
        .map(str::to_string);
    let likely_kms = key_id.is_some()
        && (object.contains_key("rotation")
            || object.contains_key("rotationPeriod")
            || object.contains_key("rotation_period")
            || object.contains_key("nextRotationTime")
            || object.contains_key("next_rotation_time")
            || object.contains_key("keySpec")
            || object.contains_key("key_spec")
            || object.contains_key("primary")
            || object.contains_key("keyState")
            || object.contains_key("enabled"));
    if !likely_kms {
        return None;
    }
    let provider = ["provider", "service", "type", "backend"]
        .iter()
        .find_map(|key| object.get(*key).and_then(serde_json::Value::as_str))
        .map(str::to_string);
    let algorithm = ["keySpec", "key_spec", "algorithm", "keyAlgorithm"]
        .iter()
        .find_map(|key| object.get(*key).and_then(serde_json::Value::as_str))
        .map(str::to_string);
    let rotation_period = ["rotationPeriod", "rotation_period", "rotation"]
        .iter()
        .find_map(|key| object.get(*key).and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .or_else(|| {
            object.get("rotation").and_then(|rotation| {
                rotation
                    .get("period")
                    .or_else(|| rotation.get("rotationPeriod"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
        })
        .or_else(|| {
            object
                .get("rotation")
                .and_then(serde_json::Value::as_u64)
                .map(|days| format!("{days}d"))
        });
    let next_rotation_ms = object
        .get("nextRotationTime")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_iso8601_ms)
        .or_else(|| {
            object
                .get("next_rotation_ms")
                .or_else(|| object.get("nextRotationMs"))
                .and_then(serde_json::Value::as_u64)
        });
    let enabled = object
        .get("enabled")
        .and_then(serde_json::Value::as_bool)
        .or_else(|| {
            object
                .get("keyState")
                .and_then(serde_json::Value::as_str)
                .map(|state| matches!(state.to_ascii_uppercase().as_str(), "ENABLED" | "ACTIVE"))
        })
        .unwrap_or(true);
    Some(KmsMetadata {
        key_id,
        provider,
        algorithm,
        rotation_period,
        next_rotation_ms,
        enabled,
    })
}

fn parse_iso8601_ms(text: &str) -> Option<u64> {
    let digits: String = text
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    let mut parts = digits.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let rest: String = parts.collect::<Vec<_>>().join("");
    if rest.len() < 6 {
        return None;
    }
    let day: i64 = rest[..2].parse().ok()?;
    let hour: i64 = rest[2..4].parse().ok()?;
    let minute: i64 = rest[4..6].parse().ok()?;
    let second: i64 = rest.get(6..8).and_then(|s| s.parse().ok()).unwrap_or(0);
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second;
    u64::try_from(secs * 1_000).ok()
}

/// Classify a file inside a secrets/PKI source.
#[must_use]
pub fn classify_secret_file(rel_path: &str, bytes: &[u8]) -> String {
    let lower = rel_path.to_ascii_lowercase();
    let name = Path::new(&lower)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let looks_like_cert_ext =
        lower.ends_with(".crt") || lower.ends_with(".cer") || lower.ends_with(".der");
    if (bytes
        .windows(17)
        .any(|window| window == b"BEGIN CERTIFICATE")
        || looks_like_cert_ext)
        && (certificate_info(bytes).is_some() || lower.ends_with(".der") || lower.ends_with(".crt"))
    {
        return "certificate".to_string();
    }
    if name == "acme.json"
        || lower.contains("certbot")
        || lower.contains("letsencrypt")
        || name == "renewal.conf"
    {
        return "acme-config".to_string();
    }
    if looks_like_ssh_private(bytes) {
        return "ssh-private-key".to_string();
    }
    if looks_like_ssh_public(bytes) || name == "authorized_keys" {
        return "ssh-public-key".to_string();
    }
    if bytes.windows(10).any(|window| window == b"BEGIN PGP ")
        || lower.ends_with(".gpg")
        || lower.ends_with(".asc")
        || lower.ends_with(".pgp")
        || matches!(name, "pubring.gpg" | "secring.gpg" | "trustdb.gpg")
    {
        return "gpg-key".to_string();
    }
    if (lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml"))
        && parse_kms_metadata(bytes).is_some()
    {
        return "kms-metadata".to_string();
    }
    if lower.ends_with(".pem") || lower.ends_with(".key") {
        return "secret-file".to_string();
    }
    "secret-file".to_string()
}

/// Build one inventory entry and (when `store_plaintext` is passed as the
/// sealed blob) leave sealing to the caller.
#[allow(clippy::too_many_arguments)]
pub fn build_entry(
    rel_path: &str,
    bytes: &[u8],
    sealed_blob: Option<(bool, String)>,
    now_ms: u64,
) -> SecretEntry {
    let file_kind = classify_secret_file(rel_path, bytes);
    let cert = if file_kind == "certificate" || file_kind == "acme-config" {
        certificate_info(bytes)
    } else {
        None
    };
    let ssh_fingerprint = if file_kind == "ssh-public-key" {
        ssh_public_fingerprint(bytes)
    } else {
        None
    };
    let kms = if file_kind == "kms-metadata" {
        parse_kms_metadata(bytes)
    } else {
        None
    };
    let not_after_ms = cert.as_ref().and_then(|info| info.not_after_ms);
    let (days_until_expiry, expired, expiring_soon) = match not_after_ms {
        Some(expiry) => {
            let now = i128::from(now_ms);
            let delta_ms = i128::from(expiry) - now;
            let days =
                i64::try_from(delta_ms / 86_400_000).unwrap_or(if delta_ms < 0 { -1 } else { 1 });
            (
                Some(days),
                delta_ms < 0,
                delta_ms >= 0 && days <= EXPIRING_SOON_DAYS,
            )
        }
        None => (None, false, false),
    };
    let (sealed, sealed_path) = match sealed_blob {
        Some((sealed, path)) => (sealed, Some(path)),
        None => (false, None),
    };
    SecretEntry {
        path: rel_path.replace('\\', "/"),
        file_kind,
        size: bytes.len() as u64,
        sha256: sha256_hex(bytes),
        blake3: vaultkeys::blake3_hex(bytes),
        sealed,
        sealed_path,
        cert,
        not_after_ms,
        days_until_expiry,
        expired,
        expiring_soon,
        ssh_fingerprint,
        kms,
    }
}

/// Collect secret files under `root` recursively (sorted relative paths).
///
/// # Errors
///
/// Propagates filesystem errors.
pub fn collect_secret_files(root: &Path) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for path in crate::identity::redact::list_files(root)? {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = fs::read(&path)?;
        out.push((rel, bytes));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_deterministically_and_unseals() {
        let key = [7u8; 32];
        let a = seal_bytes(&key, "keys/id_ed25519", b"PRIVATE-KEY-BYTES").expect("seal");
        let b = seal_bytes(&key, "keys/id_ed25519", b"PRIVATE-KEY-BYTES").expect("seal again");
        assert_eq!(a, b, "same key/path/plaintext must be byte-identical");
        let c = seal_bytes(&key, "keys/id_ed25519", b"OTHER").expect("seal other");
        assert_ne!(a, c);
        assert!(!a.windows(17).any(|w| w == b"PRIVATE-KEY-BYTES"));
        assert_eq!(
            unseal_bytes(&key, "keys/id_ed25519", &a).expect("unseal"),
            b"PRIVATE-KEY-BYTES"
        );
        // Wrong path binding fails authentication.
        assert!(unseal_bytes(&key, "keys/other", &a).is_err());
        // Tampered ciphertext fails.
        let mut tampered = a.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(unseal_bytes(&key, "keys/id_ed25519", &tampered).is_err());
    }

    #[test]
    fn parses_x509_fixture_and_fingerprints() {
        let der = include_bytes!("../../tests/fixtures/tls/leaf.der");
        let info = parse_certificate_der(der).expect("leaf cert parses");
        assert_eq!(info.subject, "CN=localhost");
        assert_eq!(info.issuer, "CN=Limnium Test CA");
        assert_eq!(info.not_before_ms, Some(1_577_836_800_000));
        assert_eq!(info.not_after_ms, Some(2_208_988_800_000));
        assert_eq!(info.fingerprint_sha256, sha256_hex(der));
        assert!(info.serial.is_some());
        let pem = include_bytes!("../../tests/fixtures/tls/client.pem");
        let pem_info = certificate_info(pem).expect("pem cert parses");
        assert_eq!(pem_info.subject, "CN=limnium-test-client");
    }

    #[test]
    fn classifies_secret_kinds_and_ssh_fingerprint() {
        let der = include_bytes!("../../tests/fixtures/tls/leaf.der");
        assert_eq!(classify_secret_file("tls/leaf.der", der), "certificate");
        assert_eq!(
            classify_secret_file(
                "ssh/id_ed25519",
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"
            ),
            "ssh-private-key"
        );
        let pubkey = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA alice@example\n";
        assert_eq!(
            classify_secret_file("ssh/id_ed25519.pub", pubkey),
            "ssh-public-key"
        );
        assert!(ssh_public_fingerprint(pubkey)
            .expect("fingerprint")
            .starts_with("SHA256:"));
        let kms = br#"{"keyId":"arn:aws:kms:us-east-1:1:key/abc","provider":"aws","rotationPeriod":"90d","nextRotationTime":"2027-01-01T00:00:00Z","keySpec":"SYMMETRIC_DEFAULT"}"#;
        let meta = parse_kms_metadata(kms).expect("kms metadata");
        assert_eq!(
            meta.key_id.as_deref(),
            Some("arn:aws:kms:us-east-1:1:key/abc")
        );
        assert_eq!(meta.rotation_period.as_deref(), Some("90d"));
        assert_eq!(meta.algorithm.as_deref(), Some("SYMMETRIC_DEFAULT"));
        assert!(meta.next_rotation_ms.is_some());
        assert_eq!(classify_secret_file("kms/key.json", kms), "kms-metadata");
        // Expiry flags relative to now.
        let far_past = 1_600_000_000_000u64;
        let entry = build_entry(
            "tls/leaf.der",
            der,
            Some((true, "sealed/leaf.der.sealed".to_string())),
            2_208_000_000_000,
        );
        assert!(entry.expiring_soon, "{entry:?}");
        assert_eq!(entry.file_kind, "certificate");
        assert_eq!(entry.cert.expect("cert").subject, "CN=localhost");
        let old = build_entry("tls/leaf.der", der, None, far_past);
        assert!(!old.expired);
    }
}
