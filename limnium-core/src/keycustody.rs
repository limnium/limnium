//! Hardware-backed vault key custody (#204).
//!
//! The vault master key stays wrapped by the engine's pluggable
//! external-key interface (`limnifs_core::external_key`, `vault.key`
//! v3 envelopes). Hardware custody replaces the software X25519
//! recipients with one recipient whose X25519 scalar is **derived from
//! a P-256 ECDH shared secret with a non-exportable hardware key**:
//!
//! ```text
//! hardware key (P-256, non-exportable)      ephemeral P-256 key (bind only)
//!        private key stays in hardware   ──►  E = e·G (stored in state.json)
//!                 │                                   │
//!                 └──────────── ECDH ─────────────────┘
//!                                 │ shared secret Z (32 bytes, big-endian x)
//!                    HKDF-SHA256(salt, Z) → X25519 scalar s
//!                                 │
//!                    X25519 public key P = s·G  ◄── vault.key v3 recipient
//! ```
//!
//! At bind time the vault master key is re-wrapped by the engine to the
//! X25519 public key `P` (version-3 external envelope carrying the
//! backend key reference). At unlock time the backend computes
//! `ECDH(hardware_private, E)`, re-derives `s`, and answers the engine's
//! [`limnifs_core::external_key::ExternalKeyHandle::x25519_diffie_hellman`]
//! requests with `X25519(s, peer)`. The hardware private key never
//! leaves the platform key store; `s` exists only in process memory for
//! the duration of one unwrap.
//!
//! The ECDH wrap keeps the engine's crypto ownership: `limnifs-core`
//! still builds and opens the HPKE envelope, validates the all-zero
//! shared secret, and rejects tampered records. The product only
//! implements the platform handle (Secure Enclave, CNG platform TPM,
//! TPM 2.0) plus this domain-separated scalar derivation.
//!
//! ## Platform backends
//!
//! * **macOS** — Secure Enclave P-256 key-agreement key through
//!   `CryptoKit` (`SecureEnclave.P256.KeyAgreement`), loaded from the
//!   `LimniumEnclave.dylib` shim with `dlopen` (no link-time
//!   dependency). The opaque key `dataRepresentation` is stored in
//!   `keys/state.json`; it is wrapped by the Secure Enclave and only
//!   usable on the same device.
//! * **Windows** — a CNG key persisted in the Microsoft Platform
//!   Crypto Provider (TPM) via `NCryptCreatePersistedKey` /
//!   `NCryptSecretAgreement` + `NCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)`
//!   (`windows-sys`, no C dependencies).
//! * **Linux** — a TPM 2.0 ECC P-256 key created under a deterministic
//!   owner-hierarchy storage primary through a pure-Rust TPM 2.0
//!   command layer over `/dev/tpmrm0` (see [`tpm2`]).
//! * **Tests** — [`SoftwareCustodyBackend`] implements the same trait
//!   over in-memory P-256 keys so bind / unbind / rewrap / status /
//!   recovery logic runs on every platform.
//!
//! Recovery is unchanged: threshold recovery shares reconstruct the
//! master key without the hardware; a lost device recovers from the
//! kit and re-binds.

use std::fmt;
use std::sync::Mutex;

use hkdf::Hkdf;
use limnifs_core::external_key::{ExternalKeyAlgorithm, ExternalKeyError, ExternalKeyHandle};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::VaultError;
use crate::vaultkeys::{hex_decode, hex_encode};

#[cfg(target_os = "macos")]
mod macos;
pub mod tpm2;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

/// HKDF salt domain-separating the hardware custody scalar derivation
/// from every other use of HKDF-SHA256 in the stack.
pub const CUSTODY_KDF_SALT: &[u8] = b"limnium-hardware-custody-v1";
/// HKDF info string for the derived X25519 recipient scalar.
pub const CUSTODY_KDF_INFO: &[u8] = b"limnium x25519 recipient scalar";
/// Version recorded in [`CustodyState`].
pub const CUSTODY_STATE_VERSION: u32 = 1;
/// Provider name reported when the vault uses software identity files.
pub const SOFTWARE_PROVIDER: &str = "software";

/// Uncompressed SEC1 encoding of a P-256 public key (`0x04 || x || y`).
pub const P256_PUBLIC_KEY_LEN: usize = 65;
/// Length of a P-256 ECDH shared secret / X25519 scalar / public key.
pub const SHARED_SECRET_LEN: usize = 32;

/// Key custody provider: a local platform key store or an external
/// key service (#204, #293).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum HardwareProvider {
    /// macOS Secure Enclave P-256 key.
    #[serde(rename = "enclave")]
    Enclave,
    /// Windows CNG persisted key in the platform TPM provider.
    #[serde(rename = "cng")]
    Cng,
    /// Linux TPM 2.0 ECC P-256 key.
    #[serde(rename = "tpm")]
    Tpm,
    /// PKCS#11 HSM token (`C_CreateObject` / `C_DeriveKey`).
    #[serde(rename = "pkcs11")]
    Pkcs11,
    /// KMIP 2.x key server (`CreateKey` / `DeriveKey`).
    #[serde(rename = "kmip")]
    Kmip,
    /// AWS KMS (`ECC_NIST_P256` key, `DeriveSharedSecret`).
    #[serde(rename = "aws-kms")]
    AwsKms,
    /// Azure Key Vault EC key.
    #[serde(rename = "azure-kv")]
    AzureKv,
    /// Azure Key Vault Managed HSM EC-HSM key.
    #[serde(rename = "azure-hsm")]
    AzureHsm,
    /// Google Cloud KMS EC P-256 key.
    #[serde(rename = "gcp-kms")]
    GcpKms,
    /// `HashiCorp` Vault Transit ECDH key.
    #[serde(rename = "vault-transit")]
    VaultTransit,
}

impl HardwareProvider {
    /// Every local provider defined by #204, in documentation order.
    pub const ALL: [Self; 3] = [Self::Enclave, Self::Cng, Self::Tpm];

    /// Every external key service provider (#293), in documentation
    /// order.
    pub const EXTERNAL: [Self; 7] = [
        Self::Pkcs11,
        Self::Kmip,
        Self::AwsKms,
        Self::AzureKv,
        Self::AzureHsm,
        Self::GcpKms,
        Self::VaultTransit,
    ];

    /// CLI / metadata name (`enclave`, `cng`, `tpm`, `pkcs11`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enclave => "enclave",
            Self::Cng => "cng",
            Self::Tpm => "tpm",
            Self::Pkcs11 => "pkcs11",
            Self::Kmip => "kmip",
            Self::AwsKms => "aws-kms",
            Self::AzureKv => "azure-kv",
            Self::AzureHsm => "azure-hsm",
            Self::GcpKms => "gcp-kms",
            Self::VaultTransit => "vault-transit",
        }
    }

    /// Whether this is an external key service backend (#293).
    #[must_use]
    pub const fn is_external(self) -> bool {
        matches!(
            self,
            Self::Pkcs11
                | Self::Kmip
                | Self::AwsKms
                | Self::AzureKv
                | Self::AzureHsm
                | Self::GcpKms
                | Self::VaultTransit
        )
    }

    /// Parse a provider name.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyError::Unsupported`] for unknown names.
    pub fn parse(value: &str) -> Result<Self, CustodyError> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "enclave" => Ok(Self::Enclave),
            "cng" => Ok(Self::Cng),
            "tpm" => Ok(Self::Tpm),
            "pkcs11" | "p11" | "softhsm" => Ok(Self::Pkcs11),
            "kmip" => Ok(Self::Kmip),
            "aws-kms" | "aws" | "kms" => Ok(Self::AwsKms),
            "azure-kv" | "azure-key-vault" | "azure" => Ok(Self::AzureKv),
            "azure-hsm" | "managed-hsm" => Ok(Self::AzureHsm),
            "gcp-kms" | "gcp" => Ok(Self::GcpKms),
            "vault-transit" | "vault" | "transit" => Ok(Self::VaultTransit),
            other => Err(CustodyError::Unsupported(format!(
                "unknown key custody provider `{other}` (expected enclave, cng, tpm, pkcs11, kmip, \
                 aws-kms, azure-kv, azure-hsm, gcp-kms, or vault-transit)"
            ))),
        }
    }

    /// Whether this provider is compiled into the current build for
    /// the current platform.
    #[must_use]
    pub const fn supported_here(self) -> bool {
        match self {
            Self::Enclave => cfg!(target_os = "macos"),
            Self::Cng => cfg!(windows),
            Self::Tpm => cfg!(target_os = "linux"),
            _ => true,
        }
    }

    /// Local providers compiled into this build for the current platform.
    #[must_use]
    pub fn platform_providers() -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|provider| provider.supported_here())
            .collect()
    }

    /// Every provider supported in this build: local platform stores
    /// plus the external key services.
    #[must_use]
    pub fn all_providers() -> Vec<Self> {
        Self::ALL.into_iter().chain(Self::EXTERNAL).collect()
    }
}

impl fmt::Display for HardwareProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors from hardware key custody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyError {
    /// The hardware key store / device is not available on this host
    /// (no Secure Enclave, no TPM, missing shim, ...).
    Unavailable(String),
    /// The provider or operation is not supported on this platform.
    Unsupported(String),
    /// The platform key store refused an operation.
    Backend(String),
    /// Stored custody metadata or a key blob is malformed.
    Corrupt(String),
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(message)
            | Self::Unsupported(message)
            | Self::Backend(message)
            | Self::Corrupt(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CustodyError {}

impl From<CustodyError> for VaultError {
    fn from(error: CustodyError) -> Self {
        match error {
            CustodyError::Unavailable(message) | CustodyError::Unsupported(message) => {
                Self::Unavailable(format!("key custody: {message}"))
            }
            CustodyError::Backend(message) | CustodyError::Corrupt(message) => {
                Self::Corrupt(format!("key custody: {message}"))
            }
        }
    }
}

/// A non-exportable P-256 key held by a hardware backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareKey {
    /// Provider-prefixed reference recorded in `vault.key` v3 metadata
    /// and `keys/state.json` (never secret).
    pub reference: String,
    /// Public key in uncompressed SEC1 form (`0x04 || x || y`, 65 bytes).
    pub public_key: Vec<u8>,
    /// Opaque, backend-persisted key material: the Secure Enclave key
    /// `dataRepresentation` (macOS) or the TPM 2.0 private/public blobs
    /// (Linux). `None` when the key name alone persists the key
    /// (Windows CNG).
    pub key_blob: Option<Vec<u8>>,
}

/// Hardware-backed P-256 key operations — the seam between the
/// platform key stores and the custody logic. Every backend keeps the
/// private key non-exportable and only returns public keys and ECDH
/// shared secrets.
pub trait HardwareKeyBackend: Send + Sync {
    /// Provider implemented by this backend.
    fn provider(&self) -> HardwareProvider;

    /// Whether the backend is usable on this host; returns a clear
    /// reason when the hardware/store is missing.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unavailable`] when the hardware is absent.
    fn check_available(&self) -> Result<(), CustodyError>;

    /// Create a new persistent non-exportable P-256 key labelled
    /// `label` in the hardware key store.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unavailable`] for missing hardware, or
    /// [`CustodyError::Backend`] for a store failure.
    fn create_key(&self, label: &str) -> Result<HardwareKey, CustodyError>;

    /// P-256 ECDH between the held private key and `peer_public`
    /// (uncompressed SEC1, 65 bytes). Returns the 32-byte shared
    /// secret `x` coordinate in big-endian order (RFC 5903 / SEC 1).
    ///
    /// # Errors
    ///
    /// [`CustodyError::Backend`] when the key cannot be loaded or the
    /// peer key is invalid; [`CustodyError::Corrupt`] for a malformed
    /// stored key blob.
    fn ecdh(&self, key: &HardwareKey, peer_public: &[u8]) -> Result<[u8; 32], CustodyError>;

    /// Delete the hardware key (best effort on unbind).
    ///
    /// # Errors
    ///
    /// [`CustodyError::Backend`] when the key store refuses deletion.
    fn delete_key(&self, key: &HardwareKey) -> Result<(), CustodyError>;

    /// Rotate the custody key to a new version (#293): external KMS
    /// backends create a new key version (new private key material,
    /// same logical reference) and return its public key. Local hardware
    /// backends keep the default unsupported error.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unsupported`] when rotation is not supported, or
    /// [`CustodyError::Backend`] for a backend failure.
    fn rotate_key(&self, key: &HardwareKey) -> Result<HardwareKey, CustodyError> {
        let _ = key;
        Err(CustodyError::Unsupported(format!(
            "{} custody backend does not support key rotation",
            self.provider().as_str()
        )))
    }
}

/// Resolve the platform backend for `provider`.
///
/// # Errors
///
/// [`CustodyError::Unsupported`] when the provider belongs to another
/// platform, or [`CustodyError::Unavailable`] when the local hardware
/// store cannot be opened.
pub fn system_backend(
    provider: HardwareProvider,
) -> Result<Box<dyn HardwareKeyBackend>, CustodyError> {
    if provider.is_external() {
        return crate::externalkeys::backend_for(provider);
    }
    #[cfg(target_os = "macos")]
    if provider == HardwareProvider::Enclave {
        return Ok(Box::new(macos::EnclaveBackend::new()?));
    }
    #[cfg(windows)]
    if provider == HardwareProvider::Cng {
        return Ok(Box::new(windows::CngBackend::new()?));
    }
    #[cfg(target_os = "linux")]
    if provider == HardwareProvider::Tpm {
        return Ok(Box::new(tpm2::TpmBackend::system()?));
    }
    Err(CustodyError::Unsupported(format!(
        "{} hardware custody is not supported on {}",
        provider.as_str(),
        std::env::consts::OS
    )))
}

/// Plain P-256 ECDH helper shared by the software backend and bind-time
/// ephemeral key generation. `secret_bytes` is a 32-byte scalar;
/// `peer_public` is an uncompressed SEC1 point (65 bytes).
///
/// # Errors
///
/// [`CustodyError::Corrupt`] for a malformed scalar or peer key.
pub fn p256_ecdh(secret_bytes: &[u8], peer_public: &[u8]) -> Result<[u8; 32], CustodyError> {
    let secret = p256::SecretKey::from_slice(secret_bytes)
        .map_err(|_| CustodyError::Corrupt("P-256 secret scalar is malformed".to_string()))?;
    let peer = p256::PublicKey::from_sec1_bytes(peer_public)
        .map_err(|_| CustodyError::Corrupt("P-256 peer public key is malformed".to_string()))?;
    let shared = secret.diffie_hellman(&peer);
    let mut out = [0u8; SHARED_SECRET_LEN];
    out.copy_from_slice(shared.raw_secret_bytes());
    Ok(out)
}

/// Validate and return a P-256 public key in uncompressed SEC1 form.
fn validate_p256_public_key(bytes: &[u8]) -> Result<(), CustodyError> {
    if bytes.len() != P256_PUBLIC_KEY_LEN || bytes[0] != 0x04 {
        return Err(CustodyError::Backend(format!(
            "hardware public key must be {P256_PUBLIC_KEY_LEN}-byte uncompressed SEC1, got {} bytes",
            bytes.len()
        )));
    }
    p256::PublicKey::from_sec1_bytes(bytes).map_err(|_| {
        CustodyError::Backend("hardware public key is not a valid P-256 point".to_string())
    })?;
    Ok(())
}

fn random_bytes<const N: usize>() -> Result<[u8; N], CustodyError> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| CustodyError::Backend(format!("csprng unavailable: {error}")))?;
    Ok(bytes)
}

fn random_p256_secret() -> Result<p256::SecretKey, CustodyError> {
    loop {
        let bytes = random_bytes::<32>()?;
        if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
}

/// Derive the 32-byte X25519 recipient scalar from a P-256 ECDH shared
/// secret: `HKDF-SHA256(salt=CUSTODY_KDF_SALT, ikm=Z, info=CUSTODY_KDF_INFO)`.
#[must_use]
pub fn derive_x25519_scalar(shared_secret: &[u8; SHARED_SECRET_LEN]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(CUSTODY_KDF_SALT), shared_secret);
    let mut scalar = [0u8; 32];
    hkdf.expand(CUSTODY_KDF_INFO, &mut scalar)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    scalar
}

/// X25519 public key for a 32-byte scalar (`clamp(s)·G`, matching
/// `limnifs_core::key_wrap::KeyPair::from_secret_bytes`).
#[must_use]
pub fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*scalar);
    *x25519_dalek::PublicKey::from(&secret).as_bytes()
}

/// The secret-free binding produced by [`create_binding`] and stored in
/// `keys/state.json` as [`CustodyState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyBinding {
    /// Hardware provider.
    pub provider: HardwareProvider,
    /// Provider-prefixed key reference (recorded in `vault.key` v3).
    pub key_reference: String,
    /// Opaque backend key material, when the backend uses a blob.
    pub key_blob: Option<Vec<u8>>,
    /// Hardware P-256 public key (uncompressed SEC1, 65 bytes).
    pub hardware_public_key: Vec<u8>,
    /// Ephemeral P-256 public key from bind time (uncompressed SEC1).
    pub ephemeral_public_key: Vec<u8>,
    /// Derived X25519 recipient public key (the `vault.key` v3 recipient).
    pub x25519_recipient: [u8; 32],
}

impl CustodyBinding {
    /// Rebuild the [`HardwareKey`] descriptor for backend calls.
    #[must_use]
    pub fn hardware_key(&self) -> HardwareKey {
        HardwareKey {
            reference: self.key_reference.clone(),
            public_key: self.hardware_public_key.clone(),
            key_blob: self.key_blob.clone(),
        }
    }
}

/// Persistent (secret-free) custody record stored in `keys/state.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyState {
    /// Schema version.
    #[serde(default = "custody_state_version")]
    pub version: u32,
    /// Provider name (`enclave`, `cng`, `tpm`).
    pub provider: String,
    /// Provider-prefixed key reference (also in the `vault.key` record).
    pub key_reference: String,
    /// Opaque backend key blob (hex), when the backend persists a blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_blob: Option<String>,
    /// Hardware P-256 public key (hex, uncompressed SEC1).
    pub hardware_public_key: String,
    /// Ephemeral P-256 public key (hex, uncompressed SEC1).
    pub ephemeral_public_key: String,
    /// Derived X25519 recipient public key (hex).
    pub x25519_recipient: String,
    /// Always `false`: the hardware key is non-exportable.
    pub exportable: bool,
    /// Unix milliseconds when the binding was created.
    pub bound_ms: u64,
}

const fn custody_state_version() -> u32 {
    CUSTODY_STATE_VERSION
}

impl CustodyState {
    /// Encode `binding` as a persistent custody record.
    #[must_use]
    pub fn from_binding(binding: &CustodyBinding, bound_ms: u64) -> Self {
        Self {
            version: CUSTODY_STATE_VERSION,
            provider: binding.provider.as_str().to_string(),
            key_reference: binding.key_reference.clone(),
            key_blob: binding.key_blob.as_ref().map(|blob| hex_encode(blob)),
            hardware_public_key: hex_encode(&binding.hardware_public_key),
            ephemeral_public_key: hex_encode(&binding.ephemeral_public_key),
            x25519_recipient: hex_encode(&binding.x25519_recipient),
            exportable: false,
            bound_ms,
        }
    }

    /// Decode and validate the stored binding.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Corrupt`] for an unsupported version or malformed
    /// hex / key lengths.
    pub fn binding(&self) -> Result<CustodyBinding, CustodyError> {
        if self.version != CUSTODY_STATE_VERSION {
            return Err(CustodyError::Corrupt(format!(
                "unsupported custody record version {} (supported: {CUSTODY_STATE_VERSION})",
                self.version
            )));
        }
        let provider = HardwareProvider::parse(&self.provider)
            .map_err(|error| CustodyError::Corrupt(format!("custody record: {error}")))?;
        let hardware_public_key = hex_decode(&self.hardware_public_key)
            .map_err(|error| CustodyError::Corrupt(format!("custody hardware key: {error}")))?;
        validate_p256_public_key(&hardware_public_key)
            .map_err(|error| CustodyError::Corrupt(format!("custody record: {error}")))?;
        let ephemeral_public_key = hex_decode(&self.ephemeral_public_key)
            .map_err(|error| CustodyError::Corrupt(format!("custody ephemeral key: {error}")))?;
        validate_p256_public_key(&ephemeral_public_key)
            .map_err(|error| CustodyError::Corrupt(format!("custody record: {error}")))?;
        let recipient_bytes = hex_decode(&self.x25519_recipient)
            .map_err(|error| CustodyError::Corrupt(format!("custody recipient: {error}")))?;
        let x25519_recipient: [u8; 32] = recipient_bytes.as_slice().try_into().map_err(|_| {
            CustodyError::Corrupt(format!(
                "custody recipient must be 32 bytes, got {}",
                recipient_bytes.len()
            ))
        })?;
        let key_blob = match &self.key_blob {
            Some(blob) => Some(
                hex_decode(blob)
                    .map_err(|error| CustodyError::Corrupt(format!("custody key blob: {error}")))?,
            ),
            None => None,
        };
        Ok(CustodyBinding {
            provider,
            key_reference: self.key_reference.clone(),
            key_blob,
            hardware_public_key,
            ephemeral_public_key,
            x25519_recipient,
        })
    }

    /// The provider named by this record.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Corrupt`] for an unknown provider name.
    pub fn provider(&self) -> Result<HardwareProvider, CustodyError> {
        HardwareProvider::parse(&self.provider)
    }

    /// The X25519 recipient public key as raw bytes.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Corrupt`] for malformed hex or a wrong length.
    pub fn recipient_bytes(&self) -> Result<[u8; 32], CustodyError> {
        let bytes = hex_decode(&self.x25519_recipient)
            .map_err(|error| CustodyError::Corrupt(format!("custody recipient: {error}")))?;
        bytes.as_slice().try_into().map_err(|_| {
            CustodyError::Corrupt(format!(
                "custody recipient must be 32 bytes, got {}",
                bytes.len()
            ))
        })
    }
}

/// Create a fresh hardware key binding: create the non-exportable
/// hardware P-256 key `label`, generate an ephemeral P-256 keypair,
/// run ECDH, and derive the X25519 recipient public key.
///
/// # Errors
///
/// Propagates backend availability/creation errors and CSPRNG failures.
pub fn create_binding(
    backend: &dyn HardwareKeyBackend,
    label: &str,
) -> Result<CustodyBinding, CustodyError> {
    backend.check_available()?;
    let key = backend.create_key(label)?;
    create_binding_from_key(backend, key)
}

/// Derive a fresh binding to an existing custody key (used by external
/// key rotation, #293): generate a bind-time ephemeral P-256 key, run
/// ECDH against `key.public_key`, and derive the X25519 recipient.
///
/// # Errors
///
/// Propagates P-256 validation and CSPRNG failures.
pub fn create_binding_from_key(
    backend: &dyn HardwareKeyBackend,
    key: HardwareKey,
) -> Result<CustodyBinding, CustodyError> {
    validate_p256_public_key(&key.public_key)?;
    if key.reference.trim().is_empty() {
        return Err(CustodyError::Backend(
            "hardware backend returned an empty key reference".to_string(),
        ));
    }
    let ephemeral = random_p256_secret()?;
    let ephemeral_public_key = ephemeral.public_key().to_sec1_bytes().to_vec();
    let peer = p256::PublicKey::from_sec1_bytes(&key.public_key).map_err(|_| {
        CustodyError::Backend(
            "hardware key store returned a malformed P-256 public key".to_string(),
        )
    })?;
    let shared = ephemeral.diffie_hellman(&peer);
    let mut shared_bytes = [0u8; SHARED_SECRET_LEN];
    shared_bytes.copy_from_slice(shared.raw_secret_bytes());
    let scalar = derive_x25519_scalar(&shared_bytes);
    let x25519_recipient = x25519_public_key(&scalar);
    Ok(CustodyBinding {
        provider: backend.provider(),
        key_reference: key.reference,
        key_blob: key.key_blob,
        hardware_public_key: key.public_key,
        ephemeral_public_key,
        x25519_recipient,
    })
}

/// Generate a fresh P-256 key pair for an external KMS mock backend:
/// returns `(private_scalar_bytes, uncompressed_sec1_public_key)`.
///
/// # Errors
///
/// Propagates CSPRNG failures.
pub fn generate_p256_keypair() -> Result<(Vec<u8>, Vec<u8>), CustodyError> {
    let secret = random_p256_secret()?;
    let public = secret.public_key().to_sec1_bytes().to_vec();
    Ok((secret.to_bytes().to_vec(), public))
}

/// An [`ExternalKeyHandle`] backed by a hardware custody binding: the
/// engine asks for X25519 Diffie-Hellman operations; the backend runs
/// P-256 ECDH with the hardware key and the derived scalar is used for
/// X25519 (never persisted, dropped after each call).
pub struct CustodyHandle<'a> {
    backend: &'a dyn HardwareKeyBackend,
    binding: CustodyBinding,
}

impl<'a> CustodyHandle<'a> {
    /// Wrap a verified binding and backend.
    #[must_use]
    pub fn new(backend: &'a dyn HardwareKeyBackend, binding: CustodyBinding) -> Self {
        Self { backend, binding }
    }

    /// Build a handle from persisted custody state, verifying the
    /// backend provider matches.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Corrupt`] for a malformed record;
    /// [`CustodyError::Backend`] for a provider mismatch.
    pub fn from_state(
        backend: &'a dyn HardwareKeyBackend,
        state: &CustodyState,
    ) -> Result<Self, CustodyError> {
        let binding = state.binding()?;
        if backend.provider() != binding.provider {
            return Err(CustodyError::Backend(format!(
                "custody backend `{}` does not match the vault binding `{}`",
                backend.provider(),
                binding.provider
            )));
        }
        Ok(Self { backend, binding })
    }

    /// The underlying binding.
    #[must_use]
    pub fn binding(&self) -> &CustodyBinding {
        &self.binding
    }

    /// Derived X25519 recipient public key.
    #[must_use]
    pub fn recipient(&self) -> [u8; 32] {
        self.binding.x25519_recipient
    }

    fn x25519_scalar(&self) -> Result<[u8; 32], ExternalKeyError> {
        let shared = self
            .backend
            .ecdh(
                &self.binding.hardware_key(),
                &self.binding.ephemeral_public_key,
            )
            .map_err(|error| ExternalKeyError::Backend(error.to_string()))?;
        Ok(derive_x25519_scalar(&shared))
    }
}

impl ExternalKeyHandle for CustodyHandle<'_> {
    fn algorithm(&self) -> ExternalKeyAlgorithm {
        ExternalKeyAlgorithm::X25519
    }

    fn public_key(&self) -> Result<Vec<u8>, ExternalKeyError> {
        Ok(self.binding.x25519_recipient.to_vec())
    }

    fn key_reference(&self) -> Option<String> {
        Some(self.binding.key_reference.clone())
    }

    fn x25519_diffie_hellman(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], ExternalKeyError> {
        let scalar = self.x25519_scalar()?;
        Ok(x25519_dalek::x25519(scalar, *peer_public))
    }
}

/// In-memory P-256 backend for tests on every platform: exercises the
/// real ECDH → HKDF → X25519 derivation and engine external-key wrap
/// path without hardware. **Not hardware custody.**
pub struct SoftwareCustodyBackend {
    provider: HardwareProvider,
    deleted: Mutex<Vec<String>>,
}

impl SoftwareCustodyBackend {
    /// Software backend presenting as `provider`.
    #[must_use]
    pub fn new(provider: HardwareProvider) -> Self {
        Self {
            provider,
            deleted: Mutex::new(Vec::new()),
        }
    }

    /// References passed to [`HardwareKeyBackend::delete_key`].
    #[must_use]
    pub fn deleted(&self) -> Vec<String> {
        self.deleted
            .lock()
            .map_or_else(|_| Vec::new(), |list| list.clone())
    }
}

impl HardwareKeyBackend for SoftwareCustodyBackend {
    fn provider(&self) -> HardwareProvider {
        self.provider
    }

    fn check_available(&self) -> Result<(), CustodyError> {
        Ok(())
    }

    fn create_key(&self, label: &str) -> Result<HardwareKey, CustodyError> {
        let secret = random_p256_secret()?;
        let public_key = secret.public_key().to_sec1_bytes().to_vec();
        Ok(HardwareKey {
            reference: format!("{}:{label}", self.provider.as_str()),
            public_key,
            key_blob: Some(secret.to_bytes().to_vec()),
        })
    }

    fn ecdh(&self, key: &HardwareKey, peer_public: &[u8]) -> Result<[u8; 32], CustodyError> {
        let blob = key.key_blob.as_deref().ok_or_else(|| {
            CustodyError::Corrupt("software custody key has no key blob".to_string())
        })?;
        p256_ecdh(blob, peer_public)
    }

    fn delete_key(&self, key: &HardwareKey) -> Result<(), CustodyError> {
        let mut deleted = self
            .deleted
            .lock()
            .map_err(|_| CustodyError::Backend("software custody lock poisoned".to_string()))?;
        deleted.push(key.reference.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::external_key::{
        unwrap_key_with_external_handle, wrap_key_with_external_handle,
    };
    use limnifs_core::key_wrap::{unwrap_key, wrap_key, KeyPair};

    #[test]
    fn software_binding_wraps_and_unwraps_through_engine_external_key() {
        let backend = SoftwareCustodyBackend::new(HardwareProvider::Enclave);
        let binding = create_binding(&backend, "unit-test").expect("binding");
        assert_eq!(binding.provider, HardwareProvider::Enclave);
        assert_eq!(binding.key_reference, "enclave:unit-test");
        assert_eq!(binding.hardware_public_key.len(), P256_PUBLIC_KEY_LEN);
        assert_eq!(binding.ephemeral_public_key.len(), P256_PUBLIC_KEY_LEN);

        let state = CustodyState::from_binding(&binding, 1_234);
        assert!(!state.exportable);
        let restored = state.binding().expect("binding round trip");
        assert_eq!(restored, binding);

        let handle = CustodyHandle::from_state(&backend, &state).expect("handle");
        let master = [0x5Au8; 32];
        let envelope = wrap_key_with_external_handle(&handle, &master).expect("engine wrap");
        let unwrapped = unwrap_key_with_external_handle(&handle, &envelope).expect("engine unwrap");
        assert_eq!(unwrapped, master);

        // Byte-compatible with a software X25519 identity derived from
        // the same scalar: the engine's v1 unwrap opens the envelope.
        let shared = backend
            .ecdh(&binding.hardware_key(), &binding.ephemeral_public_key)
            .expect("hardware ecdh");
        let scalar = derive_x25519_scalar(&shared);
        let keypair = KeyPair::from_secret_bytes(scalar);
        assert_eq!(
            keypair.public().as_bytes(),
            &binding.x25519_recipient,
            "derived public key matches the binding recipient"
        );
        let v1 = wrap_key(&keypair.public(), &master).expect("v1 wrap");
        assert_eq!(
            unwrap_key_with_external_handle(&handle, &v1).expect("handle unwrap"),
            master
        );
        assert_eq!(
            unwrap_key(&scalar, &envelope).expect("software unwrap"),
            master
        );
    }

    #[test]
    fn wrong_hardware_backend_fails_closed() {
        let enrolled = SoftwareCustodyBackend::new(HardwareProvider::Enclave);
        let binding = create_binding(&enrolled, "bound").expect("binding");
        let state = CustodyState::from_binding(&binding, 10);

        let other_provider = SoftwareCustodyBackend::new(HardwareProvider::Tpm);
        let error = CustodyHandle::from_state(&other_provider, &state)
            .err()
            .expect("provider mismatch refused");
        assert!(error.to_string().contains("does not match"), "{error}");

        // A different hardware key (same provider) derives a different
        // scalar and cannot open the envelope.
        let other_key = SoftwareCustodyBackend::new(HardwareProvider::Enclave);
        let other_binding = create_binding(&other_key, "other").expect("other binding");
        let mut tampered_state = state.clone();
        tampered_state.key_blob = CustodyState::from_binding(&other_binding, 10).key_blob;
        let handle = CustodyHandle::from_state(&other_key, &tampered_state).expect("handle");
        let master = [0x11u8; 32];
        let envelope = wrap_key_with_external_handle(
            &CustodyHandle::from_state(&enrolled, &state).expect("enrolled"),
            &master,
        )
        .expect("wrap");
        assert!(unwrap_key_with_external_handle(&handle, &envelope).is_err());
    }

    #[test]
    fn custody_state_rejects_malformed_records() {
        let backend = SoftwareCustodyBackend::new(HardwareProvider::Tpm);
        let binding = create_binding(&backend, "tamper").expect("binding");
        let state = CustodyState::from_binding(&binding, 0);

        let mut bad = state.clone();
        bad.version = 99;
        assert!(bad.binding().is_err());

        let mut bad = state.clone();
        bad.provider = "hsm".to_string();
        assert!(bad.provider().is_err());
        assert!(bad.binding().is_err());

        let mut bad = state.clone();
        bad.hardware_public_key = "00".repeat(65);
        assert!(bad.binding().is_err());

        let mut bad = state.clone();
        bad.x25519_recipient = hex_encode(&[1u8; 31]);
        assert!(bad.binding().is_err());

        let mut bad = state;
        bad.key_blob = Some("zz".to_string());
        assert!(bad.binding().is_err());
    }

    #[test]
    fn provider_names_round_trip_and_platform_support_is_honest() {
        for provider in HardwareProvider::ALL {
            assert_eq!(
                HardwareProvider::parse(provider.as_str()).expect("parse"),
                provider
            );
        }
        assert!(HardwareProvider::parse("nope").is_err());
        assert_eq!(
            HardwareProvider::Enclave.supported_here(),
            cfg!(target_os = "macos")
        );
        assert_eq!(HardwareProvider::Cng.supported_here(), cfg!(windows));
        assert_eq!(
            HardwareProvider::Tpm.supported_here(),
            cfg!(target_os = "linux")
        );
        assert_eq!(
            HardwareProvider::platform_providers().len(),
            usize::from(cfg!(target_os = "macos"))
                + usize::from(cfg!(windows))
                + usize::from(cfg!(target_os = "linux"))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_secure_enclave_provider_round_trips_when_available() {
        let backend = match system_backend(HardwareProvider::Enclave) {
            Ok(backend) => backend,
            Err(error) => {
                eprintln!("skipping Secure Enclave test: {error}");
                return;
            }
        };
        if let Err(error) = backend.check_available() {
            eprintln!("skipping Secure Enclave test: {error}");
            return;
        }
        let binding = create_binding(backend.as_ref(), "unit-enclave").expect("binding");
        assert_eq!(binding.provider, HardwareProvider::Enclave);
        let state = CustodyState::from_binding(&binding, 1);
        let handle = CustodyHandle::from_state(backend.as_ref(), &state).expect("handle");
        let master = [0x7Bu8; 32];
        let envelope = wrap_key_with_external_handle(&handle, &master).expect("wrap");
        let unwrapped = unwrap_key_with_external_handle(&handle, &envelope).expect("unwrap");
        assert_eq!(unwrapped, master);
    }

    #[test]
    fn derivation_is_domain_separated_and_deterministic() {
        let shared = [0x42u8; 32];
        let first = derive_x25519_scalar(&shared);
        let second = derive_x25519_scalar(&shared);
        assert_eq!(first, second);
        assert_ne!(first, shared);
        let other = derive_x25519_scalar(&[0x43u8; 32]);
        assert_ne!(first, other);
        assert_eq!(x25519_public_key(&first), x25519_public_key(&first));
    }
}
