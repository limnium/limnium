//! External-key custody backends (#293): PKCS#11, KMIP 2.x, AWS KMS,
//! Azure Key Vault / Managed HSM, GCP KMS, and Vault Transit.
//!
//! The engine's external-key interface ([`limnifs_core::external_key`])
//! and the product custody model ([`crate::keycustody`]) keep the private
//! key outside Limnium: the backend creates a P-256 key, exports only its
//! public point, and answers ECDH requests. The shared secret derives the
//! X25519 recipient scalar (`CUSTODY_KDF_SALT` / `CUSTODY_KDF_INFO`), so
//! external keys are wire-compatible with the hardware custody path and
//! mix with software recipients in version-3 `vault.key` envelopes.
//!
//! ## Backends and API models
//!
//! Every provider is described by a [`KmsApiSpec`] (operation names and
//! request shapes). The in-process [`MockKmsBackend`] implements the full
//! operation set for each provider against a persistent mock KMS state
//! directory (`LIMNIUM_KMS_MOCK_DIR`): keys are created inside the mock
//! store, rotate by version, and are deleted on unbind. It records an
//! operation log with references and versions only — never key material
//! or credential values. Failure injection (`LIMNIUM_KMS_FAIL` or the
//! store's `fail` field: `unavailable`, `denied`, `timeout`) exercises the
//! outage error classes.
//!
//! Credential references are resolved through the existing credential
//! abstraction (`env:NAME`, `file:PATH`, `keychain:SERVICE/ACCOUNT`) from
//! `LIMNIUM_KMS_CREDENTIAL_REF`; raw secrets in flags/config are refused
//! and resolved secret values never appear in errors, logs, or JSON.
//!
//! ## External signing
//!
//! The mock KMS also holds an optional ML-DSA-87 signing key (private
//! seed lives only in the mock store). [`ExternalSigningHandle`] exposes
//! it through [`limnifs_core::external_key::ExternalKeyHandle`]; manifest
//! signatures are produced with
//! [`limnifs_core::external_key::sign_manifest_to_limsig_with_external_key`]
//! (version-3 `.limsig` carrying the key reference) and verify offline
//! with the pinned public key, without the backend.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::external_key::{ExternalKeyAlgorithm, ExternalKeyError, ExternalKeyHandle};
use limnifs_core::signing::{self, SignScheme};
use serde::{Deserialize, Serialize};

use crate::credentials::{self, SecretString};
use crate::keycustody::{
    p256_ecdh, CustodyError, HardwareKey, HardwareKeyBackend, HardwareProvider,
};
use crate::vaultkeys::atomic_write_private;

/// Directory holding persistent mock KMS state (tests/local mock mode).
pub const KMS_MOCK_DIR_ENV: &str = "LIMNIUM_KMS_MOCK_DIR";
/// Credential reference (`env:NAME`, `file:PATH`,
/// `keychain:SERVICE/ACCOUNT`) used to authorize KMS calls.
pub const KMS_CREDENTIAL_REF_ENV: &str = "LIMNIUM_KMS_CREDENTIAL_REF";
/// Per-tenant / per-key namespace prefix recorded in key references.
pub const KMS_KEY_PREFIX_ENV: &str = "LIMNIUM_KMS_KEY_PREFIX";
/// Live endpoint URL for the provider API.
pub const KMS_ENDPOINT_ENV: &str = "LIMNIUM_KMS_ENDPOINT";
/// Failure injection mode for the mock backend (`unavailable`, `denied`,
/// `timeout`).
pub const KMS_FAIL_ENV: &str = "LIMNIUM_KMS_FAIL";

const MOCK_STORE_SCHEMA: u32 = 1;

fn corrupt(message: impl Into<String>) -> CustodyError {
    CustodyError::Corrupt(message.into())
}

fn backend(message: impl Into<String>) -> CustodyError {
    CustodyError::Backend(message.into())
}

/// Wire/API model for one external provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsApiSpec {
    /// Provider name (`pkcs11`, `kmip`, `aws-kms`, ...).
    pub provider: String,
    /// Operation that creates an EC P-256 key.
    pub create_operation: String,
    /// Provider-specific create request parameters (no secrets).
    pub create_request: serde_json::Value,
    /// Operation that returns the public key point.
    pub public_key_operation: String,
    /// Operation that derives the ECDH shared secret.
    pub derive_operation: String,
    /// Operation that rotates the key to a new version.
    pub rotate_operation: String,
    /// Operation that destroys the key.
    pub delete_operation: String,
    /// Reference template prefix.
    pub reference_prefix: String,
}

/// API model for a provider, or `None` for local hardware providers.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn api_spec(provider: HardwareProvider) -> Option<KmsApiSpec> {
    let spec = |provider: &str,
                create_operation: &str,
                create_request: serde_json::Value,
                public_key_operation: &str,
                derive_operation: &str,
                rotate_operation: &str,
                delete_operation: &str,
                reference_prefix: &str| KmsApiSpec {
        provider: provider.to_string(),
        create_operation: create_operation.to_string(),
        create_request,
        public_key_operation: public_key_operation.to_string(),
        derive_operation: derive_operation.to_string(),
        rotate_operation: rotate_operation.to_string(),
        delete_operation: delete_operation.to_string(),
        reference_prefix: reference_prefix.to_string(),
    };
    match provider {
        HardwareProvider::Pkcs11 => Some(spec(
            "pkcs11",
            "C_CreateObject",
            serde_json::json!({
                "class": "CKO_PRIVATE_KEY",
                "key_type": "CKK_EC",
                "ec_params": "secp256r1",
                "derive_mechanism": "CKM_ECDH1_DERIVE",
            }),
            "C_GetAttributeValue(CKA_EC_POINT)",
            "C_DeriveKey(CKM_ECDH1_DERIVE)",
            "C_GenerateKeyPair",
            "C_DestroyObject",
            "pkcs11:",
        )),
        HardwareProvider::Kmip => Some(spec(
            "kmip",
            "CreateKey",
            serde_json::json!({
                "object-type": "PrivateKey",
                "cryptographic-algorithm": "ECDH",
                "cryptographic-length": 256,
                "curve": "P-256",
            }),
            "GetAttributes(PublicKey)",
            "DeriveKey",
            "ReKey",
            "Destroy",
            "kmip:",
        )),
        HardwareProvider::AwsKms => Some(spec(
            "aws-kms",
            "CreateKey",
            serde_json::json!({
                "KeySpec": "ECC_NIST_P256",
                "KeyUsage": "KEY_AGREEMENT",
                "Description": "limnium vault custody",
            }),
            "GetPublicKey",
            "DeriveSharedSecret",
            "RotateKeyOnDemand",
            "ScheduleKeyDeletion",
            "aws-kms:",
        )),
        HardwareProvider::AzureKv => Some(spec(
            "azure-kv",
            "createKey",
            serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "key_ops": ["deriveKey"],
            }),
            "getKey",
            "deriveSharedSecret",
            "rotateKey",
            "deleteKey",
            "azure-kv:",
        )),
        HardwareProvider::AzureHsm => Some(spec(
            "azure-hsm",
            "createKey",
            serde_json::json!({
                "kty": "EC-HSM",
                "crv": "P-256",
                "key_ops": ["deriveKey"],
            }),
            "getKey",
            "deriveSharedSecret",
            "rotateKey",
            "deleteKey",
            "azure-hsm:",
        )),
        HardwareProvider::GcpKms => Some(spec(
            "gcp-kms",
            "CreateCryptoKey",
            serde_json::json!({
                "purpose": "ASYMMETRIC_DECRYPT",
                "versionTemplate": { "algorithm": "EC_P256_ECDH" },
            }),
            "GetPublicKey",
            "AsymmetricDerive",
            "CreateCryptoKeyVersion",
            "DestroyCryptoKeyVersion",
            "gcp-kms:",
        )),
        HardwareProvider::VaultTransit => Some(spec(
            "vault-transit",
            "transit/keys",
            serde_json::json!({
                "type": "ecdsa-p256",
                "derived": true,
            }),
            "transit/keys",
            "transit/derive",
            "transit/keys/rotate",
            "transit/keys/delete",
            "vault-transit:",
        )),
        HardwareProvider::Enclave | HardwareProvider::Cng | HardwareProvider::Tpm => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MockKeyRecord {
    label: String,
    version: u32,
    /// Mock KMS private scalar (hex) — only inside the mock backend.
    private_key: String,
    /// Uncompressed SEC1 public key (hex).
    public_key: String,
    algorithm: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MockSigningRecord {
    label: String,
    version: u32,
    /// ML-DSA-87 FIPS 204 seed (hex) — only inside the mock backend.
    seed: String,
    /// ML-DSA-87 public key (hex).
    public_key: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct MockStore {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    keys: BTreeMap<String, MockKeyRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing: Option<MockSigningRecord>,
    /// Operation log: operation name + key reference + version (no
    /// secret material).
    #[serde(default)]
    calls: Vec<MockCall>,
    /// Injected failure mode stored server-side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MockCall {
    operation: String,
    reference: String,
    version: u32,
}

fn mock_store_path(dir: &Path, provider: HardwareProvider) -> PathBuf {
    dir.join(format!("{}.json", provider.as_str()))
}

fn load_mock_store(dir: &Path, provider: HardwareProvider) -> Result<MockStore, CustodyError> {
    let path = mock_store_path(dir, provider);
    if !path.is_file() {
        return Ok(MockStore {
            schema: MOCK_STORE_SCHEMA,
            provider: provider.as_str().to_string(),
            ..MockStore::default()
        });
    }
    let text = fs::read_to_string(&path).map_err(|error| {
        backend(format!(
            "{} mock KMS state {} is unreadable: {error}",
            provider.as_str(),
            path.display()
        ))
    })?;
    let store: MockStore = serde_json::from_str(&text).map_err(|error| {
        corrupt(format!(
            "{} mock KMS state {} is malformed: {error}",
            provider.as_str(),
            path.display()
        ))
    })?;
    if store.schema != MOCK_STORE_SCHEMA {
        return Err(corrupt(format!(
            "{} mock KMS state schema {} is unsupported (expected {MOCK_STORE_SCHEMA})",
            provider.as_str(),
            store.schema
        )));
    }
    Ok(store)
}

fn save_mock_store(
    dir: &Path,
    provider: HardwareProvider,
    store: &MockStore,
) -> Result<(), CustodyError> {
    fs::create_dir_all(dir).map_err(|error| {
        backend(format!(
            "{} mock KMS state directory {}: {error}",
            provider.as_str(),
            dir.display()
        ))
    })?;
    let text = serde_json::to_string_pretty(store).map_err(|error| {
        backend(format!(
            "{} mock KMS state serialization failed: {error}",
            provider.as_str()
        ))
    })?;
    atomic_write_private(&mock_store_path(dir, provider), text.as_bytes()).map_err(|error| {
        backend(format!(
            "{} mock KMS state write failed: {error}",
            provider.as_str()
        ))
    })
}

fn check_failure(provider: HardwareProvider, mode: Option<&str>) -> Result<(), CustodyError> {
    match mode {
        None => Ok(()),
        Some("unavailable") => Err(CustodyError::Unavailable(format!(
            "{} external key backend is unavailable (injected outage)",
            provider.as_str()
        ))),
        Some("denied") => Err(backend(format!(
            "{} external key backend refused the request (access denied)",
            provider.as_str()
        ))),
        Some("timeout") => Err(backend(format!(
            "{} external key backend timed out",
            provider.as_str()
        ))),
        Some(other) => Err(backend(format!(
            "{} external key backend failed ({other})",
            provider.as_str()
        ))),
    }
}

/// Resolve and validate a credential reference. The resolved secret is
/// held only long enough to authenticate the mock API call and is never
/// logged or persisted. Raw secrets are refused without being echoed.
fn authorize_reference(
    provider: HardwareProvider,
    reference: &str,
) -> Result<SecretString, CustodyError> {
    let reference = reference.trim();
    if reference.is_empty() {
        return Err(CustodyError::Unavailable(format!(
            "{} external key custody: set {KMS_CREDENTIAL_REF_ENV} to a credential reference \
             (env:NAME, file:PATH, or keychain:SERVICE/ACCOUNT); raw secrets are refused",
            provider.as_str()
        )));
    }
    credentials::CredentialRef::parse(reference).map_err(|_| {
        CustodyError::Unavailable(format!(
            "{} external key custody: {KMS_CREDENTIAL_REF_ENV} must be a credential reference \
             (env:NAME, file:PATH, or keychain:SERVICE/ACCOUNT); raw secrets are refused",
            provider.as_str()
        ))
    })?;
    let secret = credentials::resolve_reference(reference).map_err(|error| {
        CustodyError::Unavailable(format!(
            "{} external key custody: credential reference `{reference}` cannot be resolved: {error}",
            provider.as_str()
        ))
    })?;
    if secret.expose().trim().is_empty() {
        return Err(CustodyError::Unavailable(format!(
            "{} external key custody: credential reference `{reference}` resolved to an empty secret",
            provider.as_str()
        )));
    }
    Ok(secret)
}

fn reference_for(provider: HardwareProvider, prefix: &str, label: &str) -> String {
    match provider {
        HardwareProvider::Pkcs11 => format!("pkcs11:{prefix}/{label}"),
        HardwareProvider::Kmip => format!("kmip:{prefix}/{label}"),
        HardwareProvider::AwsKms => format!("aws-kms:{prefix}/{label}"),
        HardwareProvider::AzureKv => format!("azure-kv:{prefix}/{label}"),
        HardwareProvider::AzureHsm => format!("azure-hsm:{prefix}/{label}"),
        HardwareProvider::GcpKms => format!(
            "gcp-kms:projects/{prefix}/locations/global/keyRings/limnium/cryptoKeys/{label}"
        ),
        HardwareProvider::VaultTransit => format!("vault-transit:{prefix}/{label}"),
        HardwareProvider::Enclave | HardwareProvider::Cng | HardwareProvider::Tpm => {
            format!("{}:{prefix}/{label}", provider.as_str())
        }
    }
}

fn generate_mock_key() -> Result<(Vec<u8>, Vec<u8>), CustodyError> {
    crate::keycustody::generate_p256_keypair()
}

fn version_blob(version: u32) -> Option<Vec<u8>> {
    Some(version.to_le_bytes().to_vec())
}

fn blob_version(key: &HardwareKey) -> Option<u32> {
    let blob = key.key_blob.as_deref()?;
    let bytes: [u8; 4] = blob.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// In-process mock KMS backend implementing one provider's API model.
pub struct MockKmsBackend {
    provider: HardwareProvider,
    dir: PathBuf,
    credential_ref: String,
    key_prefix: String,
    fail: Option<String>,
}

impl MockKmsBackend {
    /// Build a mock backend rooted at `dir` for `provider`, reading the
    /// credential reference, key prefix and failure-injection mode from
    /// the environment (`LIMNIUM_KMS_CREDENTIAL_REF`,
    /// `LIMNIUM_KMS_KEY_PREFIX`, `LIMNIUM_KMS_FAIL`).
    #[must_use]
    pub fn new(provider: HardwareProvider, dir: PathBuf) -> Self {
        Self {
            provider,
            dir,
            credential_ref: env::var(KMS_CREDENTIAL_REF_ENV).unwrap_or_default(),
            key_prefix: env::var(KMS_KEY_PREFIX_ENV)
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "default".to_string()),
            fail: env::var(KMS_FAIL_ENV)
                .ok()
                .filter(|value| !value.trim().is_empty()),
        }
    }

    /// Build a mock backend with explicit non-secret configuration (used
    /// by core tests to stay independent of process environment).
    #[must_use]
    pub fn with_config(
        provider: HardwareProvider,
        dir: PathBuf,
        credential_ref: impl Into<String>,
        key_prefix: impl Into<String>,
        fail: Option<&str>,
    ) -> Self {
        Self {
            provider,
            dir,
            credential_ref: credential_ref.into(),
            key_prefix: key_prefix.into(),
            fail: fail.map(str::to_string),
        }
    }

    /// Mock store directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn authorize(&self) -> Result<SecretString, CustodyError> {
        authorize_reference(self.provider, &self.credential_ref)
    }

    fn reference_for(&self, label: &str) -> String {
        reference_for(self.provider, &self.key_prefix, label)
    }

    fn failure_mode<'a>(&'a self, store: &'a MockStore) -> Option<&'a str> {
        self.fail.as_deref().or(store.fail.as_deref())
    }

    fn record(&self, store: &mut MockStore, operation: &str, reference: &str, version: u32) {
        store.calls.push(MockCall {
            operation: operation.to_string(),
            reference: reference.to_string(),
            version,
        });
    }

    fn with_store<T>(
        &self,
        operation: &str,
        mutate: impl FnOnce(&mut MockStore) -> Result<(T, String, u32), CustodyError>,
    ) -> Result<T, CustodyError> {
        let _secret = self.authorize()?;
        let mut store = load_mock_store(&self.dir, self.provider)?;
        check_failure(self.provider, self.failure_mode(&store))?;
        let (value, reference, version) = mutate(&mut store)?;
        self.record(&mut store, operation, &reference, version);
        save_mock_store(&self.dir, self.provider, &store)?;
        Ok(value)
    }
}

impl HardwareKeyBackend for MockKmsBackend {
    fn provider(&self) -> HardwareProvider {
        self.provider
    }

    fn check_available(&self) -> Result<(), CustodyError> {
        let _secret = self.authorize()?;
        let store = load_mock_store(&self.dir, self.provider)?;
        check_failure(self.provider, self.failure_mode(&store))
    }

    fn create_key(&self, label: &str) -> Result<HardwareKey, CustodyError> {
        let spec = api_spec(self.provider).ok_or_else(|| {
            CustodyError::Unsupported(format!(
                "{} is not an external key provider",
                self.provider.as_str()
            ))
        })?;
        let reference = self.reference_for(label);
        let (private, public) = generate_mock_key()?;
        let public_hex = crate::vaultkeys::hex_encode(&public);
        let private_hex = crate::vaultkeys::hex_encode(&private);
        let reference_out = reference.clone();
        self.with_store(&spec.create_operation, move |store| {
            store.keys.insert(
                reference.clone(),
                MockKeyRecord {
                    label: label.to_string(),
                    version: 1,
                    private_key: private_hex,
                    public_key: public_hex,
                    algorithm: "P-256/ECDH".to_string(),
                },
            );
            Ok((
                HardwareKey {
                    reference: reference.clone(),
                    public_key: public,
                    key_blob: version_blob(1),
                },
                reference_out.clone(),
                1,
            ))
        })
    }

    fn ecdh(&self, key: &HardwareKey, peer_public: &[u8]) -> Result<[u8; 32], CustodyError> {
        let spec = api_spec(self.provider).ok_or_else(|| {
            CustodyError::Unsupported(format!(
                "{} is not an external key provider",
                self.provider.as_str()
            ))
        })?;
        let reference = key.reference.clone();
        let reference_out = reference.clone();
        let expected_version = blob_version(key);
        let mut peer = [0u8; 65];
        if peer_public.len() != 65 {
            return Err(backend(format!(
                "{} derive: peer public key must be 65-byte uncompressed SEC1",
                self.provider.as_str()
            )));
        }
        peer.copy_from_slice(peer_public);
        let peer_vec = peer.to_vec();
        let secret = self.with_store(&spec.derive_operation, move |store| {
            let record = store.keys.get(&reference).ok_or_else(|| {
                backend(format!(
                    "{} key reference not found in mock KMS store",
                    self.provider.as_str()
                ))
            })?;
            if let Some(expected) = expected_version {
                if record.version != expected {
                    return Err(backend(format!(
                        "{} key version {expected} is no longer active (current version {})",
                        self.provider.as_str(),
                        record.version
                    )));
                }
            }
            let private = crate::vaultkeys::hex_decode(&record.private_key)
                .map_err(|error| corrupt(format!("mock KMS key record: {error}")))?;
            let shared = p256_ecdh(&private, &peer_vec)?;
            Ok((shared, reference_out.clone(), record.version))
        })?;
        Ok(secret)
    }

    fn rotate_key(&self, key: &HardwareKey) -> Result<HardwareKey, CustodyError> {
        let spec = api_spec(self.provider).ok_or_else(|| {
            CustodyError::Unsupported(format!(
                "{} is not an external key provider",
                self.provider.as_str()
            ))
        })?;
        let reference = key.reference.clone();
        let reference_out = reference.clone();
        let expected_version = blob_version(key);
        let (private, public) = generate_mock_key()?;
        let public_hex = crate::vaultkeys::hex_encode(&public);
        let private_hex = crate::vaultkeys::hex_encode(&private);
        self.with_store(&spec.rotate_operation, move |store| {
            let record = store.keys.get_mut(&reference).ok_or_else(|| {
                backend(format!(
                    "{} key reference not found in mock KMS store",
                    self.provider.as_str()
                ))
            })?;
            if let Some(expected) = expected_version {
                if record.version != expected {
                    return Err(backend(format!(
                        "{} key version {expected} is no longer active (current version {})",
                        self.provider.as_str(),
                        record.version
                    )));
                }
            }
            let version = record.version.saturating_add(1);
            *record = MockKeyRecord {
                label: record.label.clone(),
                version,
                private_key: private_hex.clone(),
                public_key: public_hex.clone(),
                algorithm: "P-256/ECDH".to_string(),
            };
            Ok((
                HardwareKey {
                    reference: reference.clone(),
                    public_key: public.clone(),
                    key_blob: version_blob(version),
                },
                reference_out.clone(),
                version,
            ))
        })
    }

    fn delete_key(&self, key: &HardwareKey) -> Result<(), CustodyError> {
        let spec = api_spec(self.provider).ok_or_else(|| {
            CustodyError::Unsupported(format!(
                "{} is not an external key provider",
                self.provider.as_str()
            ))
        })?;
        let reference = key.reference.clone();
        let reference_out = reference.clone();
        let version = blob_version(key).unwrap_or(0);
        self.with_store(&spec.delete_operation, move |store| {
            store.keys.remove(&reference);
            Ok(((), reference_out.clone(), version))
        })
    }
}

/// Construct the mock signing key handle for a mock KMS directory and
/// create the signing key when absent (label `vault-signing`).
///
/// # Errors
///
/// Returns a custody error when the credential reference is missing or
/// the mock store cannot be read/written.
pub fn ensure_mock_signing_key(
    provider: HardwareProvider,
    dir: &Path,
) -> Result<ExternalSignerRecord, CustodyError> {
    let credential_ref = env::var(KMS_CREDENTIAL_REF_ENV).unwrap_or_default();
    let prefix = env::var(KMS_KEY_PREFIX_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "default".to_string());
    let _secret = authorize_reference(provider, &credential_ref)?;
    let mut store = load_mock_store(dir, provider)?;
    let fail = env::var(KMS_FAIL_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty());
    check_failure(provider, fail.as_deref().or(store.fail.as_deref()))?;
    if let Some(record) = &store.signing {
        return Ok(ExternalSignerRecord {
            provider: provider.as_str().to_string(),
            key_reference: reference_for(provider, &prefix, &record.label),
            public_key: record.public_key.clone(),
            algorithm: "ml-dsa-87".to_string(),
        });
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|error| backend(format!("csprng unavailable: {error}")))?;
    let keypair = signing::MlDsaKeyPair::from_seed(SignScheme::MlDsa87, &seed)
        .map_err(|error| backend(format!("ML-DSA-87 key generation failed: {error}")))?;
    let public_key = crate::vaultkeys::hex_encode(&keypair.public_bytes());
    let record = MockSigningRecord {
        label: "vault-signing".to_string(),
        version: 1,
        seed: crate::vaultkeys::hex_encode(&seed),
        public_key: public_key.clone(),
    };
    store.signing = Some(record);
    save_mock_store(dir, provider, &store)?;
    Ok(ExternalSignerRecord {
        provider: provider.as_str().to_string(),
        key_reference: reference_for(provider, &prefix, "vault-signing"),
        public_key,
        algorithm: "ml-dsa-87".to_string(),
    })
}

/// Non-secret external signer descriptor persisted in `keys/state.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExternalSignerRecord {
    /// Provider name.
    pub provider: String,
    /// Non-secret key reference recorded in the `.limsig` sidecar.
    pub key_reference: String,
    /// ML-DSA-87 public key (hex).
    pub public_key: String,
    /// Scheme name (`ml-dsa-87`).
    pub algorithm: String,
}

impl ExternalSignerRecord {
    /// Public key as bytes.
    ///
    /// # Errors
    ///
    /// Returns a custody error for malformed hex.
    pub fn public_key_bytes(&self) -> Result<Vec<u8>, CustodyError> {
        crate::vaultkeys::hex_decode(&self.public_key)
            .map_err(|error| corrupt(format!("external signer public key: {error}")))
    }
}

/// External signing handle: signs with the ML-DSA-87 key held in the
/// mock KMS store, exposing only public data and signatures.
pub struct ExternalSigningHandle {
    provider: HardwareProvider,
    dir: PathBuf,
    reference: String,
    public_key: Vec<u8>,
}

impl ExternalSigningHandle {
    /// Build a handle from a persisted signer record and mock directory.
    ///
    /// # Errors
    ///
    /// Returns a custody error when the provider is unknown or the public
    /// key is malformed.
    pub fn from_record(record: &ExternalSignerRecord, dir: &Path) -> Result<Self, CustodyError> {
        let provider = HardwareProvider::parse(&record.provider)?;
        let public_key = record.public_key_bytes()?;
        if public_key.len() != SignScheme::MlDsa87.public_key_len() {
            return Err(corrupt(format!(
                "external signer public key must be {} bytes, got {}",
                SignScheme::MlDsa87.public_key_len(),
                public_key.len()
            )));
        }
        Ok(Self {
            provider,
            dir: dir.to_path_buf(),
            reference: record.key_reference.clone(),
            public_key,
        })
    }
}

impl ExternalKeyHandle for ExternalSigningHandle {
    fn algorithm(&self) -> ExternalKeyAlgorithm {
        ExternalKeyAlgorithm::MlDsa87
    }

    fn public_key(&self) -> Result<Vec<u8>, ExternalKeyError> {
        Ok(self.public_key.clone())
    }

    fn key_reference(&self) -> Option<String> {
        Some(self.reference.clone())
    }

    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, ExternalKeyError> {
        let credential_ref = env::var(KMS_CREDENTIAL_REF_ENV).unwrap_or_default();
        let _secret = authorize_reference(self.provider, &credential_ref)
            .map_err(|error| ExternalKeyError::Backend(error.to_string()))?;
        let store = load_mock_store(&self.dir, self.provider)
            .map_err(|error| ExternalKeyError::Backend(error.to_string()))?;
        let fail = env::var(KMS_FAIL_ENV)
            .ok()
            .filter(|value| !value.trim().is_empty());
        check_failure(self.provider, fail.as_deref().or(store.fail.as_deref()))
            .map_err(|error| ExternalKeyError::Backend(error.to_string()))?;
        let record = store.signing.as_ref().ok_or_else(|| {
            ExternalKeyError::Backend("mock KMS signing key not found".to_string())
        })?;
        let seed = crate::vaultkeys::hex_decode(&record.seed)
            .map_err(|error| ExternalKeyError::Backend(format!("mock signing key: {error}")))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| ExternalKeyError::Backend("mock signing seed is malformed".to_string()))?;
        let keypair = signing::MlDsaKeyPair::from_seed(SignScheme::MlDsa87, &seed)
            .map_err(|error| ExternalKeyError::Backend(error.to_string()))?;
        let root: [u8; 32] = message.try_into().map_err(|_| {
            ExternalKeyError::InvalidKey(format!(
                "ML-DSA-87 signing message must be 32 bytes, got {}",
                message.len()
            ))
        })?;
        signing::sign_mldsa(&keypair, &root)
            .map(|bundle| bundle.signature)
            .map_err(|error| ExternalKeyError::Crypto(error.to_string()))
    }
}

/// Construct the external custody backend selected by `provider` from
/// the process environment.
///
/// Mock mode (`LIMNIUM_KMS_MOCK_DIR`) is used for local/CI tests and
/// deterministic end-to-end journeys. Live endpoints require provider
/// transport configuration and a credential reference.
///
/// # Errors
///
/// [`CustodyError::Unavailable`] when neither mock mode nor a live
/// endpoint is configured for the provider.
pub fn backend_for(
    provider: HardwareProvider,
) -> Result<Box<dyn HardwareKeyBackend>, CustodyError> {
    if !provider.is_external() {
        return Err(CustodyError::Unsupported(format!(
            "{} is not an external key provider",
            provider.as_str()
        )));
    }
    if let Some(dir) = env::var_os(KMS_MOCK_DIR_ENV).filter(|value| !value.is_empty()) {
        return Ok(Box::new(MockKmsBackend::new(provider, PathBuf::from(dir))));
    }
    Err(CustodyError::Unavailable(format!(
        "{} external key custody: set {KMS_MOCK_DIR_ENV} for the in-process mock KMS, or \
         configure {KMS_ENDPOINT_ENV} and {KMS_CREDENTIAL_REF_ENV} for a live endpoint",
        provider.as_str()
    )))
}

/// Mock KMS directory from the environment, when configured.
#[must_use]
pub fn mock_dir_from_env() -> Option<PathBuf> {
    env::var_os(KMS_MOCK_DIR_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Sanitize and expose the mock KMS call log for diagnostics/tests (no
/// secrets; references and versions only).
///
/// # Errors
///
/// Returns a custody error when the mock state cannot be read.
pub fn mock_call_log(
    provider: HardwareProvider,
    dir: &Path,
) -> Result<Vec<(String, String, u32)>, CustodyError> {
    let store = load_mock_store(dir, provider)?;
    Ok(store
        .calls
        .into_iter()
        .map(|call| (call.operation, call.reference, call.version))
        .collect())
}

/// Whether a mock key reference currently exists in the mock store
/// (used by tests to assert the private key lives only in the backend).
///
/// # Errors
///
/// Returns a custody error when the mock state cannot be read.
pub fn mock_has_key(
    provider: HardwareProvider,
    dir: &Path,
    reference: &str,
) -> Result<bool, CustodyError> {
    let store = load_mock_store(dir, provider)?;
    Ok(store.keys.contains_key(reference))
}
