//! Crypto-agility registry, policy profiles, vault inventory and
//! post-quantum migration planning (#292).
//!
//! The registry is the single source of truth for every cryptographic
//! algorithm Limnium can place in a vault envelope, manifest signature,
//! or TLS transport. Profile policies are declarative: adding a new
//! algorithm is a registry entry plus a handler, never a scattered
//! switch (open/closed). Three profiles are defined:
//!
//! * **`classical`** (default / baseline) — X25519 envelopes, Ed25519
//!   manifests, classical TLS groups. Any stronger algorithm is also
//!   accepted (it is never a downgrade).
//! * **`transition`** (NIST IR 8547 transition) — post-quantum key
//!   establishment is mandatory for new envelopes: hybrid
//!   `MLKEM768-X25519` (v2/v3) or CNSA 2.0 `ML-KEM-1024` (v4). Pure
//!   classical v1 X25519 envelopes are refused (fail closed).
//! * **`cnsa2`** (CNSA 2.0 / high assurance) — ML-KEM-1024 v4 envelopes
//!   (HKDF-SHA-384 + AES-256-GCM), ML-DSA-87 manifest signatures, and
//!   hybrid-required TLS. Classical or ML-KEM-768 fallback is refused
//!   (fail closed).
//!
//! `limnium crypto inventory` builds a secret-free [`CryptoInventory`]
//! of the vault: envelope version and recipients, custody, pinned
//! signers, manifest signature schemes, drop-key envelope versions,
//! recovery artifacts, TLS settings, and the algorithm registry entries
//! in use. `limnium crypto migrate-plan` reports profile gaps and
//! remediation commands; `limnium crypto migrate --to cnsa2` applies
//! the in-place key migration (version-4 `vault.key` + drop envelopes,
//! byte-exact restore preserved, old readers fail with a clean version
//! error).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::vaultkeys::VaultKeyStore;

/// Schema version of [`CryptoInventory`].
pub const INVENTORY_SCHEMA: u32 = 1;

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(message.into())
}

/// Algorithm family in the registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlgorithmFamily {
    /// Key-wrapping / recipient algorithm.
    KeyWrap,
    /// Manifest signature scheme.
    Signature,
    /// TLS key exchange.
    KeyExchange,
    /// AEAD cipher.
    Aead,
    /// Key derivation function.
    Kdf,
}

/// One entry in the algorithm registry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AlgorithmEntry {
    /// Stable identifier (`x25519`, `ml-kem-1024`, `ml-dsa-87`, ...).
    pub id: String,
    /// Algorithm family.
    pub family: AlgorithmFamily,
    /// Standard / specification reference.
    pub standard: String,
    /// Security status: `classical`, `hybrid`, `post-quantum`, `cnsa2`.
    pub status: String,
    /// Whether the algorithm is believed quantum-resistant.
    pub quantum_resistant: bool,
    /// Envelope versions that carry this algorithm (key-wrap entries),
    /// or an empty list for other families.
    pub envelope_versions: Vec<u8>,
    /// Profiles that allow this algorithm.
    pub allowed_in_profiles: Vec<String>,
}

/// The complete Limnium algorithm registry (deterministic order).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn algorithm_registry() -> Vec<AlgorithmEntry> {
    fn entry(
        id: &str,
        family: AlgorithmFamily,
        standard: &str,
        status: &str,
        quantum_resistant: bool,
        envelope_versions: &[u8],
        profiles: &[&str],
    ) -> AlgorithmEntry {
        AlgorithmEntry {
            id: id.to_string(),
            family,
            standard: standard.to_string(),
            status: status.to_string(),
            quantum_resistant,
            envelope_versions: envelope_versions.to_vec(),
            allowed_in_profiles: profiles.iter().map(|p| (*p).to_string()).collect(),
        }
    }
    vec![
        entry(
            "x25519",
            AlgorithmFamily::KeyWrap,
            "X25519 (RFC 7748) + HKDF-SHA-256 + XChaCha20-Poly1305",
            "classical",
            false,
            &[1],
            &["classical"],
        ),
        entry(
            "mlkem768-x25519",
            AlgorithmFamily::KeyWrap,
            "MLKEM768-X25519 hybrid (FIPS 203 ML-KEM-768 + X25519, draft-ietf-tls-ecdhe-mlkem combiner)",
            "hybrid",
            true,
            &[2, 3],
            &["classical", "transition"],
        ),
        entry(
            "ml-kem-1024",
            AlgorithmFamily::KeyWrap,
            "FIPS 203 ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM (CNSA 2.0)",
            "cnsa2",
            true,
            &[4],
            &["classical", "transition", "cnsa2"],
        ),
        entry(
            "ed25519",
            AlgorithmFamily::Signature,
            "Ed25519 (RFC 8032)",
            "classical",
            false,
            &[],
            &["classical"],
        ),
        entry(
            "ml-dsa-65",
            AlgorithmFamily::Signature,
            "FIPS 204 ML-DSA-65",
            "post-quantum",
            true,
            &[],
            &["classical", "transition"],
        ),
        entry(
            "ml-dsa-87",
            AlgorithmFamily::Signature,
            "FIPS 204 ML-DSA-87 (CNSA 2.0)",
            "cnsa2",
            true,
            &[],
            &["classical", "transition", "cnsa2"],
        ),
        entry(
            "x25519mlkem768",
            AlgorithmFamily::KeyExchange,
            "Hybrid X25519MLKEM768 TLS 1.3 key exchange (draft-ietf-tls-ecdhe-mlkem)",
            "hybrid",
            true,
            &[],
            &["classical", "transition", "cnsa2"],
        ),
        entry(
            "x25519-tls",
            AlgorithmFamily::KeyExchange,
            "X25519 TLS 1.3 key exchange (RFC 8446)",
            "classical",
            false,
            &[],
            &["classical", "transition"],
        ),
        entry(
            "aes-256-gcm",
            AlgorithmFamily::Aead,
            "AES-256-GCM (NIST SP 800-38D)",
            "cnsa2",
            true,
            &[],
            &["classical", "transition", "cnsa2"],
        ),
        entry(
            "hkdf-sha384",
            AlgorithmFamily::Kdf,
            "HKDF-SHA-384 (RFC 5869 / FIPS 180-4)",
            "cnsa2",
            true,
            &[],
            &["classical", "transition", "cnsa2"],
        ),
        entry(
            "xchacha20-poly1305",
            AlgorithmFamily::Aead,
            "XChaCha20-Poly1305 (slab / metadata sealing AEAD)",
            "classical",
            false,
            &[],
            &["classical", "transition"],
        ),
    ]
}

/// Look up one registry entry by id.
#[must_use]
pub fn algorithm_by_id(id: &str) -> Option<AlgorithmEntry> {
    algorithm_registry()
        .into_iter()
        .find(|entry| entry.id == id)
}

/// Crypto-agility policy profile.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoProfile {
    /// Baseline: classical X25519 envelopes and Ed25519 manifests.
    #[default]
    Classical,
    /// NIST IR 8547 transition: post-quantum key establishment required
    /// for new envelopes; classical v1 X25519 is refused.
    Transition,
    /// CNSA 2.0: ML-KEM-1024 v4 envelopes + ML-DSA-87 signatures +
    /// hybrid-required TLS.
    Cnsa2,
}

impl CryptoProfile {
    /// Stable CLI / metadata name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Transition => "transition",
            Self::Cnsa2 => "cnsa2",
        }
    }

    /// Parse a profile name.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an unknown profile name.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "classical" | "default" | "baseline" => Ok(Self::Classical),
            "transition" | "pq-transition" => Ok(Self::Transition),
            "cnsa2" | "cnsa-2" | "cnsa_2" | "high-assurance" => Ok(Self::Cnsa2),
            other => Err(corrupt(format!(
                "unknown crypto profile `{other}` (expected classical, transition, or cnsa2)"
            ))),
        }
    }

    /// Whether an envelope version satisfies this profile's minimum.
    #[must_use]
    pub const fn allows_envelope_version(self, version: u8) -> bool {
        match self {
            Self::Classical => true,
            Self::Transition => version >= 2,
            Self::Cnsa2 => version == crate::cnsa2::CNSA2_ENVELOPE_VERSION,
        }
    }

    /// Whether a manifest signature scheme satisfies this profile's
    /// minimum. Unsigned manifests are outside signature policy.
    #[must_use]
    pub fn allows_signature_scheme(self, scheme: &str) -> bool {
        match self {
            Self::Classical => true,
            Self::Transition => scheme == "ml-dsa-65" || scheme == "ml-dsa-87",
            Self::Cnsa2 => scheme == "ml-dsa-87",
        }
    }

    /// Whether a TLS key-exchange policy satisfies this profile's
    /// minimum.
    #[must_use]
    pub fn allows_tls_kx(self, policy: crate::tls_pq::TlsKxPolicy) -> bool {
        match self {
            Self::Classical | Self::Transition => true,
            Self::Cnsa2 => policy.requires_hybrid(),
        }
    }
}

impl fmt::Display for CryptoProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One recipient record in the inventory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecipientInventory {
    /// Short recipient id (first 8 bytes hex).
    pub recipient_id: String,
    /// Algorithm name (`x25519`, `mlkem768-x25519`, `ml-kem-1024`).
    pub algorithm: String,
    /// Wrap algorithm recorded in key metadata.
    pub wrap_algorithm: String,
    /// External / hardware key reference, when present (never secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_reference: Option<String>,
}

/// Custody summary in the inventory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustodyInventory {
    /// `software`, `enclave`, `cng`, `tpm`, or `none`.
    pub provider: String,
    /// Whether a hardware / external custody binding is active.
    pub bound: bool,
    /// Whether the master key is exportable (software custody).
    pub exportable: bool,
    /// Non-secret key reference for the custody key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_reference: Option<String>,
    /// Whether the bound platform key store is available in this
    /// process (when checked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
}

/// Envelope / key-wrap section of the inventory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KeyWrapInventory {
    /// Whether the vault is encrypted (has key state).
    pub encrypted: bool,
    /// `vault.key` envelope version (1 X25519, 2 hybrid, 3 mixed, 4
    /// CNSA 2.0), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_version: Option<u8>,
    /// AEAD algorithm name from key metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aead: Option<String>,
    /// Key-wrap algorithm name from key metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrap: Option<String>,
    /// Key generation counter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Recipients and their algorithms.
    #[serde(default)]
    pub recipients: Vec<RecipientInventory>,
    /// Key custody.
    pub custody: CustodyInventory,
    /// Whether per-drop key envelopes are enabled for new snapshots.
    pub per_drop_keys: bool,
}

/// A pinned manifest signer (public key only).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignerInventory {
    /// Signature scheme (`ed25519`, `ml-dsa-65`, `ml-dsa-87`).
    pub scheme: String,
    /// Public-key length in bytes.
    pub public_key_len: usize,
    /// Public-key fingerprint (first 8 bytes hex; not secret).
    pub public_key_id: String,
}

/// Manifest signature summary.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureInventory {
    /// Number of manifest sidecars found.
    pub signed_manifests: u64,
    /// Number of manifest files without a sidecar.
    pub unsigned_manifests: u64,
    /// Sidecar counts keyed by scheme name (deterministic order).
    #[serde(default)]
    pub by_scheme: BTreeMap<String, u64>,
    /// Scheme of the local catalog anchor signature, when signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_anchor_scheme: Option<String>,
    /// Whether a catalog anchor file exists.
    pub catalog_anchor_present: bool,
}

/// Per-drop key envelope summary.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DropInventory {
    /// Number of `.lkey` files.
    pub count: u64,
    /// Counts keyed by envelope version (as string, deterministic).
    #[serde(default)]
    pub by_version: BTreeMap<String, u64>,
}

/// Recovery material present in the vault.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveryInventory {
    /// Recovery artifacts found in the vault root (names only).
    #[serde(default)]
    pub artifacts: Vec<String>,
    /// Whether a recovery kit directory/file is present locally.
    pub recovery_kit_present: bool,
    /// Threshold recovery shares are user-held by design and never
    /// stored inside the vault.
    pub threshold_shares_in_vault: bool,
    /// Guidance for recovery under the active key custodians.
    pub note: String,
}

/// TLS / transport summary for the vault's serve configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TlsInventory {
    /// Whether in-process TLS is configured.
    pub enabled: bool,
    /// mTLS client-certificate authentication configured.
    pub mtls: bool,
    /// Negotiation policy name (`compat`, `hybrid-preferred`,
    /// `hybrid-required`).
    pub kx_policy: String,
    /// KX groups offered under the policy.
    #[serde(default)]
    pub kx_groups: Vec<String>,
    /// Configured certificate path (not contents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// Whether the configured certificate file exists.
    pub certificate_present: bool,
}

/// Whether an algorithm is compliant with the target profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AlgorithmUsage {
    /// Registry id.
    pub id: String,
    /// Where it is used (`key-wrap`, `signature`, `tls`, ...).
    pub usage: String,
    /// Registry status.
    pub status: String,
    /// Whether the active profile accepts it.
    pub compliant_with_profile: bool,
}

/// Secret-free cryptographic inventory of one vault.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CryptoInventory {
    /// Inventory schema version.
    pub schema: u32,
    /// Vault path.
    pub vault: String,
    /// Active crypto profile from key state (default `classical`).
    pub profile: String,
    /// Key-wrap / envelope details.
    pub key_wrap: KeyWrapInventory,
    /// Pinned manifest signers.
    #[serde(default)]
    pub signers: Vec<SignerInventory>,
    /// Manifest / anchor signature summary.
    pub signatures: SignatureInventory,
    /// Per-drop key envelope summary.
    pub drop_envelopes: DropInventory,
    /// Recovery material summary.
    pub recovery: RecoveryInventory,
    /// TLS transport summary.
    pub tls: TlsInventory,
    /// Registry entries for every algorithm observed in use.
    #[serde(default)]
    pub algorithms_in_use: Vec<AlgorithmUsage>,
    /// Registry entries known to this build (id + standard + status).
    #[serde(default)]
    pub registry: Vec<AlgorithmEntry>,
}

fn signature_scheme_name(scheme: limnifs_core::signing::SignScheme) -> &'static str {
    match scheme {
        limnifs_core::signing::SignScheme::Ed25519 => "ed25519",
        limnifs_core::signing::SignScheme::MlDsa65 => "ml-dsa-65",
        limnifs_core::signing::SignScheme::MlDsa87 => "ml-dsa-87",
    }
}

fn scan_signatures(vault_dir: &Path) -> Result<SignatureInventory> {
    let mut inventory = SignatureInventory::default();
    let dir = vault_dir.join("snapshots");
    let mut manifests = 0u64;
    let mut sidecars = 0u64;
    if dir.is_dir() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(manifest_name) = name.strip_suffix(".sig") {
                let bytes = fs::read(&path)?;
                let scheme = limnifs_core::signing::decode_limsig(&bytes).map_or_else(
                    |_| "unknown".to_string(),
                    |sig| signature_scheme_name(sig.scheme).to_string(),
                );
                *inventory.by_scheme.entry(scheme).or_insert(0) += 1;
                sidecars += 1;
                if !dir.join(manifest_name).is_file() {
                    manifests += 1;
                }
            } else if std::path::Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
            {
                manifests += 1;
            }
        }
    }
    inventory.signed_manifests = sidecars.min(manifests);
    inventory.unsigned_manifests = manifests.saturating_sub(sidecars);
    let anchor_path = vault_dir.join(crate::catalog_anchor::CATALOG_ANCHOR_FILE);
    if anchor_path.is_file() {
        inventory.catalog_anchor_present = true;
        if let Ok(text) = fs::read_to_string(&anchor_path) {
            if let Ok(anchor) = serde_json::from_str::<crate::catalog_anchor::CatalogAnchor>(&text)
            {
                if let Some(hex_sig) = anchor.signature.as_deref() {
                    if let Ok(bytes) = crate::vaultkeys::hex_decode(hex_sig) {
                        if let Ok(sig) = limnifs_core::signing::decode_limsig(&bytes) {
                            inventory.catalog_anchor_scheme =
                                Some(signature_scheme_name(sig.scheme).to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(inventory)
}

fn scan_recovery(vault_dir: &Path, custody: &CustodyInventory) -> RecoveryInventory {
    let mut artifacts = Vec::new();
    if let Ok(entries) = fs::read_dir(vault_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.to_ascii_lowercase().contains("recovery") {
                artifacts.push(name);
            }
        }
    }
    artifacts.sort();
    let recovery_kit_present = !artifacts.is_empty();
    let note = if custody.bound {
        "threshold recovery shares restore the master key without the custody backend; re-run `limnium keys bind` after recovery; threshold shares are user-held and never stored in the vault".to_string()
    } else {
        "threshold recovery shares (`limnium key split`) are user-held and never stored in the vault; keep a recovery kit offsite".to_string()
    };
    RecoveryInventory {
        artifacts,
        recovery_kit_present,
        threshold_shares_in_vault: false,
        note,
    }
}

fn scan_tls(vault_dir: &Path, profile: CryptoProfile) -> Result<TlsInventory> {
    let path = vault_dir.join(crate::serve::SERVE_CONFIG_FILE);
    let config = if path.is_file() {
        crate::serve::ServeConfig::load_file(&path)?
    } else {
        crate::serve::ServeConfig::default()
    };
    let policy = crate::tls_pq::TlsKxPolicy::resolve(config.tls_kx.as_deref())?;
    let provider = crate::tls_pq::provider_for_policy(policy);
    let tls_enabled = config.tls_cert.is_some() && config.tls_key.is_some();
    let certificate_present = config.tls_cert.as_ref().is_some_and(|cert| cert.is_file());
    let _ = profile;
    Ok(TlsInventory {
        enabled: tls_enabled,
        mtls: config.tls_client_ca.is_some(),
        kx_policy: policy.as_str().to_string(),
        kx_groups: crate::tls_pq::kx_group_names(&provider),
        certificate: config
            .tls_cert
            .as_ref()
            .map(|cert| cert.to_string_lossy().to_string()),
        certificate_present,
    })
}

/// Build the secret-free cryptographic inventory for `vault_dir`.
///
/// # Errors
///
/// Returns an error when key state, signers, serve config, or drop
/// envelope metadata is malformed.
#[allow(clippy::too_many_lines)]
pub fn crypto_inventory(vault_dir: &Path) -> Result<CryptoInventory> {
    let store = VaultKeyStore::new(vault_dir);
    let profile = store.crypto_profile()?;
    let listing = store.list()?;
    let custody_status = store.custody_status()?;
    let custody = CustodyInventory {
        provider: custody_status.provider.clone(),
        bound: custody_status.bound,
        exportable: custody_status.exportable,
        key_reference: custody_status.key_reference.clone(),
        available: custody_status.hardware_available,
    };
    let recipients: Vec<RecipientInventory> = listing
        .recipients
        .iter()
        .map(|recipient| RecipientInventory {
            recipient_id: recipient.recipient_id.clone(),
            algorithm: recipient.algorithm.clone(),
            wrap_algorithm: recipient.wrap_algorithm.clone(),
            key_reference: recipient.key_reference.clone(),
        })
        .collect();
    let key_wrap = KeyWrapInventory {
        encrypted: listing.enabled,
        envelope_version: listing.envelope_version,
        aead: listing.aead.clone(),
        key_wrap: listing.key_wrap.clone(),
        generation: listing.generation,
        recipients,
        custody,
        per_drop_keys: listing.per_drop_keys,
    };
    let signers: Vec<SignerInventory> = crate::vaultkeys::trusted_signers(vault_dir)?
        .into_iter()
        .map(|signer| {
            let bytes = signer.public_key_bytes();
            SignerInventory {
                scheme: signer.scheme().as_str().to_string(),
                public_key_len: bytes.len(),
                public_key_id: crate::vaultkeys::hex_encode(&bytes[..bytes.len().min(8)]),
            }
        })
        .collect();
    let signatures = scan_signatures(vault_dir)?;
    let drop_versions = crate::vaultkeys::drop_envelope_inventory(vault_dir)?;
    let mut drop_envelopes = DropInventory::default();
    for (version, count) in drop_versions {
        drop_envelopes.count += count;
        drop_envelopes.by_version.insert(version.to_string(), count);
    }
    let recovery = scan_recovery(vault_dir, &key_wrap.custody);
    let tls = scan_tls(vault_dir, profile)?;

    let mut algorithms_in_use = Vec::new();
    if let Some(version) = listing.envelope_version {
        let alg_id = match version {
            1 => "x25519",
            2 | 3 => "mlkem768-x25519",
            _ => "ml-kem-1024",
        };
        let status = algorithm_by_id(alg_id).map_or_else(String::new, |entry| entry.status);
        algorithms_in_use.push(AlgorithmUsage {
            id: alg_id.to_string(),
            usage: "key-wrap".to_string(),
            status,
            compliant_with_profile: profile.allows_envelope_version(version),
        });
    }
    let mut seen_schemes: Vec<String> = Vec::new();
    for signer in &signers {
        seen_schemes.push(signer.scheme.clone());
    }
    for scheme in signatures.by_scheme.keys() {
        seen_schemes.push(scheme.clone());
    }
    if let Some(anchor) = &signatures.catalog_anchor_scheme {
        seen_schemes.push(anchor.clone());
    }
    seen_schemes.sort();
    seen_schemes.dedup();
    for scheme in &seen_schemes {
        if scheme == "unknown" {
            continue;
        }
        let status = algorithm_by_id(scheme).map_or_else(String::new, |entry| entry.status);
        algorithms_in_use.push(AlgorithmUsage {
            id: scheme.clone(),
            usage: "signature".to_string(),
            status,
            compliant_with_profile: profile.allows_signature_scheme(scheme),
        });
    }
    if tls.kx_policy != "compat" {
        let alg_id = if tls.kx_groups.iter().any(|g| g == "X25519MLKEM768") {
            "x25519mlkem768"
        } else {
            "x25519-tls"
        };
        let status = algorithm_by_id(alg_id).map_or_else(String::new, |entry| entry.status);
        algorithms_in_use.push(AlgorithmUsage {
            id: alg_id.to_string(),
            usage: "tls".to_string(),
            status,
            compliant_with_profile: profile
                .allows_tls_kx(crate::tls_pq::TlsKxPolicy::parse(&tls.kx_policy)?),
        });
    }

    Ok(CryptoInventory {
        schema: INVENTORY_SCHEMA,
        vault: vault_dir.to_string_lossy().to_string(),
        profile: profile.as_str().to_string(),
        key_wrap,
        signers,
        signatures,
        drop_envelopes,
        recovery,
        tls,
        algorithms_in_use,
        registry: algorithm_registry(),
    })
}

/// One migration gap with an optional remediation command.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MigrationGap {
    /// Stable gap code (`envelope-version`, `signature-scheme`,
    /// `drop-envelope`, `tls-kx`, `profile-policy`, `unencrypted`).
    pub code: String,
    /// Human-readable description.
    pub message: String,
    /// Remediation command, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// One ordered migration step.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MigrationStep {
    /// Step identifier.
    pub id: String,
    /// What the step does.
    pub description: String,
    /// Command that performs or supports the step.
    pub command: String,
}

/// Gap report and remediation plan towards a target profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MigrationPlan {
    /// Vault path.
    pub vault: String,
    /// Current configured profile.
    pub current_profile: String,
    /// Target profile.
    pub target_profile: String,
    /// Whether the vault already satisfies the target (no gaps).
    pub ready: bool,
    /// Gaps blocking the target profile.
    #[serde(default)]
    pub gaps: Vec<MigrationGap>,
    /// Ordered remediation steps.
    #[serde(default)]
    pub steps: Vec<MigrationStep>,
}

/// Compute the migration plan from `vault_dir` to `target`.
///
/// # Errors
///
/// Returns an error when the vault inventory cannot be built.
#[allow(clippy::too_many_lines)]
pub fn migration_plan(vault_dir: &Path, target: CryptoProfile) -> Result<MigrationPlan> {
    let inventory = crypto_inventory(vault_dir)?;
    let current = CryptoProfile::parse(&inventory.profile)?;
    let mut gaps = Vec::new();
    let mut steps = Vec::new();
    if !inventory.key_wrap.encrypted {
        gaps.push(MigrationGap {
            code: "unencrypted".to_string(),
            message: "vault is not encrypted (no key envelopes)".to_string(),
            command: Some(
                "limnium init --recipient <public-key> (or `limnium key add --recipient <public-key>`)"
                    .to_string(),
            ),
        });
    } else if let Some(version) = inventory.key_wrap.envelope_version {
        if !target.allows_envelope_version(version) {
            let message = format!(
                "vault.key envelope version {version} ({}); profile `{target}` requires {}",
                inventory
                    .key_wrap
                    .key_wrap
                    .as_deref()
                    .unwrap_or("unknown wrap"),
                target_requirement(target)
            );
            let command = match target {
                CryptoProfile::Cnsa2 => Some(
                    "limnium key rotate --cnsa2 --identity <identity-file> --recipient <ml-kem-1024:hex> (or `limnium crypto migrate --to cnsa2 --identity <file> --recipient <ml-kem-1024:hex>`)"
                        .to_string(),
                ),
                CryptoProfile::Transition => Some(
                    "limnium key rotate --pq --identity <identity-file> --recipient <mlkem768-x25519:hex>"
                        .to_string(),
                ),
                CryptoProfile::Classical => None,
            };
            gaps.push(MigrationGap {
                code: "envelope-version".to_string(),
                message,
                command: command.clone(),
            });
            if let Some(command) = command {
                steps.push(MigrationStep {
                    id: "rotate-envelope".to_string(),
                    description: format!(
                        "Re-wrap vault.key to {} envelopes (master key unchanged; byte-exact restore preserved)",
                        target_requirement(target)
                    ),
                    command,
                });
            }
        }
    }
    let mut bad_signers: Vec<String> = Vec::new();
    for signer in &inventory.signers {
        if !target.allows_signature_scheme(&signer.scheme) {
            bad_signers.push(format!("{} ({})", signer.public_key_id, signer.scheme));
        }
    }
    if !bad_signers.is_empty() {
        gaps.push(MigrationGap {
            code: "signature-scheme".to_string(),
            message: format!(
                "pinned signer(s) below profile `{target}`: {}",
                bad_signers.join(", ")
            ),
            command: Some(
                "limnium key generate-signing --ml-dsa-87 --out <ml-dsa-87.pem>".to_string(),
            ),
        });
        steps.push(MigrationStep {
            id: "signer-migrate".to_string(),
            description: "Generate a profile-compliant signing key, pin it, and re-sign manifests during the dual-signature transition window".to_string(),
            command: "limnium key generate-signing --ml-dsa-87 --out <ml-dsa-87.pem>".to_string(),
        });
    }
    let mut bad_schemes: Vec<String> = inventory
        .signatures
        .by_scheme
        .iter()
        .filter(|(scheme, count)| **count > 0 && !target.allows_signature_scheme(scheme))
        .map(|(scheme, count)| format!("{scheme} ({count})"))
        .collect();
    if let Some(anchor) = &inventory.signatures.catalog_anchor_scheme {
        if !target.allows_signature_scheme(anchor) {
            bad_schemes.push(format!("catalog anchor ({anchor})"));
        }
    }
    if !bad_schemes.is_empty() {
        gaps.push(MigrationGap {
            code: "manifest-signatures".to_string(),
            message: format!(
                "manifest signatures below profile `{target}`: {}",
                bad_schemes.join(", ")
            ),
            command: Some(
                "limnium backup --signing-key <ml-dsa-87.pem> (new snapshots sign with the compliant scheme; old manifests verify under the transition window)"
                    .to_string(),
            ),
        });
    }
    let bad_drops: Vec<String> = inventory
        .drop_envelopes
        .by_version
        .iter()
        .filter(|(version, _)| {
            version
                .parse::<u8>()
                .map_or(true, |v| !target.allows_envelope_version(v))
        })
        .map(|(version, count)| format!("version {version} ({count})"))
        .collect();
    if !bad_drops.is_empty() {
        gaps.push(MigrationGap {
            code: "drop-envelope".to_string(),
            message: format!(
                "per-drop key envelopes below profile `{target}`: {}",
                bad_drops.join(", ")
            ),
            command: Some(
                "limnium key rotate --cnsa2 ... (rewraps drop envelopes in place)".to_string(),
            ),
        });
        steps.push(MigrationStep {
            id: "rewrap-drops".to_string(),
            description: "Rewrap every per-drop .lkey envelope to the target algorithm".to_string(),
            command:
                "limnium crypto migrate --to cnsa2 --identity <file> --recipient <ml-kem-1024:hex>"
                    .to_string(),
        });
    }
    let tls_policy = crate::tls_pq::TlsKxPolicy::parse(&inventory.tls.kx_policy)?;
    if inventory.tls.enabled && !target.allows_tls_kx(tls_policy) {
        gaps.push(MigrationGap {
            code: "tls-kx".to_string(),
            message: format!(
                "serve TLS key-exchange policy `{}` is below profile `{target}` (requires hybrid-required)",
                tls_policy.as_str()
            ),
            command: Some(
                "limnium serve --tls-kx hybrid-required (or set tls_kx = \"hybrid-required\" in serve.json)"
                    .to_string(),
            ),
        });
        steps.push(MigrationStep {
            id: "enforce-tls".to_string(),
            description:
                "Require X25519MLKEM768 on the serve TLS listener (refuse classical downgrade)"
                    .to_string(),
            command: "limnium serve --tls-kx hybrid-required".to_string(),
        });
    }
    if current != target && gaps.is_empty() {
        steps.push(MigrationStep {
            id: "set-profile".to_string(),
            description: format!(
                "Record profile `{target}` in the vault key state (fail-closed downgrade policy)"
            ),
            command: format!("limnium crypto profile set {target}"),
        });
    }
    if current != target {
        gaps.push(MigrationGap {
            code: "profile-policy".to_string(),
            message: format!(
                "vault profile is `{current}`; target is `{target}` (set it to enforce downgrade rejection)"
            ),
            command: Some(format!("limnium crypto profile set {target}")),
        });
    }
    Ok(MigrationPlan {
        vault: vault_dir.to_string_lossy().to_string(),
        current_profile: current.as_str().to_string(),
        target_profile: target.as_str().to_string(),
        ready: gaps.iter().all(|gap| gap.code == "profile-policy"),
        gaps,
        steps,
    })
}

fn target_requirement(target: CryptoProfile) -> &'static str {
    match target {
        CryptoProfile::Classical => "v1/v2/v3/v4 envelopes",
        CryptoProfile::Transition => "hybrid MLKEM768-X25519 (v2/v3) or ML-KEM-1024 (v4) envelopes",
        CryptoProfile::Cnsa2 => "CNSA 2.0 ML-KEM-1024 (v4) envelopes",
    }
}

/// Outcome of an in-place migration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// Target profile.
    pub target_profile: String,
    /// Whether the vault was rotated (false when already compliant).
    pub rotated: bool,
    /// New key generation after rotation.
    pub generation: u64,
    /// Envelope version written.
    pub envelope_version: u8,
    /// Wrap algorithm written.
    pub wrap_algorithm: String,
    /// Recipients after migration (public ids only).
    #[serde(default)]
    pub recipients: Vec<String>,
    /// Per-drop envelopes rewrapped.
    pub drop_envelopes_rewrapped: u64,
    /// Bytes written for the envelope rotation.
    pub bytes_written: u64,
    /// Whether the profile is now recorded and enforced.
    pub profile_set: bool,
}

/// Apply the in-place migration to `target` profile.
///
/// Currently `cnsa2` performs a version-4 ML-KEM-1024 envelope rotation
/// via [`VaultKeyStore::rotate_cnsa2`] and records the profile so any
/// later downgrade write is refused. Restores remain byte-exact because
/// the vault master key and slab bytes are unchanged.
///
/// # Errors
///
/// Returns an error when the identity cannot unwrap the vault, no
/// ML-KEM-1024 recipient is given, or the vault cannot be migrated
/// (hardware custody / per-drop mode).
#[allow(clippy::too_many_lines)]
pub fn migrate(
    vault_dir: &Path,
    target: CryptoProfile,
    identity: Option<&Path>,
    recipients: &[crate::vaultkeys::RecipientKey],
    now_ms: u64,
) -> Result<MigrationReport> {
    let store = VaultKeyStore::new(vault_dir);
    let inventory = crypto_inventory(vault_dir)?;
    if !inventory.key_wrap.encrypted {
        return Err(corrupt(
            "vault is not encrypted; nothing to migrate (initialize with `limnium init --recipient <ml-kem-1024:hex>`)",
        ));
    }
    if target != CryptoProfile::Cnsa2 {
        return Err(corrupt(format!(
            "unsupported migration target `{}` (supported: cnsa2)",
            target.as_str()
        )));
    }
    if inventory.key_wrap.envelope_version == Some(crate::cnsa2::CNSA2_ENVELOPE_VERSION)
        && recipients.is_empty()
    {
        // Already on v4: just record/enforce the profile.
        store.set_crypto_profile(target, now_ms)?;
        let listing = store.list()?;
        return Ok(MigrationReport {
            target_profile: target.as_str().to_string(),
            rotated: false,
            generation: listing.generation.unwrap_or(0),
            envelope_version: listing.envelope_version.unwrap_or(4),
            wrap_algorithm: listing.key_wrap.unwrap_or_default(),
            recipients: listing
                .recipients
                .iter()
                .map(|r| r.recipient_id.clone())
                .collect(),
            drop_envelopes_rewrapped: 0,
            bytes_written: 0,
            profile_set: true,
        });
    }
    let identity_path = identity.ok_or_else(|| {
        corrupt("cnsa2 migration requires --identity (a current recipient identity to unwrap the master key)")
    })?;
    let identity = crate::vaultkeys::RecipientIdentity::load(identity_path)?;
    let report = store.rotate_cnsa2(&identity, recipients, now_ms)?;
    store.set_crypto_profile(target, now_ms)?;
    let listing = store.list()?;
    Ok(MigrationReport {
        target_profile: target.as_str().to_string(),
        rotated: true,
        generation: report.generation,
        envelope_version: listing.envelope_version.unwrap_or(4),
        wrap_algorithm: listing.key_wrap.unwrap_or_default(),
        recipients: report.recipients,
        drop_envelopes_rewrapped: report.drop_envelopes_rewrapped,
        bytes_written: report.bytes_written,
        profile_set: true,
    })
}

/// Enforce the vault's crypto profile on a manifest signing identity
/// (#292): `transition` requires post-quantum ML-DSA, `cnsa2` requires
/// ML-DSA-87. Returns an error (fail closed) when the identity is
/// weaker than the recorded profile.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] naming the required scheme.
pub fn validate_signing_for_vault(
    vault_dir: &Path,
    identity: &crate::vaultkeys::SigningIdentity,
) -> Result<()> {
    let profile = VaultKeyStore::new(vault_dir).crypto_profile()?;
    let scheme = identity.scheme().as_str();
    if !profile.allows_signature_scheme(scheme) {
        return Err(corrupt(format!(
            "crypto profile `{profile}` refuses signing key scheme {scheme} (downgrade rejected); {}",
            match profile {
                CryptoProfile::Transition => {
                    "generate an ML-DSA key with `limnium key generate-signing --ml-dsa`"
                }
                CryptoProfile::Cnsa2 => {
                    "generate an ML-DSA-87 key with `limnium key generate-signing --ml-dsa-87`"
                }
                CryptoProfile::Classical => "",
            }
        )));
    }
    Ok(())
}
