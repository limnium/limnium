//! WORM / Object Lock enforcement (#115).
//!
//! Real provider Object Lock (S3 `PutObjectRetention` / `PutObjectLegalHold`,
//! Backblaze B2 Object Lock) is a provider-transport concern: the transport
//! must set the retention on the bucket object when a manifest or slab is
//! uploaded. This module owns everything the product can enforce locally
//! without a cloud SDK:
//!
//! * [`WormPolicy`] — the declarative write-once window (mode, days,
//!   which objects are locked, which providers are eligible, local
//!   append-only guard).
//! * [`WormLedger`] — the product-side audit ledger
//!   (`<vault>/worm-lock.json`) mirroring the provider's retention state.
//!   [`WormLedger::check_delete`] is the refusal path consulted by prune
//!   and GC before any manifest or slab is removed.
//! * [`MockWormStore`] — an in-process object-store mock with Object Lock
//!   delete semantics, used by tests alongside the real [`S3WormStore`].
//! * [`S3WormStore`] — the real S3-compatible adapter over the `SigV4`
//!   [`crate::s3::S3Client`] (`Get/PutObjectLockConfiguration`,
//!   `Put/GetObjectRetention`, `Put/GetObjectLegalHold`), mapped onto
//!   uploads through [`WormUploadContext`].
//! * [`WormLedger`] audit chain — BLAKE3 hash chain (+ optional Ed25519
//!   `.limsig` signatures using the vault signing identity) over every
//!   lock/delete/expire/hold/release event, verified by
//!   [`WormLedger::verify_chain_with`] / `limnium worm verify`.
//!
//! **Provider prerequisites.** An Object Lock provider must be an
//! S3-compatible bucket created with Object Lock enabled (versioning is
//! implied) or a B2 bucket with Object Lock. The upload paths call
//! `PutObjectRetention` for eligible providers and mirror the lock in the
//! ledger; provider `AccessDenied` responses map to
//! [`VaultError::PolicyRefused`]. Buckets that cannot enable Object Lock
//! fail with an actionable error; manifests stay local/hot and are
//! protected by the ledger refusal guard.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::provider_route::ProviderTransport;
use crate::redundancy::{ObjectLockMode, Provider};
use crate::s3::{S3Client, S3Error, S3ObjectLockConfiguration, S3ObjectRetention, S3Transport};
use crate::vaultkeys::SigningIdentity;

/// File under the vault directory mirroring provider Object Lock state.
pub const WORM_LEDGER_FILE: &str = "worm-lock.json";
/// Ledger layout version written by this build. Version 1 ledgers
/// (pre-audit-chain) still load for backward compatibility.
pub const WORM_LEDGER_VERSION: u32 = 2;
/// Pre-audit-chain ledger layout version accepted on load.
pub const WORM_LEDGER_LEGACY_VERSION: u32 = 1;
/// Genesis `prev_hash` of the audit chain (64 hex zeroes).
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
/// Milliseconds in one day (local; mirrors the other modules).
const DAY_MS: u64 = 86_400_000;

fn default_true() -> bool {
    true
}

fn default_ledger_version() -> u32 {
    WORM_LEDGER_VERSION
}

/// Write-once / Object Lock policy for the vault (#115).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WormPolicy {
    /// Object-lock mode: `none` disables locking; `governance` allows a
    /// privileged bypass; `compliance` refuses every delete until the
    /// window expires.
    #[serde(default)]
    pub mode: ObjectLockMode,
    /// Write-once window in days applied when an object is locked.
    #[serde(default)]
    pub retention_days: u32,
    /// Lock snapshot manifests (`*.lim`) on upload.
    #[serde(default = "default_true")]
    pub lock_manifests: bool,
    /// Lock slab objects on upload.
    #[serde(default = "default_true")]
    pub lock_slabs: bool,
    /// Provider names (from `placement.providers`) eligible for Object
    /// Lock. Empty means "any provider flagged `object_lock`".
    #[serde(default)]
    pub providers: Vec<String>,
    /// Keep the local ledger refusal guard active even when a provider
    /// does not implement Object Lock. Default: true.
    #[serde(default = "default_true")]
    pub local_append_only: bool,
}

impl Default for WormPolicy {
    fn default() -> Self {
        Self {
            mode: ObjectLockMode::None,
            retention_days: 0,
            lock_manifests: true,
            lock_slabs: true,
            providers: Vec::new(),
            local_append_only: true,
        }
    }
}

impl WormPolicy {
    /// True when Object Lock is enabled.
    #[must_use]
    pub fn active(&self) -> bool {
        self.mode != ObjectLockMode::None
    }

    /// Mode name for reports (`none` | `governance` | `compliance`).
    #[must_use]
    pub fn mode_str(&self) -> &'static str {
        match self.mode {
            ObjectLockMode::None => "none",
            ObjectLockMode::Governance => "governance",
            ObjectLockMode::Compliance => "compliance",
        }
    }

    /// Absolute lock expiry for an object locked at `now_ms`.
    #[must_use]
    pub fn lock_until_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_add(u64::from(self.retention_days).saturating_mul(DAY_MS))
    }

    /// Validate the policy shape alone (no provider cross-check).
    pub fn validate(&self) -> Result<()> {
        if self.active() {
            if self.retention_days == 0 {
                return Err(VaultError::Corrupt(format!(
                    "worm: retention_days must be > 0 when object-lock mode is `{}`",
                    self.mode_str()
                )));
            }
            if !self.lock_manifests && !self.lock_slabs {
                return Err(VaultError::Corrupt(
                    "worm: object-lock mode is enabled but neither manifests nor slabs are locked"
                        .to_string(),
                ));
            }
            if self.providers.iter().any(|p| p.trim().is_empty()) {
                return Err(VaultError::Corrupt(
                    "worm: providers must contain non-empty provider names".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Cross-check the policy against the placement provider set and
    /// return the sorted eligible provider names.
    ///
    /// When Object Lock is active and placement providers are declared,
    /// at least one provider must be flagged `object_lock` (or named in
    /// `worm.providers` and flagged). A local-only policy (no placement
    /// providers) needs no provider: the local ledger enforces the window.
    pub fn validate_against(&self, providers: &[Provider]) -> Result<Vec<String>> {
        self.validate()?;
        if !self.active() {
            return Ok(Vec::new());
        }
        let mut eligible: Vec<String> = Vec::new();
        if self.providers.is_empty() {
            if providers.is_empty() {
                if !self.local_append_only {
                    return Err(VaultError::Corrupt(
                        "worm: object-lock mode is enabled with no placement providers and \
                         local_append_only is false — no enforcement path exists"
                            .to_string(),
                    ));
                }
                return Ok(Vec::new());
            }
            for provider in providers {
                if provider.object_lock {
                    eligible.push(provider.name.clone());
                }
            }
        } else {
            for name in &self.providers {
                let Some(provider) = providers.iter().find(|p| &p.name == name) else {
                    return Err(VaultError::Corrupt(format!(
                        "worm: provider `{name}` is not defined in placement.providers"
                    )));
                };
                if !provider.object_lock {
                    return Err(VaultError::Corrupt(format!(
                        "worm: provider `{name}` is not flagged object-lock capable"
                    )));
                }
                eligible.push(name.clone());
            }
        }
        eligible.sort();
        eligible.dedup();
        if eligible.is_empty() {
            return Err(VaultError::Corrupt(
                "worm: object-lock mode requires at least one provider flagged `object-lock`"
                    .to_string(),
            ));
        }
        Ok(eligible)
    }
}

/// Kind of locked object in the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WormObjectKind {
    Manifest,
    Slab,
}

impl WormObjectKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Slab => "slab",
        }
    }
}

/// Canonical ledger key for an object: `<kind>:<name>`.
#[must_use]
pub fn object_key(kind: WormObjectKind, name: &str) -> String {
    format!("{}:{name}", kind.as_str())
}

/// One locked object record (the product-side mirror of the provider's
/// Object Lock retention).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedObject {
    /// Canonical key: `manifest:<file>` or `slab:<canonical slab key>`.
    pub key: String,
    pub kind: WormObjectKind,
    /// Provider holding the locked object (`local` for the local store).
    pub provider: String,
    pub mode: ObjectLockMode,
    pub locked_at_ms: u64,
    pub locked_until_ms: u64,
}

/// Kind of ledger mutation recorded in the audit chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WormAuditAction {
    /// A new lock was recorded or an existing one extended.
    Lock,
    /// A locked object was deleted (after its window expired or on an
    /// authorised path).
    Delete,
    /// An expired ledger record was purged.
    Expire,
    /// A snapshot legal hold was added.
    Hold,
    /// A snapshot legal hold was released.
    Release,
}

impl WormAuditAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Delete => "delete",
            Self::Expire => "expire",
            Self::Hold => "hold",
            Self::Release => "release",
        }
    }
}

/// One tamper-evident audit-chain record in the ledger.
///
/// `hash` is BLAKE3 over the serialized entry with `hash` emptied and
/// `signature` absent, and `prev_hash` chains to the previous entry
/// (genesis is [`AUDIT_GENESIS_HASH`]). `signature` is the hex-encoded
/// `.limsig` Ed25519 bundle over the same payload when a signing
/// identity was provided. `objects_hash` is BLAKE3 over the ledger's
/// `objects` map after the mutation, so later edits to retention state
/// are detectable too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormAuditEntry {
    /// 1-based sequence number.
    pub seq: u64,
    /// Event time (unix milliseconds).
    pub ts_ms: u64,
    pub action: WormAuditAction,
    /// Object key (`manifest:<file>` / `slab:<key>`) or
    /// `snapshot:<seq>` for hold events.
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<WormObjectKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ObjectLockMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until_ms: Option<u64>,
    /// BLAKE3 digest of the ledger `objects` map after this event.
    #[serde(default)]
    pub objects_hash: String,
    /// Previous entry's `hash` (or [`AUDIT_GENESIS_HASH`]).
    pub prev_hash: String,
    /// This entry's BLAKE3 chain hash.
    pub hash: String,
    /// Optional hex-encoded `.limsig` Ed25519 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Verification options for [`WormLedger::verify_chain_with`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerifyOptions {
    /// Expected signer public key (64 hex chars). Signed entries by a
    /// different key are reported as errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_signer: Option<String>,
    /// Every audit entry must carry a signature.
    #[serde(default)]
    pub require_signature: bool,
}

/// Outcome of verifying the ledger audit chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerification {
    /// Number of audit entries checked.
    pub entries: usize,
    /// Entries carrying a valid Ed25519 signature.
    pub signed_entries: usize,
    /// True when every check passed.
    pub valid: bool,
    /// True when the ledger has pre-audit-chain records (no chain yet).
    pub legacy: bool,
    /// Hash of the last entry, when the chain is non-empty.
    pub head_hash: Option<String>,
    /// Human-readable verification failures, in order.
    pub errors: Vec<String>,
}

impl ChainVerification {
    #[must_use]
    pub fn ok(&self) -> bool {
        self.valid
    }
}

/// Persistent WORM lock ledger (`<vault>/worm-lock.json`).
///
/// Objects are keyed in a `BTreeMap` so serialization is deterministic.
/// A missing ledger is empty (backward compatible with pre-#115 vaults).
/// Version-1 ledgers (without `audit`) load with an empty chain and are
/// flagged `legacy` by verification; the next mutation extends the
/// chain from genesis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormLedger {
    #[serde(default = "default_ledger_version")]
    pub version: u32,
    #[serde(default)]
    pub objects: BTreeMap<String, LockedObject>,
    /// Tamper-evident audit chain, oldest first.
    #[serde(default)]
    pub audit: Vec<WormAuditEntry>,
}

impl Default for WormLedger {
    fn default() -> Self {
        Self {
            version: WORM_LEDGER_VERSION,
            objects: BTreeMap::new(),
            audit: Vec::new(),
        }
    }
}

impl WormLedger {
    /// Ledger path inside the vault directory.
    #[must_use]
    pub fn path(vault_dir: &Path) -> PathBuf {
        vault_dir.join(WORM_LEDGER_FILE)
    }

    /// Load the ledger; a missing file is an empty ledger. Version-1
    /// ledgers (pre-audit-chain) load for backward compatibility.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = Self::path(vault_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        let mut ledger: Self = serde_json::from_str(&text)?;
        if ledger.version != WORM_LEDGER_VERSION && ledger.version != WORM_LEDGER_LEGACY_VERSION {
            return Err(VaultError::Corrupt(format!(
                "worm ledger version {} (supported: {WORM_LEDGER_LEGACY_VERSION}..={WORM_LEDGER_VERSION})",
                ledger.version
            )));
        }
        ledger.version = WORM_LEDGER_VERSION;
        Ok(ledger)
    }

    /// Persist the ledger atomically in deterministic key order.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let normalized = Self {
            version: WORM_LEDGER_VERSION,
            objects: self.objects.clone(),
            audit: self.audit.clone(),
        };
        let text = serde_json::to_string_pretty(&normalized)?;
        crate::vault::atomic_write(&Self::path(vault_dir), text.as_bytes())
    }

    /// Compute the BLAKE3 digest of the current `objects` map.
    fn current_objects_hash(&self) -> String {
        objects_hash(&self.objects)
    }

    /// Append one audit entry to the hash chain (and sign it when a
    /// signing identity is supplied).
    #[allow(clippy::too_many_arguments)]
    fn push_audit(
        &mut self,
        action: WormAuditAction,
        key: &str,
        kind: Option<WormObjectKind>,
        provider: Option<&str>,
        mode: Option<ObjectLockMode>,
        locked_at_ms: Option<u64>,
        locked_until_ms: Option<u64>,
        ts_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<WormAuditEntry> {
        let prev_hash = self.audit.last().map_or_else(
            || AUDIT_GENESIS_HASH.to_string(),
            |entry| entry.hash.clone(),
        );
        let seq = self
            .audit
            .last()
            .map_or(1, |entry| entry.seq.saturating_add(1));
        let mut entry = WormAuditEntry {
            seq,
            ts_ms,
            action,
            key: key.to_string(),
            kind,
            provider: provider.map(str::to_string),
            mode,
            locked_at_ms,
            locked_until_ms,
            objects_hash: self.current_objects_hash(),
            prev_hash,
            hash: String::new(),
            signature: None,
        };
        let payload = audit_payload_bytes(&entry);
        let digest = limnifs_core::hash_section(&payload);
        entry.hash = crate::vaultkeys::hex_encode(&digest);
        if let Some(identity) = signer {
            let bundle = crate::vaultkeys::sign_manifest(identity, &payload)?;
            entry.signature = Some(crate::vaultkeys::hex_encode(&bundle.to_limsig()));
        }
        self.audit.push(entry.clone());
        Ok(entry)
    }

    /// Lock `kind`/`name` under `policy` at `now_ms`, returning the
    /// record. Idempotent and monotonic: re-locking extends the window
    /// to the later expiry, never shortens it, and never downgrades a
    /// compliance lock to governance.
    pub fn lock(
        &mut self,
        policy: &WormPolicy,
        kind: WormObjectKind,
        name: &str,
        provider: &str,
        now_ms: u64,
    ) -> Result<LockedObject> {
        self.lock_with_signer(policy, kind, name, provider, now_ms, None)
    }

    /// [`Self::lock`] with an optional audit-chain signing identity.
    #[allow(clippy::too_many_arguments)]
    pub fn lock_with_signer(
        &mut self,
        policy: &WormPolicy,
        kind: WormObjectKind,
        name: &str,
        provider: &str,
        now_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<LockedObject> {
        policy.validate()?;
        if !policy.active() {
            return Err(VaultError::Corrupt(
                "worm: cannot lock an object when object-lock mode is `none`".to_string(),
            ));
        }
        if name.trim().is_empty() {
            return Err(VaultError::Corrupt(
                "worm: cannot lock an object with an empty name".to_string(),
            ));
        }
        match kind {
            WormObjectKind::Manifest if !policy.lock_manifests => {
                return Err(VaultError::PolicyRefused(
                    "worm policy does not lock manifest objects".to_string(),
                ))
            }
            WormObjectKind::Slab if !policy.lock_slabs => {
                return Err(VaultError::PolicyRefused(
                    "worm policy does not lock slab objects".to_string(),
                ))
            }
            _ => {}
        }
        let key = object_key(kind, name);
        let until = policy.lock_until_ms(now_ms);
        let record = match self.objects.get(&key) {
            Some(existing) => LockedObject {
                key: key.clone(),
                kind: existing.kind,
                provider: existing.provider.clone(),
                mode: stricter_mode(existing.mode, policy.mode),
                locked_at_ms: existing.locked_at_ms,
                locked_until_ms: existing.locked_until_ms.max(until),
            },
            None => LockedObject {
                key: key.clone(),
                kind,
                provider: provider.to_string(),
                mode: policy.mode,
                locked_at_ms: now_ms,
                locked_until_ms: until,
            },
        };
        self.objects.insert(key.clone(), record.clone());
        self.push_audit(
            WormAuditAction::Lock,
            &key,
            Some(record.kind),
            Some(&record.provider),
            Some(record.mode),
            Some(record.locked_at_ms),
            Some(record.locked_until_ms),
            now_ms,
            signer,
        )?;
        Ok(record)
    }

    /// Alias for [`Self::lock_with_signer`].
    #[allow(clippy::too_many_arguments)]
    pub fn lock_signed(
        &mut self,
        policy: &WormPolicy,
        kind: WormObjectKind,
        name: &str,
        provider: &str,
        now_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<LockedObject> {
        self.lock_with_signer(policy, kind, name, provider, now_ms, signer)
    }

    /// The active lock for an object at `now_ms`, if any.
    #[must_use]
    pub fn active_lock(
        &self,
        kind: WormObjectKind,
        name: &str,
        now_ms: u64,
    ) -> Option<&LockedObject> {
        self.objects
            .get(&object_key(kind, name))
            .filter(|record| now_ms < record.locked_until_ms)
    }

    /// Refusal path: a locked object may not be deleted before its
    /// write-once window expires. Expired locks (and unlocked objects)
    /// pass.
    pub fn check_delete(&self, kind: WormObjectKind, name: &str, now_ms: u64) -> Result<()> {
        let Some(record) = self.active_lock(kind, name, now_ms) else {
            return Ok(());
        };
        let remaining = record.locked_until_ms.saturating_sub(now_ms);
        let mode = match record.mode {
            ObjectLockMode::None => "none",
            ObjectLockMode::Governance => "governance",
            ObjectLockMode::Compliance => "compliance",
        };
        Err(VaultError::PolicyRefused(format!(
            "object lock ({mode} on {}): `{}` is immutable until {} ({} ms remaining)",
            record.provider, record.key, record.locked_until_ms, remaining
        )))
    }

    /// Mock object-store delete: refuses locked objects and removes
    /// expired records once the object is gone. Appends a `delete`
    /// audit-chain entry.
    pub fn delete_object(&mut self, kind: WormObjectKind, name: &str, now_ms: u64) -> Result<()> {
        self.delete_object_with_signer(kind, name, now_ms, None)
    }

    /// [`Self::delete_object`] with an optional audit signing identity.
    pub fn delete_object_with_signer(
        &mut self,
        kind: WormObjectKind,
        name: &str,
        now_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<()> {
        self.check_delete(kind, name, now_ms)?;
        let key = object_key(kind, name);
        if let Some(record) = self.objects.remove(&key) {
            self.push_audit(
                WormAuditAction::Delete,
                &key,
                Some(record.kind),
                Some(&record.provider),
                Some(record.mode),
                Some(record.locked_at_ms),
                Some(record.locked_until_ms),
                now_ms,
                signer,
            )?;
        }
        Ok(())
    }

    /// Alias for [`Self::delete_object_with_signer`].
    pub fn delete_object_signed(
        &mut self,
        kind: WormObjectKind,
        name: &str,
        now_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<()> {
        self.delete_object_with_signer(kind, name, now_ms, signer)
    }

    /// Remove ledger records whose lock window has expired, appending
    /// an `expire` audit-chain entry per purged record.
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        self.expired_records(now_ms).len()
    }

    /// Remove expired ledger records, returning how many were purged.
    fn expired_records(&mut self, now_ms: u64) -> Vec<(String, LockedObject)> {
        let expired_keys: Vec<String> = self
            .objects
            .iter()
            .filter(|(_, record)| now_ms >= record.locked_until_ms)
            .map(|(key, _)| key.clone())
            .collect();
        let mut removed = Vec::new();
        for key in expired_keys {
            if let Some(record) = self.objects.remove(&key) {
                removed.push((key, record));
            }
        }
        for (key, record) in &removed {
            let _ = self.push_audit(
                WormAuditAction::Expire,
                key,
                Some(record.kind),
                Some(&record.provider),
                Some(record.mode),
                Some(record.locked_at_ms),
                Some(record.locked_until_ms),
                now_ms,
                None,
            );
        }
        removed
    }

    /// [`Self::purge_expired`] with an optional audit signing identity;
    /// returns the number of purged records.
    pub fn purge_expired_with_signer(
        &mut self,
        now_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<usize> {
        let expired_keys: Vec<String> = self
            .objects
            .iter()
            .filter(|(_, record)| now_ms >= record.locked_until_ms)
            .map(|(key, _)| key.clone())
            .collect();
        let mut removed = Vec::new();
        for key in expired_keys {
            if let Some(record) = self.objects.remove(&key) {
                removed.push((key, record));
            }
        }
        for (key, record) in &removed {
            self.push_audit(
                WormAuditAction::Expire,
                key,
                Some(record.kind),
                Some(&record.provider),
                Some(record.mode),
                Some(record.locked_at_ms),
                Some(record.locked_until_ms),
                now_ms,
                signer,
            )?;
        }
        Ok(removed.len())
    }

    /// Alias for [`Self::purge_expired_with_signer`].
    pub fn purge_expired_signed(
        &mut self,
        now_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<usize> {
        self.purge_expired_with_signer(now_ms, signer)
    }

    /// Record a snapshot legal-hold event in the audit chain.
    pub fn record_hold(
        &mut self,
        seq: u64,
        released: bool,
        ts_ms: u64,
        signer: Option<&SigningIdentity>,
    ) -> Result<WormAuditEntry> {
        self.push_audit(
            if released {
                WormAuditAction::Release
            } else {
                WormAuditAction::Hold
            },
            &format!("snapshot:{seq}"),
            None,
            None,
            None,
            None,
            None,
            ts_ms,
            signer,
        )
    }

    /// Remove one ledger record regardless of expiry (used after an
    /// authorised delete).
    pub fn remove(&mut self, kind: WormObjectKind, name: &str) -> Option<LockedObject> {
        self.objects.remove(&object_key(kind, name))
    }

    /// Number of records whose lock is still active at `now_ms`.
    #[must_use]
    pub fn active_count(&self, now_ms: u64) -> usize {
        self.objects
            .values()
            .filter(|record| now_ms < record.locked_until_ms)
            .count()
    }

    /// Verify the tamper-evident audit chain and any embedded
    /// signatures.
    #[must_use]
    pub fn verify_chain(&self) -> ChainVerification {
        self.verify_chain_with(&ChainVerifyOptions::default())
    }

    /// Alias for [`Self::verify_chain`].
    #[must_use]
    pub fn verify_audit_chain(&self) -> ChainVerification {
        self.verify_chain()
    }

    /// Verify the audit chain with explicit signer requirements.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn verify_chain_with(&self, options: &ChainVerifyOptions) -> ChainVerification {
        let mut errors = Vec::new();
        let mut signed_entries = 0usize;
        let mut prev_hash = AUDIT_GENESIS_HASH.to_string();
        for (index, entry) in self.audit.iter().enumerate() {
            let expected_seq = u64::try_from(index + 1).unwrap_or(u64::MAX);
            if entry.seq != expected_seq {
                errors.push(format!(
                    "entry {index}: sequence {} does not match expected {expected_seq}",
                    entry.seq
                ));
            }
            if entry.prev_hash != prev_hash {
                errors.push(format!(
                    "entry {index} (seq {}): prev_hash does not chain to the previous entry",
                    entry.seq
                ));
            }
            let payload = audit_payload_bytes(entry);
            let digest = limnifs_core::hash_section(&payload);
            let expected_hash = crate::vaultkeys::hex_encode(&digest);
            if entry.hash != expected_hash {
                errors.push(format!(
                    "entry {index} (seq {}): hash mismatch (tampered entry)",
                    entry.seq
                ));
            }
            match &entry.signature {
                Some(signature) => {
                    let verified = crate::vaultkeys::hex_decode(signature).and_then(|bytes| {
                        let bundle = limnifs_core::signing::SignatureBundle::from_limsig(&bytes)
                            .map_err(|error| {
                                VaultError::Corrupt(format!(
                                    "audit signature entry {index}: {error}"
                                ))
                            })?;
                        limnifs_core::signing::verify(&bundle).map_err(|error| {
                            VaultError::Corrupt(format!(
                                "audit signature entry {index}: {error}"
                            ))
                        })?;
                        let signed_root = crate::vaultkeys::hex_encode(&bundle.manifest_root);
                        if signed_root != entry.hash {
                            return Err(VaultError::Corrupt(format!(
                                "audit signature entry {index}: signature does not cover the entry hash"
                            )));
                        }
                        if let Some(trusted) = &options.trusted_signer {
                            let signer_hex = crate::vaultkeys::hex_encode(&bundle.public_key);
                            if !signer_hex.eq_ignore_ascii_case(trusted) {
                                return Err(VaultError::Corrupt(format!(
                                    "audit signature entry {index}: signed by {signer_hex}, expected {trusted}"
                                )));
                            }
                        }
                        Ok(())
                    });
                    match verified {
                        Ok(()) => signed_entries += 1,
                        Err(error) => errors.push(error.to_string()),
                    }
                }
                None if options.require_signature => {
                    errors.push(format!(
                        "entry {index} (seq {}): missing required signature",
                        entry.seq
                    ));
                }
                None => {}
            }
            prev_hash.clone_from(&entry.hash);
        }
        if let Some(last) = self.audit.last() {
            if !last.objects_hash.is_empty() {
                let current = self.current_objects_hash();
                if current != last.objects_hash {
                    errors.push(format!(
                        "ledger objects do not match the audit chain head (expected {}, found {current})",
                        last.objects_hash
                    ));
                }
            }
        }
        let legacy = self.audit.is_empty() && !self.objects.is_empty();
        ChainVerification {
            entries: self.audit.len(),
            signed_entries,
            valid: errors.is_empty(),
            legacy,
            head_hash: self.audit.last().map(|entry| entry.hash.clone()),
            errors,
        }
    }
}

/// BLAKE3 digest (hex) of the deterministic serialized `objects` map.
fn objects_hash(objects: &BTreeMap<String, LockedObject>) -> String {
    let bytes = serde_json::to_vec(objects).unwrap_or_default();
    crate::vaultkeys::hex_encode(&limnifs_core::hash_section(&bytes))
}

/// Canonical bytes the chain hash/signature cover: the entry with
/// `hash` emptied and `signature` removed.
fn audit_payload_bytes(entry: &WormAuditEntry) -> Vec<u8> {
    let mut unsigned = entry.clone();
    unsigned.hash.clear();
    unsigned.signature = None;
    serde_json::to_vec(&unsigned).unwrap_or_default()
}

fn stricter_mode(a: ObjectLockMode, b: ObjectLockMode) -> ObjectLockMode {
    if a == ObjectLockMode::Compliance || b == ObjectLockMode::Compliance {
        ObjectLockMode::Compliance
    } else if a == ObjectLockMode::Governance || b == ObjectLockMode::Governance {
        ObjectLockMode::Governance
    } else {
        ObjectLockMode::None
    }
}

/// Deterministic WORM audit report.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormAuditReport {
    pub mode: ObjectLockMode,
    pub mode_name: String,
    pub retention_days: u32,
    pub lock_manifests: bool,
    pub lock_slabs: bool,
    pub local_append_only: bool,
    pub eligible_providers: Vec<String>,
    pub ledger_objects: usize,
    pub active_locks: usize,
    pub expired_locks: usize,
    pub locked_manifests: usize,
    pub locked_slabs: usize,
    pub records: Vec<LockedObject>,
    #[serde(default)]
    pub audit_entries: usize,
    #[serde(default)]
    pub audit_signed_entries: usize,
    #[serde(default)]
    pub audit_chain_valid: bool,
    #[serde(default)]
    pub audit_legacy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_head_hash: Option<String>,
    #[serde(default)]
    pub audit_errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Audit the vault's WORM policy + ledger at `now_ms`.
pub fn audit_vault(
    vault_dir: &Path,
    policy: &WormPolicy,
    providers: &[Provider],
    now_ms: u64,
) -> Result<WormAuditReport> {
    let eligible = policy.validate_against(providers)?;
    let ledger = WormLedger::load(vault_dir)?;
    let chain = ledger.verify_chain();
    let active = ledger.active_count(now_ms);
    let mut locked_manifests = 0usize;
    let mut locked_slabs = 0usize;
    let mut records = Vec::new();
    for record in ledger.objects.values() {
        if now_ms < record.locked_until_ms {
            match record.kind {
                WormObjectKind::Manifest => locked_manifests += 1,
                WormObjectKind::Slab => locked_slabs += 1,
            }
        }
        records.push(record.clone());
    }
    let mut warnings = Vec::new();
    if policy.active() && eligible.is_empty() && policy.local_append_only {
        warnings.push(
            "no object-lock-capable provider configured: only the local ledger refusal guard \
             protects locked objects"
                .to_string(),
        );
    }
    if chain.legacy {
        warnings.push(
            "worm ledger has pre-audit-chain records (legacy version 1); the next lock mutation \
             starts a tamper-evident chain from genesis"
                .to_string(),
        );
    }
    if !chain.valid {
        warnings.push(format!(
            "worm ledger audit chain verification failed: {}",
            chain.errors.join("; ")
        ));
    }
    let expired_locks = ledger.objects.len() - active;
    Ok(WormAuditReport {
        mode: policy.mode,
        mode_name: policy.mode_str().to_string(),
        retention_days: policy.retention_days,
        lock_manifests: policy.lock_manifests,
        lock_slabs: policy.lock_slabs,
        local_append_only: policy.local_append_only,
        eligible_providers: eligible,
        ledger_objects: ledger.objects.len(),
        active_locks: active,
        expired_locks,
        locked_manifests,
        locked_slabs,
        records,
        audit_entries: chain.entries,
        audit_signed_entries: chain.signed_entries,
        audit_chain_valid: chain.valid,
        audit_legacy: chain.legacy,
        audit_head_hash: chain.head_hash,
        audit_errors: chain.errors,
        warnings,
    })
}

/// In-process reference object store with WORM delete semantics.
///
/// This is the provider mock behind the Object Lock tests: `put` locks
/// Provider-side lock applied when uploading through a [`WormStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WormLockSpec {
    pub mode: ObjectLockMode,
    pub retain_until_ms: u64,
    /// Also place a legal hold on the object (`PutObjectLegalHold`).
    pub legal_hold: bool,
}

/// Transport contract for real Object Lock providers (S3-compatible
/// bucket Object Lock / retention / legal hold). Both [`MockWormStore`]
/// and [`S3WormStore`] implement it, so the same ledger-mapping logic
/// drives tests and production transports.
pub trait WormStore {
    /// Upload an object, applying lock metadata when supplied.
    fn put_object(&mut self, name: &str, bytes: &[u8], lock: Option<&WormLockSpec>) -> Result<()>;
    /// Apply (or extend) per-object retention on an existing object.
    fn apply_retention(
        &mut self,
        name: &str,
        mode: ObjectLockMode,
        retain_until_ms: u64,
    ) -> Result<()>;
    /// Apply or clear a per-object legal hold.
    fn set_legal_hold(&mut self, name: &str, hold: bool) -> Result<()>;
    /// Read the per-object retention, if any.
    fn get_retention(&mut self, name: &str) -> Result<Option<S3ObjectRetention>>;
    /// Read the per-object legal-hold state, if any.
    fn get_legal_hold(&mut self, name: &str) -> Result<Option<bool>>;
    /// Delete an object; locked objects must be refused with
    /// [`VaultError::PolicyRefused`].
    fn delete_object(&mut self, name: &str, now_ms: u64) -> Result<()>;
    /// Read the bucket Object Lock configuration.
    fn get_bucket_lock(&mut self) -> Result<S3ObjectLockConfiguration>;
    /// Ensure the bucket has Object Lock enabled (configured with the
    /// policy's default retention when it was disabled).
    fn ensure_bucket_lock(&mut self, policy: &WormPolicy) -> Result<S3ObjectLockConfiguration>;
}

/// Load the vault's configured Ed25519 signing identity (`daemon.json`
/// `signing_key` or `policy.encryption.signing_key`), if present and
/// readable. Used to sign audit-chain entries on hold and purge events.
#[must_use]
pub fn vault_audit_signer(vault_dir: &Path) -> Option<SigningIdentity> {
    let mut signing_key: Option<PathBuf> =
        std::fs::read_to_string(vault_dir.join(crate::anomaly::DAEMON_CONFIG_FILE))
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .and_then(|doc| {
                doc.get("signing_key")
                    .and_then(serde_json::Value::as_str)
                    .map(PathBuf::from)
            });
    if signing_key.is_none() {
        if let Ok(Some(policy)) = crate::policy::Policy::load(vault_dir) {
            signing_key = policy.encryption.signing_key;
        }
    }
    signing_key.and_then(|path| SigningIdentity::load(&path).ok())
}

/// Verify the vault's `worm-lock.json` chain with default options.
pub fn verify_vault_chain(vault_dir: &Path) -> Result<ChainVerification> {
    let ledger = WormLedger::load(vault_dir)?;
    Ok(ledger.verify_chain())
}

/// Map an S3 error from an Object Lock operation: provider refusals
/// (locked delete / retention denied) become
/// [`VaultError::PolicyRefused`]; everything else stays an S3 error.
#[allow(clippy::needless_pass_by_value)]
pub fn map_s3_worm_error(error: S3Error) -> VaultError {
    if error.is_access_denied() {
        VaultError::PolicyRefused(format!("object lock refused by provider: {error}"))
    } else {
        VaultError::Corrupt(format!("s3: {error}"))
    }
}

/// Upload an object through `store` and mirror the policy lock into
/// `ledger` (returning the lock record when the policy covers `kind`).
#[allow(clippy::too_many_arguments)]
pub fn worm_store_put<S: WormStore + ?Sized>(
    store: &mut S,
    ledger: &mut WormLedger,
    policy: &WormPolicy,
    kind: WormObjectKind,
    name: &str,
    bytes: &[u8],
    provider: &str,
    now_ms: u64,
    signer: Option<&SigningIdentity>,
) -> Result<Option<LockedObject>> {
    if name.trim().is_empty() {
        return Err(VaultError::Corrupt(
            "worm store: object name must not be empty".to_string(),
        ));
    }
    let covered = policy.active()
        && match kind {
            WormObjectKind::Manifest => policy.lock_manifests,
            WormObjectKind::Slab => policy.lock_slabs,
        };
    if !covered {
        store.put_object(name, bytes, None)?;
        return Ok(None);
    }
    policy.validate()?;
    let key = object_key(kind, name);
    let prev = ledger.objects.get(&key);
    let expected_mode = prev.map_or(policy.mode, |record| {
        stricter_mode(record.mode, policy.mode)
    });
    let expected_until = prev.map_or_else(
        || policy.lock_until_ms(now_ms),
        |record| record.locked_until_ms.max(policy.lock_until_ms(now_ms)),
    );
    let spec = WormLockSpec {
        mode: expected_mode,
        retain_until_ms: expected_until,
        legal_hold: false,
    };
    store.put_object(name, bytes, Some(&spec))?;
    let record = ledger.lock_with_signer(policy, kind, name, provider, now_ms, signer)?;
    if record.mode != spec.mode || record.locked_until_ms != spec.retain_until_ms {
        store.apply_retention(name, record.mode, record.locked_until_ms)?;
    }
    Ok(Some(record))
}

/// In-process reference object store with WORM delete semantics.
///
/// This is the provider mock behind the Object Lock tests: `put` locks
/// the object in the ledger when the policy covers its kind, and
/// `delete` refuses while the lock window is active. It implements
/// [`WormStore`] alongside the real S3 adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockWormStore {
    objects: BTreeMap<String, u64>,
    retentions: BTreeMap<String, (ObjectLockMode, u64)>,
    legal_holds: BTreeMap<String, bool>,
    bucket_lock: S3ObjectLockConfiguration,
}

impl Default for MockWormStore {
    fn default() -> Self {
        Self {
            objects: BTreeMap::new(),
            retentions: BTreeMap::new(),
            legal_holds: BTreeMap::new(),
            bucket_lock: S3ObjectLockConfiguration {
                enabled: true,
                default_mode: None,
                default_retention_days: None,
            },
        }
    }
}

impl MockWormStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Upload an object and record a lock in `ledger` when the policy
    /// covers its kind. Returns the ledger record when locked.
    #[allow(clippy::too_many_arguments)] // mirrors the provider PUT contract
    pub fn put(
        &mut self,
        ledger: &mut WormLedger,
        policy: &WormPolicy,
        kind: WormObjectKind,
        name: &str,
        bytes: u64,
        provider: &str,
        now_ms: u64,
    ) -> Result<Option<LockedObject>> {
        if name.trim().is_empty() {
            return Err(VaultError::Corrupt(
                "worm store: object name must not be empty".to_string(),
            ));
        }
        self.objects.insert(name.to_string(), bytes);
        if !policy.active() {
            return Ok(None);
        }
        let covered = match kind {
            WormObjectKind::Manifest => policy.lock_manifests,
            WormObjectKind::Slab => policy.lock_slabs,
        };
        if !covered {
            return Ok(None);
        }
        let record = ledger.lock(policy, kind, name, provider, now_ms)?;
        self.retentions
            .insert(name.to_string(), (record.mode, record.locked_until_ms));
        Ok(Some(record))
    }

    /// Delete an object, refusing while the ledger lock is active.
    pub fn delete(
        &mut self,
        ledger: &mut WormLedger,
        kind: WormObjectKind,
        name: &str,
        now_ms: u64,
    ) -> Result<()> {
        ledger.check_delete(kind, name, now_ms)?;
        if self.objects.remove(name).is_none() {
            return Err(VaultError::Corrupt(format!(
                "worm store: object `{name}` not found"
            )));
        }
        self.retentions.remove(name);
        self.legal_holds.remove(name);
        ledger.delete_object_with_signer(kind, name, now_ms, None)?;
        Ok(())
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.objects.contains_key(name)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Total stored bytes across objects.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.objects.values().sum()
    }

    /// Test hook: make the mock bucket report Object Lock disabled so
    /// `ensure_bucket_lock` exercises `PutObjectLockConfiguration`.
    pub fn set_bucket_lock_disabled(&mut self) {
        self.bucket_lock.enabled = false;
        self.bucket_lock.default_mode = None;
        self.bucket_lock.default_retention_days = None;
    }
}

impl WormStore for MockWormStore {
    fn put_object(&mut self, name: &str, bytes: &[u8], lock: Option<&WormLockSpec>) -> Result<()> {
        if name.trim().is_empty() {
            return Err(VaultError::Corrupt(
                "worm store: object name must not be empty".to_string(),
            ));
        }
        if let Some(spec) = lock {
            if spec.mode == ObjectLockMode::None {
                return Err(VaultError::Corrupt(
                    "worm store: lock mode must be governance or compliance".to_string(),
                ));
            }
            self.legal_holds.insert(name.to_string(), spec.legal_hold);
            self.retentions
                .insert(name.to_string(), (spec.mode, spec.retain_until_ms));
        } else {
            self.retentions.remove(name);
            self.legal_holds.remove(name);
        }
        self.objects.insert(
            name.to_string(),
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        );
        Ok(())
    }

    fn apply_retention(
        &mut self,
        name: &str,
        mode: ObjectLockMode,
        retain_until_ms: u64,
    ) -> Result<()> {
        if mode == ObjectLockMode::None {
            return Err(VaultError::Corrupt(
                "worm store: retention mode must be governance or compliance".to_string(),
            ));
        }
        if !self.objects.contains_key(name) {
            return Err(VaultError::Corrupt(format!(
                "worm store: object `{name}` not found"
            )));
        }
        if let Some((existing_mode, existing_until)) = self.retentions.get(name) {
            if *existing_mode == ObjectLockMode::Compliance && retain_until_ms < *existing_until {
                return Err(VaultError::PolicyRefused(format!(
                    "worm store: cannot shorten COMPLIANCE retention for `{name}`"
                )));
            }
        }
        self.retentions
            .insert(name.to_string(), (mode, retain_until_ms));
        Ok(())
    }

    fn set_legal_hold(&mut self, name: &str, hold: bool) -> Result<()> {
        if !self.objects.contains_key(name) {
            return Err(VaultError::Corrupt(format!(
                "worm store: object `{name}` not found"
            )));
        }
        self.legal_holds.insert(name.to_string(), hold);
        Ok(())
    }

    fn get_retention(&mut self, name: &str) -> Result<Option<S3ObjectRetention>> {
        Ok(self
            .retentions
            .get(name)
            .map(|(mode, until)| S3ObjectRetention {
                mode: *mode,
                retain_until: crate::s3::format_retain_until(*until),
                retain_until_ms: *until,
            }))
    }

    fn get_legal_hold(&mut self, name: &str) -> Result<Option<bool>> {
        Ok(self.legal_holds.get(name).copied())
    }

    fn delete_object(&mut self, name: &str, now_ms: u64) -> Result<()> {
        if self.legal_holds.get(name).copied().unwrap_or(false) {
            return Err(VaultError::PolicyRefused(format!(
                "worm store: `{name}` is under an Object Lock legal hold"
            )));
        }
        if let Some((mode, until)) = self.retentions.get(name) {
            if now_ms < *until {
                let mode_name = match mode {
                    ObjectLockMode::Governance => "governance",
                    ObjectLockMode::Compliance => "compliance",
                    ObjectLockMode::None => "none",
                };
                return Err(VaultError::PolicyRefused(format!(
                    "worm store: `{name}` is immutable ({mode_name}) until {until} \
                     ({} ms remaining)",
                    until.saturating_sub(now_ms)
                )));
            }
        }
        if self.objects.remove(name).is_none() {
            return Err(VaultError::Corrupt(format!(
                "worm store: object `{name}` not found"
            )));
        }
        self.retentions.remove(name);
        self.legal_holds.remove(name);
        Ok(())
    }

    fn get_bucket_lock(&mut self) -> Result<S3ObjectLockConfiguration> {
        Ok(self.bucket_lock.clone())
    }

    fn ensure_bucket_lock(&mut self, policy: &WormPolicy) -> Result<S3ObjectLockConfiguration> {
        if policy.active() && !self.bucket_lock.enabled {
            self.bucket_lock = S3ObjectLockConfiguration {
                enabled: true,
                default_mode: Some(policy.mode),
                default_retention_days: Some(policy.retention_days),
            };
        }
        Ok(self.bucket_lock.clone())
    }
}

/// Real S3-compatible Object Lock store: every [`WormStore`] call maps
/// to a SigV4-signed S3 request (`Get/PutObjectLockConfiguration`,
/// `Put/GetObjectRetention`, `Put/GetObjectLegalHold`, upload/delete).
#[derive(Clone)]
pub struct S3WormStore {
    client: S3Client,
}

impl S3WormStore {
    /// Build from a configured S3 transport (validates config and
    /// resolves credentials lazily at call time through the client).
    pub fn from_transport(transport: &S3Transport) -> Result<Self> {
        let client = S3Client::from_transport(transport).map_err(map_s3_worm_error)?;
        Ok(Self { client })
    }

    /// Wrap an existing client.
    #[must_use]
    pub fn from_client(client: S3Client) -> Self {
        Self { client }
    }

    #[must_use]
    pub fn client(&self) -> &S3Client {
        &self.client
    }

    /// `GetObjectLockConfiguration`.
    pub fn get_object_lock_configuration(&self) -> Result<S3ObjectLockConfiguration> {
        self.client
            .get_object_lock_configuration()
            .map_err(map_s3_worm_error)
    }

    /// `PutObjectLockConfiguration`.
    pub fn put_object_lock_configuration(&self, config: &S3ObjectLockConfiguration) -> Result<()> {
        self.client
            .put_object_lock_configuration(config)
            .map_err(map_s3_worm_error)
    }

    /// `PutObjectRetention`.
    pub fn put_object_retention(
        &self,
        name: &str,
        mode: ObjectLockMode,
        retain_until_ms: u64,
    ) -> Result<()> {
        self.client
            .put_object_retention(name, mode, retain_until_ms)
            .map_err(map_s3_worm_error)
    }

    /// `GetObjectRetention`.
    pub fn get_object_retention(&self, name: &str) -> Result<Option<S3ObjectRetention>> {
        self.client
            .get_object_retention(name)
            .map_err(map_s3_worm_error)
    }

    /// `PutObjectLegalHold`.
    pub fn put_object_legal_hold(&self, name: &str, hold: bool) -> Result<()> {
        self.client
            .put_object_legal_hold(name, hold)
            .map_err(map_s3_worm_error)
    }

    /// `GetObjectLegalHold`.
    pub fn get_object_legal_hold(&self, name: &str) -> Result<Option<bool>> {
        self.client
            .get_object_legal_hold(name)
            .map_err(map_s3_worm_error)
    }
}

impl WormStore for S3WormStore {
    fn put_object(&mut self, name: &str, bytes: &[u8], lock: Option<&WormLockSpec>) -> Result<()> {
        if name.trim().is_empty() {
            return Err(VaultError::Corrupt(
                "worm store: object name must not be empty".to_string(),
            ));
        }
        self.client
            .put_object(name, bytes)
            .map_err(map_s3_worm_error)?;
        if let Some(spec) = lock {
            if spec.mode == ObjectLockMode::None {
                return Err(VaultError::Corrupt(
                    "worm store: lock mode must be governance or compliance".to_string(),
                ));
            }
            self.client
                .put_object_retention(name, spec.mode, spec.retain_until_ms)
                .map_err(map_s3_worm_error)?;
            if spec.legal_hold {
                self.client
                    .put_object_legal_hold(name, true)
                    .map_err(map_s3_worm_error)?;
            }
        }
        Ok(())
    }

    fn apply_retention(
        &mut self,
        name: &str,
        mode: ObjectLockMode,
        retain_until_ms: u64,
    ) -> Result<()> {
        if mode == ObjectLockMode::None {
            return Err(VaultError::Corrupt(
                "worm store: retention mode must be governance or compliance".to_string(),
            ));
        }
        self.client
            .put_object_retention(name, mode, retain_until_ms)
            .map_err(map_s3_worm_error)
    }

    fn set_legal_hold(&mut self, name: &str, hold: bool) -> Result<()> {
        self.client
            .put_object_legal_hold(name, hold)
            .map_err(map_s3_worm_error)
    }

    fn get_retention(&mut self, name: &str) -> Result<Option<S3ObjectRetention>> {
        self.client
            .get_object_retention(name)
            .map_err(map_s3_worm_error)
    }

    fn get_legal_hold(&mut self, name: &str) -> Result<Option<bool>> {
        self.client
            .get_object_legal_hold(name)
            .map_err(map_s3_worm_error)
    }

    fn delete_object(&mut self, name: &str, _now_ms: u64) -> Result<()> {
        self.client.delete_object(name).map_err(map_s3_worm_error)
    }

    fn get_bucket_lock(&mut self) -> Result<S3ObjectLockConfiguration> {
        self.client
            .get_object_lock_configuration()
            .map_err(map_s3_worm_error)
    }

    fn ensure_bucket_lock(&mut self, policy: &WormPolicy) -> Result<S3ObjectLockConfiguration> {
        let current = self
            .client
            .get_object_lock_configuration()
            .map_err(map_s3_worm_error)?;
        if current.enabled || !policy.active() {
            return Ok(current);
        }
        let config = S3ObjectLockConfiguration {
            enabled: true,
            default_mode: Some(policy.mode),
            default_retention_days: Some(policy.retention_days),
        };
        self.client
            .put_object_lock_configuration(&config)
            .map_err(|error| {
                let mapped = map_s3_worm_error(error);
                VaultError::PolicyRefused(format!(
                    "cannot enable Object Lock on the provider bucket (create the bucket with \
                     Object Lock enabled, then retry): {mapped}"
                ))
            })?;
        Ok(config)
    }
}

/// Batched provider-upload WORM context: resolves the vault policy,
/// computes the eligible provider set, prepares S3 Object Lock buckets,
/// applies retention for each covered upload, and mirrors every lock in
/// the ledger (signed when the policy configures a signing identity).
pub struct WormUploadContext {
    policy: WormPolicy,
    eligible: Vec<String>,
    ledger: WormLedger,
    vault_dir: PathBuf,
    signer: Option<SigningIdentity>,
    stores: BTreeMap<String, S3WormStore>,
    prepared: BTreeSet<String>,
    dirty: bool,
}

impl WormUploadContext {
    /// Build the upload context for `vault_dir` at `now_ms`.
    pub fn for_vault(vault_dir: &Path, now_ms: u64) -> Result<Self> {
        let _ = now_ms;
        let resolved = crate::policy::resolve_policy(vault_dir)?;
        let policy = resolved.policy.worm.clone();
        let eligible = if policy.active() {
            policy.validate_against(&resolved.policy.placement.providers)?
        } else {
            Vec::new()
        };
        let signer = if policy.active() {
            match resolved.policy.encryption.signing_key.as_deref() {
                Some(path) => Some(crate::vaultkeys::SigningIdentity::load(path)?),
                None => None,
            }
        } else {
            None
        };
        let ledger = WormLedger::load(vault_dir)?;
        Ok(Self {
            policy,
            eligible,
            ledger,
            vault_dir: vault_dir.to_path_buf(),
            signer,
            stores: BTreeMap::new(),
            prepared: BTreeSet::new(),
            dirty: false,
        })
    }

    #[must_use]
    pub fn active(&self) -> bool {
        self.policy.active() && !self.eligible.is_empty()
    }

    #[must_use]
    pub fn policy(&self) -> &WormPolicy {
        &self.policy
    }

    #[must_use]
    pub fn ledger(&self) -> &WormLedger {
        &self.ledger
    }

    #[must_use]
    pub fn provider_eligible(&self, provider_id: &str) -> bool {
        self.eligible.iter().any(|id| id == provider_id)
    }

    /// Validate / prepare the provider before the first upload: S3
    /// buckets get `GetObjectLockConfiguration` (and
    /// `PutObjectLockConfiguration` when disabled).
    pub fn prepare_provider(
        &mut self,
        provider_id: &str,
        transport: &ProviderTransport,
    ) -> Result<()> {
        if !self.active() || !self.provider_eligible(provider_id) {
            return Ok(());
        }
        if self.prepared.contains(provider_id) {
            return Ok(());
        }
        if let ProviderTransport::S3(transport) = transport {
            let mut store = S3WormStore::from_transport(transport)?;
            store.ensure_bucket_lock(&self.policy)?;
            self.stores.insert(provider_id.to_string(), store);
        }
        self.prepared.insert(provider_id.to_string());
        Ok(())
    }

    /// Apply the policy lock for an object that was just uploaded (or
    /// placed) on `provider_id`: provider retention first, then the
    /// ledger record. Providers not eligible for Object Lock are left
    /// untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn lock_uploaded(
        &mut self,
        provider_id: &str,
        transport: &ProviderTransport,
        kind: WormObjectKind,
        name: &str,
        now_ms: u64,
    ) -> Result<Option<LockedObject>> {
        self.lock_uploaded_as(provider_id, transport, kind, name, name, now_ms)
    }

    /// Like [`Self::lock_uploaded`] with a separate canonical ledger
    /// name: provider retention is applied to `object_name` (the
    /// provider-side key, e.g. `slab-0-<hash>.bin`) while the ledger
    /// record is keyed by `ledger_name` (the prune/GC slab key or
    /// manifest file name) so local refusal paths match.
    #[allow(clippy::too_many_arguments)]
    pub fn lock_uploaded_as(
        &mut self,
        provider_id: &str,
        transport: &ProviderTransport,
        kind: WormObjectKind,
        object_name: &str,
        ledger_name: &str,
        now_ms: u64,
    ) -> Result<Option<LockedObject>> {
        if !self.active() || !self.provider_eligible(provider_id) {
            return Ok(None);
        }
        let covered = match kind {
            WormObjectKind::Manifest => self.policy.lock_manifests,
            WormObjectKind::Slab => self.policy.lock_slabs,
        };
        if !covered {
            return Ok(None);
        }
        if object_name.trim().is_empty() || ledger_name.trim().is_empty() {
            return Err(VaultError::Corrupt(
                "worm store: object name must not be empty".to_string(),
            ));
        }
        let key = object_key(kind, ledger_name);
        let prev = self.ledger.objects.get(&key);
        let expected_mode = prev.map_or(self.policy.mode, |record| {
            stricter_mode(record.mode, self.policy.mode)
        });
        let expected_until = prev.map_or_else(
            || self.policy.lock_until_ms(now_ms),
            |record| {
                record
                    .locked_until_ms
                    .max(self.policy.lock_until_ms(now_ms))
            },
        );
        match transport {
            ProviderTransport::S3(_) => {
                let store = self.stores.get_mut(provider_id).ok_or_else(|| {
                    VaultError::Corrupt(format!(
                        "worm: provider `{provider_id}` was not prepared before upload"
                    ))
                })?;
                store.apply_retention(object_name, expected_mode, expected_until)?;
            }
            ProviderTransport::LocalDir { .. } => {
                // Local provider has no remote Object Lock API: the
                // mirrored ledger record is the local append-only guard.
            }
            ProviderTransport::Http { .. } => {
                return Err(VaultError::PolicyRefused(format!(
                    "provider `{provider_id}` uses the read-only http transport and cannot \
                     enforce Object Lock"
                )));
            }
            ProviderTransport::WebDav(_) => {
                return Err(VaultError::PolicyRefused(format!(
                    "provider `{provider_id}` uses the WebDAV transport and cannot \
                     enforce Object Lock"
                )));
            }
            ProviderTransport::Dropbox(_) => {
                return Err(VaultError::PolicyRefused(format!(
                    "provider `{provider_id}` uses the Dropbox transport and cannot \
                     enforce Object Lock"
                )));
            }
            ProviderTransport::GoogleDrive(_) => {
                return Err(VaultError::PolicyRefused(format!(
                    "provider `{provider_id}` uses the Google Drive transport and cannot \
                     enforce Object Lock"
                )));
            }
            ProviderTransport::OneDrive(_) => {
                return Err(VaultError::PolicyRefused(format!(
                    "provider `{provider_id}` uses the OneDrive transport and cannot \
                     enforce Object Lock"
                )));
            }
            ProviderTransport::Sftp(_) => {
                return Err(VaultError::PolicyRefused(format!(
                    "provider `{provider_id}` uses the SFTP transport and cannot \
                     enforce Object Lock"
                )));
            }
            ProviderTransport::Smb(_) => {
                return Err(VaultError::PolicyRefused(format!(
                    "provider `{provider_id}` uses the SMB transport and cannot \
                     enforce Object Lock"
                )));
            }
        }
        let record = self.ledger.lock_with_signer(
            &self.policy,
            kind,
            ledger_name,
            provider_id,
            now_ms,
            self.signer.as_ref(),
        )?;
        self.dirty = true;
        Ok(Some(record))
    }

    /// Persist the ledger if any lock was recorded in this batch.
    pub fn finish(&mut self) -> Result<()> {
        if self.dirty {
            self.ledger.save(&self.vault_dir)?;
            self.dirty = false;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(name: &str, object_lock: bool) -> Provider {
        Provider {
            name: name.to_string(),
            failure_domain: name.to_string(),
            media: "object".to_string(),
            local: false,
            object_lock,
        }
    }

    fn active_policy() -> WormPolicy {
        WormPolicy {
            mode: ObjectLockMode::Compliance,
            retention_days: 30,
            ..WormPolicy::default()
        }
    }

    #[test]
    fn policy_validation_requires_window_and_capable_provider() {
        let mut policy = active_policy();
        policy.retention_days = 0;
        assert!(policy.validate().is_err());

        let mut policy = active_policy();
        policy.lock_manifests = false;
        policy.lock_slabs = false;
        assert!(policy.validate().is_err());

        let policy = active_policy();
        assert!(
            policy.validate_against(&[]).expect("local only").is_empty(),
            "expected empty"
        );
        let err = policy
            .validate_against(&[provider("b2", false)])
            .expect_err("no eligible provider");
        assert!(err.to_string().contains("object-lock"));
        let eligible = policy
            .validate_against(&[provider("b2", true), provider("local", false)])
            .expect("eligible");
        assert_eq!(eligible, vec!["b2".to_string()]);
    }

    #[test]
    fn inactive_policy_never_locks() {
        let policy = WormPolicy::default();
        let mut ledger = WormLedger::default();
        assert!(ledger
            .lock(
                &policy,
                WormObjectKind::Manifest,
                "000001-a.lim",
                "local",
                10
            )
            .is_err());
        assert!(ledger
            .check_delete(WormObjectKind::Manifest, "x", 0)
            .is_ok());
    }

    #[test]
    fn lock_refuses_delete_until_window_expires() {
        let policy = active_policy();
        let mut ledger = WormLedger::default();
        let now = 1_000_000u64;
        let record = ledger
            .lock(&policy, WormObjectKind::Manifest, "000001-a.lim", "b2", now)
            .expect("lock");
        assert_eq!(record.locked_until_ms, now + 30 * DAY_MS);

        let refusal = ledger
            .check_delete(WormObjectKind::Manifest, "000001-a.lim", now + DAY_MS)
            .expect_err("locked");
        assert!(matches!(refusal, VaultError::PolicyRefused(_)));
        assert!(ledger
            .check_delete(
                WormObjectKind::Manifest,
                "000001-a.lim",
                record.locked_until_ms
            )
            .is_ok());
        assert!(ledger
            .delete_object(
                WormObjectKind::Manifest,
                "000001-a.lim",
                record.locked_until_ms
            )
            .is_ok());
        assert!(ledger.objects.is_empty(), "expected empty");
    }

    #[test]
    fn relock_extends_and_compliance_dominates() {
        let mut ledger = WormLedger::default();
        let now = 10_000u64;
        let gov = WormPolicy {
            mode: ObjectLockMode::Governance,
            retention_days: 10,
            ..WormPolicy::default()
        };
        let compliance = WormPolicy {
            mode: ObjectLockMode::Compliance,
            retention_days: 5,
            ..WormPolicy::default()
        };
        let first = ledger
            .lock(&gov, WormObjectKind::Slab, "1-abc", "b2", now)
            .expect("lock");
        let second = ledger
            .lock(&compliance, WormObjectKind::Slab, "1-abc", "b2", now + 1)
            .expect("relock");
        assert_eq!(second.mode, ObjectLockMode::Compliance);
        assert_eq!(second.locked_until_ms, first.locked_until_ms);
    }

    #[test]
    fn mock_store_enforces_lock_window() {
        let policy = active_policy();
        let mut ledger = WormLedger::default();
        let mut store = MockWormStore::new();
        let now = 5_000u64;
        let record = store
            .put(
                &mut ledger,
                &policy,
                WormObjectKind::Slab,
                "1-abc",
                1024,
                "b2",
                now,
            )
            .expect("put")
            .expect("locked");
        assert!(store.contains("1-abc"));
        assert_eq!(store.total_bytes(), 1024);
        assert!(store
            .delete(&mut ledger, WormObjectKind::Slab, "1-abc", now + 1)
            .is_err());
        assert!(store.contains("1-abc"));
        assert!(store
            .delete(
                &mut ledger,
                WormObjectKind::Slab,
                "1-abc",
                record.locked_until_ms
            )
            .is_ok());
        assert!(!store.contains("1-abc"));
        assert!(store.is_empty(), "expected empty");
    }

    #[test]
    fn ledger_round_trips_and_purges_expired() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-worm-ledger-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let policy = active_policy();
        let mut ledger = WormLedger::default();
        ledger
            .lock(&policy, WormObjectKind::Manifest, "000001-a.lim", "b2", 100)
            .expect("lock");
        ledger.save(&dir).expect("save");
        let loaded = WormLedger::load(&dir).expect("load");
        assert_eq!(loaded, ledger);
        let mut stale = loaded.clone();
        assert_eq!(stale.purge_expired(policy.lock_until_ms(100) + 1), 1);
        assert!(stale.objects.is_empty(), "expected empty");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
