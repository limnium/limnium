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
//!   delete semantics, used by tests and as the reference for the real
//!   provider adapter.
//!
//! **Provider prerequisites (residual transport work).** A real Object
//! Lock provider must be an S3-compatible bucket created with Object Lock
//! enabled (versioning is implied) or a B2 bucket with Object Lock; the
//! upload path must send `x-amz-object-lock-mode` and
//! `x-amz-object-lock-retain-until-date` (or call `PutObjectRetention`)
//! and record the resulting [`LockedObject`] in the ledger. Delete/DELETE
//! responses must map `AccessDenied` / locked-object errors to
//! [`VaultError::PolicyRefused`]. Until that transport lands, the ledger
//! still refuses local prune/GC of locked objects and `limnium policy
//! validate` rejects WORM policies without an object-lock-capable
//! provider.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::redundancy::{ObjectLockMode, Provider};

/// File under the vault directory mirroring provider Object Lock state.
pub const WORM_LEDGER_FILE: &str = "worm-lock.json";
/// Ledger layout version.
pub const WORM_LEDGER_VERSION: u32 = 1;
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

/// Persistent WORM lock ledger (`<vault>/worm-lock.json`).
///
/// Objects are keyed in a `BTreeMap` so serialization is deterministic.
/// A missing ledger is empty (backward compatible with pre-#115 vaults).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormLedger {
    #[serde(default = "default_ledger_version")]
    pub version: u32,
    #[serde(default)]
    pub objects: BTreeMap<String, LockedObject>,
}

impl Default for WormLedger {
    fn default() -> Self {
        Self {
            version: WORM_LEDGER_VERSION,
            objects: BTreeMap::new(),
        }
    }
}

impl WormLedger {
    /// Ledger path inside the vault directory.
    #[must_use]
    pub fn path(vault_dir: &Path) -> PathBuf {
        vault_dir.join(WORM_LEDGER_FILE)
    }

    /// Load the ledger; a missing file is an empty ledger.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = Self::path(vault_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        let ledger: Self = serde_json::from_str(&text)?;
        if ledger.version != WORM_LEDGER_VERSION {
            return Err(VaultError::Corrupt(format!(
                "worm ledger version {} (supported: {WORM_LEDGER_VERSION})",
                ledger.version
            )));
        }
        Ok(ledger)
    }

    /// Persist the ledger atomically in deterministic key order.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        crate::vault::atomic_write(&Self::path(vault_dir), text.as_bytes())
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
        self.objects.insert(key, record.clone());
        Ok(record)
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
    /// expired records once the object is gone.
    pub fn delete_object(&mut self, kind: WormObjectKind, name: &str, now_ms: u64) -> Result<()> {
        self.check_delete(kind, name, now_ms)?;
        self.objects.remove(&object_key(kind, name));
        Ok(())
    }

    /// Remove ledger records whose lock window has expired.
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let before = self.objects.len();
        self.objects
            .retain(|_, record| now_ms < record.locked_until_ms);
        before - self.objects.len()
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
        warnings,
    })
}

/// In-process reference object store with WORM delete semantics.
///
/// This is the provider mock behind the Object Lock tests: `put` locks
/// the object in the ledger when the policy covers its kind, and
/// `delete` refuses while the lock window is active. A real provider
/// adapter implements the same contract against S3/B2.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MockWormStore {
    objects: BTreeMap<String, u64>,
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
        ledger.remove(kind, name);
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
