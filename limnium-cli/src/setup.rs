//! Shared first-run / setup helpers (#91): vault initialization,
//! encryption identity setup, and direct `daemon.json` edits mirroring
//! the CLI's direct (`limnium init`, `limnium key`, `limnium schedule`)
//! commands.
//!
//! The GPUI onboarding wizard calls these functions so its actions are
//! exactly the code paths the CLI uses — the GUI never carries a second
//! implementation of vault or key logic. When `limniumd` is running the
//! wizard still drives schedule/source edits over IPC; these helpers are
//! the offline/direct path (CLI parity) used when no daemon is alive.

use std::path::{Path, PathBuf};

use limnium_core::continuous::ContinuousSyncConfig;
use limnium_core::notify::{AlertKind, WebhookConfig};
use limnium_core::vaultkeys::{
    parse_recipient_key, KeyListing, RecipientIdentity, SigningIdentity, VaultKeyStore,
};
use limnium_core::{Result, RetentionPolicy, Vault, VaultConfig, VaultError};

use crate::config::{DaemonConfig, Source};

/// `$HOME` (or `%USERPROFILE%`), falling back to `.` for bare tests.
fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

/// Default recipient identity file created by the onboarding wizard.
#[must_use]
pub fn default_identity_path() -> PathBuf {
    home_dir()
        .join(".limnium")
        .join("keys")
        .join("identity.json")
}

/// Default manifest-signing key file created by the onboarding wizard.
#[must_use]
pub fn default_signing_key_path() -> PathBuf {
    home_dir().join(".limnium").join("keys").join("signing.pem")
}

/// True when `vault_dir` holds an initialized vault (the product
/// catalog written by `Vault::open` / `limnium init`).
#[must_use]
pub fn vault_initialized(vault_dir: &Path) -> bool {
    vault_dir.join("catalog.json").is_file()
}

/// Initialize (or open) the vault and write the default `vault.toml`
/// when it is missing — the body of `limnium init` shared with the
/// onboarding wizard. When `recipients` are given the new vault master
/// key is wrapped to each recipient public key (hex).
///
/// # Errors
///
/// Returns an error for an invalid recipient key, an already-keyed
/// vault, or a vault/filesystem failure.
pub fn init_vault(vault_dir: &Path, recipients: &[String]) -> Result<serde_json::Value> {
    let vault = Vault::open(vault_dir)?;
    let config = VaultConfig::init_if_missing(vault_dir)?;
    let mut report = serde_json::json!({
        "dir": vault.dir().to_string_lossy(),
        "snapshots": vault.snapshots().len(),
        "config": config,
    });
    if !recipients.is_empty() {
        let mut public_keys = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            public_keys.push(parse_recipient_key(recipient)?);
        }
        let init = VaultKeyStore::new(vault.dir()).init(&public_keys, limnium_core::now_ms())?;
        report["key_recipients"] = serde_json::json!(init.recipients.len());
        report["generation"] = serde_json::json!(init.generation);
    }
    Ok(report)
}

/// Public key metadata for the vault's key state (never key material).
///
/// # Errors
///
/// Returns an error when the key state or an envelope is malformed.
pub fn encryption_status(vault_dir: &Path) -> Result<KeyListing> {
    VaultKeyStore::new(vault_dir).list()
}

/// Best-effort "does the vault have encryption keys?" probe for UI
/// status text.
#[must_use]
pub fn encryption_enabled(vault_dir: &Path) -> bool {
    VaultKeyStore::new(vault_dir)
        .list()
        .is_ok_and(|listing| listing.enabled)
}

/// Generate a fresh X25519 recipient identity and save it to `out`.
/// Refuses to overwrite an existing identity file (identities are the
/// only way to unlock the vault — never clobber one).
///
/// # Errors
///
/// Returns an error when `out` already exists or generation/saving
/// fails.
pub fn create_recipient_identity(out: &Path) -> Result<String> {
    if out.exists() {
        return Err(VaultError::Corrupt(format!(
            "identity file already exists: {} (choose another path or import it)",
            out.display()
        )));
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let identity = RecipientIdentity::generate()?;
    identity.save(out)?;
    Ok(identity.public_key_hex())
}

/// Enable encryption on a fresh vault (or configure the daemon for an
/// already-keyed vault) from an identity file, then record the identity
/// path in `daemon.json` so `limniumd` can unlock the vault.
///
/// * No key state yet → wraps a fresh master key to this identity.
/// * The identity is already a recipient → idempotent; just records
///   `identity_key`.
/// * Vault already keyed with a different recipient → error: adding a
///   new recipient needs an existing recipient identity (the CLI's
///   `limnium key add <public> --identity <existing>` flow).
///
/// # Errors
///
/// Returns an error for an unreadable identity, a key-store failure, or
/// the already-encrypted-different-recipient case.
pub fn enable_encryption_with_identity_file(
    vault_dir: &Path,
    identity_path: &Path,
) -> Result<serde_json::Value> {
    let identity = RecipientIdentity::load(identity_path)?;
    let public = identity.public_key();
    let public_hex = identity.public_key_hex();
    let store = VaultKeyStore::new(vault_dir);
    let listing = store.list()?;
    let (initialized, added) = if !listing.enabled {
        store.init(std::slice::from_ref(&public), limnium_core::now_ms())?;
        (true, true)
    } else if listing
        .recipients
        .iter()
        .any(|recipient| recipient.recipient == public_hex)
    {
        (false, false)
    } else {
        return Err(VaultError::Corrupt(
            "vault already has encryption keys; importing a different recipient requires an \
             existing recipient identity — use `limnium key add <public-key> --identity <file>`"
                .to_string(),
        ));
    };
    let mut config = DaemonConfig::load(vault_dir)?;
    config.set_identity_key(Some(identity_path.to_path_buf()));
    config.save(vault_dir)?;
    let after = store.list()?;
    Ok(serde_json::json!({
        "public_key": public_hex,
        "recipient_id": limnium_core::vaultkeys::recipient_id(&public),
        "identity_file": identity_path.to_string_lossy(),
        "initialized": initialized,
        "added": added,
        "generation": after.generation,
        "recipients": after.recipients.len(),
    }))
}

/// Generate a fresh Ed25519 manifest-signing identity and save its
/// PKCS#8 PEM to `out`. Refuses to overwrite an existing key file.
///
/// # Errors
///
/// Returns an error when `out` already exists or generation/saving
/// fails.
pub fn create_signing_identity(out: &Path) -> Result<String> {
    if out.exists() {
        return Err(VaultError::Corrupt(format!(
            "signing key file already exists: {} (choose another path)",
            out.display()
        )));
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let identity = SigningIdentity::generate()?;
    identity.save_pem(out)?;
    Ok(identity.public_key_hex())
}

/// Validate a manifest-signing key file and record it as the daemon's
/// `signing_key`.
///
/// # Errors
///
/// Returns an error when the key file cannot be loaded or the config
/// cannot be saved.
pub fn set_signing_key(vault_dir: &Path, path: &Path) -> Result<()> {
    validate_configured_signing_key(vault_dir, path)?;
    let mut config = DaemonConfig::load(vault_dir)?;
    config.set_signing_key(Some(path.to_path_buf()));
    config.save(vault_dir)?;
    Ok(())
}

/// Load `path` and require it to match the vault's signing profile
/// (`vault.toml` `signing.mldsa`): Ed25519 by default, ML-DSA-65 only
/// when the profile is enabled (#218).
///
/// # Errors
///
/// Returns an error for an unreadable/malformed key or a key/profile
/// scheme mismatch.
pub fn validate_configured_signing_key(vault_dir: &Path, path: &Path) -> Result<SigningIdentity> {
    let identity = SigningIdentity::load(path)?;
    let mldsa_enabled = VaultConfig::load_or_default(vault_dir)?.signing.mldsa;
    limnium_core::vaultkeys::validate_signing_profile(&identity, mldsa_enabled)?;
    Ok(identity)
}

/// Partial update to the daemon's direct `daemon.json` schedule config
/// (the body of `limnium schedule` without `--daemon`, shared with the
/// onboarding wizard).
#[derive(Clone, Debug, Default)]
pub struct ScheduleUpdate<'a> {
    pub rpo_secs: Option<u64>,
    pub source: Option<&'a Path>,
    pub remove_source: Option<&'a Path>,
    pub signing_key: Option<&'a Path>,
    pub identity_key: Option<&'a Path>,
    /// Continuous sync config (#94); `None` leaves it untouched.
    pub continuous: Option<ContinuousSyncConfig>,
    /// Partial duplicates monitor update (#96, #111); `None` leaves it
    /// untouched.
    pub duplicates_monitor: Option<limnium_core::duplicates_monitor::DuplicatesMonitorPatch>,
    /// Global exclusion rules replacement (#157); `None` leaves the
    /// configured rules untouched.
    pub exclusions: Option<limnium_core::exclusions::ExclusionRules>,
    /// Per-source exclusion rules replacement (#157): replaces the
    /// rules of the configured source at this path; `None` leaves them
    /// untouched.
    pub source_exclusions: Option<(&'a Path, limnium_core::exclusions::ExclusionRules)>,
    /// Per-source command hooks replacement (#196): replaces the hooks of
    /// the configured source named by path or tag (first element);
    /// `None` leaves them untouched.
    pub hooks_update: Option<(String, crate::hooks::SourceHooks)>,
    /// Scheduled air-gap export update (#209); `None` leaves it untouched.
    pub export: Option<crate::ipc::ExportSchedulePatch>,
}

/// Apply and persist a partial schedule update.
///
/// # Errors
///
/// Returns an error for an uninitialized vault, zero RPO, unreadable
/// signing/identity keys, removing an unconfigured source, removing the
/// last source, or a config save failure.
#[allow(clippy::too_many_lines)]
pub fn apply_schedule_update(
    vault_dir: &Path,
    update: &ScheduleUpdate<'_>,
) -> Result<DaemonConfig> {
    if !vault_initialized(vault_dir) {
        return Err(VaultError::NotAVault(
            vault_dir.to_string_lossy().to_string(),
        ));
    }
    let mut config = DaemonConfig::load(vault_dir)?;
    if let Some(secs) = update.rpo_secs {
        if secs == 0 {
            return Err(VaultError::Corrupt(
                "rpo_secs must be greater than zero".to_string(),
            ));
        }
        config.set_rpo(secs);
    }
    if let Some(path) = update.signing_key {
        validate_configured_signing_key(vault_dir, path)?;
        config.set_signing_key(Some(path.to_path_buf()));
    }
    if let Some(path) = update.identity_key {
        RecipientIdentity::load(path)?;
        config.set_identity_key(Some(path.to_path_buf()));
    }
    if let Some(continuous) = &update.continuous {
        continuous.validate().map_err(VaultError::Corrupt)?;
        config.set_continuous(continuous.clone());
    }
    if let Some(patch) = &update.duplicates_monitor {
        let mut monitor = config.duplicates_monitor.clone();
        monitor.apply_patch(patch);
        monitor.validate().map_err(VaultError::Corrupt)?;
        config.set_duplicates_monitor(monitor);
    }
    let had_remove = update.remove_source.is_some();
    if let Some(remove) = update.remove_source {
        let canonical = std::fs::canonicalize(remove).unwrap_or_else(|_| remove.to_path_buf());
        let before = config.sources.len();
        config
            .sources
            .retain(|source| source.path != canonical && source.path != *remove);
        if config.sources.len() == before {
            return Err(VaultError::Corrupt(format!(
                "source not configured: {}",
                remove.display()
            )));
        }
    }
    if let Some(src) = update.source {
        let canonical = std::fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
        let tag = canonical.file_name().map_or_else(
            || "auto".to_string(),
            |name| name.to_string_lossy().to_string(),
        );
        let entry = Source {
            path: canonical,
            tag,
            exclusions: limnium_core::exclusions::ExclusionRules::default(),
            hooks: crate::hooks::SourceHooks::default(),
            linux: None,
            windows: None,
        };
        if let Some(existing) = config.sources.iter_mut().find(|s| s.path == entry.path) {
            existing.tag = entry.tag;
        } else {
            config.sources.push(entry);
        }
    }
    if let Some(rules) = &update.exclusions {
        rules.validate()?;
        config.set_exclusions(rules.clone());
    }
    if let Some((key, hooks)) = &update.hooks_update {
        hooks.validate().map_err(VaultError::Corrupt)?;
        let Some(source) = config.source_mut_by_path_or_tag(key) else {
            return Err(VaultError::Corrupt(format!("source not configured: {key}")));
        };
        source.hooks = hooks.clone();
    }
    if let Some(patch) = &update.export {
        config
            .apply_export_patch(patch)
            .map_err(VaultError::Corrupt)?;
    }
    if let Some((path, rules)) = &update.source_exclusions {
        rules.validate()?;
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| (*path).to_path_buf());
        let Some(source) = config
            .sources
            .iter_mut()
            .find(|source| source.path == canonical || source.path == *path)
        else {
            return Err(VaultError::Corrupt(format!(
                "source not configured: {}",
                path.display()
            )));
        };
        source.exclusions = rules.clone();
    }
    if had_remove && config.sources.is_empty() {
        return Err(VaultError::Corrupt(
            "cannot remove the last configured source".to_string(),
        ));
    }
    config.save(vault_dir)?;
    Ok(config)
}

/// Default RPO for the local-only "set and forget" preset (1 hour).
pub const LOCAL_PRESET_RPO_SECS: u64 = 3_600;

/// Options for [`apply_local_preset`].
#[derive(Clone, Debug, Default)]
pub struct LocalPresetOptions<'a> {
    /// Base directory probed for common sources when `sources` is
    /// empty (`None` falls back to `$HOME`).
    pub home: Option<&'a Path>,
    /// Explicit source trees; when non-empty the home probe is skipped
    /// (tests pass temp dirs here so no real home directory is read).
    pub sources: &'a [PathBuf],
    /// RPO override in seconds (default [`LOCAL_PRESET_RPO_SECS`]).
    pub rpo_secs: Option<u64>,
    /// Optional `http://` or `https://` alert webhook for health notifications.
    pub webhook: Option<&'a str>,
}

/// Default GFS retention for the local-only preset: 24 hourly,
/// 7 daily, 4 weekly, 12 monthly buckets plus at least 3 latest.
#[must_use]
pub fn default_local_retention() -> RetentionPolicy {
    RetentionPolicy {
        hourly: Some(24),
        daily: Some(7),
        weekly: Some(4),
        monthly: Some(12),
        yearly: None,
        keep_latest: Some(3),
        hold: Vec::new(),
        paths: Vec::new(),
    }
}

/// Existing common user directories under `home`, in fixed order.
#[must_use]
pub fn common_source_dirs(home: &Path) -> Vec<PathBuf> {
    ["Documents", "Desktop", "Pictures"]
        .iter()
        .map(|name| home.join(name))
        .filter(|path| path.is_dir())
        .collect()
}

fn preset_sources(options: &LocalPresetOptions<'_>) -> Result<Vec<PathBuf>> {
    let mut selected: Vec<PathBuf> = Vec::new();
    if !options.sources.is_empty() {
        for source in options.sources {
            if !source.is_dir() {
                return Err(VaultError::InvalidInput(format!(
                    "source is not a directory: {}",
                    source.display()
                )));
            }
            let canonical = std::fs::canonicalize(source).unwrap_or_else(|_| source.clone());
            if !selected.contains(&canonical) {
                selected.push(canonical);
            }
        }
        return Ok(selected);
    }
    let home = match options.home {
        Some(home) => home.to_path_buf(),
        None => home_dir(),
    };
    selected = common_source_dirs(&home);
    if selected.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "no common source directories (Documents, Desktop, Pictures) found under {}; \
             pass --source <dir>",
            home.display()
        )));
    }
    Ok(selected
        .into_iter()
        .map(|path| std::fs::canonicalize(&path).unwrap_or(path))
        .collect())
}

/// Apply the local-only "set and forget" onboarding preset (#93):
/// initialize the vault when needed, add the resolved sources, set the
/// RPO and retention defaults, and configure health notifications
/// (alert-center events plus an optional webhook). Deterministic and
/// testable with temp directories.
pub fn apply_local_preset(
    vault_dir: &Path,
    options: &LocalPresetOptions<'_>,
) -> Result<serde_json::Value> {
    let sources = preset_sources(options)?;
    let vault_created = !vault_initialized(vault_dir);
    if vault_created {
        init_vault(vault_dir, &[])?;
    }
    let rpo_secs = options.rpo_secs.unwrap_or(LOCAL_PRESET_RPO_SECS);
    if rpo_secs == 0 {
        return Err(VaultError::Corrupt(
            "rpo_secs must be greater than zero".to_string(),
        ));
    }
    let mut config = DaemonConfig::load(vault_dir)?;
    config.sources = sources
        .iter()
        .map(|path| Source {
            path: path.clone(),
            tag: path.file_name().map_or_else(
                || "auto".to_string(),
                |name| name.to_string_lossy().to_string(),
            ),
            exclusions: limnium_core::exclusions::ExclusionRules::default(),
            hooks: crate::hooks::SourceHooks::default(),
            linux: None,
            windows: None,
        })
        .collect();
    config.set_rpo(rpo_secs);
    config.retention = Some(default_local_retention());
    if let Some(url) = options.webhook {
        config.notifications.add_webhook(WebhookConfig::new(
            url.trim(),
            vec![
                AlertKind::SnapshotFailure,
                AlertKind::AtRisk,
                AlertKind::LowSpace,
                AlertKind::AuditAnomaly,
            ],
        ))?;
    }
    config.save(vault_dir)?;
    let webhooks = limnium_core::notify::summarize_webhooks(&config.notifications);
    let source_rows: Vec<serde_json::Value> = config
        .sources
        .iter()
        .map(|source| {
            serde_json::json!({
                "path": source.path.to_string_lossy(),
                "tag": source.tag,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "preset": "local",
        "vault": vault_dir.to_string_lossy(),
        "vault_created": vault_created,
        "sources": source_rows,
        "rpo_secs": config.rpo_secs,
        "retention": config.retention,
        "notifications": {
            "webhooks": webhooks.len(),
            "webhooks_summary": webhooks,
        },
        "apfs_snapshot": config.apfs_snapshot,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-setup-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn init_vault_initializes_and_is_idempotent() {
        let root = temp_dir("init");
        let vault = root.join("vault");
        assert!(!vault_initialized(&vault));
        let report = init_vault(&vault, &[]).expect("init");
        assert_eq!(report["snapshots"], 0);
        assert!(vault_initialized(&vault));
        assert!(vault.join("vault.toml").is_file());
        // Second init keeps the existing config and does not re-key.
        let config_before = std::fs::read_to_string(vault.join("vault.toml")).expect("toml");
        let again = init_vault(&vault, &[]).expect("init again");
        assert!(again.get("key_recipients").is_none());
        assert_eq!(
            std::fs::read_to_string(vault.join("vault.toml")).expect("toml"),
            config_before
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn recipient_identity_creation_and_encryption_setup() {
        let root = temp_dir("encryption");
        let vault = root.join("vault");
        init_vault(&vault, &[]).expect("init");
        assert!(!encryption_enabled(&vault));
        assert!(!encryption_status(&vault).expect("status").enabled);

        let identity_path = root.join("keys").join("identity.json");
        let public = create_recipient_identity(&identity_path).expect("create identity");
        assert_eq!(public.len(), 64);
        assert!(identity_path.is_file());
        // Never clobber an existing identity.
        let err = create_recipient_identity(&identity_path).expect_err("exists");
        assert!(err.to_string().contains("already exists"), "{err}");

        let report = enable_encryption_with_identity_file(&vault, &identity_path).expect("enable");
        assert_eq!(report["initialized"], true);
        assert_eq!(report["added"], true);
        assert_eq!(report["recipients"], 1);
        assert_eq!(report["public_key"], public);
        assert!(encryption_enabled(&vault));
        let listing = encryption_status(&vault).expect("listing");
        assert!(listing.enabled);
        assert_eq!(listing.recipients.len(), 1);
        assert_eq!(listing.recipients[0].recipient, public);

        // daemon.json records the identity path for the daemon.
        let config = DaemonConfig::load(&vault).expect("config");
        assert_eq!(
            config.identity_key.as_deref(),
            Some(identity_path.as_path())
        );

        // Same identity again is an idempotent no-op.
        let again =
            enable_encryption_with_identity_file(&vault, &identity_path).expect("idempotent");
        assert_eq!(again["initialized"], false);
        assert_eq!(again["added"], false);
        assert_eq!(again["recipients"], 1);

        // A different identity cannot be added without an existing recipient.
        let other_path = root.join("keys").join("other.json");
        create_recipient_identity(&other_path).expect("other identity");
        let err = enable_encryption_with_identity_file(&vault, &other_path)
            .expect_err("different recipient refused");
        assert!(
            err.to_string().contains("already has encryption keys"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn init_vault_with_recipient_hex_wraps_the_master_key() {
        let root = temp_dir("init-recipient");
        let vault = root.join("vault");
        let identity_path = root.join("identity.json");
        let public = create_recipient_identity(&identity_path).expect("identity");
        let report =
            init_vault(&vault, std::slice::from_ref(&public)).expect("init with recipient");
        assert_eq!(report["key_recipients"], 1);
        assert_eq!(report["generation"], 1);
        let err = init_vault(&vault, &[public]).expect_err("already keyed");
        assert!(
            err.to_string().contains("already has encryption keys"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn signing_key_generation_and_config() {
        let root = temp_dir("signing");
        let vault = root.join("vault");
        init_vault(&vault, &[]).expect("init");
        let path = root.join("keys").join("signing.pem");
        let public = create_signing_identity(&path).expect("generate signing key");
        assert_eq!(public.len(), 64);
        let err = create_signing_identity(&path).expect_err("no clobber");
        assert!(err.to_string().contains("already exists"), "{err}");
        set_signing_key(&vault, &path).expect("set signing key");
        let config = DaemonConfig::load(&vault).expect("config");
        assert_eq!(config.signing_key.as_deref(), Some(path.as_path()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn schedule_update_adds_sources_and_rpo_and_validates() {
        let root = temp_dir("schedule");
        let vault = root.join("vault");
        let src_a = root.join("src-a");
        let src_b = root.join("src-b");
        std::fs::create_dir_all(&src_a).expect("src a");
        std::fs::create_dir_all(&src_b).expect("src b");
        // Uninitialized vault is refused.
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                rpo_secs: Some(300),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("not a vault");
        assert!(err.to_string().contains("not a Limnium vault"), "{err}");

        init_vault(&vault, &[]).expect("init");
        let config = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                rpo_secs: Some(900),
                source: Some(&src_a),
                ..ScheduleUpdate::default()
            },
        )
        .expect("update");
        assert_eq!(config.rpo_secs, 900);
        assert_eq!(config.sources.len(), 1);
        assert_eq!(
            config.sources[0].path,
            std::fs::canonicalize(&src_a).expect("canon")
        );
        let loaded = DaemonConfig::load(&vault).expect("reload");
        assert_eq!(loaded.rpo_secs, 900);
        assert_eq!(loaded.sources.len(), 1);

        // Add a second source; removing the last source is refused.
        apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                source: Some(&src_b),
                ..ScheduleUpdate::default()
            },
        )
        .expect("add second");
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                remove_source: Some(&src_a),
                ..ScheduleUpdate::default()
            },
        )
        .expect("remove first");
        assert_eq!(err.sources.len(), 1);
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                remove_source: Some(&src_b),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("cannot remove the last source");
        assert!(err.to_string().contains("last configured source"), "{err}");
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                remove_source: Some(&root.join("missing")),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("missing source");
        assert!(err.to_string().contains("source not configured"), "{err}");
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                rpo_secs: Some(0),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("zero rpo");
        assert!(err.to_string().contains("greater than zero"), "{err}");

        // Continuous sync config persists and can be disabled again.
        let on = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                continuous: Some(ContinuousSyncConfig::from_secs(15)),
                ..ScheduleUpdate::default()
            },
        )
        .expect("continuous on");
        assert!(on.continuous.enabled);
        assert_eq!(on.continuous.debounce_secs, 15);
        let loaded = DaemonConfig::load(&vault).expect("reload continuous");
        assert_eq!(loaded.continuous.debounce_secs, 15);
        let off = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                continuous: Some(ContinuousSyncConfig::disabled()),
                ..ScheduleUpdate::default()
            },
        )
        .expect("continuous off");
        assert!(!off.continuous.enabled);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_preset_initializes_sources_defaults_and_notifications() {
        let root = temp_dir("local-preset");
        let vault = root.join("vault");
        let home = root.join("home");
        std::fs::create_dir_all(home.join("Documents")).expect("documents");
        std::fs::create_dir_all(home.join("Pictures")).expect("pictures");
        // Desktop is absent: the preset only selects existing directories.
        let report = apply_local_preset(
            &vault,
            &LocalPresetOptions {
                home: Some(&home),
                sources: &[],
                rpo_secs: None,
                webhook: Some("http://alerts.local:9000/hook"),
            },
        )
        .expect("preset");
        assert_eq!(report["preset"], "local");
        assert_eq!(report["vault_created"], true);
        assert_eq!(report["rpo_secs"], LOCAL_PRESET_RPO_SECS);
        let sources: Vec<String> = report["sources"]
            .as_array()
            .expect("sources")
            .iter()
            .map(|source| source["path"].as_str().expect("path").to_string())
            .collect();
        assert_eq!(sources.len(), 2, "{sources:?}");
        assert!(sources[0].ends_with("Documents"), "{sources:?}");
        assert!(sources[1].ends_with("Pictures"), "{sources:?}");
        assert_eq!(report["retention"]["hourly"], 24);
        assert_eq!(report["retention"]["daily"], 7);
        assert_eq!(report["retention"]["keep_latest"], 3);
        assert_eq!(report["notifications"]["webhooks"], 1);
        // Webhook URL is redacted in reports; the token-bearing path is not echoed.
        let summary = report["notifications"]["webhooks_summary"].to_string();
        assert!(!summary.contains("/hook"), "{summary}");
        let config = DaemonConfig::load(&vault).expect("daemon config");
        assert_eq!(config.rpo_secs, LOCAL_PRESET_RPO_SECS);
        assert_eq!(config.sources.len(), 2);
        assert_eq!(config.notifications.webhooks.len(), 1);
        assert_eq!(config.retention, Some(default_local_retention()));
        // Re-running is idempotent (no duplicate sources) and preserves
        // explicit source overrides without touching the home probe.
        let explicit = root.join("explicit");
        std::fs::create_dir_all(&explicit).expect("explicit source");
        let again = apply_local_preset(
            &vault,
            &LocalPresetOptions {
                home: Some(&root.join("missing-home")),
                sources: std::slice::from_ref(&explicit),
                rpo_secs: Some(900),
                webhook: None,
            },
        )
        .expect("explicit preset");
        assert_eq!(again["vault_created"], false);
        assert_eq!(again["rpo_secs"], 900);
        let config = DaemonConfig::load(&vault).expect("daemon config");
        assert_eq!(config.sources.len(), 1);
        assert_eq!(
            config.sources[0].path,
            std::fs::canonicalize(&explicit).expect("canon")
        );

        // Missing sources are refused instead of silently doing nothing.
        let missing = apply_local_preset(
            &vault,
            &LocalPresetOptions {
                home: Some(&root.join("empty-home")),
                sources: &[],
                rpo_secs: None,
                webhook: None,
            },
        );
        assert!(missing.is_err());
        let err = apply_local_preset(
            &vault,
            &LocalPresetOptions {
                home: None,
                sources: std::slice::from_ref(&root.join("nope")),
                rpo_secs: None,
                webhook: None,
            },
        )
        .expect_err("missing explicit source");
        assert!(err.to_string().contains("not a directory"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn schedule_update_applies_global_and_per_source_exclusions() {
        use limnium_core::exclusions::ExclusionRules;

        let root = temp_dir("exclusions");
        let vault = root.join("vault");
        let src = root.join("src");
        std::fs::create_dir_all(&src).expect("src");
        init_vault(&vault, &[]).expect("init");
        apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                source: Some(&src),
                ..ScheduleUpdate::default()
            },
        )
        .expect("add source");

        let global = ExclusionRules {
            patterns: vec!["*.iso".into()],
            min_size: Some(10),
            max_size: Some(100),
        };
        let cfg = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                exclusions: Some(global.clone()),
                source_exclusions: Some((&src, ExclusionRules::from_patterns(["*.tmp"]))),
                ..ScheduleUpdate::default()
            },
        )
        .expect("exclusions");
        assert_eq!(cfg.exclusions, global);
        assert_eq!(cfg.sources[0].exclusions.patterns, vec!["*.tmp"]);
        let effective = cfg.exclusions_for(&cfg.sources[0]);
        assert_eq!(effective.patterns, vec!["*.iso", "*.tmp"]);
        assert_eq!(effective.min_size, Some(10));
        let loaded = DaemonConfig::load(&vault).expect("reload");
        assert_eq!(loaded.exclusions, global);
        assert_eq!(loaded.sources[0].exclusions.patterns, vec!["*.tmp"]);

        // Invalid rules and unknown sources are refused.
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                exclusions: Some(ExclusionRules::from_patterns(["/"])),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("root pattern");
        assert!(err.to_string().contains("whole source"), "{err}");
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                source_exclusions: Some((
                    &root.join("missing"),
                    ExclusionRules::from_patterns(["x"]),
                )),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("unconfigured source");
        assert!(err.to_string().contains("source not configured"), "{err}");

        // Clearing replaces both scopes with empty rules.
        let cleared = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                exclusions: Some(ExclusionRules::default()),
                source_exclusions: Some((&src, ExclusionRules::default())),
                ..ScheduleUpdate::default()
            },
        )
        .expect("clear");
        assert!(cleared.exclusions.is_empty());
        assert!(cleared.sources[0].exclusions.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn schedule_update_sets_and_clears_source_hooks() {
        let root = temp_dir("hooks");
        let vault = root.join("vault");
        let src = root.join("src");
        std::fs::create_dir_all(&src).expect("src");
        init_vault(&vault, &[]).expect("init");
        apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                source: Some(&src),
                ..ScheduleUpdate::default()
            },
        )
        .expect("add source");

        let hooks = crate::hooks::SourceHooks {
            pre: vec!["echo pre".to_string()],
            post: vec!["echo post".to_string()],
            post_on_failure: vec!["echo pof".to_string()],
            timeout_secs: Some(10),
            on_pre_failure: crate::hooks::PreFailurePolicy::Continue,
        };
        let cfg = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                hooks_update: Some(("src".to_string(), hooks.clone())),
                ..ScheduleUpdate::default()
            },
        )
        .expect("set hooks");
        assert_eq!(cfg.sources[0].hooks, hooks);
        let loaded = DaemonConfig::load(&vault).expect("reload");
        assert_eq!(loaded.sources[0].hooks, hooks);
        assert_eq!(loaded.hooks_for(&src, "other"), hooks);

        // Re-adding the source keeps its hooks.
        let cfg = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                source: Some(&src),
                ..ScheduleUpdate::default()
            },
        )
        .expect("re-add source");
        assert_eq!(cfg.sources[0].hooks, hooks);

        // Unknown sources and invalid hooks are refused.
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                hooks_update: Some(("missing".to_string(), hooks.clone())),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("unknown source");
        assert!(err.to_string().contains("source not configured"), "{err}");
        let err = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                hooks_update: Some((
                    "src".to_string(),
                    crate::hooks::SourceHooks {
                        timeout_secs: Some(0),
                        ..crate::hooks::SourceHooks::default()
                    },
                )),
                ..ScheduleUpdate::default()
            },
        )
        .expect_err("zero timeout");
        assert!(err.to_string().contains("at least 1"), "{err}");

        // Clearing stores empty hooks.
        let cfg = apply_schedule_update(
            &vault,
            &ScheduleUpdate {
                hooks_update: Some(("src".to_string(), crate::hooks::SourceHooks::default())),
                ..ScheduleUpdate::default()
            },
        )
        .expect("clear hooks");
        assert!(cfg.sources[0].hooks.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
