//! Bootable recovery orchestration (#93): a derived recovery plan,
//! a deterministic self-contained recovery kit, and kit verification.
//!
//! The plan is read-only: it never opens the vault's exclusive writer
//! lock (so it works while `limniumd` runs) and never contains key
//! material, tokens, or credential secret values — only the vault
//! path, snapshot-catalog summary, public key metadata, redacted
//! credential *references*, and concrete CLI commands.
//!
//! A recovery bundle is a directory holding copies of the `limnium`
//! and `limniumd` binaries, a generated `RECOVERY.md` runbook, the
//! redacted `recovery.json` plan, a `SHA256SUMS` manifest, and the
//! bare-metal `restore.sh` / `restore.ps1` scripts. Generation is
//! deterministic given the vault state and the input binaries (no
//! wall-clock timestamp is written).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cost::StorageClass;
use crate::error::{Result, VaultError};
use crate::provider_route::{ProviderConfig, ProviderTransport};
use crate::target::{redact_url, scheduled_provider_ids, TargetConfig, TargetKind};
use crate::vault::SnapshotEntry;
use crate::vaultkeys::VaultKeyStore;

/// Recovery plan / `recovery.json` schema version.
pub const RECOVERY_SCHEMA: u32 = 1;
pub const RECOVERY_JSON: &str = "recovery.json";
pub const RECOVERY_RUNBOOK: &str = "RECOVERY.md";
pub const RECOVERY_SUMS: &str = "SHA256SUMS";
pub const RESTORE_SH: &str = "restore.sh";
pub const RESTORE_PS1: &str = "restore.ps1";

/// Binary file names copied into a recovery bundle on this platform.
#[must_use]
pub fn bundle_binary_names() -> [&'static str; 2] {
    if cfg!(windows) {
        ["limnium.exe", "limniumd.exe"]
    } else {
        ["limnium", "limniumd"]
    }
}

const CORE_BUNDLE_FILES: &[&str] = &[RECOVERY_RUNBOOK, RECOVERY_JSON, RESTORE_SH, RESTORE_PS1];

/// Snapshot-catalog summary derived without opening the vault lock.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCatalog {
    pub snapshots: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_created_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_manifest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_logical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_regular_files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_created_ms: Option<u64>,
    /// Distinct snapshot source paths, sorted.
    #[serde(default)]
    pub sources: Vec<String>,
}

/// Public key metadata for one recipient (never key material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRecipient {
    pub recipient_id: String,
    pub public_key: String,
    pub generation: u64,
    pub created_ms: u64,
    pub wrap_algorithm: String,
}

/// Key metadata summary: public identifiers and configured-reference
/// booleans only. Envelope bytes, secret keys, and key paths never
/// appear.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeys {
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aead: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrap: Option<String>,
    #[serde(default)]
    pub recipients: Vec<RecoveryRecipient>,
    /// A recipient identity reference is configured in `daemon.json`
    /// (boolean only; the path is not copied).
    pub identity_key_configured: bool,
    /// A manifest signing key reference is configured in `daemon.json`
    /// (boolean only; the path is not copied).
    pub signing_key_configured: bool,
}

/// One configured target or provider endpoint, redacted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryTarget {
    pub id: String,
    /// `local-dir`, `http`, `s3`, `webdav`, or `serve`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default)]
    pub scheduled: bool,
    #[serde(default)]
    pub allow_archive: bool,
    /// Redacted credential reference label (env var name or
    /// `file:<redacted>`); never a secret value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
}

/// Concrete bare-metal recovery commands for this vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCommands {
    pub snapshots: String,
    pub status: String,
    pub restore_latest: String,
    pub restore_subtree: String,
    pub sync_to_latest: String,
    pub verify_latest: String,
    pub drill_latest: String,
    pub key_list: String,
}

/// The complete bootable-recovery plan derived from vault state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPlan {
    pub schema: u32,
    pub vault_path: String,
    pub catalog: RecoveryCatalog,
    pub keys: RecoveryKeys,
    pub targets: Vec<RecoveryTarget>,
    pub scheduled_providers: Vec<String>,
    pub commands: RecoveryCommands,
    #[serde(default)]
    pub warnings: Vec<String>,
}

fn load_catalog_readonly(vault_dir: &Path) -> Result<Vec<SnapshotEntry>> {
    let path = vault_dir.join("catalog.json");
    if !path.is_file() {
        return Err(VaultError::NotAVault(
            vault_dir.to_string_lossy().to_string(),
        ));
    }
    // `load_catalog` reads plaintext catalogs unchanged and fails with a
    // clear missing-identity error for sealed catalogs (#253).
    let catalog = crate::multihost::load_catalog(vault_dir)?;
    Ok(catalog.snapshots)
}

fn catalog_summary(snapshots: &[SnapshotEntry]) -> RecoveryCatalog {
    let mut sorted: Vec<&SnapshotEntry> = snapshots.iter().collect();
    sorted.sort_by_key(|entry| entry.seq);
    let latest = sorted.last().copied();
    let oldest = sorted.first().copied();
    let sources: BTreeSet<String> = snapshots
        .iter()
        .filter(|entry| !entry.source.is_empty())
        .map(|entry| entry.source.clone())
        .collect();
    RecoveryCatalog {
        snapshots: snapshots.len(),
        latest_seq: latest.map(|entry| entry.seq),
        latest_created_ms: latest.map(|entry| entry.created_ms),
        latest_tag: latest.map(|entry| entry.tag.clone()),
        latest_manifest: latest.map(|entry| entry.manifest.clone()),
        latest_logical_bytes: latest.map(|entry| entry.logical_bytes),
        latest_regular_files: latest.map(|entry| entry.regular_files),
        oldest_created_ms: oldest.map(|entry| entry.created_ms),
        sources: sources.into_iter().collect(),
    }
}

fn daemon_key_flags(vault_dir: &Path, warnings: &mut Vec<String>) -> (bool, bool) {
    let path = vault_dir.join("daemon.json");
    if !path.is_file() {
        return (false, false);
    }
    match fs::read_to_string(&path)
        .map_err(|error| error.to_string())
        .and_then(|text| {
            serde_json::from_str::<serde_json::Value>(&text).map_err(|e| e.to_string())
        }) {
        Ok(value) => (
            value.get("identity_key").is_some_and(|v| !v.is_null()),
            value.get("signing_key").is_some_and(|v| !v.is_null()),
        ),
        Err(error) => {
            warnings.push(format!("daemon.json unreadable for key metadata: {error}"));
            (false, false)
        }
    }
}

fn key_metadata(
    vault_dir: &Path,
    warnings: &mut Vec<String>,
    identity_key_configured: bool,
    signing_key_configured: bool,
) -> RecoveryKeys {
    let listing = match VaultKeyStore::new(vault_dir).list() {
        Ok(listing) => listing,
        Err(error) => {
            warnings.push(format!("vault key metadata unreadable: {error}"));
            return RecoveryKeys {
                identity_key_configured,
                signing_key_configured,
                ..RecoveryKeys::default()
            };
        }
    };
    let mut recipients: Vec<RecoveryRecipient> = listing
        .recipients
        .into_iter()
        .map(|recipient| RecoveryRecipient {
            recipient_id: recipient.recipient_id,
            public_key: recipient.recipient,
            generation: recipient.generation,
            created_ms: recipient.created_ms,
            wrap_algorithm: recipient.wrap_algorithm,
        })
        .collect();
    recipients.sort_by(|a, b| a.recipient_id.cmp(&b.recipient_id));
    RecoveryKeys {
        encrypted: listing.enabled,
        generation: listing.generation,
        aead: listing.aead,
        key_wrap: listing.key_wrap,
        recipients,
        identity_key_configured,
        signing_key_configured,
    }
}

fn provider_credential_ref(transport: &ProviderTransport) -> Option<String> {
    let mut refs: Vec<String> = Vec::new();
    match transport {
        ProviderTransport::LocalDir { .. } | ProviderTransport::Http { .. } => return None,
        ProviderTransport::S3(s3) => {
            refs.push(format!("env:{}", s3.credentials.access_key_env));
            refs.push(format!("env:{}", s3.credentials.secret_key_env));
            if let Some(env) = &s3.credentials.session_token_env {
                refs.push(format!("env:{env}"));
            }
            if let Some(path) = &s3.credentials.credentials_file {
                refs.push(file_ref_redacted(path));
            }
        }
        ProviderTransport::WebDav(webdav) => {
            refs.push(format!("env:{}", webdav.credentials.username_env));
            refs.push(format!("env:{}", webdav.credentials.password_env));
            if let Some(path) = &webdav.credentials.credentials_file {
                refs.push(file_ref_redacted(path));
            }
        }
        ProviderTransport::Dropbox(dropbox) => {
            refs.push(redact_credential_ref(&dropbox.token_ref));
            if let Some(secret) = &dropbox.client_secret_ref {
                refs.push(redact_credential_ref(secret));
            }
        }
        ProviderTransport::GoogleDrive(drive) => {
            refs.push(redact_credential_ref(&drive.token_ref));
            if let Some(secret) = &drive.client_secret_ref {
                refs.push(redact_credential_ref(secret));
            }
        }
        ProviderTransport::OneDrive(onedrive) => {
            refs.push(redact_credential_ref(&onedrive.token_ref));
            if let Some(secret) = &onedrive.client_secret_ref {
                refs.push(redact_credential_ref(secret));
            }
        }
        ProviderTransport::Sftp(sftp) => {
            for reference in [
                sftp.password_ref.as_deref(),
                sftp.key_ref.as_deref(),
                sftp.key_passphrase_ref.as_deref(),
                sftp.key_cert_ref.as_deref(),
                sftp.known_hosts_ref.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                refs.push(redact_credential_ref(reference));
            }
        }
        ProviderTransport::Smb(smb) => {
            refs.push(redact_credential_ref(&smb.password_ref));
        }
        ProviderTransport::Gcs(gcs) => {
            refs.push(redact_credential_ref(&gcs.credentials.credentials_ref));
            if let Some(subject) = &gcs.credentials.subject_token_ref {
                refs.push(redact_credential_ref(subject));
            }
        }
        ProviderTransport::Azure(azure) => {
            if let Some(secret) = &azure.credentials.client_secret_ref {
                refs.push(redact_credential_ref(secret));
            }
            if let Some(sas) = &azure.credentials.sas_ref {
                refs.push(redact_credential_ref(sas));
            }
        }
    }
    if refs.is_empty() {
        None
    } else {
        Some(refs.join(","))
    }
}

fn file_ref_redacted(path: &Path) -> String {
    let _ = path;
    "file:<redacted>".to_string()
}

fn redact_credential_ref(reference: &str) -> String {
    if reference.starts_with("env:") {
        reference.to_string()
    } else if reference.starts_with("file:") {
        "file:<redacted>".to_string()
    } else {
        "<redacted>".to_string()
    }
}

#[allow(clippy::too_many_lines)]
fn provider_targets(
    vault_dir: &Path,
    scheduled: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, RecoveryTarget> {
    let mut targets = BTreeMap::new();
    match ProviderConfig::load(vault_dir) {
        Ok(config) => {
            for endpoint in &config.providers {
                let (kind, endpoint_redacted) = match &endpoint.transport {
                    ProviderTransport::LocalDir { root } => {
                        ("local-dir".to_string(), Some(root.display().to_string()))
                    }
                    ProviderTransport::Http { base_url, .. } => {
                        ("http".to_string(), Some(redact_url(base_url)))
                    }
                    ProviderTransport::S3(s3) => ("s3".to_string(), Some(redact_url(&s3.endpoint))),
                    ProviderTransport::WebDav(webdav) => {
                        ("webdav".to_string(), Some(redact_url(&webdav.endpoint)))
                    }
                    ProviderTransport::Dropbox(dropbox) => {
                        ("dropbox".to_string(), Some(redact_url(&dropbox.api_base)))
                    }
                    ProviderTransport::GoogleDrive(drive) => (
                        "google-drive".to_string(),
                        Some(redact_url(&drive.drive_base)),
                    ),
                    ProviderTransport::OneDrive(onedrive) => (
                        "onedrive".to_string(),
                        Some(redact_url(&onedrive.graph_base)),
                    ),
                    ProviderTransport::Sftp(sftp) => (
                        "sftp".to_string(),
                        Some(format!("{}@{}:{}", sftp.username, sftp.host, sftp.port)),
                    ),
                    ProviderTransport::Smb(smb) => (
                        "smb".to_string(),
                        Some(format!(
                            "{}@{}:{}/{}",
                            smb.username, smb.host, smb.port, smb.share
                        )),
                    ),
                    ProviderTransport::Gcs(gcs) => (
                        "gcs".to_string(),
                        Some(format!(
                            "{} (bucket {})",
                            redact_url(&gcs.endpoint),
                            gcs.bucket
                        )),
                    ),
                    ProviderTransport::Azure(azure) => (
                        "azure".to_string(),
                        Some(format!(
                            "{} (container {})",
                            redact_url(&azure.endpoint),
                            azure.container
                        )),
                    ),
                };
                targets.insert(
                    endpoint.id.clone(),
                    RecoveryTarget {
                        id: endpoint.id.clone(),
                        kind,
                        endpoint_redacted,
                        storage_class: endpoint.storage_class.map(storage_class_name),
                        scheduled: scheduled.contains(&endpoint.id),
                        allow_archive: config.allow_archive,
                        credential_ref: provider_credential_ref(&endpoint.transport),
                    },
                );
            }
        }
        Err(error) => warnings.push(format!("providers.json unreadable: {error}")),
    }
    match TargetConfig::load(vault_dir) {
        Ok(config) => {
            for target in config.targets {
                if targets.contains_key(&target.id) {
                    continue;
                }
                let scheduled_flag = scheduled.contains(&target.id) || target.scheduled;
                let (kind, endpoint, credential_ref) = match &target.kind {
                    TargetKind::LocalVolume { root } => (
                        "local-dir".to_string(),
                        Some(root.display().to_string()),
                        None,
                    ),
                    TargetKind::Serve { url, token_ref, .. } => (
                        "serve".to_string(),
                        Some(redact_url(url)),
                        token_ref.as_deref().map(redact_credential_ref),
                    ),
                };
                targets.insert(
                    target.id.clone(),
                    RecoveryTarget {
                        id: target.id,
                        kind,
                        endpoint_redacted: endpoint,
                        storage_class: None,
                        scheduled: scheduled_flag,
                        allow_archive: false,
                        credential_ref,
                    },
                );
            }
        }
        Err(error) => warnings.push(format!("targets.json unreadable: {error}")),
    }
    targets
}

fn storage_class_name(class: StorageClass) -> String {
    class.as_str().to_string()
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | ':' | '@' | '+' | '=')
        })
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn build_commands(vault_path: &str, latest_seq: Option<u64>, encrypted: bool) -> RecoveryCommands {
    let vault = shell_quote(vault_path);
    let seq = latest_seq.map_or_else(|| "<latest-seq>".to_string(), |seq| seq.to_string());
    let identity = if encrypted {
        " --identity <identity-file>"
    } else {
        ""
    };
    let prefix = format!("limnium --vault {vault}{identity}");
    let plain_prefix = format!("limnium --vault {vault}");
    RecoveryCommands {
        snapshots: format!("{plain_prefix} snapshots"),
        status: format!("{plain_prefix} status"),
        restore_latest: format!("{prefix} restore {seq} --to <restore-dir>"),
        restore_subtree: format!(
            "{prefix} restore {seq} --path <path-in-snapshot> --to <restore-dir>"
        ),
        sync_to_latest: format!("{prefix} sync --from {seq} --to <newer-seq> <restore-dir>"),
        verify_latest: format!("{plain_prefix} verify --seq {seq}"),
        drill_latest: format!("{prefix} drill {seq}"),
        key_list: format!("{plain_prefix} key list"),
    }
}

/// Derive the recovery plan from vault state (read-only; no vault
/// writer lock, no secrets).
pub fn plan_recovery(vault_dir: &Path) -> Result<RecoveryPlan> {
    let snapshots = load_catalog_readonly(vault_dir)?;
    let mut warnings = Vec::new();
    let catalog = catalog_summary(&snapshots);
    if catalog.snapshots == 0 {
        warnings.push("vault has no snapshots yet: restore commands use <latest-seq>".to_string());
    }
    let (identity_key_configured, signing_key_configured) =
        daemon_key_flags(vault_dir, &mut warnings);
    let keys = key_metadata(
        vault_dir,
        &mut warnings,
        identity_key_configured,
        signing_key_configured,
    );
    if keys.encrypted && keys.recipients.is_empty() {
        warnings.push(
            "vault is encrypted but no recipient public key is recorded; recover with an \
             offline identity file via --identity"
                .to_string(),
        );
    }
    let scheduled_providers = scheduled_provider_ids(vault_dir);
    let scheduled_set: BTreeSet<String> = scheduled_providers.iter().cloned().collect();
    let targets = provider_targets(vault_dir, &scheduled_set, &mut warnings);
    let targets: Vec<RecoveryTarget> = targets.into_values().collect();
    let vault_path = vault_dir.to_string_lossy().to_string();
    let commands = build_commands(&vault_path, catalog.latest_seq, keys.encrypted);
    Ok(RecoveryPlan {
        schema: RECOVERY_SCHEMA,
        vault_path,
        catalog,
        keys,
        targets,
        scheduled_providers,
        commands,
        warnings,
    })
}

/// Render the human `RECOVERY.md` runbook from a plan.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_recovery_markdown(plan: &RecoveryPlan) -> String {
    let mut out = String::new();
    out.push_str("# Limnium recovery kit\n\n");
    out.push_str("This kit restores a Limnium vault after disk loss or a bare-metal reinstall.\n");
    out.push_str("It contains the `limnium`/`limniumd` binaries, this runbook, a redacted\n");
    out.push_str("`recovery.json` plan, `SHA256SUMS`, and `restore.sh` / `restore.ps1`.\n");
    out.push_str("It never contains vault bytes, key material, or credentials.\n\n");
    out.push_str("## Vault\n\n");
    let _ = writeln!(out, "- Vault path: `{}`", plan.vault_path);
    let _ = writeln!(out, "- Snapshots: {}", plan.catalog.snapshots);
    if let Some(seq) = plan.catalog.latest_seq {
        let _ = writeln!(
            out,
            "- Latest snapshot: #{} (tag `{}`, {} file(s), {} logical bytes, created {} ms)",
            seq,
            plan.catalog.latest_tag.as_deref().unwrap_or("?"),
            plan.catalog.latest_regular_files.unwrap_or(0),
            plan.catalog.latest_logical_bytes.unwrap_or(0),
            plan.catalog.latest_created_ms.unwrap_or(0),
        );
    } else {
        out.push_str("- Latest snapshot: none yet\n");
    }
    if !plan.catalog.sources.is_empty() {
        out.push_str("- Snapshot sources:\n");
        for source in &plan.catalog.sources {
            let _ = writeln!(out, "  - `{source}`");
        }
    }
    out.push_str("\n## Keys and secrets\n\n");
    if plan.keys.encrypted {
        let _ = writeln!(
            out,
            "- Encryption: enabled (generation {}, {}, {})",
            plan.keys
                .generation
                .map_or_else(|| "?".to_string(), |g| g.to_string()),
            plan.keys.aead.as_deref().unwrap_or("?"),
            plan.keys.key_wrap.as_deref().unwrap_or("?"),
        );
        out.push_str("- Recipients (public identifiers only):\n");
        for recipient in &plan.keys.recipients {
            let _ = writeln!(
                out,
                "  - id `{}` · public key `{}` · generation {}",
                recipient.recipient_id, recipient.public_key, recipient.generation
            );
        }
        out.push_str(
            "- This kit does NOT contain the recipient identity (secret key). Keep an offline\n  \
             copy of the identity file and pass it with `--identity <identity-file>` (or\n  \
             `LIMNIUM_IDENTITY` for `restore.sh`). Without it an encrypted vault cannot be\n  \
             restored — that is the point of client-side encryption.\n",
        );
    } else {
        out.push_str("- Encryption: not enabled (no key file in the vault)\n");
    }
    let _ = writeln!(
        out,
        "- Daemon key references configured: identity={}, signing={} (paths redacted)\n",
        plan.keys.identity_key_configured, plan.keys.signing_key_configured
    );
    out.push_str("## Targets and providers\n\n");
    if plan.targets.is_empty() {
        out.push_str("No provider or network targets are configured (local vault only).\n\n");
    } else {
        for target in &plan.targets {
            let credential = target
                .credential_ref
                .as_deref()
                .map_or_else(String::new, |r| format!(" · credential `{r}`"));
            let _ = writeln!(
                out,
                "- `{}` · {} · endpoint `{}`{} · scheduled={} · allow_archive={}",
                target.id,
                target.kind,
                target.endpoint_redacted.as_deref().unwrap_or("-"),
                credential,
                target.scheduled,
                target.allow_archive,
            );
        }
        out.push('\n');
    }
    out.push_str("## Bare-metal recovery steps\n\n");
    out.push_str(
        "1. Verify the kit contents against `SHA256SUMS` (run `restore.sh`; it verifies first):\n\n",
    );
    out.push_str("   ```sh\n   shasum -a 256 -c SHA256SUMS\n   ```\n\n");
    out.push_str("2. Make the copied binary executable if the copy lost its mode:\n\n");
    out.push_str("   ```sh\n   chmod +x limnium limniumd restore.sh\n   ```\n\n");
    out.push_str("3. Make the vault reachable at the recorded path (copy it back from the\n");
    out.push_str("   provider/network target, or mount the volume):\n\n");
    let _ = writeln!(out, "   ```\n   {}\n   ```\n", plan.vault_path);
    if plan.keys.encrypted {
        out.push_str("4. Have the recipient identity file available offline and point\n");
        out.push_str("   `LIMNIUM_IDENTITY` at it (never copy key material into this kit).\n\n");
    } else {
        out.push_str("4. No encryption identity is required for this vault.\n\n");
    }
    out.push_str("5. Restore the latest snapshot (or set `LIMNIUM_SEQ` to another sequence):\n\n");
    let _ = writeln!(
        out,
        "   ```sh\n   {}\n   ```\n",
        plan.commands.restore_latest
    );
    out.push_str("6. Bring an older restored tree up to a newer snapshot without re-copying\n");
    out.push_str("   unchanged files:\n\n");
    let _ = writeln!(
        out,
        "   ```sh\n   {}\n   ```\n",
        plan.commands.sync_to_latest
    );
    out.push_str("7. Verify the restored data and run a restore drill:\n\n");
    let _ = writeln!(
        out,
        "   ```sh\n   {}\n   {}\n   ```\n",
        plan.commands.verify_latest, plan.commands.drill_latest
    );
    out.push_str("8. On Windows run the PowerShell equivalent:\n\n");
    out.push_str("   ```powershell\n   .\\restore.ps1\n   ```\n\n");
    out.push_str("## Platform notes and limits\n\n");
    out.push_str("- `restore.sh` defaults `VAULT_DIR`, `SEQ`, `LIMNIUM_BIN`, `RESTORE_DIR`, and\n");
    out.push_str("  `LIMNIUM_IDENTITY` to the recorded values; override them via environment\n");
    out.push_str("  variables for a different mount point or sequence.\n");
    out.push_str("- Limnium restores files; reinstalling the OS/bootloader is a separate step\n");
    out.push_str(
        "  (boot macOS Recovery / Windows installation media first, then run this kit).\n",
    );
    out.push_str("- On macOS the opt-in APFS local-snapshot hook (`--apfs-snapshot`) captures a\n");
    out.push_str("  consistent filesystem point-in-time before a snapshot; it is not required\n");
    out.push_str("  for a recovery and does not replace the vault.\n");
    out.push_str(
        "- Remote providers/targets can serve bytes for a restore, but this kit ships no\n",
    );
    out.push_str("  credentials: configure the provider credential references on the new host.\n");
    if !plan.warnings.is_empty() {
        out.push_str("\n## Warnings\n\n");
        for warning in &plan.warnings {
            let _ = writeln!(out, "- {warning}");
        }
    }
    out
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn render_restore_sh(plan: &RecoveryPlan) -> String {
    let bin = bundle_binary_names()[0];
    let seq = plan
        .catalog
        .latest_seq
        .map_or_else(|| "<latest-seq>".to_string(), |seq| seq.to_string());
    let mut out = String::new();
    out.push_str("#!/bin/sh\n");
    out.push_str(
        "# Limnium bare-metal recovery script (generated by `limnium recovery bundle`).\n",
    );
    out.push_str("# Verifies the kit, restores snapshot $SEQ into $RESTORE_DIR, then verifies.\n");
    out.push_str("set -eu\n");
    out.push_str("SCRIPT_DIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n");
    let _ = writeln!(
        out,
        "DEFAULT_VAULT={}\nVAULT_DIR=${{LIMNIUM_VAULT:-$DEFAULT_VAULT}}",
        sh_quote(&plan.vault_path)
    );
    out.push_str("RESTORE_DIR=${LIMNIUM_RESTORE_DIR:-\"$SCRIPT_DIR/restored\"}\n");
    let _ = writeln!(
        out,
        "DEFAULT_SEQ={}\nSEQ=${{LIMNIUM_SEQ:-$DEFAULT_SEQ}}",
        sh_quote(&seq)
    );
    let _ = writeln!(
        out,
        "DEFAULT_LIMNIUM=\"$SCRIPT_DIR/{}\"\nLIMNIUM=${{LIMNIUM_BIN:-$DEFAULT_LIMNIUM}}",
        sh_quote(bin)
    );
    out.push_str("if [ ! -x \"$LIMNIUM\" ]; then chmod +x \"$LIMNIUM\" 2>/dev/null || true; fi\n");
    out.push_str("if [ ! -x \"$LIMNIUM\" ]; then\n  echo \"error: limnium binary is not executable: $LIMNIUM\" >&2\n  exit 1\nfi\n");
    out.push_str("# 1. Verify the kit checksums (tamper check before running anything).\n");
    out.push_str("if command -v shasum >/dev/null 2>&1; then\n  (cd \"$SCRIPT_DIR\" && shasum -a 256 -c SHA256SUMS)\nelif command -v sha256sum >/dev/null 2>&1; then\n  (cd \"$SCRIPT_DIR\" && sha256sum -c SHA256SUMS)\nelse\n  echo \"warning: no SHA-256 checker found; skipping checksum verification\" >&2\nfi\n");
    out.push_str("if [ \"$SEQ\" = \"<latest-seq>\" ]; then\n  echo \"error: set LIMNIUM_SEQ to the snapshot sequence number to restore (snapshot catalog had no snapshot at kit creation)\" >&2\n  exit 2\nfi\n");
    out.push_str("if [ ! -d \"$VAULT_DIR\" ]; then\n  echo \"error: vault not found at $VAULT_DIR — restore the vault directory or set LIMNIUM_VAULT\" >&2\n  exit 1\nfi\n");
    out.push_str("# 2. Restore the selected snapshot.\n");
    if plan.keys.encrypted {
        out.push_str("IDENTITY=${LIMNIUM_IDENTITY:-}\n");
        out.push_str("if [ -z \"$IDENTITY\" ]; then\n  echo \"error: this vault is encrypted; set LIMNIUM_IDENTITY to the recipient identity file\" >&2\n  exit 1\nfi\n");
        out.push_str("if [ ! -f \"$IDENTITY\" ]; then\n  echo \"error: identity file not found: $IDENTITY\" >&2\n  exit 1\nfi\n");
        out.push_str("set -- \"$LIMNIUM\" --vault \"$VAULT_DIR\" --identity \"$IDENTITY\" restore \"$SEQ\" --to \"$RESTORE_DIR\"\n");
    } else {
        out.push_str(
            "set -- \"$LIMNIUM\" --vault \"$VAULT_DIR\" restore \"$SEQ\" --to \"$RESTORE_DIR\"\n",
        );
    }
    out.push_str("\"$@\"\n");
    out.push_str("# 3. Verify the restored drops and run a restore drill.\n");
    out.push_str("\"$LIMNIUM\" --vault \"$VAULT_DIR\" verify --seq \"$SEQ\"\n");
    if plan.keys.encrypted {
        out.push_str("if [ -n \"${IDENTITY:-}\" ]; then\n  \"$LIMNIUM\" --vault \"$VAULT_DIR\" --identity \"$IDENTITY\" drill \"$SEQ\"\nelse\n  \"$LIMNIUM\" --vault \"$VAULT_DIR\" drill \"$SEQ\"\nfi\n");
    } else {
        out.push_str("\"$LIMNIUM\" --vault \"$VAULT_DIR\" drill \"$SEQ\"\n");
    }
    out.push_str("echo \"recovery complete: snapshot $SEQ restored to $RESTORE_DIR\"\n");
    out
}

fn render_restore_ps1(plan: &RecoveryPlan) -> String {
    let bin = bundle_binary_names()[0];
    let seq = plan
        .catalog
        .latest_seq
        .map_or_else(|| "<latest-seq>".to_string(), |seq| seq.to_string());
    let mut out = String::new();
    out.push_str("# Limnium bare-metal recovery script (Windows PowerShell, generated).\n");
    out.push_str("$ErrorActionPreference = 'Stop'\n");
    out.push_str("$BundleDir = Split-Path -Parent $MyInvocation.MyCommand.Path\n");
    let _ = writeln!(
        out,
        "$VaultDir = if ($env:LIMNIUM_VAULT) {{ $env:LIMNIUM_VAULT }} else {{ {} }}",
        ps_quote(&plan.vault_path)
    );
    out.push_str("$RestoreDir = if ($env:LIMNIUM_RESTORE_DIR) { $env:LIMNIUM_RESTORE_DIR } else { Join-Path $BundleDir 'restored' }\n");
    let _ = writeln!(
        out,
        "$Seq = if ($env:LIMNIUM_SEQ) {{ $env:LIMNIUM_SEQ }} else {{ {} }}",
        ps_quote(&seq)
    );
    let _ = writeln!(
        out,
        "$Limnium = if ($env:LIMNIUM_BIN) {{ $env:LIMNIUM_BIN }} else {{ Join-Path $BundleDir {} }}",
        ps_quote(bin)
    );
    out.push_str("# 1. Verify SHA256SUMS before running anything.\n");
    out.push_str(
        "foreach ($line in (Get-Content -LiteralPath (Join-Path $BundleDir 'SHA256SUMS'))) {\n",
    );
    out.push_str("  if (-not $line.Trim()) { continue }\n");
    out.push_str("  $parts = $line.Trim() -split '\\s+', 2\n");
    out.push_str("  $expected = $parts[0].ToLower()\n");
    out.push_str("  $name = $parts[1].TrimStart('*').Trim()\n");
    out.push_str("  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $BundleDir $name)).Hash.ToLower()\n");
    out.push_str("  if ($actual -ne $expected) { throw \"checksum mismatch: $name\" }\n");
    out.push_str("}\n");
    out.push_str("if ($Seq -eq '<latest-seq>') { throw 'Set LIMNIUM_SEQ to the snapshot sequence number to restore' }\n");
    out.push_str("if (-not (Test-Path -LiteralPath $VaultDir -PathType Container)) { throw \"vault not found at $VaultDir — set LIMNIUM_VAULT\" }\n");
    out.push_str("# 2. Restore, verify, drill.\n");
    if plan.keys.encrypted {
        out.push_str("$Identity = $env:LIMNIUM_IDENTITY\n");
        out.push_str("if (-not $Identity) { throw 'this vault is encrypted: set LIMNIUM_IDENTITY to the recipient identity file' }\n");
        out.push_str(
            "& $Limnium --vault $VaultDir --identity $Identity restore $Seq --to $RestoreDir\n",
        );
        out.push_str("& $Limnium --vault $VaultDir verify --seq $Seq\n");
        out.push_str("& $Limnium --vault $VaultDir --identity $Identity drill $Seq\n");
    } else {
        out.push_str("& $Limnium --vault $VaultDir restore $Seq --to $RestoreDir\n");
        out.push_str("& $Limnium --vault $VaultDir verify --seq $Seq\n");
        out.push_str("& $Limnium --vault $VaultDir drill $Seq\n");
    }
    out.push_str("Write-Host \"recovery complete: snapshot $Seq restored to $RestoreDir\"\n");
    out
}

/// Options for [`write_recovery_bundle`].
#[derive(Clone, Debug, Default)]
pub struct BundleOptions {
    /// Directory containing `limnium`/`limniumd` (default: the
    /// current executable's directory).
    pub bin_dir: Option<PathBuf>,
    /// Overwrite a non-empty destination even when it is not a
    /// previously generated recovery bundle.
    pub force: bool,
}

/// One file written into a recovery bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Result of `limnium recovery bundle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBundleReport {
    pub bundle: String,
    pub vault: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_seq: Option<u64>,
    pub files: Vec<BundleFile>,
    pub checksums: String,
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex(hasher.finalize().as_slice()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_bundle_file(dest: &Path, name: &str, bytes: &[u8], executable: bool) -> Result<()> {
    let path = dest.join(name);
    if path.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "recovery bundle path is a directory: {}",
            path.display()
        )));
    }
    fs::write(&path, bytes)?;
    if executable {
        set_executable(&path)?;
    }
    Ok(())
}

fn is_previous_bundle(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let [bin, daemon] = bundle_binary_names();
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            return false;
        };
        names.push(name);
    }
    let has_markers = names.iter().any(|name| name == RECOVERY_JSON)
        && names.iter().any(|name| name == RECOVERY_SUMS);
    let only_ours = names.iter().all(|name| {
        CORE_BUNDLE_FILES.contains(&name.as_str())
            || name == RECOVERY_SUMS
            || name == bin
            || name == daemon
    });
    has_markers && only_ours
}

/// Write a deterministic, self-contained recovery kit into `bundle_dir`.
/// A non-empty destination is refused unless it is a previously
/// generated recovery bundle (safe to refresh) or `options.force` is
/// set. Only bundle-owned files are written/overwritten.
pub fn write_recovery_bundle(
    vault_dir: &Path,
    bundle_dir: &Path,
    options: &BundleOptions,
) -> Result<RecoveryBundleReport> {
    let plan = plan_recovery(vault_dir)?;
    let bin_dir = if let Some(dir) = &options.bin_dir {
        dir.clone()
    } else {
        let exe = std::env::current_exe().map_err(|error| {
            VaultError::InvalidInput(format!(
                "cannot locate the current executable to copy the binaries: {error}"
            ))
        })?;
        exe.parent().map(Path::to_path_buf).ok_or_else(|| {
            VaultError::InvalidInput(format!(
                "current executable has no parent directory: {}",
                exe.display()
            ))
        })?
    };
    let binaries = bundle_binary_names();
    let mut binary_sources: Vec<(String, PathBuf)> = Vec::new();
    for name in binaries {
        let source = bin_dir.join(name);
        if !source.is_file() {
            return Err(VaultError::InvalidInput(format!(
                "recovery kit binary not found: {} (pass --bin-dir with `limnium` and `limniumd`)",
                source.display()
            )));
        }
        binary_sources.push((name.to_string(), source));
    }

    if bundle_dir.exists() {
        if !bundle_dir.is_dir() {
            return Err(VaultError::NotADirectory(bundle_dir.display().to_string()));
        }
        let non_empty = fs::read_dir(bundle_dir)?.next().is_some();
        if non_empty && !is_previous_bundle(bundle_dir) && !options.force {
            return Err(VaultError::InvalidInput(format!(
                "recovery bundle destination is not empty: {} (choose an empty directory, or \
                 refresh a previous recovery kit)",
                bundle_dir.display()
            )));
        }
    } else {
        fs::create_dir_all(bundle_dir)?;
    }

    for (name, source) in &binary_sources {
        let target = bundle_dir.join(name);
        if target.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "recovery bundle path is a directory: {}",
                target.display()
            )));
        }
        fs::copy(source, &target)?;
        set_executable(&target)?;
    }

    let mut json = serde_json::to_string_pretty(&plan)?;
    json.push('\n');
    write_bundle_file(bundle_dir, RECOVERY_JSON, json.as_bytes(), false)?;

    let runbook = render_recovery_markdown(&plan);
    write_bundle_file(bundle_dir, RECOVERY_RUNBOOK, runbook.as_bytes(), false)?;

    let restore_sh = render_restore_sh(&plan);
    write_bundle_file(bundle_dir, RESTORE_SH, restore_sh.as_bytes(), true)?;

    let restore_ps1 = render_restore_ps1(&plan);
    write_bundle_file(bundle_dir, RESTORE_PS1, restore_ps1.as_bytes(), false)?;

    let mut names: Vec<String> = CORE_BUNDLE_FILES
        .iter()
        .map(|name| (*name).to_string())
        .chain(binary_sources.iter().map(|(name, _)| name.clone()))
        .collect();
    names.sort();
    let mut files: Vec<BundleFile> = Vec::with_capacity(names.len());
    let mut sums = String::new();
    for name in &names {
        let path = bundle_dir.join(name);
        let bytes = fs::metadata(&path)?.len();
        let sha256 = sha256_file(&path)?;
        let _ = writeln!(sums, "{sha256}  {name}");
        files.push(BundleFile {
            name: name.clone(),
            bytes,
            sha256,
        });
    }
    write_bundle_file(bundle_dir, RECOVERY_SUMS, sums.as_bytes(), false)?;
    files.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(RecoveryBundleReport {
        bundle: bundle_dir.to_string_lossy().to_string(),
        vault: plan.vault_path.clone(),
        latest_seq: plan.catalog.latest_seq,
        files,
        checksums: RECOVERY_SUMS.to_string(),
    })
}

/// One per-file verification row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFileCheck {
    pub name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
}

/// Outcome of `limnium recovery verify <bundle-dir>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerification {
    pub bundle: String,
    pub ok: bool,
    pub files_checked: usize,
    pub files_ok: usize,
    #[serde(default)]
    pub missing: Vec<String>,
    #[serde(default)]
    pub mismatches: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub files: Vec<BundleFileCheck>,
}

fn parse_sha256sums(text: &str, errors: &mut Vec<String>) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((hash, rest)) = trimmed.split_once(char::is_whitespace) else {
            errors.push(format!("SHA256SUMS line {}: malformed entry", index + 1));
            continue;
        };
        let hash = hash.trim().to_ascii_lowercase();
        let name = rest.trim_start().trim_start_matches('*').trim();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            errors.push(format!(
                "SHA256SUMS line {}: invalid SHA-256 digest",
                index + 1
            ));
            continue;
        }
        if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." {
            errors.push(format!("SHA256SUMS line {}: invalid file name", index + 1));
            continue;
        }
        if entries.insert(name.to_string(), hash).is_some() {
            errors.push(format!("SHA256SUMS: duplicate entry for `{name}`"));
        }
    }
    entries
}

/// Verify a recovery kit: required files present, every `SHA256SUMS`
/// digest matches, and `recovery.json` parses with the expected schema.
#[allow(clippy::too_many_lines)]
pub fn verify_recovery_bundle(bundle_dir: &Path) -> Result<BundleVerification> {
    if !bundle_dir.is_dir() {
        return Err(VaultError::NotADirectory(bundle_dir.display().to_string()));
    }
    let mut missing: Vec<String> = Vec::new();
    let mut mismatches: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut files: Vec<BundleFileCheck> = Vec::new();

    let [bin, daemon] = bundle_binary_names();
    let mut required: Vec<String> = CORE_BUNDLE_FILES
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    required.push(bin.to_string());
    required.push(daemon.to_string());

    let sums_path = bundle_dir.join(RECOVERY_SUMS);
    let entries = if sums_path.is_file() {
        let text = fs::read_to_string(&sums_path)?;
        parse_sha256sums(&text, &mut errors)
    } else {
        errors.push(format!("missing required file: {RECOVERY_SUMS}"));
        BTreeMap::new()
    };

    let mut seen_missing: BTreeSet<String> = BTreeSet::new();
    for name in &required {
        let exists = bundle_dir.join(name).is_file();
        let listed = entries.contains_key(name);
        if !exists {
            seen_missing.insert(name.clone());
        } else if !listed && sums_path.is_file() {
            errors.push(format!("`{name}` is not listed in {RECOVERY_SUMS}"));
        }
    }

    let mut files_ok = 0_usize;
    for (name, expected) in &entries {
        let path = bundle_dir.join(name);
        if !path.is_file() {
            if seen_missing.insert(name.clone()) {
                missing.push(name.clone());
            }
            files.push(BundleFileCheck {
                name: name.clone(),
                ok: false,
                expected_sha256: Some(expected.clone()),
                actual_sha256: None,
            });
            continue;
        }
        let actual = sha256_file(&path)?;
        let ok = actual == *expected;
        if ok {
            files_ok += 1;
        } else {
            mismatches.push(name.clone());
        }
        files.push(BundleFileCheck {
            name: name.clone(),
            ok,
            expected_sha256: Some(expected.clone()),
            actual_sha256: Some(actual),
        });
    }
    // Deterministic missing order: required files first, then sums
    // extras in name order.
    let mut missing_ordered: Vec<String> = Vec::new();
    for name in &required {
        if seen_missing.contains(name) {
            missing_ordered.push(name.clone());
        }
    }
    for name in seen_missing {
        if !missing_ordered.contains(&name) {
            missing_ordered.push(name);
        }
    }

    let recovery_json = bundle_dir.join(RECOVERY_JSON);
    if recovery_json.is_file() {
        match fs::read_to_string(&recovery_json)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                serde_json::from_str::<RecoveryPlan>(&text).map_err(|error| error.to_string())
            }) {
            Ok(plan) => {
                if plan.schema != RECOVERY_SCHEMA {
                    errors.push(format!(
                        "recovery.json schema {} is not supported (expected {RECOVERY_SCHEMA})",
                        plan.schema
                    ));
                }
            }
            Err(error) => errors.push(format!("recovery.json is invalid: {error}")),
        }
    }

    files.sort_by(|a, b| a.name.cmp(&b.name));
    let files_checked = entries.len();
    let ok = errors.is_empty() && missing_ordered.is_empty() && mismatches.is_empty();
    Ok(BundleVerification {
        bundle: bundle_dir.to_string_lossy().to_string(),
        ok,
        files_checked,
        files_ok,
        missing: missing_ordered,
        mismatches,
        errors,
        files,
    })
}

/// Value used by `recovery.json` to keep public key metadata but never
/// key material: helper for tests/callers to check a plan is redacted.
#[must_use]
pub fn plan_is_redacted(plan: &RecoveryPlan) -> bool {
    !plan.vault_path.is_empty()
        && plan
            .keys
            .recipients
            .iter()
            .all(|recipient| recipient.public_key.len() == 64 || recipient.public_key.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-recovery-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn fake_bin_dir(root: &Path) -> PathBuf {
        let bin = root.join("bin");
        fs::create_dir_all(&bin).expect("bin dir");
        let [limnium, daemon] = bundle_binary_names();
        fs::write(bin.join(limnium), b"#!/bin/sh\necho limnium\n").expect("limnium");
        fs::write(bin.join(daemon), b"#!/bin/sh\necho limniumd\n").expect("limniumd");
        bin
    }

    #[test]
    fn plan_derives_catalog_keys_commands_and_redacts_secrets() {
        let root = temp_dir("plan");
        let vault = root.join("vault");
        let src = root.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("a.txt"), b"hello recovery").expect("file");

        let mut v = crate::vault::Vault::open(&vault).expect("open");
        let entry = v
            .snapshot(&src, "day1", &crate::vault::SnapshotOptions::default())
            .expect("snapshot");
        assert_eq!(entry.seq, 1);
        drop(v);

        // Configure a provider with credential references and a serve target.
        let mut providers = ProviderConfig::default();
        providers
            .providers
            .push(crate::provider_route::ProviderEndpoint {
                id: "b2".to_string(),
                transport: ProviderTransport::S3(crate::s3::S3Transport {
                    endpoint: "http://secret-host.internal:9000".to_string(),
                    bucket: "bucket".to_string(),
                    region: "us-east-1".to_string(),
                    prefix: String::new(),
                    path_style: true,
                    object_class: None,
                    credentials: crate::s3::S3CredentialRef::default(),
                    max_attempts: 1,
                    retry_delay_ms: 0,
                    multipart_threshold: 0,
                    part_size: 0,
                    restore: None,
                }),
                latency_ms: 0,
                storage_class: None,
            });
        providers.save(&vault).expect("providers");
        let mut targets = TargetConfig::default();
        targets.upsert(crate::target::TargetEntry::serve(
            "nas",
            "http://nas.local:7878",
            Some("env:NAS_TOKEN".to_string()),
        ));
        targets.save(&vault).expect("targets");
        fs::write(
            vault.join("daemon.json"),
            br#"{"cloud_sync":{"enabled":true,"providers":["b2"]},"identity_key":"/secret/identity.json","signing_key":"/secret/signing.pem"}"#,
        )
        .expect("daemon.json");

        let plan = plan_recovery(&vault).expect("plan");
        assert_eq!(plan.schema, RECOVERY_SCHEMA);
        assert_eq!(plan.catalog.snapshots, 1);
        assert_eq!(plan.catalog.latest_seq, Some(1));
        assert_eq!(plan.catalog.latest_tag.as_deref(), Some("day1"));
        assert!(!plan.keys.encrypted);
        assert!(plan.keys.identity_key_configured);
        assert!(plan.keys.signing_key_configured);
        assert_eq!(plan.scheduled_providers, vec!["b2".to_string()]);
        assert_eq!(plan.targets.len(), 2);
        let b2 = plan.targets.iter().find(|t| t.id == "b2").expect("b2");
        assert!(b2.scheduled);
        assert_eq!(b2.kind, "s3");
        assert_eq!(
            b2.endpoint_redacted.as_deref(),
            Some("http://secret-host.internal:9000")
        );
        assert!(b2
            .credential_ref
            .as_deref()
            .is_some_and(|r| r.contains("env:AWS_ACCESS_KEY_ID")));
        let nas = plan.targets.iter().find(|t| t.id == "nas").expect("nas");
        assert_eq!(nas.kind, "serve");
        assert_eq!(nas.credential_ref.as_deref(), Some("env:NAS_TOKEN"));
        assert!(plan.commands.restore_latest.contains("restore 1"));
        assert!(plan.commands.restore_latest.contains("--vault"));
        assert!(plan.commands.verify_latest.contains("verify --seq 1"));
        assert!(plan.commands.drill_latest.contains("drill 1"));
        assert!(!plan.commands.restore_latest.contains("--identity"));
        // No secret path or credential value in the serialized plan.
        let json = serde_json::to_string(&plan).expect("json");
        assert!(!json.contains("/secret/identity.json"), "{json}");
        assert!(!json.contains("/secret/signing.pem"), "{json}");
        assert!(plan_is_redacted(&plan));

        // Encryption adds the identity placeholder and recipient ids.
        let identity_path = root.join("identity.json");
        let identity = crate::vaultkeys::RecipientIdentity::generate().expect("identity");
        identity.save(&identity_path).expect("save identity");
        let public = identity.public_key_hex();
        let store = VaultKeyStore::new(&vault);
        store
            .init(&[identity.public_key()], 1_700_000_000_000)
            .expect("init keys");
        let plan = plan_recovery(&vault).expect("plan encrypted");
        assert!(plan.keys.encrypted);
        assert_eq!(plan.keys.recipients.len(), 1);
        assert_eq!(plan.keys.recipients[0].public_key, public);
        assert!(plan.commands.restore_latest.contains("--identity"));
        assert!(!plan.commands.verify_latest.contains("--identity"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_without_snapshots_warns_and_uses_placeholder() {
        let root = temp_dir("empty");
        let vault = root.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        let mut v = crate::vault::Vault::open(&vault).expect("open");
        v.checkpoint().expect("checkpoint");
        drop(v);
        let plan = plan_recovery(&vault).expect("plan");
        assert_eq!(plan.catalog.snapshots, 0);
        assert_eq!(plan.catalog.latest_seq, None);
        assert!(plan.commands.restore_latest.contains("<latest-seq>"));
        assert!(!plan.warnings.is_empty(), "fresh vault warns");
        assert!(render_recovery_markdown(&plan).contains("none yet"));
        let err = plan_recovery(&root.join("missing")).expect_err("not a vault");
        assert!(err.to_string().contains("not a Limnium vault"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bundle_writes_expected_files_verifies_and_detects_tamper() {
        let root = temp_dir("bundle");
        let vault = root.join("vault");
        let src = root.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("data.txt"), b"recovery bundle payload").expect("file");
        let mut v = crate::vault::Vault::open(&vault).expect("open");
        v.snapshot(&src, "s1", &crate::vault::SnapshotOptions::default())
            .expect("snapshot");
        drop(v);
        let bin = fake_bin_dir(&root);
        let bundle = root.join("kit");

        let report = write_recovery_bundle(
            &vault,
            &bundle,
            &BundleOptions {
                bin_dir: Some(bin.clone()),
                force: false,
            },
        )
        .expect("bundle");
        assert_eq!(report.latest_seq, Some(1));
        let names: Vec<&str> = report.files.iter().map(|f| f.name.as_str()).collect();
        let [limnium_bin, daemon_bin] = bundle_binary_names();
        assert_eq!(
            names,
            vec![
                "RECOVERY.md",
                limnium_bin,
                daemon_bin,
                "recovery.json",
                "restore.ps1",
                "restore.sh"
            ]
        );
        for name in [
            "RECOVERY.md",
            "recovery.json",
            "restore.sh",
            "restore.ps1",
            "SHA256SUMS",
            limnium_bin,
            daemon_bin,
        ] {
            assert!(bundle.join(name).is_file(), "missing {name}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(bundle.join("restore.sh"))
                .expect("meta")
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "restore.sh must be executable");
            let mode = fs::metadata(bundle.join("limnium"))
                .expect("meta")
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "copied limnium must be executable");
        }
        let runbook = fs::read_to_string(bundle.join("RECOVERY.md")).expect("runbook");
        assert!(runbook.contains("recovery"), "{runbook}");
        assert!(
            runbook.contains(&vault.to_string_lossy().to_string()),
            "{runbook}"
        );
        assert!(runbook.contains("restore 1"), "{runbook}");
        let script = fs::read_to_string(bundle.join("restore.sh")).expect("script");
        assert!(script.starts_with("#!/bin/sh\n"), "{script}");
        assert!(script.contains("SHA256SUMS"), "{script}");
        assert!(script.contains("restore"), "{script}");
        let ps1 = fs::read_to_string(bundle.join("restore.ps1")).expect("ps1");
        assert!(ps1.contains("Get-FileHash"), "{ps1}");
        assert!(ps1.contains("restore"), "{ps1}");

        let verification = verify_recovery_bundle(&bundle).expect("verify");
        assert!(verification.ok, "{verification:?}");
        assert_eq!(verification.files_checked, 6);
        assert_eq!(verification.files_ok, 6);
        assert!(verification.missing.is_empty(), "no missing files");
        assert!(verification.mismatches.is_empty(), "no mismatches");

        // Tampering with a file fails verification with a mismatch.
        let mut script = fs::read(bundle.join("restore.sh")).expect("read");
        script.extend_from_slice(b"\n# tampered\n");
        fs::write(bundle.join("restore.sh"), script).expect("tamper");
        let verification = verify_recovery_bundle(&bundle).expect("verify tampered");
        assert!(!verification.ok);
        assert_eq!(verification.mismatches, vec!["restore.sh".to_string()]);
        // Restore the original bytes and instead remove a required file.
        let report2 = write_recovery_bundle(
            &vault,
            &bundle,
            &BundleOptions {
                bin_dir: Some(bin.clone()),
                force: false,
            },
        );
        assert!(report2.is_ok(), "previous recovery kit is safe to refresh");
        let verification = verify_recovery_bundle(&bundle).expect("verify refreshed");
        assert!(verification.ok, "{verification:?}");
        fs::remove_file(bundle.join("RECOVERY.md")).expect("remove");
        let verification = verify_recovery_bundle(&bundle).expect("verify missing");
        assert!(!verification.ok);
        assert!(verification.missing.contains(&"RECOVERY.md".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bundle_is_deterministic_and_refuses_unsafe_overwrite() {
        let root = temp_dir("determinism");
        let vault = root.join("vault");
        let src = root.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("a.txt"), b"deterministic").expect("file");
        let mut v = crate::vault::Vault::open(&vault).expect("open");
        v.snapshot(&src, "s1", &crate::vault::SnapshotOptions::default())
            .expect("snapshot");
        drop(v);
        let bin = fake_bin_dir(&root);
        let bundle_a = root.join("kit-a");
        let bundle_b = root.join("kit-b");
        let options = BundleOptions {
            bin_dir: Some(bin),
            force: false,
        };
        write_recovery_bundle(&vault, &bundle_a, &options).expect("a");
        write_recovery_bundle(&vault, &bundle_b, &options).expect("b");
        for name in [
            "recovery.json",
            "RECOVERY.md",
            "SHA256SUMS",
            "restore.sh",
            "restore.ps1",
        ] {
            let a = fs::read(bundle_a.join(name)).expect("a file");
            let b = fs::read(bundle_b.join(name)).expect("b file");
            assert_eq!(a, b, "{name} must be deterministic");
        }

        // A destination with unrelated files is refused without --force.
        let occupied = root.join("occupied");
        fs::create_dir_all(&occupied).expect("occupied");
        fs::write(occupied.join("precious.txt"), b"keep me").expect("file");
        let err = write_recovery_bundle(&vault, &occupied, &options).expect_err("non-empty");
        assert!(err.to_string().contains("not empty"), "{err}");
        assert!(occupied.join("precious.txt").is_file());
        let forced = write_recovery_bundle(
            &vault,
            &occupied,
            &BundleOptions {
                bin_dir: options.bin_dir.clone(),
                force: true,
            },
        )
        .expect("force writes bundle files");
        assert_eq!(forced.latest_seq, Some(1));
        assert!(
            occupied.join("precious.txt").is_file(),
            "force must never delete unrelated files"
        );
        // Missing binaries fail before touching the destination.
        let missing_bin = root.join("no-bin");
        fs::create_dir_all(&missing_bin).expect("empty bin");
        let fresh = root.join("fresh-kit");
        let err = write_recovery_bundle(
            &vault,
            &fresh,
            &BundleOptions {
                bin_dir: Some(missing_bin),
                force: false,
            },
        )
        .expect_err("missing binary");
        assert!(err.to_string().contains("binary not found"), "{err}");
        assert!(
            !fresh.exists(),
            "failed bundle must not create the destination"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
