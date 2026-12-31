//! Configuration, secrets, `PKI`, and `IaC` recovery (#298).
//!
//! Config sources are declared in `<vault>/config-sources.json`
//! (`limnium config add`): Git repositories, secrets/PKI/KMS metadata
//! directories, IaC/config trees, and generic files. A backup
//! (`limnium config backup`) snapshots each source into
//! `<vault>/config/<id>/mirror/`:
//!
//! * Git repositories are copied verbatim (including `.git`, packed refs,
//!   objects, and `.git/lfs/objects`) with a deterministic
//!   `git-manifest.json` (HEAD, refs, tags, LFS pointers, object counts);
//! * secret/PKI sources are sealed with deterministic XChaCha20-Poly1305
//!   (never plaintext in the mirror or snapshot) with a metadata-only
//!   `inventory.json` (certificate expiry, SSH fingerprints, KMS
//!   rotation metadata, external-key custody);
//! * IaC/config trees store CI workflows, Kubernetes/Helm manifests, DNS
//!   zones, and runbooks verbatim with an extracted reference list.
//!
//! `limnium config graph` shows what identity, secret, certificate, and
//! config material each service needs. `limnium config plan` builds a
//! deterministic, dependency-ordered restore plan (identity → secrets →
//! certificates → config → data) with preflight checks and dry-run
//! impact; `limnium config restore --plan <file> --confirm <plan_id>`
//! applies it (partial restore via `--stage`/`--source`/`--service`) and
//! appends to the hash-chained `<vault>/config/audit.json`.

pub mod deps;
pub mod git;
pub mod secrets;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::identity::{PreflightCheck, AUDIT_GENESIS_HASH};
use crate::resilience::immutable::{tree_digest, TreeDigest};
use crate::vault::{SnapshotOptions, Vault};
use crate::vaultkeys::{blake3_hex, VaultKeyStore};

use deps::{ConfigDependencyGraph, ConfigReference, SourceView};
use git::GitManifest;
use secrets::{ExternalKeyCustody, SecretEntry, SecretInventory};

/// Config source configuration file under the vault directory.
pub const CONFIG_CONFIG_FILE: &str = "config-sources.json";
/// Directory holding per-source mirrors, state, and the audit log.
pub const CONFIG_DIR: &str = "config";
/// Mirror directory name.
pub const CONFIG_MIRROR_DIR: &str = "mirror";
/// Verbatim file payload directory inside the mirror.
pub const CONFIG_FILES_DIR: &str = "files";
/// Sealed payload directory inside the mirror.
pub const CONFIG_SEALED_DIR: &str = "sealed";
/// Secret/PKI inventory file inside the mirror.
pub const CONFIG_INVENTORY_FILE: &str = "inventory.json";
/// Git manifest file inside the mirror.
pub const CONFIG_GIT_MANIFEST_FILE: &str = "git-manifest.json";
/// Generic config manifest file inside the mirror.
pub const CONFIG_MANIFEST_FILE: &str = "manifest.json";
/// Per-source state file name.
pub const CONFIG_STATE_FILE: &str = "state.json";
/// Vault-level restore audit log (`<vault>/config/audit.json`).
pub const CONFIG_AUDIT_FILE: &str = "audit.json";
/// Manifest layout version.
pub const CONFIG_MANIFEST_VERSION: u32 = 1;
/// State layout version.
pub const CONFIG_STATE_VERSION: u32 = 1;
/// Restore plan version.
pub const CONFIG_PLAN_VERSION: u32 = 1;
/// Audit log version.
pub const CONFIG_AUDIT_VERSION: u32 = 1;
/// Snapshot tag prefix (`config:<id>`).
pub const CONFIG_SNAPSHOT_TAG_PREFIX: &str = "config:";
/// Restore stage order (identity first, data last).
pub const STAGE_ORDER: [&str; 5] = ["identity", "secrets", "certificates", "config", "data"];

fn default_version() -> u32 {
    CONFIG_MANIFEST_VERSION
}

fn default_state_version() -> u32 {
    CONFIG_STATE_VERSION
}

fn default_plan_version() -> u32 {
    CONFIG_PLAN_VERSION
}

fn default_audit_version() -> u32 {
    CONFIG_AUDIT_VERSION
}

/// Kind of configuration source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigKind {
    Git,
    Secrets,
    Certificates,
    Kms,
    Iac,
    Files,
}

impl ConfigKind {
    /// Parse a kind name (accepts `ci`, `kubernetes`, `helm`, `dns`, and
    /// `runbook` as `iac` aliases).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "git" | "repo" | "repository" => Some(Self::Git),
            "secrets" | "secret" => Some(Self::Secrets),
            "certs" | "certificates" | "certificate" | "pki" => Some(Self::Certificates),
            "kms" | "kms-metadata" => Some(Self::Kms),
            "iac" | "ci" | "ci-cd" | "kubernetes" | "k8s" | "helm" | "dns" | "runbook"
            | "runbooks" | "config" => Some(Self::Iac),
            "files" | "file" => Some(Self::Files),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Secrets => "secrets",
            Self::Certificates => "certificates",
            Self::Kms => "kms",
            Self::Iac => "iac",
            Self::Files => "files",
        }
    }

    #[must_use]
    pub const fn default_sealed(self) -> bool {
        matches!(self, Self::Secrets | Self::Certificates | Self::Kms)
    }
}

/// One configured configuration source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSource {
    pub id: String,
    pub kind: ConfigKind,
    pub path: PathBuf,
    /// Override the default sealing policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<bool>,
    /// Service name this configuration belongs to (default: the id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Identity source required by this config (restored first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_source: Option<String>,
    /// Other config source ids that must be restored before this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
}

impl ConfigSource {
    #[must_use]
    pub fn effective_sealed(&self) -> bool {
        self.sealed.unwrap_or_else(|| self.kind.default_sealed())
    }

    fn validate(&self) -> Result<()> {
        if !valid_config_id(&self.id) {
            return Err(VaultError::InvalidInput(format!(
                "config: invalid source id `{}` (letters, digits, '-', '_', '.' only)",
                self.id
            )));
        }
        if self.path.as_os_str().is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "config: source `{}` has an empty path",
                self.id
            )));
        }
        if self
            .depends_on
            .iter()
            .any(|dependency| dependency == &self.id)
        {
            return Err(VaultError::InvalidInput(format!(
                "config: source `{}` cannot depend on itself",
                self.id
            )));
        }
        Ok(())
    }
}

fn valid_config_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && id != "."
        && id != ".."
}

/// `<vault>/config-sources.json` document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigConfig {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default)]
    pub sources: Vec<ConfigSource>,
}

impl Default for ConfigConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_STATE_VERSION,
            sources: Vec::new(),
        }
    }
}

/// Load `<vault>/config-sources.json`; missing = empty config.
///
/// # Errors
///
/// Returns an error when the file is malformed.
pub fn load_config_sources(vault_dir: &Path) -> Result<ConfigConfig> {
    let path = vault_dir.join(CONFIG_CONFIG_FILE);
    if !path.exists() {
        return Ok(ConfigConfig::default());
    }
    let text = fs::read_to_string(&path)?;
    let config: ConfigConfig = serde_json::from_str(&text)?;
    for source in &config.sources {
        source.validate()?;
    }
    Ok(config)
}

/// Persist `<vault>/config-sources.json` atomically.
///
/// # Errors
///
/// Returns an error when validation or writing fails.
pub fn save_config_sources(vault_dir: &Path, config: &ConfigConfig) -> Result<()> {
    let mut seen = BTreeSet::new();
    for source in &config.sources {
        source.validate()?;
        if !seen.insert(source.id.as_str()) {
            return Err(VaultError::InvalidInput(format!(
                "config: duplicate source id `{}`",
                source.id
            )));
        }
    }
    let text = serde_json::to_string_pretty(config)?;
    crate::vault::atomic_write(&vault_dir.join(CONFIG_CONFIG_FILE), text.as_bytes())
}

/// Add or replace one config source (canonicalizing an existing path).
///
/// # Errors
///
/// Returns an error when the path is missing/not a directory or the
/// config cannot be written.
pub fn add_config_source(vault_dir: &Path, mut source: ConfigSource) -> Result<ConfigConfig> {
    source.validate()?;
    if !source.path.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "config: source `{}` path {} is not a directory",
            source.id,
            source.path.display()
        )));
    }
    source.path = fs::canonicalize(&source.path)?;
    let mut config = load_config_sources(vault_dir)?;
    if let Some(existing) = config.sources.iter_mut().find(|item| item.id == source.id) {
        *existing = source;
    } else {
        config.sources.push(source);
    }
    config.sources.sort_by(|a, b| a.id.cmp(&b.id));
    save_config_sources(vault_dir, &config)?;
    Ok(config)
}

/// Remove one config source by id.
///
/// # Errors
///
/// Returns an error when the id does not exist.
pub fn remove_config_source(vault_dir: &Path, id: &str) -> Result<ConfigConfig> {
    let mut config = load_config_sources(vault_dir)?;
    let before = config.sources.len();
    config.sources.retain(|source| source.id != id);
    if config.sources.len() == before {
        return Err(VaultError::InvalidInput(format!(
            "config: no source named `{id}`"
        )));
    }
    save_config_sources(vault_dir, &config)?;
    Ok(config)
}

/// Per-source paths under `<vault>/config/<id>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigSourcePaths {
    pub root: PathBuf,
    pub mirror: PathBuf,
    pub state: PathBuf,
}

impl ConfigSourcePaths {
    #[must_use]
    pub fn new(vault_dir: &Path, id: &str) -> Self {
        let root = vault_dir.join(CONFIG_DIR).join(id);
        Self {
            mirror: root.join(CONFIG_MIRROR_DIR),
            state: root.join(CONFIG_STATE_FILE),
            root,
        }
    }
}

/// Per-source state (`<vault>/config/<id>/state.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigState {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default)]
    pub source_id: String,
    #[serde(default)]
    pub last_export_ms: u64,
    #[serde(default)]
    pub tree_digest: String,
    #[serde(default)]
    pub mirror_digest: String,
    #[serde(default)]
    pub files: usize,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_snapshot: Option<u64>,
}

/// One file in a config manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFileEntry {
    pub path: String,
    pub size: u64,
    pub blake3: String,
    pub file_kind: String,
}

/// The mirror manifest of one config source (`mirror/manifest.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigManifest {
    #[serde(default = "default_version")]
    pub version: u32,
    pub source_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub sealed: bool,
    pub exported_ms: u64,
    pub files: Vec<ConfigFileEntry>,
    pub files_total: usize,
    pub bytes_total: u64,
    /// Digest of the unsealed source tree (regular files).
    pub tree_digest: String,
    #[serde(default)]
    pub counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitManifest>,
    #[serde(default)]
    pub references: Vec<ConfigReference>,
}

fn mirror_digest_of_files(files: &[(String, Vec<u8>)]) -> TreeDigest {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest = Vec::new();
    let mut bytes = 0u64;
    for (path, content) in &sorted {
        bytes = bytes.saturating_add(content.len() as u64);
        manifest.extend_from_slice(path.as_bytes());
        manifest.push(b'\0');
        manifest.extend_from_slice(content.len().to_string().as_bytes());
        manifest.push(b'\0');
        manifest.extend_from_slice(blake3_hex(content).as_bytes());
        manifest.push(b'\n');
    }
    TreeDigest {
        files: files.len(),
        bytes,
        blake3: blake3_hex(&manifest),
    }
}

fn collect_files_with_bytes(root: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for path in crate::identity::redact::list_files(root)? {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        out.push((rel, fs::read(&path)?));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn copy_tree(source: &Path, dest: &Path) -> Result<()> {
    if dest.exists() {
        fs::remove_dir_all(dest)?;
    }
    fs::create_dir_all(dest)?;
    for path in crate::identity::redact::list_files(source)? {
        let rel = path.strip_prefix(source).unwrap_or(&path);
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&path, &target)?;
    }
    Ok(())
}

fn write_json_file(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    crate::vault::atomic_write(path, text.as_bytes())
}

fn external_key_custody(vault_dir: &Path) -> ExternalKeyCustody {
    match VaultKeyStore::new(vault_dir).custody_state() {
        Ok(Some(state)) => ExternalKeyCustody {
            vault_custody: Some(state.provider),
            exportable: state.exportable,
            note: "vault master key is bound to a non-exportable hardware key; KMS/HSM key material stays in external custody — only metadata is backed up"
                .to_string(),
        },
        _ => ExternalKeyCustody {
            vault_custody: None,
            exportable: true,
            note: "software-only key custody; keep KMS/HSM root keys in external custody and store only their metadata and rotation policy here"
                .to_string(),
        },
    }
}

fn build_secret_inventory(
    vault_dir: &Path,
    source: &ConfigSource,
    entries: Vec<SecretEntry>,
    now_ms: u64,
) -> SecretInventory {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut expired = Vec::new();
    let mut expiring_soon = Vec::new();
    let mut runbook = Vec::new();
    for entry in &entries {
        *counts.entry(entry.file_kind.clone()).or_insert(0) += 1;
        if entry.expired {
            expired.push(entry.path.clone());
        } else if entry.expiring_soon {
            expiring_soon.push(entry.path.clone());
        }
        if entry.file_kind == "certificate" {
            if let (Some(days), Some(cert)) = (entry.days_until_expiry, &entry.cert) {
                runbook.push(format!(
                    "renew certificate `{}` ({}; {} day(s) before expiry): re-issue, replace in the secret store, then run `limnium config backup --id {}`",
                    entry.path, cert.subject, days, source.id
                ));
            }
        }
        if let Some(kms) = &entry.kms {
            let rotation = kms.rotation_period.as_deref().unwrap_or("unspecified");
            runbook.push(format!(
                "rotate KMS key `{}` (id {}, rotation {}): update the rotation policy at the provider; Limnium backs up metadata only",
                entry.path,
                kms.key_id.as_deref().unwrap_or("unknown"),
                rotation
            ));
        }
    }
    let _ = now_ms;
    SecretInventory {
        version: CONFIG_MANIFEST_VERSION,
        source_id: source.id.clone(),
        sealed: true,
        seal_scheme: secrets::SEAL_SCHEME.to_string(),
        generated_ms: now_ms,
        entries,
        counts,
        expired,
        expiring_soon,
        rotation_runbook: runbook,
        external_key_custody: external_key_custody(vault_dir),
    }
}

/// Options for [`backup_config_source`].
#[derive(Clone, Debug)]
pub struct ConfigBackupOptions {
    pub snapshot: bool,
    pub now_ms: u64,
    pub identity: Option<PathBuf>,
    pub tag: Option<String>,
}

impl Default for ConfigBackupOptions {
    fn default() -> Self {
        Self {
            snapshot: true,
            now_ms: 0,
            identity: None,
            tag: None,
        }
    }
}

/// Result of one config-source backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigBackupReport {
    pub source_id: String,
    pub kind: String,
    pub service: Option<String>,
    pub sealed: bool,
    pub exported_ms: u64,
    pub files: usize,
    pub bytes: u64,
    pub counts: BTreeMap<String, usize>,
    pub tree_digest: String,
    pub mirror_digest: String,
    pub references: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<SecretInventory>,
    pub plaintext_leak_scan_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

fn scan_mirror_for_plaintext(mirror: &Path, files: &[(String, Vec<u8>)]) -> Result<Vec<String>> {
    let mirror_files: Vec<Vec<u8>> = crate::identity::redact::list_files(mirror)?
        .into_iter()
        .filter_map(|path| fs::read(path).ok())
        .collect();
    let mut leaks = Vec::new();
    for (rel, content) in files {
        if content.len() < 8 || content.len() > 1024 * 1024 {
            continue;
        }
        if mirror_files.iter().any(|blob| {
            blob.windows(content.len())
                .any(|window| window == content.as_slice())
        }) {
            leaks.push(rel.clone());
        }
    }
    Ok(leaks)
}

/// Backup one config source into its vault mirror, snapshot it, and
/// append an audit entry.
///
/// # Errors
///
/// Returns an error on read/copy/seal failure, a plaintext leak in a
/// sealed mirror, or vault snapshot failure.
#[allow(clippy::too_many_lines)]
pub fn backup_config_source(
    vault: &mut Vault,
    source: &ConfigSource,
    opts: &ConfigBackupOptions,
) -> Result<ConfigBackupReport> {
    source.validate()?;
    let now_ms = if opts.now_ms == 0 {
        crate::now_ms()
    } else {
        opts.now_ms
    };
    if !source.path.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "config: source `{}` path {} is not a directory",
            source.id,
            source.path.display()
        )));
    }
    let paths = ConfigSourcePaths::new(vault.dir(), &source.id);
    let mirror = paths.mirror.clone();
    if mirror.exists() {
        fs::remove_dir_all(&mirror)?;
    }
    fs::create_dir_all(&mirror)?;
    let sealed = source.effective_sealed();
    let mut warnings = Vec::new();
    let mut git_manifest: Option<GitManifest> = None;
    let mut secret_inventory: Option<SecretInventory> = None;
    let mut references: Vec<ConfigReference> = Vec::new();
    let (entries, files_total, bytes_total, tree_digest_value, leak_scan_ok) = if sealed {
        let root_key = secrets::seal_key(vault, opts.identity.as_deref())?;
        let source_files = collect_files_with_bytes(&source.path)?;
        let mut entries = Vec::new();
        for (rel, content) in &source_files {
            let sealed_rel = format!("{CONFIG_SEALED_DIR}/{rel}.sealed");
            let blob = secrets::seal_bytes(&root_key, rel, content)?;
            let sealed_path = mirror.join(&sealed_rel);
            if let Some(parent) = sealed_path.parent() {
                fs::create_dir_all(parent)?;
            }
            crate::vault::atomic_write(&sealed_path, &blob)?;
            entries.push(secrets::build_entry(
                rel,
                content,
                Some((true, sealed_rel)),
                now_ms,
            ));
        }
        let leaks = scan_mirror_for_plaintext(&mirror, &source_files)?;
        if !leaks.is_empty() {
            return Err(VaultError::Corrupt(format!(
                "config: plaintext leak in sealed mirror for {}",
                leaks.join(", ")
            )));
        }
        let digest = mirror_digest_of_files(&source_files);
        let inventory = build_secret_inventory(vault.dir(), source, entries, now_ms);
        write_json_file(&mirror.join(CONFIG_INVENTORY_FILE), &inventory)?;
        let entries = inventory.entries.clone();
        let files = source_files.len();
        let bytes = digest.bytes;
        // `entries` is moved into `secret_inventory` below; keep a copy for manifest.
        let manifest_entries: Vec<ConfigFileEntry> = entries
            .iter()
            .map(|entry| ConfigFileEntry {
                path: entry.path.clone(),
                size: entry.size,
                blake3: entry.blake3.clone(),
                file_kind: entry.file_kind.clone(),
            })
            .collect();
        secret_inventory = Some(inventory);
        (manifest_entries, files, bytes, digest.blake3, true)
    } else {
        let files_root = mirror.join(CONFIG_FILES_DIR);
        if source.kind == ConfigKind::Git {
            let manifest = git::snapshot_repo(&source.path, &files_root)?;
            write_json_file(&mirror.join(CONFIG_GIT_MANIFEST_FILE), &manifest)?;
            git_manifest = Some(manifest);
        } else {
            copy_tree(&source.path, &files_root)?;
        }
        let files = collect_files_with_bytes(&files_root)?;
        let mut manifest_entries = Vec::new();
        for (rel, content) in &files {
            let file_kind = deps::classify_config_file(rel);
            if !rel.starts_with(".git/") && content.len() <= 1024 * 1024 {
                if let Ok(text) = std::str::from_utf8(content) {
                    references.extend(deps::extract_references(rel, &file_kind, text));
                }
            }
            manifest_entries.push(ConfigFileEntry {
                path: rel.clone(),
                size: content.len() as u64,
                blake3: blake3_hex(content),
                file_kind,
            });
        }
        references.sort();
        references.dedup();
        let digest = tree_digest(&files_root)?;
        (
            manifest_entries,
            digest.files,
            digest.bytes,
            digest.blake3,
            true,
        )
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &entries {
        *counts.entry(entry.file_kind.clone()).or_insert(0) += 1;
    }
    let manifest = ConfigManifest {
        version: CONFIG_MANIFEST_VERSION,
        source_id: source.id.clone(),
        kind: source.kind.as_str().to_string(),
        service: source.service.clone(),
        sealed,
        exported_ms: now_ms,
        files: entries,
        files_total,
        bytes_total,
        tree_digest: tree_digest_value.clone(),
        counts: counts.clone(),
        git: git_manifest.clone(),
        references: references.clone(),
    };
    write_json_file(&mirror.join(CONFIG_MANIFEST_FILE), &manifest)?;
    let mirror_digest = tree_digest(&mirror)?;
    let mut state = ConfigState {
        version: CONFIG_STATE_VERSION,
        source_id: source.id.clone(),
        last_export_ms: now_ms,
        tree_digest: tree_digest_value.clone(),
        mirror_digest: mirror_digest.blake3.clone(),
        files: files_total,
        bytes: bytes_total,
        sealed,
        last_snapshot: None,
    };
    write_json_file(&paths.state, &state)?;
    let snapshot = if opts.snapshot {
        let tag = opts
            .tag
            .clone()
            .unwrap_or_else(|| format!("{CONFIG_SNAPSHOT_TAG_PREFIX}{}", source.id));
        let entry = vault.snapshot(&mirror, &tag, &SnapshotOptions::default())?;
        state.last_snapshot = Some(entry.seq);
        write_json_file(&paths.state, &state)?;
        Some(entry.seq)
    } else {
        None
    };
    if source.kind == ConfigKind::Git {
        warnings.push(
            "Git LFS objects are copied only when present under .git/lfs/objects; remote LFS stores are not contacted"
                .to_string(),
        );
    }
    append_config_audit(
        vault.dir(),
        &ConfigAuditInput {
            ts_ms: now_ms,
            action: "backup".to_string(),
            plan_id: None,
            snapshot,
            target: None,
            stages: Vec::new(),
            items: vec![source.id.clone()],
            files: files_total,
            bytes: bytes_total,
            ok: true,
            detail: format!(
                "backup of {} source `{}`: {} file(s), {} byte(s), sealed={sealed}",
                source.kind.as_str(),
                source.id,
                files_total,
                bytes_total
            ),
        },
    )?;
    Ok(ConfigBackupReport {
        source_id: source.id.clone(),
        kind: source.kind.as_str().to_string(),
        service: source.service.clone(),
        sealed,
        exported_ms: now_ms,
        files: files_total,
        bytes: bytes_total,
        counts,
        tree_digest: tree_digest_value,
        mirror_digest: mirror_digest.blake3,
        references: references.len(),
        git: git_manifest,
        secrets: secret_inventory,
        plaintext_leak_scan_ok: leak_scan_ok,
        snapshot,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Inventory and dependency graph
// ---------------------------------------------------------------------------

/// Certificate/ACME expiry item in the inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiryItem {
    pub path: String,
    pub subject: String,
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_until_expiry: Option<i64>,
    pub expired: bool,
    pub expiring_soon: bool,
}

/// SSH key item in the inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyItem {
    pub path: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// KMS key metadata item in the inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsKeyItem {
    pub path: String,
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
    pub enabled: bool,
}

/// Summary of a snapshotted Git repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSummary {
    pub bare: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    pub refs: usize,
    pub tags: usize,
    #[serde(default)]
    pub refs_map: BTreeMap<String, String>,
    pub lfs_pointers: usize,
    pub lfs_objects: usize,
    pub lfs_objects_bytes: u64,
    pub loose_objects: usize,
    pub pack_files: usize,
    pub tree_digest: String,
}

/// Inventory summary of one config source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSourceInventory {
    pub id: String,
    pub kind: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub sealed: bool,
    pub available: bool,
    pub last_export_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_snapshot: Option<u64>,
    pub files: usize,
    pub bytes: u64,
    pub tree_digest: String,
    #[serde(default)]
    pub counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitSummary>,
    #[serde(default)]
    pub certificates: Vec<ExpiryItem>,
    #[serde(default)]
    pub ssh_keys: Vec<SshKeyItem>,
    #[serde(default)]
    pub kms_keys: Vec<KmsKeyItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_key_custody: Option<ExternalKeyCustody>,
    #[serde(default)]
    pub rotation_runbook: Vec<String>,
    pub references: usize,
}

/// Vault-wide config inventory (`limnium config inventory`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigInventory {
    #[serde(default = "default_state_version")]
    pub version: u32,
    pub sources: Vec<ConfigSourceInventory>,
    pub expired_total: usize,
    pub expiring_soon_total: usize,
    pub references: Vec<ConfigReference>,
}

fn load_manifest(mirror: &Path) -> Result<ConfigManifest> {
    let path = mirror.join(CONFIG_MANIFEST_FILE);
    if !path.is_file() {
        return Err(VaultError::InvalidInput(format!(
            "config mirror {} has no {CONFIG_MANIFEST_FILE}; run `limnium config backup` first",
            mirror.display()
        )));
    }
    let text = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&text)?)
}

fn load_secret_inventory(mirror: &Path) -> Result<Option<SecretInventory>> {
    let path = mirror.join(CONFIG_INVENTORY_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    Ok(Some(serde_json::from_str(&text)?))
}

/// Gather the config inventory (`limnium config inventory`).
///
/// # Errors
///
/// Returns an error when config sources or manifests cannot be read.
#[allow(clippy::too_many_lines)]
pub fn config_inventory(vault_dir: &Path, id: Option<&str>) -> Result<ConfigInventory> {
    let config = load_config_sources(vault_dir)?;
    let mut sources = Vec::new();
    let mut expired_total = 0usize;
    let mut expiring_soon_total = 0usize;
    let mut all_references = Vec::new();
    for source in &config.sources {
        if id.is_some_and(|wanted| wanted != source.id) {
            continue;
        }
        let paths = ConfigSourcePaths::new(vault_dir, &source.id);
        let state = fs::read_to_string(&paths.state)
            .ok()
            .and_then(|text| serde_json::from_str::<ConfigState>(&text).ok())
            .unwrap_or_default();
        let manifest = load_manifest(&paths.mirror).ok();
        let available = manifest.is_some();
        let mut certificates = Vec::new();
        let mut ssh_keys = Vec::new();
        let mut kms_keys = Vec::new();
        let mut external_custody = None;
        let mut rotation_runbook = Vec::new();
        if let Ok(Some(inventory)) = load_secret_inventory(&paths.mirror) {
            for entry in &inventory.entries {
                if let Some(cert) = &entry.cert {
                    certificates.push(ExpiryItem {
                        path: entry.path.clone(),
                        subject: cert.subject.clone(),
                        issuer: cert.issuer.clone(),
                        not_after_ms: entry.not_after_ms,
                        days_until_expiry: entry.days_until_expiry,
                        expired: entry.expired,
                        expiring_soon: entry.expiring_soon,
                    });
                }
                if let Some(kms) = &entry.kms {
                    kms_keys.push(KmsKeyItem {
                        path: entry.path.clone(),
                        key_id: kms.key_id.clone(),
                        provider: kms.provider.clone(),
                        algorithm: kms.algorithm.clone(),
                        rotation_period: kms.rotation_period.clone(),
                        next_rotation_ms: kms.next_rotation_ms,
                        enabled: kms.enabled,
                    });
                }
                if entry.file_kind.contains("ssh") {
                    ssh_keys.push(SshKeyItem {
                        path: entry.path.clone(),
                        kind: entry.file_kind.clone(),
                        fingerprint: entry.ssh_fingerprint.clone(),
                    });
                }
            }
            expired_total += inventory.expired.len();
            expiring_soon_total += inventory.expiring_soon.len();
            external_custody = Some(inventory.external_key_custody.clone());
            rotation_runbook.clone_from(&inventory.rotation_runbook);
        }
        let git = manifest.as_ref().and_then(|manifest| {
            manifest.git.as_ref().map(|git| GitSummary {
                bare: git.bare,
                head_ref: git.head_ref.clone(),
                head_sha: git.head_sha.clone(),
                refs: git.refs.len(),
                tags: git.tags.len(),
                refs_map: git.refs.clone(),
                lfs_pointers: git.lfs_pointers.len(),
                lfs_objects: git.lfs_objects,
                lfs_objects_bytes: git.lfs_objects_bytes,
                loose_objects: git.loose_objects,
                pack_files: git.pack_files,
                tree_digest: git.tree_digest.clone(),
            })
        });
        if let Some(manifest) = &manifest {
            for reference in &manifest.references {
                let mut reference = reference.clone();
                reference.source = format!("{}:{}", source.id, reference.source);
                all_references.push(reference);
            }
        }
        sources.push(ConfigSourceInventory {
            id: source.id.clone(),
            kind: source.kind.as_str().to_string(),
            path: source.path.to_string_lossy().to_string(),
            service: source.service.clone(),
            sealed: source.effective_sealed(),
            available,
            last_export_ms: state.last_export_ms,
            last_snapshot: state.last_snapshot,
            files: manifest.as_ref().map_or(0, |manifest| manifest.files_total),
            bytes: manifest.as_ref().map_or(0, |manifest| manifest.bytes_total),
            tree_digest: manifest
                .as_ref()
                .map_or_else(String::new, |manifest| manifest.tree_digest.clone()),
            counts: manifest
                .as_ref()
                .map_or_else(BTreeMap::new, |manifest| manifest.counts.clone()),
            git,
            certificates,
            ssh_keys,
            kms_keys,
            external_key_custody: external_custody,
            rotation_runbook,
            references: manifest
                .as_ref()
                .map_or(0, |manifest| manifest.references.len()),
        });
    }
    if let Some(wanted) = id {
        if sources.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "config: no source named `{wanted}`"
            )));
        }
    }
    all_references.sort();
    all_references.dedup();
    Ok(ConfigInventory {
        version: CONFIG_STATE_VERSION,
        sources,
        expired_total,
        expiring_soon_total,
        references: all_references,
    })
}

fn build_source_views(vault_dir: &Path) -> Result<Vec<SourceView>> {
    let config = load_config_sources(vault_dir)?;
    let mut views = Vec::new();
    for source in &config.sources {
        let paths = ConfigSourcePaths::new(vault_dir, &source.id);
        let manifest = load_manifest(&paths.mirror).ok();
        let secret_entries = load_secret_inventory(&paths.mirror)
            .ok()
            .flatten()
            .map(|inventory| {
                inventory
                    .entries
                    .into_iter()
                    .map(|entry| entry.path)
                    .collect()
            })
            .unwrap_or_default();
        let available = manifest.is_some();
        views.push(SourceView {
            id: source.id.clone(),
            kind: source.kind.as_str().to_string(),
            service: source.service.clone(),
            identity_source: source.identity_source.clone(),
            depends_on: source.depends_on.clone(),
            sealed: source.effective_sealed(),
            references: manifest
                .as_ref()
                .map(|manifest| manifest.references.clone())
                .unwrap_or_default(),
            secret_entries,
            file_count: manifest.as_ref().map_or(0, |manifest| manifest.files_total),
            tree_digest: manifest.map(|manifest| manifest.tree_digest),
            available,
        });
    }
    Ok(views)
}

/// Build the service → identity/secret/certificate/config dependency
/// graph (`limnium config graph`).
///
/// # Errors
///
/// Returns an error when config or identity sources cannot be read.
pub fn config_graph(vault_dir: &Path, service: Option<&str>) -> Result<ConfigDependencyGraph> {
    let identity_ids: Vec<String> = crate::identity::load_identity_config(vault_dir)?
        .sources
        .into_iter()
        .map(|source| source.id)
        .collect();
    let mut views = build_source_views(vault_dir)?;
    if let Some(service) = service {
        views.retain(|view| view.service.as_deref() == Some(service) || view.id == service);
    }
    Ok(deps::build_dependency_graph(&views, &identity_ids))
}

// ---------------------------------------------------------------------------
// Restore plan
// ---------------------------------------------------------------------------

/// One item in a config restore plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRestoreItem {
    pub id: String,
    pub stage: String,
    pub kind: String,
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub target: String,
    pub files: usize,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

/// One dependency-ordered restore stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRestoreStage {
    pub stage: String,
    pub items: Vec<ConfigRestoreItem>,
}

/// Dry-run impact of a config restore plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigImpact {
    pub target: String,
    pub items: usize,
    pub files: usize,
    pub bytes: u64,
    pub overwrite_files: usize,
    #[serde(default)]
    pub stages: Vec<String>,
    pub partial: bool,
}

/// Deterministic, dependency-ordered config restore plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRestorePlan {
    #[serde(default = "default_plan_version")]
    pub version: u32,
    pub plan_id: String,
    pub created_ms: u64,
    pub target: String,
    pub stages: Vec<ConfigRestoreStage>,
    pub preflight: Vec<PreflightCheck>,
    pub impact: ConfigImpact,
    pub selected_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_service: Option<String>,
    pub selected_stages: Vec<String>,
    pub requires_confirmation: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Options for [`plan_config_restore`].
#[derive(Clone, Debug)]
pub struct ConfigPlanOptions {
    pub to: PathBuf,
    /// Restrict to these config source ids (empty = all).
    pub sources: Vec<String>,
    /// Restrict to one service (matches `service` or source id).
    pub service: Option<String>,
    /// Restrict to these stages (`identity`, `secrets`, `certificates`,
    /// `config`, `data`); empty = all applicable.
    pub stages: Vec<String>,
    /// Include a data-restore item for this vault snapshot.
    pub snapshot: Option<u64>,
    pub now_ms: u64,
}

impl Default for ConfigPlanOptions {
    fn default() -> Self {
        Self {
            to: PathBuf::new(),
            sources: Vec::new(),
            service: None,
            stages: Vec::new(),
            snapshot: None,
            now_ms: 0,
        }
    }
}

fn validate_stages(stages: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for stage in stages {
        let normalized = stage.trim().to_ascii_lowercase();
        if !STAGE_ORDER.contains(&normalized.as_str()) {
            return Err(VaultError::InvalidInput(format!(
                "config: unknown restore stage `{stage}` (use identity, secrets, certificates, config, data)"
            )));
        }
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn topo_order_config_items(
    items: &[ConfigRestoreItem],
    order: &[String],
) -> Vec<ConfigRestoreItem> {
    let mut remaining: BTreeMap<String, ConfigRestoreItem> = items
        .iter()
        .map(|item| (item.id.clone(), item.clone()))
        .collect();
    let all_ids: BTreeSet<String> = remaining.keys().cloned().collect();
    let mut emitted: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    while !remaining.is_empty() {
        let next_id = remaining
            .iter()
            .filter(|(_, item)| {
                item.depends_on
                    .iter()
                    .filter(|dependency| all_ids.contains(*dependency))
                    .all(|dependency| emitted.contains(dependency))
            })
            .map(|(id, _)| id.clone())
            .min();
        let Some(id) = next_id else {
            // Cycle: fall back to lexical order deterministically.
            let fallback = remaining.keys().min().cloned();
            let Some(id) = fallback else {
                break;
            };
            if let Some(item) = remaining.remove(&id) {
                emitted.insert(id);
                out.push(item);
            }
            continue;
        };
        if let Some(item) = remaining.remove(&id) {
            emitted.insert(id);
            out.push(item);
        }
    }
    // Sort by requested explicit order first, then keep topo order.
    if !order.is_empty() {
        let rank = |item: &ConfigRestoreItem| {
            order
                .iter()
                .position(|id| id == &item.source_id || id == &item.id)
                .unwrap_or(usize::MAX)
        };
        // Stable partition: explicit order has priority, then topo order
        // is preserved for the rest.
        let mut ordered: Vec<ConfigRestoreItem> = out
            .iter()
            .filter(|item| rank(item) != usize::MAX)
            .cloned()
            .collect();
        ordered.sort_by_key(&rank);
        for item in &out {
            if rank(item) == usize::MAX {
                ordered.push(item.clone());
            }
        }
        return ordered;
    }
    out
}

fn count_existing_files(dir: &Path) -> usize {
    crate::identity::redact::list_files(dir).map_or(0, |files| files.len())
}

/// Build a deterministic config restore plan.
///
/// # Errors
///
/// Returns an error when sources cannot be read or the stage selection
/// is invalid.
#[allow(clippy::too_many_lines)]
pub fn plan_config_restore(
    vault: &mut Vault,
    opts: &ConfigPlanOptions,
) -> Result<ConfigRestorePlan> {
    let now_ms = if opts.now_ms == 0 {
        crate::now_ms()
    } else {
        opts.now_ms
    };
    let selected_stages = validate_stages(&opts.stages)?;
    let stage_enabled = |stage: &str| {
        selected_stages.is_empty() || selected_stages.iter().any(|item| item == stage)
    };
    let config = load_config_sources(vault.dir())?;
    let identity_config = crate::identity::load_identity_config(vault.dir())?;
    let identity_ids: Vec<String> = identity_config
        .sources
        .iter()
        .map(|source| source.id.clone())
        .collect();
    let views = build_source_views(vault.dir())?;
    let graph = deps::build_dependency_graph(&views, &identity_ids);
    let mut selected_views: Vec<&SourceView> = views
        .iter()
        .filter(|view| opts.sources.is_empty() || opts.sources.contains(&view.id))
        .filter(|view| {
            opts.service.as_deref().is_none_or(|service| {
                view.service.as_deref() == Some(service) || view.id == service
            })
        })
        .collect();
    selected_views.sort_by(|a, b| a.id.cmp(&b.id));
    let mut preflight = Vec::new();
    let mut warnings = Vec::new();
    // Per-source availability preflight.
    for view in &selected_views {
        preflight.push(PreflightCheck {
            id: format!("source:{}", view.id),
            ok: view.available,
            detail: if view.available {
                format!(
                    "mirror ready: {} file(s), kind {}",
                    view.file_count, view.kind
                )
            } else {
                "mirror is missing; run `limnium config backup` first".to_string()
            },
        });
    }
    // Determine referenced identity sources.
    let mut needed_identity: BTreeSet<String> = BTreeSet::new();
    for view in &selected_views {
        if let Some(identity) = &view.identity_source {
            if identity_ids.contains(identity) {
                needed_identity.insert(identity.clone());
            }
        }
    }
    for edge in &graph.edges {
        let target_selected = selected_views
            .iter()
            .any(|view| edge_target_matches(&edge.to, view));
        if !target_selected {
            continue;
        }
        if let Some(identity) = edge.from.strip_prefix("identity:") {
            needed_identity.insert(identity.to_string());
        }
    }
    if opts.sources.is_empty()
        && opts.service.is_none()
        && stage_enabled("identity")
        && needed_identity.is_empty()
        && !identity_ids.is_empty()
        && (selected_stages.iter().any(|stage| stage == "identity") || opts.snapshot.is_none())
    {
        // Explicit `--stage identity` with no service/source filter
        // restores every configured identity source.
        if selected_stages.iter().any(|stage| stage == "identity") {
            for id in &identity_ids {
                needed_identity.insert(id.clone());
            }
        }
    }
    let mut items: Vec<ConfigRestoreItem> = Vec::new();
    // Identity items.
    if stage_enabled("identity") {
        for id in &needed_identity {
            let source_paths = crate::identity::SourcePaths::new(vault.dir(), id);
            let mirror_exists = source_paths.mirror.join("manifest.json").is_file();
            let digest = if mirror_exists {
                tree_digest(&source_paths.mirror)
                    .ok()
                    .map(|digest| digest.blake3)
            } else {
                None
            };
            preflight.push(PreflightCheck {
                id: format!("identity:{id}"),
                ok: mirror_exists,
                detail: if mirror_exists {
                    format!("identity mirror ready for `{id}`")
                } else {
                    format!("identity source `{id}` has no mirror; run `limnium identity backup --id {id}`")
                },
            });
            items.push(ConfigRestoreItem {
                id: format!("identity:{id}"),
                stage: "identity".to_string(),
                kind: "identity".to_string(),
                source_id: id.clone(),
                service: None,
                target: opts
                    .to
                    .join("identity")
                    .join(id)
                    .to_string_lossy()
                    .to_string(),
                files: 0,
                bytes: 0,
                tree_digest: digest,
                snapshot: None,
                depends_on: Vec::new(),
            });
        }
    }
    // Config/secret items.
    for view in &selected_views {
        let stage = if view.sealed {
            if view.kind == "certificates" {
                "certificates"
            } else {
                "secrets"
            }
        } else {
            "config"
        };
        if !stage_enabled(stage) {
            continue;
        }
        let node_name = format!("{stage}:{}", view.id);
        let mut depends_on: BTreeSet<String> = BTreeSet::new();
        for edge in &graph.edges {
            if edge.to == node_name {
                let from_item = if let Some(identity) = edge.from.strip_prefix("identity:") {
                    format!("identity:{identity}")
                } else if edge.from.starts_with("secrets:")
                    || edge.from.starts_with("certificates:")
                    || edge.from.starts_with("config:")
                {
                    edge.from.clone()
                } else {
                    continue;
                };
                // Only depend on items that are part of this plan.
                depends_on.insert(from_item);
            }
        }
        if let Some(identity) = &view.identity_source {
            depends_on.insert(format!("identity:{identity}"));
        }
        for dependency in &view.depends_on {
            depends_on.insert(format!("config:{dependency}"));
        }
        let item_id = format!("{stage}:{}", view.id);
        let target = opts.to.join(stage).join(&view.id);
        items.push(ConfigRestoreItem {
            id: item_id.clone(),
            stage: stage.to_string(),
            kind: view.kind.clone(),
            source_id: view.id.clone(),
            service: view.service.clone(),
            target: target.to_string_lossy().to_string(),
            files: view.file_count,
            bytes: 0,
            tree_digest: view.tree_digest.clone(),
            snapshot: None,
            depends_on: depends_on.into_iter().collect(),
        });
    }
    // Fill file sizes from manifests and preflight seal key.
    let mut any_sealed = false;
    for item in &mut items {
        if item.stage == "secrets" || item.stage == "certificates" {
            any_sealed = true;
            let paths = ConfigSourcePaths::new(vault.dir(), &item.source_id);
            if let Ok(manifest) = load_manifest(&paths.mirror) {
                item.bytes = manifest.bytes_total;
            }
        }
    }
    if any_sealed {
        let seal_key_file = vault.dir().join(CONFIG_DIR).join(secrets::SEAL_KEY_FILE);
        let metadata_ok = vault.has_encryption_keys();
        let ok = metadata_ok || seal_key_file.is_file();
        preflight.push(PreflightCheck {
            id: "sealed-key".to_string(),
            ok,
            detail: if metadata_ok {
                "sealed payloads unseal with the vault metadata key".to_string()
            } else if seal_key_file.is_file() {
                "sealed payloads unseal with the local owner-only config/seal.key".to_string()
            } else {
                "no seal key available: back up the sealed source first or provide the vault identity"
                    .to_string()
            },
        });
    }
    // Data item.
    if let Some(seq) = opts.snapshot {
        if stage_enabled("data") {
            let listing = vault.restore_listing(seq)?;
            let files = listing
                .rows
                .iter()
                .filter(|row| row.kind == crate::vault::NodeKind::File)
                .count();
            let bytes: u64 = listing
                .rows
                .iter()
                .filter(|row| row.kind == crate::vault::NodeKind::File)
                .map(|row| row.size)
                .sum();
            let mut depends_on: Vec<String> = items
                .iter()
                .filter(|item| item.stage == "identity")
                .map(|item| item.id.clone())
                .collect();
            depends_on.sort();
            depends_on.dedup();
            items.push(ConfigRestoreItem {
                id: format!("data:snapshot-{seq}"),
                stage: "data".to_string(),
                kind: "data".to_string(),
                source_id: "vault".to_string(),
                service: None,
                target: opts.to.join("data").to_string_lossy().to_string(),
                files,
                bytes,
                tree_digest: None,
                snapshot: Some(seq),
                depends_on,
            });
        }
    }
    // Group into stages in fixed order, topological within config.
    let mut stages = Vec::new();
    let mut ordered_items = Vec::new();
    for stage_name in STAGE_ORDER {
        let mut stage_items: Vec<ConfigRestoreItem> = items
            .iter()
            .filter(|item| item.stage == stage_name)
            .cloned()
            .collect();
        if stage_items.is_empty() {
            continue;
        }
        if stage_name == "config" {
            let order = opts.sources.clone();
            stage_items = topo_order_config_items(&stage_items, &order);
        } else {
            stage_items.sort_by(|a, b| a.id.cmp(&b.id));
        }
        ordered_items.extend(stage_items.iter().cloned());
        stages.push(ConfigRestoreStage {
            stage: stage_name.to_string(),
            items: stage_items,
        });
    }
    // Filter dependencies to items present in this plan.
    let present: BTreeSet<String> = ordered_items.iter().map(|item| item.id.clone()).collect();
    for item in &mut ordered_items {
        item.depends_on
            .retain(|dependency| present.contains(dependency));
        item.depends_on.sort();
        item.depends_on.dedup();
    }
    for stage in &mut stages {
        for item in &mut stage.items {
            item.depends_on
                .retain(|dependency| present.contains(dependency));
            item.depends_on.sort();
            item.depends_on.dedup();
        }
    }
    // Target preflight + impact.
    let target_path = &opts.to;
    let target_ok = !target_path.exists() || target_path.is_dir();
    let mut overwrite_files = 0usize;
    for item in &ordered_items {
        let target = PathBuf::from(&item.target);
        if target.exists() {
            overwrite_files += count_existing_files(&target);
        }
    }
    preflight.push(PreflightCheck {
        id: "target".to_string(),
        ok: target_ok,
        detail: if target_ok {
            format!(
                "{} is writable ({} existing file(s) would be overwritten)",
                target_path.display(),
                overwrite_files
            )
        } else {
            format!("{} is not a directory", target_path.display())
        },
    });
    let selection_ok = !ordered_items.is_empty();
    preflight.push(PreflightCheck {
        id: "selection".to_string(),
        ok: selection_ok,
        detail: if selection_ok {
            format!(
                "{} item(s) selected across {} stage(s)",
                ordered_items.len(),
                stages.len()
            )
        } else {
            "no restore items matched the selection".to_string()
        },
    });
    if !graph.unknown_references.is_empty() {
        warnings.push(format!(
            "{} configuration reference(s) did not match a configured identity or secret source",
            graph.unknown_references.len()
        ));
    }
    let total_files: usize = ordered_items.iter().map(|item| item.files).sum();
    let total_bytes: u64 = ordered_items.iter().map(|item| item.bytes).sum();
    let mut selected_sources: Vec<String> =
        selected_views.iter().map(|view| view.id.clone()).collect();
    selected_sources.sort();
    let partial = !opts.sources.is_empty()
        || opts.service.is_some()
        || !selected_stages.is_empty()
        || selected_views.len() != config.sources.len();
    let impact = ConfigImpact {
        target: target_path.to_string_lossy().to_string(),
        items: ordered_items.len(),
        files: total_files,
        bytes: total_bytes,
        overwrite_files,
        stages: stages.iter().map(|stage| stage.stage.clone()).collect(),
        partial,
    };
    let mut plan = ConfigRestorePlan {
        version: CONFIG_PLAN_VERSION,
        plan_id: String::new(),
        created_ms: now_ms,
        target: target_path.to_string_lossy().to_string(),
        stages,
        preflight,
        impact,
        selected_sources,
        selected_service: opts.service.clone(),
        selected_stages,
        requires_confirmation: true,
        warnings,
    };
    plan.plan_id = config_plan_id(&plan)?;
    Ok(plan)
}

fn edge_target_matches(to_id: &str, view: &SourceView) -> bool {
    let stage = if view.sealed {
        if view.kind == "certificates" {
            "certificates"
        } else {
            "secrets"
        }
    } else {
        "config"
    };
    to_id == format!("{stage}:{}", view.id)
}

fn config_plan_id(plan: &ConfigRestorePlan) -> Result<String> {
    let mut unsigned = plan.clone();
    unsigned.plan_id = String::new();
    Ok(blake3_hex(&serde_json::to_vec(&unsigned)?))
}

/// Verify a config plan's `plan_id` matches its content.
#[must_use]
pub fn verify_config_plan_id(plan: &ConfigRestorePlan) -> bool {
    config_plan_id(plan).is_ok_and(|id| id == plan.plan_id)
}

// ---------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------

/// One applied restore item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAppliedItem {
    pub stage: String,
    pub id: String,
    pub target: String,
    pub files: usize,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_digest: Option<String>,
    pub verified: bool,
}

/// Result of applying a config restore plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigApplyReport {
    pub version: u32,
    pub plan_id: String,
    pub applied: bool,
    pub target: String,
    pub stages_applied: Vec<String>,
    pub items: Vec<ConfigAppliedItem>,
    pub files_restored: usize,
    pub bytes_restored: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_hash: Option<String>,
    pub audit_seq: u64,
    pub ok: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

fn copy_plain_tree(source: &Path, dest: &Path) -> Result<TreeDigest> {
    if dest.exists() {
        fs::remove_dir_all(dest)?;
    }
    fs::create_dir_all(dest)?;
    for path in crate::identity::redact::list_files(source)? {
        let rel = path.strip_prefix(source).unwrap_or(&path);
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&path, &target)?;
    }
    tree_digest(dest)
}

#[cfg(unix)]
fn make_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn make_private(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

fn restore_sealed_source(
    vault: &mut Vault,
    identity: Option<&Path>,
    source_id: &str,
    target: &Path,
) -> Result<(usize, u64, TreeDigest)> {
    let paths = ConfigSourcePaths::new(vault.dir(), source_id);
    let inventory = load_secret_inventory(&paths.mirror)?.ok_or_else(|| {
        VaultError::Corrupt(format!(
            "config: sealed source `{source_id}` has no {CONFIG_INVENTORY_FILE}"
        ))
    })?;
    let root_key = secrets::seal_key(vault, identity)?;
    if target.exists() {
        fs::remove_dir_all(target)?;
    }
    fs::create_dir_all(target)?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    for entry in &inventory.entries {
        let sealed_rel = entry.sealed_path.as_deref().ok_or_else(|| {
            VaultError::Corrupt(format!(
                "config: sealed entry `{}` has no sealed_path",
                entry.path
            ))
        })?;
        let blob = fs::read(paths.mirror.join(sealed_rel))?;
        let plaintext = secrets::unseal_bytes(&root_key, &entry.path, &blob)?;
        if plaintext.len() as u64 != entry.size
            || secrets::sha256_hex(&plaintext) != entry.sha256
            || blake3_hex(&plaintext) != entry.blake3
        {
            return Err(VaultError::Corrupt(format!(
                "config: restored secret `{}` failed integrity verification",
                entry.path
            )));
        }
        let out = target.join(&entry.path);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out, &plaintext)?;
        let _ = make_private(&out);
        files += 1;
        bytes = bytes.saturating_add(plaintext.len() as u64);
    }
    let digest = tree_digest(target)?;
    Ok((files, bytes, digest))
}

/// Apply a config restore plan in dependency order. Requires
/// `confirm == plan.plan_id`. Stages whose items are not in the plan are
/// skipped (partial restore).
///
/// # Errors
///
/// Returns an error when the plan is tampered with, confirmation is
/// missing or mismatched, preflight failed, or an item fails to restore
/// or verify.
#[allow(clippy::too_many_lines)]
pub fn apply_config_restore(
    vault: &mut Vault,
    plan: &ConfigRestorePlan,
    confirm: Option<&str>,
    identity: Option<&Path>,
    now_ms: u64,
) -> Result<ConfigApplyReport> {
    let now_ms = if now_ms == 0 { crate::now_ms() } else { now_ms };
    if !verify_config_plan_id(plan) {
        return Err(VaultError::Corrupt(
            "config restore plan was modified after planning (plan_id mismatch)".to_string(),
        ));
    }
    if confirm != Some(plan.plan_id.as_str()) {
        return Err(VaultError::PolicyRefused(format!(
            "config restore requires confirmation: pass --confirm {}",
            plan.plan_id
        )));
    }
    let failed_preflight: Vec<&PreflightCheck> =
        plan.preflight.iter().filter(|check| !check.ok).collect();
    if !failed_preflight.is_empty() {
        let details: Vec<String> = failed_preflight
            .iter()
            .map(|check| format!("{}: {}", check.id, check.detail))
            .collect();
        return Err(VaultError::PolicyRefused(format!(
            "config restore preflight failed: {}",
            details.join("; ")
        )));
    }
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut applied_items = Vec::new();
    let mut stages_applied = Vec::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let mut ok = true;
    for stage in &plan.stages {
        let mut stage_any = false;
        for item in &stage.items {
            let target = PathBuf::from(&item.target);
            let outcome: Result<(usize, u64, Option<String>, bool)> =
                (|| -> Result<(usize, u64, Option<String>, bool)> {
                    match stage.stage.as_str() {
                        "identity" => {
                            let mirror =
                                crate::identity::SourcePaths::new(vault.dir(), &item.source_id)
                                    .mirror;
                            if mirror.join("manifest.json").is_file() {
                                let digest = copy_plain_tree(&mirror, &target)?;
                                let verified = item
                                    .tree_digest
                                    .as_deref()
                                    .is_none_or(|expected| expected == digest.blake3);
                                if verified {
                                    Ok((digest.files, digest.bytes, Some(digest.blake3), true))
                                } else {
                                    Err(VaultError::Corrupt(format!(
                                        "identity export `{}` digest mismatch",
                                        item.source_id
                                    )))
                                }
                            } else {
                                Err(VaultError::Corrupt(format!(
                                    "identity mirror for `{}` is missing",
                                    item.source_id
                                )))
                            }
                        }
                        "secrets" | "certificates" => {
                            let (files, bytes, digest) =
                                restore_sealed_source(vault, identity, &item.source_id, &target)?;
                            let verified = item
                                .tree_digest
                                .as_deref()
                                .is_none_or(|expected| expected == digest.blake3);
                            if verified {
                                Ok((files, bytes, Some(digest.blake3), true))
                            } else {
                                Err(VaultError::Corrupt(format!(
                                    "restored secret source `{}` digest mismatch (expected {}, got {})",
                                    item.source_id,
                                    item.tree_digest.as_deref().unwrap_or("none"),
                                    digest.blake3
                                )))
                            }
                        }
                        "config" => {
                            let paths = ConfigSourcePaths::new(vault.dir(), &item.source_id);
                            let manifest = load_manifest(&paths.mirror)?;
                            let files_root = paths.mirror.join(CONFIG_FILES_DIR);
                            if let Some(git) = &manifest.git {
                                let digest = git::restore_repo(&files_root, &target, git)?;
                                let verified = item
                                    .tree_digest
                                    .as_deref()
                                    .is_none_or(|expected| expected == digest.blake3);
                                if verified {
                                    Ok((digest.files, digest.bytes, Some(digest.blake3), true))
                                } else {
                                    Err(VaultError::Corrupt(format!(
                                        "restored Git repository `{}` digest mismatch",
                                        item.source_id
                                    )))
                                }
                            } else {
                                let digest = copy_plain_tree(&files_root, &target)?;
                                let verified = manifest.tree_digest == digest.blake3
                                    && item
                                        .tree_digest
                                        .as_deref()
                                        .is_none_or(|expected| expected == digest.blake3);
                                if verified {
                                    Ok((digest.files, digest.bytes, Some(digest.blake3), true))
                                } else {
                                    Err(VaultError::Corrupt(format!(
                                        "restored config tree `{}` digest mismatch (expected {}, got {})",
                                        item.source_id, manifest.tree_digest, digest.blake3
                                    )))
                                }
                            }
                        }
                        "data" => {
                            let seq = item.snapshot.ok_or_else(|| {
                                VaultError::Corrupt(format!(
                                    "data item `{}` has no snapshot",
                                    item.id
                                ))
                            })?;
                            let restored = vault.restore(seq, None, &target, true)?;
                            Ok((restored.files as usize, restored.bytes, None, true))
                        }
                        other => Err(VaultError::InvalidInput(format!(
                            "unknown restore stage `{other}`"
                        ))),
                    }
                })();
            match outcome {
                Ok((files, bytes, digest, verified)) => {
                    stage_any = true;
                    total_files += files;
                    total_bytes = total_bytes.saturating_add(bytes);
                    applied_items.push(ConfigAppliedItem {
                        stage: stage.stage.clone(),
                        id: item.id.clone(),
                        target: item.target.clone(),
                        files,
                        bytes,
                        tree_digest: digest,
                        verified,
                    });
                }
                Err(failure) => {
                    ok = false;
                    errors.push(format!("{}: {failure}", item.id));
                    warnings.push(format!(
                        "restore stopped at item `{}`; later stages were not applied",
                        item.id
                    ));
                    break;
                }
            }
        }
        if stage_any {
            stages_applied.push(stage.stage.clone());
        }
        if !ok {
            break;
        }
    }
    let audit = append_config_audit(
        vault.dir(),
        &ConfigAuditInput {
            ts_ms: now_ms,
            action: "restore".to_string(),
            plan_id: Some(plan.plan_id.clone()),
            snapshot: plan
                .stages
                .iter()
                .flat_map(|stage| stage.items.iter())
                .find_map(|item| item.snapshot),
            target: Some(plan.target.clone()),
            stages: stages_applied.clone(),
            items: applied_items.iter().map(|item| item.id.clone()).collect(),
            files: total_files,
            bytes: total_bytes,
            ok,
            detail: format!(
                "restored {} item(s) across {} stage(s): {} file(s), {} byte(s)",
                applied_items.len(),
                stages_applied.len(),
                total_files,
                total_bytes
            ),
        },
    )?;
    Ok(ConfigApplyReport {
        version: CONFIG_PLAN_VERSION,
        plan_id: plan.plan_id.clone(),
        applied: true,
        target: plan.target.clone(),
        stages_applied,
        items: applied_items,
        files_restored: total_files,
        bytes_restored: total_bytes,
        audit_hash: Some(audit.hash),
        audit_seq: audit.seq,
        ok,
        warnings,
        errors,
    })
}

// ---------------------------------------------------------------------------
// Audit chain
// ---------------------------------------------------------------------------

/// One entry in the config restore audit chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAuditEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default)]
    pub stages: Vec<String>,
    #[serde(default)]
    pub items: Vec<String>,
    pub files: usize,
    pub bytes: u64,
    pub ok: bool,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Persisted config audit log (`<vault>/config/audit.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAuditLog {
    #[serde(default = "default_audit_version")]
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<ConfigAuditEntry>,
}

impl Default for ConfigAuditLog {
    fn default() -> Self {
        Self {
            version: CONFIG_AUDIT_VERSION,
            entries: Vec::new(),
        }
    }
}

struct ConfigAuditInput {
    ts_ms: u64,
    action: String,
    plan_id: Option<String>,
    snapshot: Option<u64>,
    target: Option<String>,
    stages: Vec<String>,
    items: Vec<String>,
    files: usize,
    bytes: u64,
    ok: bool,
    detail: String,
}

fn config_audit_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(CONFIG_DIR).join(CONFIG_AUDIT_FILE)
}

fn config_audit_hash(entry: &ConfigAuditEntry) -> Result<String> {
    let mut copy = entry.clone();
    copy.hash = String::new();
    Ok(blake3_hex(&serde_json::to_vec(&copy)?))
}

/// Load the config audit log; missing = empty.
///
/// # Errors
///
/// Returns an error when the log is malformed.
pub fn load_config_audit(vault_dir: &Path) -> Result<ConfigAuditLog> {
    let path = config_audit_path(vault_dir);
    if !path.exists() {
        return Ok(ConfigAuditLog::default());
    }
    let text = fs::read_to_string(&path)?;
    let log: ConfigAuditLog = serde_json::from_str(&text)?;
    if log.version != CONFIG_AUDIT_VERSION {
        return Err(VaultError::Corrupt(format!(
            "config audit log: unsupported version {} (supported: {CONFIG_AUDIT_VERSION})",
            log.version
        )));
    }
    Ok(log)
}

fn append_config_audit(vault_dir: &Path, input: &ConfigAuditInput) -> Result<ConfigAuditEntry> {
    let mut log = load_config_audit(vault_dir)?;
    let prev_hash = log.entries.last().map_or_else(
        || AUDIT_GENESIS_HASH.to_string(),
        |entry| entry.hash.clone(),
    );
    let seq = log.entries.last().map_or(1, |entry| entry.seq + 1);
    let mut entry = ConfigAuditEntry {
        seq,
        ts_ms: input.ts_ms,
        action: input.action.clone(),
        plan_id: input.plan_id.clone(),
        snapshot: input.snapshot,
        target: input.target.clone(),
        stages: input.stages.clone(),
        items: input.items.clone(),
        files: input.files,
        bytes: input.bytes,
        ok: input.ok,
        detail: input.detail.clone(),
        prev_hash,
        hash: String::new(),
    };
    entry.hash = config_audit_hash(&entry)?;
    log.entries.push(entry.clone());
    let path = config_audit_path(vault_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(&log)?;
    crate::vault::atomic_write(&path, text.as_bytes())?;
    Ok(entry)
}

/// Verification outcome of the config audit chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAuditVerification {
    pub ok: bool,
    pub entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Verify the hash chain of `<vault>/config/audit.json`.
///
/// # Errors
///
/// Returns an error when the audit log cannot be read.
pub fn verify_config_audit(vault_dir: &Path) -> Result<ConfigAuditVerification> {
    let log = load_config_audit(vault_dir)?;
    let mut errors = Vec::new();
    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    for (index, entry) in log.entries.iter().enumerate() {
        let expected_seq = index as u64 + 1;
        if entry.seq != expected_seq {
            errors.push(format!(
                "entry {}: sequence {} (expected {expected_seq})",
                index, entry.seq
            ));
        }
        if entry.prev_hash != expected_prev {
            errors.push(format!(
                "entry {}: prev_hash mismatch (expected {expected_prev}, got {})",
                entry.seq, entry.prev_hash
            ));
        }
        match config_audit_hash(entry) {
            Ok(hash) if hash == entry.hash => {}
            Ok(hash) => errors.push(format!(
                "entry {}: hash mismatch (expected {hash}, got {})",
                entry.seq, entry.hash
            )),
            Err(error) => errors.push(format!("entry {}: {error}", entry.seq)),
        }
        expected_prev.clone_from(&entry.hash);
    }
    Ok(ConfigAuditVerification {
        ok: errors.is_empty(),
        entries: log.entries.len(),
        head_hash: log.entries.last().map(|entry| entry.hash.clone()),
        errors,
    })
}

/// Render a config restore plan as deterministic Markdown (audit evidence).
#[must_use]
pub fn render_config_plan_markdown(plan: &ConfigRestorePlan) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "# Limnium config restore plan\n");
    let _ = writeln!(
        out,
        "- **Plan id**: `{}`\n- **Target**: `{}`\n- **Created**: {}\n- **Impact**: {} item(s), {} file(s), {} byte(s), {} overwrite(s) (partial: {})\n",
        plan.plan_id,
        plan.target,
        crate::civil_time::iso8601_utc(plan.created_ms),
        plan.impact.items,
        plan.impact.files,
        plan.impact.bytes,
        plan.impact.overwrite_files,
        plan.impact.partial,
    );
    out.push_str("## Preflight\n\n");
    for check in &plan.preflight {
        let _ = writeln!(
            out,
            "- {} `{}`: {}",
            if check.ok { "PASS" } else { "FAIL" },
            check.id,
            check.detail
        );
    }
    out.push_str("\n## Restore order\n\n");
    for stage in &plan.stages {
        let _ = writeln!(out, "### Stage `{}`\n", stage.stage);
        for item in &stage.items {
            let _ = writeln!(
                out,
                "- `{}` → `{}` ({} file(s), {} byte(s)){}",
                item.id,
                item.target,
                item.files,
                item.bytes,
                if item.depends_on.is_empty() {
                    String::new()
                } else {
                    format!(" — depends on {}", item.depends_on.join(", "))
                }
            );
        }
        out.push('\n');
    }
    out
}

/// List snapshot entries tagged for a config source.
#[must_use]
pub fn config_snapshots(vault: &Vault, id: &str) -> Vec<crate::vault::SnapshotEntry> {
    let tag = format!("{CONFIG_SNAPSHOT_TAG_PREFIX}{id}");
    vault
        .snapshots()
        .iter()
        .filter(|entry| entry.tag == tag)
        .cloned()
        .collect()
}
