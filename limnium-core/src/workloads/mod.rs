//! Cloud workloads and application-consistent VM/Kubernetes backups
//! (#301).
//!
//! One configured **workload endpoint** (`<vault>/workloads.json`) names
//! a provider — AWS (`EC2`/`EBS`/`RDS`), Azure (`VM`/disk/SQL), GCP
//! (Compute disks) + `Cloud SQL`/`BigQuery`/`Snowflake` export hooks,
//! `VMware` vCenter, `Proxmox` VE, `Hyper-V`, KVM/libvirt, or Kubernetes — and its
//! keychain-only credential reference.
//!
//! A backup first discovers the provider inventory and prints a
//! deterministic monthly cost preview; snapshot/export API calls happen
//! only with `confirm` (`--confirm`). Quiesce hooks run around the
//! snapshot (`pre` / `post` / `post_on_failure`) with bounded timeouts;
//! a failed `pre` hook either aborts or falls back to a crash-consistent
//! snapshot. Disk images are staged through `vault.snapshot_device`
//! (content-defined dedupe, device metadata, restore/export); Kubernetes
//! namespaces snapshot redacted manifests + CSI `VolumeSnapshot` PVC data
//! into a normal snapshot tree. Restores verify every exported image
//! byte-for-byte (raw, QCOW2, VMDK, VHDX) against the stored SHA-256.

mod cloud;
mod hooks;
mod http;
mod hypervisors;
mod image;
mod kubernetes;

pub use hooks::{HookOutcome, PreFailurePolicy, QuiescePolicy};
pub use image::WorkloadImageFormat;
pub use kubernetes::K8sApplyReport;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::cost::PriceTable;
use crate::credentials::{CredentialRef, KeychainBackend, SystemKeychain};
use crate::device::{
    DeviceBackupOptions, DeviceExportFormat, DeviceExportOptions, DeviceImageFormat,
    DeviceRestoreOptions, TempStaging,
};
use crate::error::{Result as VaultResult, VaultError};
use crate::oauth;
use crate::restore::RestoreOptions;
use crate::sigv4::sha256_hex;
use crate::tierpolicy::TierClass;
use crate::vault::{atomic_write, now_ms, SnapshotOptions, Vault};

/// Workload configuration file inside the vault directory.
pub const WORKLOADS_CONFIG_FILE: &str = "workloads.json";
/// Directory holding per-workload state and staging.
pub const WORKLOADS_DIR: &str = "workloads";
/// Per-workload state file name.
pub const WORKLOAD_STATE_FILE: &str = "state.json";
/// Workload state layout version.
pub const WORKLOAD_STATE_VERSION: u32 = 1;
/// Default snapshot tag prefix (`workload:<id>`).
pub const WORKLOAD_TAG_PREFIX: &str = "workload:";
/// Default attempt count for retryable workload HTTP requests.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;
/// Default per-request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Default cap for `Retry-After` delays in milliseconds.
pub const DEFAULT_MAX_RETRY_AFTER_MS: u64 = 60_000;

fn default_state_version() -> u32 {
    WORKLOAD_STATE_VERSION
}
fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}
fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}
fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}
fn default_max_retry_after_ms() -> u64 {
    DEFAULT_MAX_RETRY_AFTER_MS
}

/// Workload errors (never carry tokens, secrets, or auth headers).
#[derive(Debug)]
pub enum WorkloadError {
    Config(String),
    Credentials(String),
    NotFound(String),
    Status { code: u16, message: String },
    RateLimited { code: u16, message: String },
    Transport(io::Error),
    Protocol(String),
    Hook(String),
}

impl WorkloadError {
    /// True for retryable transport failures (connection reset/timeout).
    #[must_use]
    pub fn is_retryable_transport(&self) -> bool {
        matches!(self, Self::Transport(io) if !matches!(io.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData))
    }
}

impl fmt::Display for WorkloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "workload config: {message}"),
            Self::Credentials(message) => write!(f, "workload credentials: {message}"),
            Self::NotFound(message) => write!(f, "workload not found: {message}"),
            Self::Status { code, message } => write!(f, "workload HTTP {code}: {message}"),
            Self::RateLimited { code, message } => {
                write!(f, "workload rate limited (HTTP {code}): {message}")
            }
            Self::Transport(error) => write!(f, "workload transport: {error}"),
            Self::Protocol(message) => write!(f, "workload protocol: {message}"),
            Self::Hook(message) => write!(f, "workload hook: {message}"),
        }
    }
}

impl std::error::Error for WorkloadError {}

impl From<io::Error> for WorkloadError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<VaultError> for WorkloadError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Io(io) => Self::Transport(io),
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<crate::credentials::CredentialError> for WorkloadError {
    fn from(error: crate::credentials::CredentialError) -> Self {
        Self::Credentials(error.to_string())
    }
}

impl From<WorkloadError> for VaultError {
    fn from(error: WorkloadError) -> Self {
        VaultError::Corrupt(format!("workload: {error}"))
    }
}

/// Result alias for workload operations.
pub type WorkloadResult<T> = std::result::Result<T, WorkloadError>;

/// Supported workload providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadKind {
    Aws,
    Azure,
    Gcp,
    Vmware,
    Proxmox,
    #[serde(rename = "hyper-v")]
    HyperV,
    Libvirt,
    Kubernetes,
}

impl WorkloadKind {
    /// Parse a provider kind name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "aws" | "amazon" | "ec2" => Some(Self::Aws),
            "azure" | "az" => Some(Self::Azure),
            "gcp" | "google" | "google-cloud" => Some(Self::Gcp),
            "vmware" | "vcenter" | "vsphere" => Some(Self::Vmware),
            "proxmox" | "pve" => Some(Self::Proxmox),
            "hyper-v" | "hyperv" | "hyper_v" => Some(Self::HyperV),
            "libvirt" | "kvm" | "qemu" => Some(Self::Libvirt),
            "kubernetes" | "k8s" | "kube" => Some(Self::Kubernetes),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Azure => "azure",
            Self::Gcp => "gcp",
            Self::Vmware => "vmware",
            Self::Proxmox => "proxmox",
            Self::HyperV => "hyper-v",
            Self::Libvirt => "libvirt",
            Self::Kubernetes => "kubernetes",
        }
    }

    /// True for providers called over HTTP with a keychain token.
    #[must_use]
    pub fn requires_token(self) -> bool {
        !matches!(self, Self::HyperV | Self::Libvirt)
    }

    /// True for local-directory image providers.
    #[must_use]
    pub fn is_local(self) -> bool {
        matches!(self, Self::HyperV | Self::Libvirt)
    }
}

impl fmt::Display for WorkloadKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One configured workload endpoint (`<vault>/workloads.json`). Stores
/// credential references and endpoint settings only — never tokens
/// (`deny_unknown_fields` refuses `token`/`secret` fields).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadEndpoint {
    pub id: String,
    pub kind: WorkloadKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub credential_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    /// Region / resource group / project / Proxmox node / target scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Kubernetes namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Local image directory for Hyper-V / libvirt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_path: Option<String>,
    /// Optional item allowlist (ids/names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Optional post-backup export hook commands (Cloud SQL,
    /// `BigQuery`, Snowflake export hooks).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_hooks: Vec<String>,
    /// Quiesce / application-consistency hooks.
    #[serde(default, skip_serializing_if = "QuiescePolicy::is_empty")]
    pub hooks: QuiescePolicy,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_retry_after_ms")]
    pub max_retry_after_ms: u64,
}

impl WorkloadEndpoint {
    #[must_use]
    pub fn new(id: impl Into<String>, kind: WorkloadKind) -> Self {
        Self {
            id: id.into(),
            kind,
            credential_ref: String::new(),
            api_base: None,
            scope: None,
            namespace: None,
            root_path: None,
            include: Vec::new(),
            export_hooks: Vec::new(),
            hooks: QuiescePolicy::default(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_retry_after_ms: DEFAULT_MAX_RETRY_AFTER_MS,
        }
    }

    /// Validate configuration without touching credentials or network.
    pub fn validate(&self) -> WorkloadResult<()> {
        validate_workload_id(&self.id)?;
        if self.max_attempts == 0 {
            return Err(WorkloadError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        if self.timeout_secs == 0 {
            return Err(WorkloadError::Config(
                "timeout_secs must be at least 1".to_string(),
            ));
        }
        self.hooks.validate().map_err(WorkloadError::Config)?;
        for command in &self.export_hooks {
            if command.trim().is_empty() {
                return Err(WorkloadError::Config(
                    "export hooks must not be blank".to_string(),
                ));
            }
        }
        for entry in &self.include {
            if entry.trim().is_empty()
                || entry.chars().any(char::is_control)
                || entry == ".."
                || entry.contains(['\\', ':'])
            {
                return Err(WorkloadError::Config(format!(
                    "invalid include entry `{entry}`"
                )));
            }
        }
        if let Some(scope) = &self.scope {
            if scope.trim().is_empty() || scope.chars().any(char::is_control) {
                return Err(WorkloadError::Config(format!("invalid scope `{scope}`")));
            }
        }
        if self.kind.requires_token() {
            if self.credential_ref.trim().is_empty() {
                return Err(WorkloadError::Config(format!(
                    "{} requires credential_ref (keychain:SERVICE/ACCOUNT)",
                    self.kind
                )));
            }
            let parsed = CredentialRef::parse(&self.credential_ref)
                .map_err(|error| WorkloadError::Config(format!("credential_ref: {error}")))?;
            if parsed.keychain_parts().is_none() {
                return Err(WorkloadError::Config(
                    "credential_ref must be a keychain:SERVICE/ACCOUNT reference".to_string(),
                ));
            }
            let base = self.api_base.as_deref().unwrap_or("").trim();
            if base.is_empty() {
                return Err(WorkloadError::Config(format!(
                    "{} requires api_base",
                    self.kind
                )));
            }
            oauth::validate_endpoint_url("api_base", base)
                .map_err(|error| WorkloadError::Config(error.to_string()))?;
            if self.kind == WorkloadKind::Kubernetes {
                let namespace = self.namespace.as_deref().unwrap_or("");
                if namespace.is_empty()
                    || namespace.len() > 63
                    || namespace
                        .chars()
                        .any(|ch| char::is_control(ch) || ch.is_uppercase() || ch.is_whitespace())
                    || !namespace.chars().all(|ch| {
                        ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '.')
                    })
                {
                    return Err(WorkloadError::Config(format!(
                        "kubernetes namespace `{namespace}` is invalid"
                    )));
                }
            }
        } else {
            let root = self.root_path.as_deref().unwrap_or("").trim();
            if root.is_empty() || root.chars().any(char::is_control) {
                return Err(WorkloadError::Config(format!(
                    "{} requires root_path (local image directory)",
                    self.kind
                )));
            }
            if !self.credential_ref.is_empty() {
                let parsed = CredentialRef::parse(&self.credential_ref)
                    .map_err(|error| WorkloadError::Config(format!("credential_ref: {error}")))?;
                if parsed.keychain_parts().is_none() {
                    return Err(WorkloadError::Config(
                        "credential_ref must be a keychain:SERVICE/ACCOUNT reference".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_workload_id(id: &str) -> WorkloadResult<()> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if !valid {
        return Err(WorkloadError::Config(format!(
            "invalid workload id `{id}` (1-64 chars: ASCII letters/digits/'.'/'_'/'-', \
             starting alphanumeric)"
        )));
    }
    Ok(())
}

/// The vault's configured workload endpoints (`<vault>/workloads.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadConfig {
    #[serde(default)]
    pub endpoints: Vec<WorkloadEndpoint>,
}

impl WorkloadConfig {
    pub fn load(vault_dir: &Path) -> VaultResult<Self> {
        let path = vault_dir.join(WORKLOADS_CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path).map_err(|error| {
            VaultError::Corrupt(format!("cannot read {}: {error}", path.display()))
        })?;
        let config: Self = serde_json::from_str(&text)
            .map_err(|error| VaultError::Corrupt(format!("invalid workloads.json: {error}")))?;
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, vault_dir: &Path) -> VaultResult<()> {
        self.validate()?;
        let mut sorted = self.clone();
        sorted.endpoints.sort_by(|a, b| a.id.cmp(&b.id));
        let mut text = serde_json::to_string_pretty(&sorted)?;
        text.push('\n');
        atomic_write(&vault_dir.join(WORKLOADS_CONFIG_FILE), text.as_bytes())
    }

    pub fn validate(&self) -> VaultResult<()> {
        let mut seen = BTreeSet::new();
        for endpoint in &self.endpoints {
            endpoint.validate().map_err(|error| {
                VaultError::Corrupt(format!("workload `{}`: {error}", endpoint.id))
            })?;
            if !seen.insert(endpoint.id.clone()) {
                return Err(VaultError::Corrupt(format!(
                    "duplicate workload id `{}` in workloads.json",
                    endpoint.id
                )));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn endpoint(&self, id: &str) -> Option<&WorkloadEndpoint> {
        self.endpoints.iter().find(|endpoint| endpoint.id == id)
    }

    pub fn upsert(&mut self, endpoint: WorkloadEndpoint) -> VaultResult<()> {
        endpoint
            .validate()
            .map_err(|error| VaultError::Corrupt(format!("workload `{}`: {error}", endpoint.id)))?;
        self.endpoints.retain(|existing| existing.id != endpoint.id);
        self.endpoints.push(endpoint);
        self.endpoints.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.endpoints.len();
        self.endpoints.retain(|endpoint| endpoint.id != id);
        self.endpoints.len() != before
    }
}

/// Load `<vault>/workloads.json`.
pub fn load_workload_config(vault_dir: &Path) -> VaultResult<WorkloadConfig> {
    WorkloadConfig::load(vault_dir)
}

/// Save `<vault>/workloads.json`.
pub fn save_workload_config(vault_dir: &Path, config: &WorkloadConfig) -> VaultResult<()> {
    config.save(vault_dir)
}

/// Add or replace one endpoint.
pub fn add_workload_endpoint(
    vault_dir: &Path,
    endpoint: WorkloadEndpoint,
) -> VaultResult<WorkloadConfig> {
    let mut config = WorkloadConfig::load(vault_dir)?;
    config.upsert(endpoint)?;
    config.save(vault_dir)?;
    Ok(config)
}

/// Remove one endpoint.
pub fn remove_workload_endpoint(vault_dir: &Path, id: &str) -> VaultResult<WorkloadConfig> {
    let mut config = WorkloadConfig::load(vault_dir)?;
    if !config.remove(id) {
        return Err(VaultError::Corrupt(format!(
            "workload `{id}` is not configured in workloads.json"
        )));
    }
    config.save(vault_dir)?;
    Ok(config)
}

/// `<vault>/workloads/<id>` directory.
#[must_use]
pub fn workload_dir(vault_dir: &Path, id: &str) -> PathBuf {
    vault_dir.join(WORKLOADS_DIR).join(id)
}

fn configured_endpoint(vault_dir: &Path, id: &str) -> WorkloadResult<WorkloadEndpoint> {
    let config = WorkloadConfig::load(vault_dir)?;
    config.endpoint(id).cloned().ok_or_else(|| {
        WorkloadError::Config(format!(
            "workload `{id}` is not configured in workloads.json"
        ))
    })
}

/// One discovered workload resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadItem {
    pub id: String,
    pub name: String,
    /// `vm`, `disk`, `database`, `pvc`, `configmap`, `secret`.
    pub kind: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_format: Option<String>,
}

/// Inventory discovery result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadInventory {
    pub endpoint: String,
    pub kind: WorkloadKind,
    pub items: Vec<WorkloadItem>,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Deterministic monthly cost projection shown before billable provider
/// calls.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkloadCostPreview {
    pub endpoint: String,
    pub kind: WorkloadKind,
    pub items: u64,
    pub total_bytes: u64,
    pub hot_monthly_usd: f64,
    pub warm_monthly_usd: f64,
    pub cold_monthly_usd: f64,
    pub note: String,
}

/// One snapshotted workload item recorded in state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadItemSnapshot {
    pub item_id: String,
    pub name: String,
    pub kind: String,
    pub snapshot_seq: u64,
    pub tag: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_snapshot: Option<String>,
    #[serde(default)]
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Persistent per-workload backup state.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkloadState {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<WorkloadKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<WorkloadItemSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_snapshot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cost_preview: Option<WorkloadCostPreview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_hooks: Vec<HookOutcome>,
}

impl WorkloadState {
    pub fn load(path: &Path, id: &str, kind: WorkloadKind) -> WorkloadResult<Self> {
        if !path.exists() {
            return Ok(Self {
                version: WORKLOAD_STATE_VERSION,
                endpoint: id.to_string(),
                kind: Some(kind),
                ..Self::default()
            });
        }
        let text = std::fs::read_to_string(path).map_err(|error| {
            WorkloadError::Protocol(format!("cannot read {}: {error}", path.display()))
        })?;
        let mut state: Self = serde_json::from_str(&text)
            .map_err(|error| WorkloadError::Protocol(format!("invalid state: {error}")))?;
        if state.version != WORKLOAD_STATE_VERSION {
            return Err(WorkloadError::Protocol(format!(
                "workload state version {} (supported: {WORKLOAD_STATE_VERSION})",
                state.version
            )));
        }
        if !state.endpoint.is_empty() && state.endpoint != id {
            return Err(WorkloadError::Protocol(format!(
                "workload state belongs to `{}`, not `{id}`",
                state.endpoint
            )));
        }
        if let Some(existing) = state.kind {
            if existing != kind {
                return Err(WorkloadError::Protocol(format!(
                    "workload state kind `{existing}` does not match configured `{kind}`"
                )));
            }
        }
        state.endpoint = id.to_string();
        state.kind = Some(kind);
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> WorkloadResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|error| WorkloadError::Protocol(format!("serialize state: {error}")))?;
        text.push('\n');
        atomic_write(path, text.as_bytes())?;
        Ok(())
    }
}

/// Options for [`backup_workload`]. Without `confirm` (or with
/// `preview_only`) the call returns the inventory + cost preview and
/// performs no snapshot/export provider calls.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadBackupOptions {
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub preview_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// Result of [`backup_workload`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkloadBackupReport {
    pub endpoint: String,
    pub kind: WorkloadKind,
    pub tag: String,
    pub preview: WorkloadCostPreview,
    pub executed: bool,
    pub confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aborted: Option<String>,
    pub app_consistent: bool,
    pub crash_consistent: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshots: Vec<WorkloadItemSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_snapshot: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<HookOutcome>,
    pub hook_failures: u64,
    pub new_drops: u64,
    pub new_slabs: u64,
    pub logical_bytes: u64,
    pub rate_limit_retries: u64,
    pub last_backup_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Options for [`restore_workload`] / [`export_workload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadRestoreOptions {
    pub to: PathBuf,
    #[serde(default)]
    pub format: WorkloadImageFormat,
    #[serde(default)]
    pub overwrite: bool,
    /// Apply restored Kubernetes manifests + volume data to the cluster
    /// namespace (ignored for non-Kubernetes providers).
    #[serde(default)]
    pub apply: bool,
}

impl Default for WorkloadRestoreOptions {
    fn default() -> Self {
        Self {
            to: PathBuf::new(),
            format: WorkloadImageFormat::Raw,
            overwrite: false,
            apply: false,
        }
    }
}

/// One restored workload item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadRestoredItem {
    pub item_id: String,
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub verified: bool,
}

/// Result of [`restore_workload`] / [`export_workload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadRestoreReport {
    pub endpoint: String,
    pub kind: WorkloadKind,
    pub destination: String,
    pub format: WorkloadImageFormat,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_apply: Option<K8sApplyReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restored: Vec<WorkloadRestoredItem>,
    pub verified: bool,
    pub bytes_restored: u64,
}

/// Result of [`verify_workload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadVerifyReport {
    pub endpoint: String,
    pub kind: WorkloadKind,
    pub items: u64,
    pub checked_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_snapshots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub size_mismatches: Vec<String>,
    pub ok: bool,
}

/// Status for one workload endpoint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkloadStatus {
    pub endpoint: WorkloadEndpoint,
    pub state: Option<WorkloadState>,
}

// ---------------------------------------------------------------------------
// Provider dispatch
// ---------------------------------------------------------------------------

enum ProviderClient {
    Cloud(cloud::CloudClient),
    Hypervisor(hypervisors::HypervisorClient),
    Kubernetes(kubernetes::KubernetesClient),
}

impl ProviderClient {
    fn new(
        endpoint: &WorkloadEndpoint,
        backend: &Arc<dyn KeychainBackend>,
    ) -> WorkloadResult<Self> {
        match endpoint.kind {
            WorkloadKind::Aws | WorkloadKind::Azure | WorkloadKind::Gcp => Ok(Self::Cloud(
                cloud::CloudClient::new(endpoint, backend.as_ref())?,
            )),
            WorkloadKind::Vmware
            | WorkloadKind::Proxmox
            | WorkloadKind::HyperV
            | WorkloadKind::Libvirt => Ok(Self::Hypervisor(hypervisors::HypervisorClient::new(
                endpoint,
                backend.as_ref(),
            )?)),
            WorkloadKind::Kubernetes => Ok(Self::Kubernetes(kubernetes::KubernetesClient::new(
                endpoint,
                backend.as_ref(),
            )?)),
        }
    }

    fn inventory(&self, endpoint: &WorkloadEndpoint) -> WorkloadResult<Vec<WorkloadItem>> {
        match self {
            Self::Cloud(client) => client.inventory(endpoint),
            Self::Hypervisor(client) => client.inventory(endpoint),
            Self::Kubernetes(client) => client.inventory(endpoint),
        }
    }

    fn snapshot_image(
        &self,
        item: &WorkloadItem,
        quiesced: bool,
        description: &str,
    ) -> WorkloadResult<cloud::ProviderSnapshot> {
        match self {
            Self::Cloud(client) => client.snapshot_item(item, quiesced, description),
            Self::Hypervisor(client) => client.snapshot_item(item, quiesced, description),
            Self::Kubernetes(_) => Err(WorkloadError::Protocol(
                "kubernetes items use namespace backup".to_string(),
            )),
        }
    }

    fn retries(&self) -> u64 {
        match self {
            Self::Cloud(client) => client.retries(),
            Self::Hypervisor(client) => client.retries(),
            Self::Kubernetes(client) => client.retries(),
        }
    }
}

fn cost_preview(endpoint: &str, kind: WorkloadKind, items: &[WorkloadItem]) -> WorkloadCostPreview {
    let total_bytes: u64 = items.iter().map(|item| item.size_bytes).sum();
    let table = PriceTable::indicative();
    WorkloadCostPreview {
        endpoint: endpoint.to_string(),
        kind,
        items: u64::try_from(items.len()).unwrap_or(u64::MAX),
        total_bytes,
        hot_monthly_usd: table.monthly_storage_usd(TierClass::Hot, total_bytes),
        warm_monthly_usd: table.monthly_storage_usd(TierClass::Warm, total_bytes),
        cold_monthly_usd: table.monthly_storage_usd(TierClass::Cold, total_bytes),
        note: "logical bytes projected over the documented hot/warm/cold price table; \
               provider snapshot/export costs are not included"
            .to_string(),
    }
}

fn safe_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'
            )
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim_matches('.').trim();
    if trimmed.is_empty() {
        "_".to_string()
    } else {
        trimmed.to_string()
    }
}

// ---------------------------------------------------------------------------
// Public operations
// ---------------------------------------------------------------------------

/// Discover the provider inventory for one configured workload endpoint.
pub fn inventory_workload(vault_dir: &Path, id: &str) -> VaultResult<WorkloadInventory> {
    let backend: Arc<dyn KeychainBackend> = Arc::new(SystemKeychain);
    inventory_workload_with(vault_dir, id, backend)
}

/// [`inventory_workload`] with an injected keychain backend.
#[allow(clippy::needless_pass_by_value)]
pub fn inventory_workload_with(
    vault_dir: &Path,
    id: &str,
    backend: Arc<dyn KeychainBackend>,
) -> VaultResult<WorkloadInventory> {
    let endpoint = configured_endpoint(vault_dir, id)?;
    let client = ProviderClient::new(&endpoint, &backend)?;
    let items = client.inventory(&endpoint)?;
    let total_bytes = items.iter().map(|item| item.size_bytes).sum();
    Ok(WorkloadInventory {
        endpoint: id.to_string(),
        kind: endpoint.kind,
        items,
        total_bytes,
        warnings: Vec::new(),
    })
}

/// Compute the cost preview without taking any snapshot.
pub fn preview_workload_cost(vault_dir: &Path, id: &str) -> VaultResult<WorkloadCostPreview> {
    let backend: Arc<dyn KeychainBackend> = Arc::new(SystemKeychain);
    preview_workload_cost_with(vault_dir, id, backend)
}

/// [`preview_workload_cost`] with an injected keychain backend.
#[allow(clippy::needless_pass_by_value)]
pub fn preview_workload_cost_with(
    vault_dir: &Path,
    id: &str,
    backend: Arc<dyn KeychainBackend>,
) -> VaultResult<WorkloadCostPreview> {
    let endpoint = configured_endpoint(vault_dir, id)?;
    let client = ProviderClient::new(&endpoint, &backend)?;
    let items = client.inventory(&endpoint)?;
    Ok(cost_preview(id, endpoint.kind, &items))
}

/// Back up one workload endpoint into the vault. Returns a preview-only
/// report unless `options.confirm` is set.
pub fn backup_workload(
    vault: &mut Vault,
    id: &str,
    options: &WorkloadBackupOptions,
) -> VaultResult<WorkloadBackupReport> {
    let backend: Arc<dyn KeychainBackend> = Arc::new(SystemKeychain);
    backup_workload_with(vault, id, options, backend)
}

/// [`backup_workload`] with an injected keychain backend.
#[allow(
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    clippy::type_complexity
)]
pub fn backup_workload_with(
    vault: &mut Vault,
    id: &str,
    options: &WorkloadBackupOptions,
    backend: Arc<dyn KeychainBackend>,
) -> VaultResult<WorkloadBackupReport> {
    let vault_dir = vault.dir().to_path_buf();
    let endpoint = configured_endpoint(&vault_dir, id)?;
    endpoint.validate()?;
    let dir = workload_dir(&vault_dir, id);
    std::fs::create_dir_all(&dir)?;
    let state_path = dir.join(WORKLOAD_STATE_FILE);
    let mut state = WorkloadState::load(&state_path, id, endpoint.kind)?;
    let client = ProviderClient::new(&endpoint, &backend)?;
    let items = client.inventory(&endpoint)?;
    let preview = cost_preview(id, endpoint.kind, &items);
    let tag = options
        .tag
        .clone()
        .unwrap_or_else(|| format!("{WORKLOAD_TAG_PREFIX}{id}"));
    let sync_ms = now_ms();

    if options.preview_only || !options.confirm {
        return Ok(WorkloadBackupReport {
            endpoint: id.to_string(),
            kind: endpoint.kind,
            tag,
            preview,
            executed: false,
            confirmed: options.confirm,
            aborted: None,
            app_consistent: false,
            crash_consistent: true,
            snapshots: Vec::new(),
            manifest_snapshot: None,
            hooks: Vec::new(),
            hook_failures: 0,
            new_drops: 0,
            new_slabs: 0,
            logical_bytes: 0,
            rate_limit_retries: client.retries(),
            last_backup_ms: state.last_backup_ms.unwrap_or(0),
            notes: vec!["preview only: pass --confirm to create provider snapshots".to_string()],
        });
    }

    let id_text = id.to_string();
    let kind_text = endpoint.kind.as_str().to_string();
    let tag_text = tag.clone();
    let env_owned = [
        ("LIMNIUM_WORKLOAD_ID".to_string(), id_text),
        ("LIMNIUM_WORKLOAD_KIND".to_string(), kind_text),
        ("LIMNIUM_WORKLOAD_TAG".to_string(), tag_text),
    ];
    let env: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();

    let policy = &endpoint.hooks;
    let (pre_outcomes, pre_ok) = if policy.has_pre() {
        let outcomes = hooks::run_phase(&policy.pre, hooks::HookPhase::Pre, &env, policy.timeout());
        let ok = outcomes.iter().all(|outcome| outcome.ok);
        (outcomes, ok)
    } else {
        (Vec::new(), false)
    };
    let app_consistent = policy.has_pre() && pre_ok;
    let mut notes = Vec::new();
    if policy.has_pre() && !pre_ok {
        notes.push("pre-quiesce hook failed; crash-consistent snapshot".to_string());
    }

    if !pre_ok && policy.on_pre_failure == PreFailurePolicy::Abort && policy.has_pre() {
        let mut outcomes = pre_outcomes;
        outcomes.extend(hooks::run_post_on_failure(policy, &env));
        outcomes.extend(hooks::run_post(policy, &env));
        let hook_failures = outcomes.iter().filter(|outcome| !outcome.ok).count() as u64;
        state.last_hooks.clone_from(&outcomes);
        state.last_cost_preview = Some(preview.clone());
        state.save(&state_path)?;
        return Ok(WorkloadBackupReport {
            endpoint: id.to_string(),
            kind: endpoint.kind,
            tag,
            preview,
            executed: false,
            confirmed: true,
            aborted: Some("pre-quiesce hook failed; backup aborted by policy".to_string()),
            app_consistent: false,
            crash_consistent: true,
            snapshots: Vec::new(),
            manifest_snapshot: None,
            hooks: outcomes,
            hook_failures,
            new_drops: 0,
            new_slabs: 0,
            logical_bytes: 0,
            rate_limit_retries: client.retries(),
            last_backup_ms: state.last_backup_ms.unwrap_or(0),
            notes,
        });
    }

    let backup_outcome: WorkloadResult<(Vec<WorkloadItemSnapshot>, Option<u64>, u64, u64, u64)> =
        if endpoint.kind == WorkloadKind::Kubernetes {
            let ProviderClient::Kubernetes(k8s) = &client else {
                return Err(
                    WorkloadError::Protocol("kubernetes client mismatch".to_string()).into(),
                );
            };
            kubernetes::backup_namespace(k8s, &endpoint, vault, &tag, sync_ms).map(|backup| {
                notes.extend(backup.notes);
                (
                    backup.items,
                    Some(backup.snapshot_seq),
                    backup.new_drops,
                    backup.new_slabs,
                    backup.logical_bytes,
                )
            })
        } else {
            let staging = TempStaging::new()?;
            let mut snapshots = Vec::new();
            let mut new_drops = 0u64;
            let mut new_slabs = 0u64;
            let mut logical_bytes = 0u64;
            let mut failure = None;
            for item in &items {
                let description = format!("limnium workload backup {id}:{}", item.id);
                let provider_snapshot =
                    match client.snapshot_image(item, app_consistent, &description) {
                        Ok(snapshot) => snapshot,
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                    };
                let staged = staging
                    .path()
                    .join(format!("{}.img", safe_component(&item.id)));
                if let Err(error) = std::fs::write(&staged, &provider_snapshot.bytes) {
                    failure = Some(WorkloadError::Transport(error));
                    break;
                }
                let item_tag = format!("{tag}:{}", safe_component(&item.id));
                let report = match vault.snapshot_device(
                    &staged,
                    &item_tag,
                    &SnapshotOptions::default(),
                    &DeviceBackupOptions {
                        format: Some(DeviceImageFormat::Raw),
                        ..DeviceBackupOptions::default()
                    },
                ) {
                    Ok(report) => report,
                    Err(error) => {
                        failure = Some(WorkloadError::Protocol(format!(
                            "device snapshot failed: {error}"
                        )));
                        break;
                    }
                };
                new_drops += report.new_drops;
                new_slabs += report.new_slabs;
                logical_bytes += report.logical_bytes;
                snapshots.push(WorkloadItemSnapshot {
                    item_id: item.id.clone(),
                    name: item.name.clone(),
                    kind: item.kind.clone(),
                    snapshot_seq: report.snapshot,
                    tag: item_tag,
                    sha256: sha256_hex(&provider_snapshot.bytes),
                    size_bytes: u64::try_from(provider_snapshot.bytes.len()).unwrap_or(u64::MAX),
                    provider_snapshot: provider_snapshot.handle,
                    format: "raw".to_string(),
                    path: None,
                    notes: provider_snapshot.notes,
                });
            }
            match failure {
                Some(error) => Err(error),
                None => Ok((snapshots, None, new_drops, new_slabs, logical_bytes)),
            }
        };

    let mut outcomes = pre_outcomes;
    let (snapshots, manifest_snapshot, new_drops, new_slabs, logical_bytes) = match backup_outcome {
        Ok(data) => {
            if !endpoint.export_hooks.is_empty() {
                outcomes.extend(hooks::run_phase(
                    &endpoint.export_hooks,
                    hooks::HookPhase::Export,
                    &env,
                    policy.timeout(),
                ));
            }
            outcomes.extend(hooks::run_post(policy, &env));
            data
        }
        Err(error) => {
            outcomes.extend(hooks::run_post_on_failure(policy, &env));
            outcomes.extend(hooks::run_post(policy, &env));
            state.last_hooks = outcomes;
            state.last_cost_preview = Some(preview);
            let _ = state.save(&state_path);
            return Err(error.into());
        }
    };
    let hook_failures = outcomes.iter().filter(|outcome| !outcome.ok).count() as u64;
    let provider_fallback = snapshots.iter().any(|snapshot| {
        snapshot
            .notes
            .iter()
            .any(|note| note.contains("crash-consistent fallback"))
    });
    let app_consistent = app_consistent && !provider_fallback;
    let crash_consistent = !app_consistent;

    state.endpoint = id.to_string();
    state.kind = Some(endpoint.kind);
    state.items.clone_from(&snapshots);
    state.manifest_snapshot = manifest_snapshot;
    state.last_backup_ms = Some(sync_ms);
    state.last_cost_preview = Some(preview.clone());
    state.last_hooks.clone_from(&outcomes);
    state.save(&state_path)?;

    Ok(WorkloadBackupReport {
        endpoint: id.to_string(),
        kind: endpoint.kind,
        tag,
        preview,
        executed: true,
        confirmed: true,
        aborted: None,
        app_consistent,
        crash_consistent,
        snapshots,
        manifest_snapshot,
        hooks: outcomes,
        hook_failures,
        new_drops,
        new_slabs,
        logical_bytes,
        rate_limit_retries: client.retries(),
        last_backup_ms: sync_ms,
        notes,
    })
}

/// Restore the latest workload backup into `options.to`. Disk images are
/// exported as `options.format` and verified byte-for-byte; Kubernetes
/// manifests/volume data restore to a directory and optionally apply to
/// the cluster namespace.
pub fn restore_workload(
    vault: &mut Vault,
    id: &str,
    options: &WorkloadRestoreOptions,
) -> VaultResult<WorkloadRestoreReport> {
    let backend: Arc<dyn KeychainBackend> = Arc::new(SystemKeychain);
    restore_workload_with(vault, id, options, backend)
}

/// [`restore_workload`] with an injected keychain backend.
#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
pub fn restore_workload_with(
    vault: &mut Vault,
    id: &str,
    options: &WorkloadRestoreOptions,
    backend: Arc<dyn KeychainBackend>,
) -> VaultResult<WorkloadRestoreReport> {
    if options.to.as_os_str().is_empty() {
        return Err(VaultError::InvalidInput(
            "workload restore requires a destination directory".to_string(),
        ));
    }
    let vault_dir = vault.dir().to_path_buf();
    let endpoint = configured_endpoint(&vault_dir, id)?;
    let state_path = workload_dir(&vault_dir, id).join(WORKLOAD_STATE_FILE);
    if !state_path.exists() {
        return Err(
            WorkloadError::Config(format!("workload `{id}` has not been backed up yet")).into(),
        );
    }
    let state = WorkloadState::load(&state_path, id, endpoint.kind)?;
    std::fs::create_dir_all(&options.to)?;
    let mut restored = Vec::new();
    let mut bytes_restored = 0u64;
    let mut verified = true;

    if let Some(seq) = state.manifest_snapshot {
        vault.restore_with(
            seq,
            None,
            &options.to,
            &RestoreOptions {
                overwrite: options.overwrite,
                ..RestoreOptions::default()
            },
        )?;
        for item in state.items.iter().filter(|item| item.path.is_some()) {
            let relative = item.path.as_deref().unwrap_or("");
            let path = options.to.join(relative);
            let bytes = std::fs::read(&path).map_err(|error| {
                WorkloadError::Protocol(format!("restored manifest {relative} missing: {error}"))
            })?;
            let ok = sha256_hex(&bytes) == item.sha256;
            verified &= ok;
            bytes_restored += u64::try_from(bytes.len()).unwrap_or(0);
            restored.push(WorkloadRestoredItem {
                item_id: item.item_id.clone(),
                path: path.to_string_lossy().to_string(),
                size_bytes: u64::try_from(bytes.len()).unwrap_or(0),
                sha256: sha256_hex(&bytes),
                verified: ok,
            });
        }
    }

    for item in state.items.iter().filter(|item| item.path.is_none()) {
        let staging = TempStaging::new()?;
        let raw_path = staging.path().join("raw.img");
        vault.restore_device(
            item.snapshot_seq,
            &raw_path,
            &DeviceRestoreOptions {
                overwrite: true,
                confirm_block_device: false,
            },
        )?;
        let raw = std::fs::read(&raw_path)?;
        if sha256_hex(&raw) != item.sha256 {
            verified = false;
        }
        let target = options.to.join(format!(
            "{}.{}",
            safe_component(&item.item_id),
            options.format.extension()
        ));
        if target.exists() && !options.overwrite {
            return Err(VaultError::InvalidInput(format!(
                "{} already exists; pass --overwrite to replace it",
                target.display()
            )));
        }
        match options.format {
            WorkloadImageFormat::Raw => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&target, &raw)?;
            }
            WorkloadImageFormat::Qcow2 => {
                vault.export_device(
                    item.snapshot_seq,
                    &target,
                    &DeviceExportOptions {
                        format: DeviceExportFormat::Qcow2,
                        overwrite: options.overwrite,
                    },
                )?;
            }
            format => {
                image::write_container(format, &raw, &target, item.sha256.as_bytes())?;
            }
        }
        image::verify_image_file(options.format, &target, &raw, &item.sha256).map_err(|error| {
            WorkloadError::Protocol(format!("export verification failed: {error}"))
        })?;
        bytes_restored += u64::try_from(raw.len()).unwrap_or(0);
        restored.push(WorkloadRestoredItem {
            item_id: item.item_id.clone(),
            path: target.to_string_lossy().to_string(),
            size_bytes: u64::try_from(raw.len()).unwrap_or(0),
            sha256: item.sha256.clone(),
            verified: true,
        });
    }

    let mut k8s_apply = None;
    if options.apply && endpoint.kind == WorkloadKind::Kubernetes {
        let client = ProviderClient::new(&endpoint, &backend)?;
        let ProviderClient::Kubernetes(k8s) = &client else {
            return Err(WorkloadError::Protocol("kubernetes client mismatch".to_string()).into());
        };
        let report = kubernetes::apply_restore(k8s, &endpoint, &options.to)?;
        k8s_apply = Some(report);
    }

    Ok(WorkloadRestoreReport {
        endpoint: id.to_string(),
        kind: endpoint.kind,
        destination: options.to.to_string_lossy().to_string(),
        format: options.format,
        applied: k8s_apply.is_some(),
        k8s_apply,
        restored,
        verified,
        bytes_restored,
    })
}

/// Export the latest workload backup to `options.to` (restore without
/// applying to a cluster).
pub fn export_workload(
    vault: &mut Vault,
    id: &str,
    options: &WorkloadRestoreOptions,
) -> VaultResult<WorkloadRestoreReport> {
    let mut options = options.clone();
    options.apply = false;
    restore_workload(vault, id, &options)
}

/// Verify that every recorded workload snapshot exists in the vault and
/// matches the recorded item paths/sizes.
pub fn verify_workload(vault_dir: &Path, id: &str) -> VaultResult<WorkloadVerifyReport> {
    let vault = Vault::open(vault_dir)?;
    verify_workload_in(&vault, id)
}

/// [`verify_workload`] against an already-open vault (no second lock).
pub fn verify_workload_in(vault: &Vault, id: &str) -> VaultResult<WorkloadVerifyReport> {
    let vault_dir = vault.dir();
    let endpoint = configured_endpoint(vault_dir, id)?;
    let state_path = workload_dir(vault_dir, id).join(WORKLOAD_STATE_FILE);
    let state = WorkloadState::load(&state_path, id, endpoint.kind)?;
    let snapshots: BTreeMap<u64, &crate::vault::SnapshotEntry> = vault
        .snapshots()
        .iter()
        .map(|entry| (entry.seq, entry))
        .collect();
    let mut missing_snapshots = Vec::new();
    let mut missing_paths = Vec::new();
    let mut size_mismatches = Vec::new();
    let mut checked_bytes = 0u64;
    let mut listing_cache: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for item in &state.items {
        checked_bytes = checked_bytes.saturating_add(item.size_bytes);
        let Some(entry) = snapshots.get(&item.snapshot_seq) else {
            missing_snapshots.push(format!("{}:snapshot:{}", item.item_id, item.snapshot_seq));
            continue;
        };
        if let Some(path) = &item.path {
            let rows = if let Some(rows) = listing_cache.get(&item.snapshot_seq) {
                rows.clone()
            } else {
                let listing = vault.restore_listing(item.snapshot_seq)?;
                let rows: BTreeSet<String> =
                    listing.rows.iter().map(|row| row.path.clone()).collect();
                listing_cache.insert(item.snapshot_seq, rows.clone());
                rows
            };
            if !rows.contains(path) {
                missing_paths.push(format!("{}:{}", item.item_id, path));
            }
        } else {
            let Some(device) = &entry.device else {
                size_mismatches.push(format!("{}: expected device snapshot", item.item_id));
                continue;
            };
            if device.virtual_size != item.size_bytes {
                size_mismatches.push(format!(
                    "{}: expected {} bytes, snapshot has {}",
                    item.item_id, item.size_bytes, device.virtual_size
                ));
            }
        }
    }
    if let Some(seq) = state.manifest_snapshot {
        if !snapshots.contains_key(&seq) {
            missing_snapshots.push(format!("manifest:{seq}"));
        }
    }
    let ok = missing_snapshots.is_empty() && missing_paths.is_empty() && size_mismatches.is_empty();
    Ok(WorkloadVerifyReport {
        endpoint: id.to_string(),
        kind: endpoint.kind,
        items: u64::try_from(state.items.len()).unwrap_or(u64::MAX),
        checked_bytes,
        missing_snapshots,
        missing_paths,
        size_mismatches,
        ok,
    })
}

/// Status for configured workload endpoints (one or all).
pub fn workload_status(vault_dir: &Path, id: Option<&str>) -> VaultResult<Vec<WorkloadStatus>> {
    let config = WorkloadConfig::load(vault_dir)?;
    let endpoints: Vec<&WorkloadEndpoint> = match id {
        Some(id) => vec![config.endpoint(id).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "workload `{id}` is not configured in workloads.json"
            ))
        })?],
        None => config.endpoints.iter().collect(),
    };
    let mut out = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let path = workload_dir(vault_dir, &endpoint.id).join(WORKLOAD_STATE_FILE);
        let state = if path.exists() {
            Some(WorkloadState::load(&path, &endpoint.id, endpoint.kind)?)
        } else {
            None
        };
        out.push(WorkloadStatus {
            endpoint: endpoint.clone(),
            state,
        });
    }
    Ok(out)
}
