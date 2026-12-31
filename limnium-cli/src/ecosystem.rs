//! `limnium companion` and `limnium plugin` CLI commands (#305).

use std::path::{Path, PathBuf};

use clap::Subcommand;
use limnium_core::companion::{self, NewCompanionApproval};
use limnium_core::error::{Result, VaultError};
use limnium_core::plugin::{
    discover_plugins, validate_plugin_dir, PluginHost, PluginManifest, DEFAULT_PLUGIN_TIMEOUT_MS,
};
use limnium_core::serve::{ServeConfig, TokenScope};
use serde_json::{json, Value};

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum CompanionAction {
    /// Create a scoped mobile-companion token and print its pairing URI once.
    Pair {
        /// Device label (letters, digits, '-', '_', '.').
        #[arg(long)]
        label: String,
        /// Base URL of `limnium serve` (e.g. `<https://vault.example:7878>`).
        #[arg(long)]
        url: String,
        /// Snapshot sequence allowed (repeatable; omit for all snapshots).
        #[arg(long = "snapshot")]
        snapshots: Vec<u64>,
        /// Restrict to this snapshot-relative path prefix.
        #[arg(long = "path-prefix")]
        path_prefix: Option<String>,
        /// Expire the token this many hours from now.
        #[arg(long = "expires-in-hours")]
        expires_in_hours: Option<u64>,
        /// Allow this device to approve/deny pending companion actions.
        #[arg(long)]
        approve: bool,
        /// Serve config path (default `<vault>/serve.json`).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Alert center records.
    Alerts {
        #[command(subcommand)]
        action: CompanionAlertsAction,
    },
    /// Pending action approvals (agent/MCP requests).
    Approvals {
        #[command(subcommand)]
        action: CompanionApprovalAction,
    },
}

#[derive(Clone, Subcommand)]
pub enum CompanionAlertsAction {
    /// List alert-center records with acknowledgement state.
    List,
    /// Acknowledge one alert by its timestamp.
    Ack {
        #[arg(long = "ts-ms")]
        ts_ms: u64,
    },
}

#[derive(Clone, Subcommand)]
pub enum CompanionApprovalAction {
    /// Create a pending approval request.
    Request {
        #[arg(long)]
        action: String,
        #[arg(long)]
        summary: String,
        #[arg(long = "requested-by")]
        requested_by: Option<String>,
        #[arg(long)]
        snapshot: Option<u64>,
        #[arg(long)]
        path: Option<String>,
        #[arg(long = "expires-in-minutes", default_value_t = 30)]
        expires_minutes: u64,
        #[arg(long)]
        id: Option<String>,
    },
    /// List approval requests.
    List {
        #[arg(long)]
        status: Option<String>,
    },
    /// Approve or deny a pending request.
    Decide {
        id: String,
        /// `approve` or `deny`.
        #[arg(long)]
        decision: String,
        #[arg(long = "approver", default_value = "cli:approver")]
        approver: String,
        #[arg(long)]
        comment: Option<String>,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum PluginAction {
    /// Validate a plugin manifest file or plugin directory.
    Validate {
        /// Plugin directory or `limnium-plugin.json` path.
        manifest: PathBuf,
    },
    /// List plugin directories under a root directory.
    List {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Start a plugin and perform the `limnium.hello` handshake.
    Hello {
        /// Plugin directory or `limnium-plugin.json` path.
        manifest: PathBuf,
        #[arg(long = "timeout-ms", default_value_t = DEFAULT_PLUGIN_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Spawn a plugin and invoke one operation.
    Invoke {
        /// Plugin directory or `limnium-plugin.json` path.
        manifest: PathBuf,
        /// Operation: `transform`, `source.list`, `source.read`, or `destination.put`.
        #[arg(long)]
        operation: String,
        /// JSON input (parsed as JSON when valid, otherwise passed as a string).
        #[arg(long)]
        input: Option<String>,
        /// JSON object passed as the invoke context.
        #[arg(long)]
        context: Option<String>,
        #[arg(long = "timeout-ms", default_value_t = DEFAULT_PLUGIN_TIMEOUT_MS)]
        timeout_ms: u64,
    },
}

fn now_ms() -> u64 {
    limnium_core::now_ms()
}

/// Execute a `companion` action.
///
/// # Errors
///
/// Propagates validation, config, and storage errors.
#[allow(clippy::too_many_lines)]
pub fn run_companion(vault_dir: &Path, action: &CompanionAction) -> Result<Value> {
    std::fs::create_dir_all(vault_dir)?;
    match action {
        CompanionAction::Pair {
            label,
            url,
            snapshots,
            path_prefix,
            expires_in_hours,
            approve,
            config: config_path,
        } => {
            let path = config_path
                .clone()
                .unwrap_or_else(|| vault_dir.join(limnium_core::serve::SERVE_CONFIG_FILE));
            let mut config = if config_path.is_some() {
                ServeConfig::load_file(&path)?
            } else {
                ServeConfig::load(vault_dir)?
            };
            let scope = TokenScope {
                write: false,
                approve: *approve,
                snapshots: snapshots.clone(),
                path_prefix: path_prefix.clone().unwrap_or_default(),
            };
            companion::validate_pairing_scope(&scope)?;
            let now = now_ms();
            let expires_ms =
                expires_in_hours.map(|hours| now.saturating_add(hours.saturating_mul(3_600_000)));
            let secret = config.add_token(label, scope.clone(), expires_ms, now)?;
            if config_path.is_some() {
                config.save_file(&path)?;
            } else {
                config.save(vault_dir)?;
            }
            let pairing_uri = companion::pairing_uri(url, &secret, label, *approve)?;
            Ok(json!({
                "format": companion::COMPANION_PAIR_FORMAT,
                "label": label,
                "token": secret,
                "pairing_uri": pairing_uri,
                "approve": approve,
                "scoped": true,
                "snapshots": snapshots,
                "path_prefix": scope.normalized_prefix(),
                "expires_ms": expires_ms,
                "config": path.to_string_lossy(),
                "notice": "the pairing link contains the token once; store it now",
            }))
        }
        CompanionAction::Alerts { action } => match action {
            CompanionAlertsAction::List => {
                let alerts = companion::alert_center(vault_dir)?;
                Ok(json!({"alerts": alerts}))
            }
            CompanionAlertsAction::Ack { ts_ms } => {
                companion::ack_alert(vault_dir, *ts_ms)?;
                Ok(json!({"acked": ts_ms}))
            }
        },
        CompanionAction::Approvals { action } => match action {
            CompanionApprovalAction::Request {
                action,
                summary,
                requested_by,
                snapshot,
                path,
                expires_minutes,
                id,
            } => {
                let approval = companion::request_approval(
                    vault_dir,
                    &NewCompanionApproval {
                        id: id.clone(),
                        action: action.clone(),
                        summary: summary.clone(),
                        requested_by: requested_by.clone(),
                        snapshot: *snapshot,
                        path: path.clone(),
                        ttl_ms: Some(expires_minutes.saturating_mul(60_000)),
                    },
                    now_ms(),
                )?;
                Ok(serde_json::to_value(approval)?)
            }
            CompanionApprovalAction::List { status } => {
                let approvals = companion::list_approvals(vault_dir, status.as_deref(), now_ms())?;
                Ok(json!({"approvals": approvals}))
            }
            CompanionApprovalAction::Decide {
                id,
                decision,
                approver,
                comment,
            } => {
                let approval = companion::decide_approval(
                    vault_dir,
                    id,
                    decision,
                    approver,
                    comment.as_deref(),
                    now_ms(),
                )?;
                Ok(serde_json::to_value(approval)?)
            }
        },
    }
}

fn plugin_dir(path: &Path) -> Option<PathBuf> {
    if path.is_dir() {
        Some(path.to_path_buf())
    } else {
        path.parent().map(Path::to_path_buf)
    }
}

fn load_plugin_manifest(path: &Path) -> Result<PluginManifest> {
    if path.is_dir() {
        validate_plugin_dir(path)
    } else {
        let bytes = std::fs::read(path)?;
        PluginManifest::parse(&bytes)
    }
}

/// Execute a `plugin` action.
///
/// # Errors
///
/// Propagates validation, spawn, protocol, and I/O errors.
pub fn run_plugin(action: &PluginAction) -> Result<Value> {
    match action {
        PluginAction::Validate { manifest } => {
            let manifest = load_plugin_manifest(manifest)?;
            Ok(json!({
                "valid": true,
                "manifest": manifest,
                "schema": "conformance/plugins/manifest.schema.json",
            }))
        }
        PluginAction::List { dir } => {
            let plugins = discover_plugins(dir)?;
            let items: Vec<Value> = plugins
                .into_iter()
                .map(|(path, manifest)| {
                    json!({
                        "path": path.to_string_lossy(),
                        "name": manifest.name,
                        "version": manifest.version,
                        "kind": manifest.kind.as_str(),
                        "description": manifest.description,
                        "api_version": manifest.api_version,
                        "events": manifest.events,
                    })
                })
                .collect();
            Ok(json!({"plugins": items}))
        }
        PluginAction::Hello {
            manifest,
            timeout_ms,
        } => {
            let plugin_dir = plugin_dir(manifest);
            let manifest = load_plugin_manifest(manifest)?;
            let mut host = PluginHost::spawn_in(
                plugin_dir.as_deref(),
                &manifest,
                std::time::Duration::from_millis(*timeout_ms),
            )?;
            let hello = host.hello()?;
            host.shutdown()?;
            Ok(json!({"plugin": manifest.name, "hello": hello}))
        }
        PluginAction::Invoke {
            manifest,
            operation,
            input,
            context,
            timeout_ms,
        } => {
            let plugin_dir = plugin_dir(manifest);
            let manifest = load_plugin_manifest(manifest)?;
            let context_value: Value = match context {
                Some(text) => serde_json::from_str(text).map_err(|error| {
                    VaultError::InvalidInput(format!("invalid --context JSON: {error}"))
                })?,
                None => json!({}),
            };
            let input_value: Value = match input {
                Some(text) => {
                    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone()))
                }
                None => json!({}),
            };
            let mut host = PluginHost::spawn_in(
                plugin_dir.as_deref(),
                &manifest,
                std::time::Duration::from_millis(*timeout_ms),
            )?;
            let hello = host.hello()?;
            let result = host.invoke(operation, &context_value, &input_value)?;
            host.shutdown()?;
            Ok(json!({
                "plugin": manifest.name,
                "operation": operation,
                "hello": hello,
                "result": result,
            }))
        }
    }
}
