//! CLI-side collection for `limnium diagnostics` (#107): probes the
//! daemon over local IPC when it is running, otherwise reads the vault
//! directly, then hands whitelisted facts to
//! [`limnium_core::build_diagnostics`] for redaction and assembly.

use std::path::Path;

use limnium_core::diagnostics::{
    build_diagnostics, CostInfo, DiagnosticsBundle, DiagnosticsContext, VaultFacts,
};
use limnium_core::{CostsReport, Result, Vault, VaultError};

use crate::ipc::{self, Request};
use crate::service::Service;

/// Collect a redacted diagnostics bundle for `vault_dir`. Diagnostic
/// collection is best-effort: an unreachable daemon, absent vault, or
/// unreadable sidecar degrades to a warning in the bundle rather than
/// an error, because the bundle is most valuable precisely when
/// something is broken.
pub fn collect_bundle(
    vault_dir: &Path,
    identity: Option<&Path>,
    max_log_lines: usize,
) -> Result<DiagnosticsBundle> {
    let mut warnings: Vec<String> = Vec::new();

    let ping = ipc::call(vault_dir, &Request::Ping)
        .ok()
        .filter(|reply| reply.ok);
    let daemon_reachable = ping.is_some();
    let daemon_version = ping.as_ref().and_then(|reply| {
        reply
            .result
            .as_ref()
            .and_then(|value| value.get("version"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    });

    let (facts, cost) = if daemon_reachable {
        collect_via_daemon(vault_dir, &mut warnings)
    } else {
        collect_via_vault(vault_dir, identity, &mut warnings)
    };

    let (service_installed, service_state) = {
        let (installed, state) = Service::detect().status();
        (Some(installed), Some(state))
    };

    let context = DiagnosticsContext {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        daemon_reachable,
        daemon_version,
        service_installed,
        service_state,
        extra_errors: Vec::new(),
        max_log_lines,
        cost,
    };
    let mut bundle = build_diagnostics(vault_dir, &facts, &context)?;
    bundle.warnings.append(&mut warnings);
    for warning in &mut bundle.warnings {
        *warning = limnium_core::redact_text(warning);
    }
    Ok(bundle)
}

fn collect_via_daemon(
    vault_dir: &Path,
    warnings: &mut Vec<String>,
) -> (VaultFacts, Option<CostInfo>) {
    let mut facts = VaultFacts::default();
    match ipc::call(vault_dir, &Request::Status) {
        Ok(reply) if reply.ok => {
            if let Some(value) = reply.result {
                facts = VaultFacts::from_value(&value);
            }
        }
        Ok(reply) => warnings.push(format!(
            "daemon status unavailable: {}",
            reply.error.unwrap_or_default()
        )),
        Err(error) => warnings.push(format!("daemon status unavailable: {error}")),
    }
    let cost = match ipc::call(vault_dir, &Request::Costs) {
        Ok(reply) if reply.ok => reply
            .result
            .and_then(|value| serde_json::from_value::<CostsReport>(value).ok())
            .map(|report| CostInfo::from_report(&report)),
        Ok(reply) => {
            warnings.push(format!(
                "daemon cost summary unavailable: {}",
                reply.error.unwrap_or_default()
            ));
            None
        }
        Err(error) => {
            warnings.push(format!("daemon cost summary unavailable: {error}"));
            None
        }
    };
    (facts, cost)
}

fn collect_via_vault(
    vault_dir: &Path,
    identity: Option<&Path>,
    warnings: &mut Vec<String>,
) -> (VaultFacts, Option<CostInfo>) {
    if !vault_dir.is_dir() {
        warnings.push("vault directory not found".to_string());
        return (VaultFacts::default(), None);
    }
    if !vault_dir.join("catalog.json").is_file() {
        warnings.push("vault has no catalog (not initialized?)".to_string());
        return (VaultFacts::default(), None);
    }
    let mut vault = match Vault::open(vault_dir) {
        Ok(vault) => vault,
        Err(VaultError::Locked) => {
            warnings.push(
                "vault is locked by another process and the daemon is not reachable".to_string(),
            );
            return (VaultFacts::default(), None);
        }
        Err(error) => {
            warnings.push(format!("vault open failed: {error}"));
            return (VaultFacts::default(), None);
        }
    };
    if vault.has_hardware_custody().unwrap_or(false) {
        if let Err(error) = vault.unlock_with_custody() {
            warnings.push(format!("vault unlock failed: {error}"));
        }
    } else if let Some(path) = identity {
        if let Err(error) = vault.unlock_with_identity_path(path) {
            warnings.push(format!("vault unlock failed: {error}"));
        }
    }
    let facts = match vault.status() {
        Ok(status) => VaultFacts::from_status(&status),
        Err(error) => {
            warnings.push(format!("vault status unavailable: {error}"));
            VaultFacts::default()
        }
    };
    let cost = match vault.costs() {
        Ok(report) => Some(CostInfo::from_report(&report)),
        Err(error) => {
            warnings.push(format!("cost summary unavailable: {error}"));
            None
        }
    };
    (facts, cost)
}
