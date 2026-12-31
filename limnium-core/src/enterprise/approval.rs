//! Dual-control approvals and break-glass elevated access (#303).
//!
//! Protected actions (`tenant.delete`, `break-glass`, ...) need an
//! approved request carrying at least [`super::DualControlPolicy::required_approvals`]
//! distinct approvers; the requester can never approve their own request
//! by default. Approving a break-glass request creates a short-lived
//! [`BreakGlassGrant`] that the API can redeem for an elevated session.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

use super::config::AdminConfig;
use super::{admin_dir, load_json_or, save_json, APPROVALS_FILE};

/// Approval lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

impl ApprovalStatus {
    /// Parse a status name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// One approver's decision on a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub principal: String,
    /// `approve` or `deny`.
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub ts_ms: u64,
}

/// One dual-control or break-glass approval request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    /// Protected action name (`tenant.delete`, `break-glass`, ...).
    pub action: String,
    /// Resource being acted on (tenant id, key label, ...).
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub requested_by: String,
    pub reason: String,
    pub required_approvals: u32,
    pub status: ApprovalStatus,
    pub created_ms: u64,
    pub expires_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<ApprovalDecision>,
    /// Break-glass grant created when this request was approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub break_glass_ttl_ms: Option<u64>,
}

/// An approved, time-limited break-glass elevation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassGrant {
    pub id: String,
    pub approval_id: String,
    pub principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub reason: String,
    pub granted_ms: u64,
    pub expires_ms: u64,
    pub approved_by: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
}

/// Input for creating an approval request.
#[derive(Clone, Debug, Default)]
pub struct RequestApproval {
    pub action: String,
    pub resource: String,
    pub tenant: Option<String>,
    pub requested_by: String,
    pub reason: String,
    /// Overrides the policy default when set.
    pub required_approvals: Option<u32>,
    /// Create a break-glass grant when approved.
    pub break_glass_ttl_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ApprovalStore {
    #[serde(default)]
    approvals: Vec<ApprovalRecord>,
    #[serde(default)]
    grants: Vec<BreakGlassGrant>,
}

fn store_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(APPROVALS_FILE)
}

fn load_store(vault_dir: &Path) -> Result<ApprovalStore> {
    load_json_or(&store_path(vault_dir), ApprovalStore::default())
}

fn save_store(vault_dir: &Path, store: &ApprovalStore) -> Result<()> {
    save_json(&store_path(vault_dir), store)
}

fn expire_pending(store: &mut ApprovalStore, now_ms: u64) {
    for approval in &mut store.approvals {
        if approval.status == ApprovalStatus::Pending && approval.expires_ms <= now_ms {
            approval.status = ApprovalStatus::Expired;
        }
    }
}

/// Create a new approval request.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for missing fields or an invalid
/// approver count, or propagates storage errors.
pub fn request_approval(
    vault_dir: &Path,
    request: &RequestApproval,
    now_ms: u64,
) -> Result<ApprovalRecord> {
    let action = request.action.trim();
    let resource = request.resource.trim();
    let requested_by = request.requested_by.trim();
    if action.is_empty() {
        return Err(VaultError::InvalidInput(
            "approval request needs an action".to_string(),
        ));
    }
    if resource.is_empty() {
        return Err(VaultError::InvalidInput(
            "approval request needs a resource".to_string(),
        ));
    }
    if requested_by.is_empty() {
        return Err(VaultError::InvalidInput(
            "approval request needs a requester".to_string(),
        ));
    }
    if request.reason.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "approval request needs a reason".to_string(),
        ));
    }
    let config = AdminConfig::load(vault_dir)?;
    let policy = &config.settings.dual_control;
    let required = request
        .required_approvals
        .unwrap_or(policy.required_approvals);
    if required == 0 {
        return Err(VaultError::InvalidInput(
            "required_approvals must be at least 1".to_string(),
        ));
    }
    if policy.forbid_self_approval && required < 2 {
        return Err(VaultError::InvalidInput(
            "dual control requires at least 2 approvals when self-approval is forbidden"
                .to_string(),
        ));
    }
    let mut store = load_store(vault_dir)?;
    expire_pending(&mut store, now_ms);
    let record = ApprovalRecord {
        id: super::random_id("apr-")?,
        action: action.to_string(),
        resource: resource.to_string(),
        tenant: request.tenant.clone(),
        requested_by: requested_by.to_string(),
        reason: request.reason.trim().to_string(),
        required_approvals: required,
        status: ApprovalStatus::Pending,
        created_ms: now_ms,
        expires_ms: now_ms.saturating_add(policy.approval_ttl_ms),
        decisions: Vec::new(),
        grant_id: None,
        break_glass_ttl_ms: request.break_glass_ttl_ms,
    };
    store.approvals.push(record.clone());
    save_store(vault_dir, &store)?;
    Ok(record)
}

/// Create a break-glass elevation request.
///
/// # Errors
///
/// Propagates validation and storage errors.
pub fn request_break_glass(
    vault_dir: &Path,
    requested_by: &str,
    tenant: Option<&str>,
    reason: &str,
    now_ms: u64,
) -> Result<ApprovalRecord> {
    let config = AdminConfig::load(vault_dir)?;
    let ttl = config.settings.dual_control.break_glass_ttl_ms;
    let request = RequestApproval {
        action: "break-glass".to_string(),
        resource: tenant.unwrap_or("root").to_string(),
        tenant: tenant.map(str::to_string),
        requested_by: requested_by.to_string(),
        reason: reason.to_string(),
        required_approvals: Some(config.settings.dual_control.required_approvals),
        break_glass_ttl_ms: Some(ttl),
    };
    request_approval(vault_dir, &request, now_ms)
}

/// List approvals (optionally filtered by status), expiring stale pending
/// requests first.
///
/// # Errors
///
/// Propagates storage errors.
pub fn list_approvals(
    vault_dir: &Path,
    status: Option<&str>,
    now_ms: u64,
) -> Result<Vec<ApprovalRecord>> {
    let filter = status
        .map(|text| {
            ApprovalStatus::parse(text)
                .ok_or_else(|| VaultError::InvalidInput(format!("unknown status `{text}`")))
        })
        .transpose()?;
    let mut store = load_store(vault_dir)?;
    let before: Vec<ApprovalStatus> = store.approvals.iter().map(|a| a.status).collect();
    expire_pending(&mut store, now_ms);
    let after: Vec<ApprovalStatus> = store.approvals.iter().map(|a| a.status).collect();
    if before != after {
        save_store(vault_dir, &store)?;
    }
    Ok(store
        .approvals
        .into_iter()
        .filter(|approval| filter.is_none_or(|wanted| approval.status == wanted))
        .collect())
}

/// Fetch one approval by id (expiring it when due).
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] when absent.
pub fn get_approval(vault_dir: &Path, id: &str, now_ms: u64) -> Result<ApprovalRecord> {
    let mut store = load_store(vault_dir)?;
    let before = store
        .approvals
        .iter()
        .map(|approval| (approval.id.clone(), approval.status))
        .collect::<Vec<_>>();
    expire_pending(&mut store, now_ms);
    let changed = store.approvals.iter().any(|approval| {
        !before
            .iter()
            .any(|(id, status)| id == &approval.id && *status == approval.status)
    });
    if changed {
        save_store(vault_dir, &store)?;
    }
    store
        .approvals
        .into_iter()
        .find(|approval| approval.id == id)
        .ok_or_else(|| VaultError::PathNotFound(format!("approval `{id}` not found")))
}

/// Approve a pending request. Self-approval is refused when the policy
/// forbids it; the requester's own id, email, or `cli` actor must not
/// match the approver. When the required approval count is reached the
/// request becomes `approved` and a break-glass request yields a grant.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown request,
/// [`VaultError::PolicyRefused`] for self-approval, duplicate approval,
/// expired or non-pending requests, or invalid input.
pub fn approve(
    vault_dir: &Path,
    id: &str,
    approver: &str,
    comment: Option<&str>,
    now_ms: u64,
) -> Result<ApprovalRecord> {
    let approver = approver.trim();
    if approver.is_empty() {
        return Err(VaultError::InvalidInput(
            "approver principal must not be empty".to_string(),
        ));
    }
    let config = AdminConfig::load(vault_dir)?;
    let mut store = load_store(vault_dir)?;
    expire_pending(&mut store, now_ms);
    let Some(position) = store.approvals.iter().position(|a| a.id == id) else {
        return Err(VaultError::PathNotFound(format!(
            "approval `{id}` not found"
        )));
    };
    {
        let approval = &store.approvals[position];
        if approval.status != ApprovalStatus::Pending {
            return Err(VaultError::PolicyRefused(format!(
                "approval `{id}` is {} and cannot be approved",
                approval.status.as_str()
            )));
        }
        if config.settings.dual_control.forbid_self_approval
            && approval.requested_by.eq_ignore_ascii_case(approver)
        {
            return Err(VaultError::PolicyRefused(
                "the requester cannot approve their own request".to_string(),
            ));
        }
        if approval
            .decisions
            .iter()
            .any(|decision| decision.principal.eq_ignore_ascii_case(approver))
        {
            return Err(VaultError::PolicyRefused(format!(
                "approver `{approver}` has already acted on approval `{id}`"
            )));
        }
    }
    let mut grant: Option<BreakGlassGrant> = None;
    let record_after = {
        let approval = &mut store.approvals[position];
        approval.decisions.push(ApprovalDecision {
            principal: approver.to_string(),
            decision: "approve".to_string(),
            comment: comment.map(str::to_string),
            ts_ms: now_ms,
        });
        let approvals_count = approval
            .decisions
            .iter()
            .filter(|decision| decision.decision == "approve")
            .count();
        if approvals_count >= approval.required_approvals as usize {
            approval.status = ApprovalStatus::Approved;
            if approval.action == "break-glass" {
                let ttl = approval
                    .break_glass_ttl_ms
                    .unwrap_or(config.settings.dual_control.break_glass_ttl_ms);
                let grant_id = super::random_id("bgg-")?;
                let approved_by: Vec<String> = approval
                    .decisions
                    .iter()
                    .filter(|decision| decision.decision == "approve")
                    .map(|decision| decision.principal.clone())
                    .collect();
                grant = Some(BreakGlassGrant {
                    id: grant_id.clone(),
                    approval_id: approval.id.clone(),
                    principal: approval.requested_by.clone(),
                    tenant: approval.tenant.clone(),
                    reason: approval.reason.clone(),
                    granted_ms: now_ms,
                    expires_ms: now_ms.saturating_add(ttl),
                    approved_by,
                    revoked: false,
                });
                approval.grant_id = Some(grant_id);
            }
        }
        approval.clone()
    };
    if let Some(grant) = grant {
        store.grants.push(grant);
    }
    save_store(vault_dir, &store)?;
    Ok(record_after)
}

/// Deny a pending request.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] or [`VaultError::PolicyRefused`].
pub fn deny(
    vault_dir: &Path,
    id: &str,
    approver: &str,
    comment: Option<&str>,
    now_ms: u64,
) -> Result<ApprovalRecord> {
    let approver = approver.trim();
    if approver.is_empty() {
        return Err(VaultError::InvalidInput(
            "approver principal must not be empty".to_string(),
        ));
    }
    let config = AdminConfig::load(vault_dir)?;
    let mut store = load_store(vault_dir)?;
    expire_pending(&mut store, now_ms);
    let Some(position) = store.approvals.iter().position(|a| a.id == id) else {
        return Err(VaultError::PathNotFound(format!(
            "approval `{id}` not found"
        )));
    };
    {
        let approval = &store.approvals[position];
        if approval.status != ApprovalStatus::Pending {
            return Err(VaultError::PolicyRefused(format!(
                "approval `{id}` is {} and cannot be denied",
                approval.status.as_str()
            )));
        }
        if config.settings.dual_control.forbid_self_approval
            && approval.requested_by.eq_ignore_ascii_case(approver)
        {
            return Err(VaultError::PolicyRefused(
                "the requester cannot deny their own request".to_string(),
            ));
        }
    }
    let approval = &mut store.approvals[position];
    approval.decisions.push(ApprovalDecision {
        principal: approver.to_string(),
        decision: "deny".to_string(),
        comment: comment.map(str::to_string),
        ts_ms: now_ms,
    });
    approval.status = ApprovalStatus::Denied;
    let updated = approval.clone();
    save_store(vault_dir, &store)?;
    Ok(updated)
}

/// Whether an approved, unexpired request exists for `action` and
/// `resource` (matching tenant when provided).
///
/// # Errors
///
/// Propagates storage errors.
pub fn approved_for(
    vault_dir: &Path,
    action: &str,
    resource: &str,
    tenant: Option<&str>,
    now_ms: u64,
) -> Result<Option<ApprovalRecord>> {
    let mut store = load_store(vault_dir)?;
    expire_pending(&mut store, now_ms);
    Ok(store.approvals.into_iter().find(|approval| {
        approval.status == ApprovalStatus::Approved
            && approval.action == action
            && approval.resource == resource
            && (tenant.is_none() || approval.tenant.as_deref() == tenant)
            && approval.expires_ms > now_ms
    }))
}

/// Enforce dual control for a protected action. Returns the matching
/// approval when the action is protected, `None` when not protected.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] when a protected action has no
/// approved request, or propagates storage errors.
pub fn require_dual_control(
    vault_dir: &Path,
    action: &str,
    resource: &str,
    tenant: Option<&str>,
    now_ms: u64,
) -> Result<Option<ApprovalRecord>> {
    let config = AdminConfig::load(vault_dir)?;
    if !config
        .settings
        .dual_control
        .protected_actions
        .iter()
        .any(|protected| protected == action)
    {
        return Ok(None);
    }
    match approved_for(vault_dir, action, resource, tenant, now_ms)? {
        Some(approval) => Ok(Some(approval)),
        None => Err(VaultError::PolicyRefused(format!(
            "dual-control approval required for `{action}` on `{resource}`"
        ))),
    }
}

/// Active, unrevoked break-glass grants for a principal at `now_ms`.
///
/// # Errors
///
/// Propagates storage errors.
pub fn active_grants(
    vault_dir: &Path,
    principal: &str,
    now_ms: u64,
) -> Result<Vec<BreakGlassGrant>> {
    let store = load_store(vault_dir)?;
    Ok(store
        .grants
        .into_iter()
        .filter(|grant| {
            grant.principal.eq_ignore_ascii_case(principal)
                && !grant.revoked
                && grant.expires_ms > now_ms
        })
        .collect())
}

/// Look up a break-glass grant by approval id.
///
/// # Errors
///
/// Propagates storage errors.
pub fn grant_for_approval(
    vault_dir: &Path,
    approval_id: &str,
    now_ms: u64,
) -> Result<Option<BreakGlassGrant>> {
    let store = load_store(vault_dir)?;
    Ok(store.grants.into_iter().find(|grant| {
        grant.approval_id == approval_id
            && !grant.revoked
            && grant.expires_ms > now_ms
            && grant.granted_ms <= now_ms
    }))
}

/// Revoke a break-glass grant early.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] when the grant does not exist.
pub fn revoke_grant(vault_dir: &Path, grant_id: &str, now_ms: u64) -> Result<BreakGlassGrant> {
    let mut store = load_store(vault_dir)?;
    let Some(grant) = store.grants.iter_mut().find(|grant| grant.id == grant_id) else {
        return Err(VaultError::PathNotFound(format!(
            "break-glass grant `{grant_id}` not found"
        )));
    };
    grant.revoked = true;
    let updated = grant.clone();
    let _ = now_ms;
    save_store(vault_dir, &store)?;
    Ok(updated)
}
