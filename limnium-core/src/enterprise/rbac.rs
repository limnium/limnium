//! Fine-grained RBAC evaluation: roles, permission rules (per vault,
//! path, snapshot, source, retrieval tier), explicit deny precedence,
//! tenant isolation, and MFA enforcement hooks.

use serde::{Deserialize, Serialize};

use super::config::{Action, AdminConfig, PermissionRule, RoleDefinition};
use super::{path_within_prefix, DEFAULT_TENANT};

/// The authenticated caller for an authorization decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Principal {
    /// Stable id (API key id, SCIM user id, or `cli`).
    pub id: String,
    /// Email / SCIM userName.
    pub email: String,
    /// Display name.
    pub name: String,
    /// Tenant scope (`None` for MSP root operators).
    pub tenant: Option<String>,
    /// Directly attached roles (API key roles, `IdP` defaults, session roles).
    pub roles: Vec<String>,
    /// Group names (SCIM groups / `IdP` group claims).
    pub groups: Vec<String>,
    /// Whether the session completed an MFA challenge.
    pub mfa_verified: bool,
    /// Whether this is a dual-control-approved break-glass session.
    pub break_glass: bool,
    /// Human-readable source (`cli`, `api-key:<id>`, `session:<id>`).
    pub source: String,
}

impl Principal {
    /// Convenience principal for CLI checks.
    #[must_use]
    pub fn cli() -> Self {
        Self {
            id: "cli".to_string(),
            source: "cli".to_string(),
            ..Self::default()
        }
    }

    /// All identifiers this principal matches in bindings.
    fn binding_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = Vec::new();
        for value in [self.id.as_str(), self.email.as_str(), self.name.as_str()] {
            if !value.is_empty() && !names.contains(&value) {
                names.push(value);
            }
        }
        for group in &self.groups {
            if !group.is_empty() && !names.contains(&group.as_str()) {
                names.push(group.as_str());
            }
        }
        names
    }
}

/// The resource and action being authorized.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzRequest {
    pub action: Action,
    /// Target tenant (`None` = MSP root / no tenant scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Target vault name/path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Snapshot-relative path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Snapshot sequence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    /// Source id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Retrieval tier required by the operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<crate::tier::RetrievalTier>,
    /// Whether the caller's session is MFA-verified (overrides principal
    /// when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_verified: Option<bool>,
}

/// Result of one authorization check (also the `authz check` payload).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AuthzDecision {
    pub allowed: bool,
    pub principal: String,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Roles evaluated for this principal.
    pub evaluated_roles: Vec<String>,
    /// Role that matched an allow rule (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_role: Option<String>,
    /// Index of the matching rule inside [`Self::matched_role`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<usize>,
    /// Role whose explicit deny rule matched (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_by_role: Option<String>,
    /// Whether MFA was required for this action.
    pub mfa_required: bool,
    /// Whether MFA was satisfied.
    pub mfa_satisfied: bool,
    /// Whether the request would have been allowed had MFA been satisfied.
    pub would_allow_with_mfa: bool,
    pub reason: String,
}

fn rule_matches(rule: &PermissionRule, action: Action, request: &AuthzRequest) -> bool {
    if !rule.actions.contains(&action) {
        return false;
    }
    if let Some(vault) = &rule.vault {
        if request.vault.as_deref() != Some(vault.as_str()) {
            return false;
        }
    }
    if let Some(prefix) = &rule.path_prefix {
        let Some(path) = request.path.as_deref() else {
            return false;
        };
        if !path_within_prefix(path, prefix) {
            return false;
        }
    }
    if !rule.snapshots.is_empty() {
        let Some(seq) = request.snapshot else {
            return false;
        };
        if !rule.snapshots.contains(&seq) {
            return false;
        }
    }
    if let Some(source) = &rule.source {
        if request.source.as_deref() != Some(source.as_str()) {
            return false;
        }
    }
    if let Some(max_tier) = rule.tier {
        if request.tier.is_some_and(|tier| tier > max_tier) {
            return false;
        }
    }
    true
}

/// Resolve the roles bound to `principal` (direct roles plus matching
/// role bindings), in deterministic order.
#[must_use]
pub fn resolved_roles(
    config: &AdminConfig,
    principal: &Principal,
    effective_tenant: Option<&str>,
) -> Vec<String> {
    let mut roles: Vec<String> = Vec::new();
    let mut push = |name: &str| {
        if config.roles.contains_key(name) && !roles.iter().any(|r| r == name) {
            roles.push(name.to_string());
        }
    };
    for role in &principal.roles {
        push(role);
    }
    if principal.break_glass {
        push("admin");
    }
    let names = principal.binding_names();
    for binding in &config.bindings {
        let tenant_matches = match binding.tenant.as_deref() {
            None => true,
            Some(bound) => effective_tenant == Some(bound),
        };
        if tenant_matches && names.iter().any(|name| *name == binding.principal) {
            push(&binding.role);
        }
    }
    roles
}

/// Authorize one request against `config`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn authorize(
    config: &AdminConfig,
    principal: &Principal,
    request: &AuthzRequest,
) -> AuthzDecision {
    let mfa_verified =
        request.mfa_verified.unwrap_or(principal.mfa_verified) || principal.break_glass;
    let mut base = AuthzDecision {
        allowed: false,
        principal: if principal.email.is_empty() {
            principal.id.clone()
        } else {
            principal.email.clone()
        },
        action: request.action,
        tenant: request.tenant.clone(),
        evaluated_roles: Vec::new(),
        matched_role: None,
        matched_rule: None,
        denied_by_role: None,
        mfa_required: false,
        mfa_satisfied: mfa_verified,
        would_allow_with_mfa: false,
        reason: String::new(),
    };

    // Tenant isolation: a tenant-scoped principal can never act on another
    // tenant, regardless of role.
    if let (Some(own), Some(requested)) = (principal.tenant.as_deref(), request.tenant.as_deref()) {
        if own != requested {
            base.reason = format!(
                "cross-tenant access denied: principal is scoped to `{own}`, request targets `{requested}`"
            );
            return base;
        }
    }
    let effective_tenant: Option<&str> = principal.tenant.as_deref().or(request.tenant.as_deref());
    let roles = resolved_roles(config, principal, effective_tenant);
    base.evaluated_roles.clone_from(&roles);

    let mut allow: Option<(String, usize, RoleDefinition)> = None;
    let mut deny: Option<(String, usize)> = None;
    for role_name in &roles {
        let Some(role) = config.roles.get(role_name) else {
            continue;
        };
        for (index, rule) in role.permissions.iter().enumerate() {
            if !rule_matches(rule, request.action, request) {
                continue;
            }
            if rule.deny {
                if deny.is_none() {
                    deny = Some((role_name.clone(), index));
                }
            } else if allow.is_none() {
                allow = Some((role_name.clone(), index, role.clone()));
            }
        }
    }

    if let Some((role_name, index)) = deny {
        base.denied_by_role = Some(role_name.clone());
        base.matched_role = Some(role_name.clone());
        base.matched_rule = Some(index);
        base.reason = format!("explicit deny in role `{role_name}`");
        return base;
    }
    let Some((role_name, index, role)) = allow else {
        base.reason = if roles.is_empty() {
            "no matching permission (default deny): principal has no roles".to_string()
        } else {
            "no matching permission (default deny)".to_string()
        };
        return base;
    };
    base.matched_role = Some(role_name.clone());
    base.matched_rule = Some(index);
    let mfa_required = role.mfa_required
        || config
            .settings
            .mfa
            .required_actions
            .contains(&request.action);
    base.mfa_required = mfa_required;
    base.would_allow_with_mfa = true;
    if mfa_required && !mfa_verified {
        base.reason = format!("MFA required for action `{}`", request.action);
        return base;
    }
    base.allowed = true;
    base.reason = format!(
        "allowed by role `{role_name}` rule #{index} (action `{}`)",
        request.action
    );
    base
}

/// Summarize every action for a principal (used by `authz simulate` and
/// the `/api/v1/me` response).
#[must_use]
pub fn action_matrix(
    config: &AdminConfig,
    principal: &Principal,
    tenant: Option<&str>,
) -> Vec<AuthzDecision> {
    Action::ALL
        .iter()
        .map(|action| {
            let request = AuthzRequest {
                action: *action,
                tenant: tenant.map(str::to_string),
                ..AuthzRequest::default()
            };
            authorize(config, principal, &request)
        })
        .collect()
}

/// Tenant used for a principal when none is named.
#[must_use]
pub fn default_tenant_for(tenant: Option<&str>) -> &str {
    tenant.unwrap_or(DEFAULT_TENANT)
}
