//! Enterprise admin configuration: identity providers, roles, role
//! bindings, and security settings (`<vault>/admin/config.json`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::tier::RetrievalTier;

use super::{load_json_or, save_json, ADMIN_CONFIG_FILE, ADMIN_VERSION, DEFAULT_TENANT};

/// Fine-grained RBAC action names (kebab-case on the wire).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Read snapshot metadata, listings, and file contents.
    #[default]
    Read,
    /// Restore or export snapshot contents to a destination.
    Restore,
    /// Create new snapshots.
    Backup,
    /// Write configuration or objects.
    Write,
    /// Delete snapshots or tenant data.
    Delete,
    /// Export data (archives, VM images, tenant exports).
    Export,
    /// Read the audit log.
    AuditRead,
    /// Manage tenants (MSP root operators).
    TenantManage,
    /// Manage tenant quotas.
    QuotaManage,
    /// Read billing reports.
    BillingRead,
    /// Read usage/metering reports.
    UsageRead,
    /// Create and revoke API keys.
    ApiKeyManage,
    /// List and revoke sessions.
    SessionRevoke,
    /// Approve dual-control requests.
    ApprovalApprove,
    /// Request or use break-glass elevated access.
    BreakGlass,
    /// Configure SIEM/log-forwarding targets.
    SiemManage,
    /// Configure ITSM/chat integrations.
    ItsmManage,
    /// Manage SCIM users and groups.
    ScimManage,
    /// Run permission checks and simulations.
    AuthzCheck,
    /// Read the (white-label) portal.
    PortalRead,
    /// Record metering events.
    MeterWrite,
}

impl Action {
    /// Every action, in stable order.
    pub const ALL: [Self; 21] = [
        Self::Read,
        Self::Restore,
        Self::Backup,
        Self::Write,
        Self::Delete,
        Self::Export,
        Self::AuditRead,
        Self::TenantManage,
        Self::QuotaManage,
        Self::BillingRead,
        Self::UsageRead,
        Self::ApiKeyManage,
        Self::SessionRevoke,
        Self::ApprovalApprove,
        Self::BreakGlass,
        Self::SiemManage,
        Self::ItsmManage,
        Self::ScimManage,
        Self::AuthzCheck,
        Self::PortalRead,
        Self::MeterWrite,
    ];

    /// Parse a kebab-case action name (case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let normalized = text.trim().to_ascii_lowercase().replace('_', "-");
        Self::ALL.into_iter().find(|a| a.as_str() == normalized)
    }

    /// Stable kebab-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Restore => "restore",
            Self::Backup => "backup",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::Export => "export",
            Self::AuditRead => "audit-read",
            Self::TenantManage => "tenant-manage",
            Self::QuotaManage => "quota-manage",
            Self::BillingRead => "billing-read",
            Self::UsageRead => "usage-read",
            Self::ApiKeyManage => "api-key-manage",
            Self::SessionRevoke => "session-revoke",
            Self::ApprovalApprove => "approval-approve",
            Self::BreakGlass => "break-glass",
            Self::SiemManage => "siem-manage",
            Self::ItsmManage => "itsm-manage",
            Self::ScimManage => "scim-manage",
            Self::AuthzCheck => "authz-check",
            Self::PortalRead => "portal-read",
            Self::MeterWrite => "meter-write",
        }
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One permission rule: allowed (or explicitly denied) actions with
/// optional resource constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRule {
    /// Actions covered by this rule.
    #[serde(default)]
    pub actions: Vec<Action>,
    /// Restrict to one vault (tenant vault path or name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Restrict to snapshot-relative path prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Restrict to these snapshot sequence numbers (empty = any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshots: Vec<u64>,
    /// Restrict to one source id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Maximum retrieval tier allowed (`hot` < `warm` < `cold` < `deep`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<RetrievalTier>,
    /// Explicit deny rule (takes precedence over any allow rule).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny: bool,
}

impl PermissionRule {
    /// Allow rule for a set of actions with no resource constraints.
    #[must_use]
    pub fn allow(actions: &[Action]) -> Self {
        Self {
            actions: actions.to_vec(),
            ..Self::default()
        }
    }

    /// Explicit deny rule for one action.
    #[must_use]
    pub fn deny_action(action: Action) -> Self {
        Self {
            actions: vec![action],
            deny: true,
            ..Self::default()
        }
    }

    /// Parse a compact spec:
    /// `ACTION[,ACTION...][;path=PREFIX][;snapshot=N][;source=S][;tier=T][;vault=V][;deny]`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for unknown actions or
    /// malformed constraints.
    pub fn parse_spec(spec: &str) -> Result<Self> {
        let mut rule = Self::default();
        for (index, part) in spec.split(';').map(str::trim).enumerate() {
            if part.is_empty() {
                return Err(VaultError::InvalidInput(
                    "empty permission rule segment".to_string(),
                ));
            }
            if index == 0 {
                for name in part.split(',').map(str::trim) {
                    let action = Action::parse(name).ok_or_else(|| {
                        VaultError::InvalidInput(format!("unknown RBAC action `{name}`"))
                    })?;
                    if !rule.actions.contains(&action) {
                        rule.actions.push(action);
                    }
                }
                continue;
            }
            if part == "deny" {
                rule.deny = true;
                continue;
            }
            let Some((key, value)) = part.split_once('=') else {
                return Err(VaultError::InvalidInput(format!(
                    "invalid permission constraint `{part}` (expected key=value or deny)"
                )));
            };
            let value = value.trim();
            match key.trim() {
                "path" => rule.path_prefix = Some(super::normalize_path_prefix(value)?),
                "snapshot" => {
                    let seq = value.parse::<u64>().map_err(|_| {
                        VaultError::InvalidInput(format!("invalid snapshot `{value}`"))
                    })?;
                    rule.snapshots.push(seq);
                }
                "source" => rule.source = Some(value.to_string()),
                "vault" => rule.vault = Some(value.to_string()),
                "tier" => {
                    let tier = value
                        .parse::<RetrievalTier>()
                        .map_err(|_| VaultError::InvalidInput(format!("invalid tier `{value}`")))?;
                    rule.tier = Some(tier);
                }
                other => {
                    return Err(VaultError::InvalidInput(format!(
                        "unknown permission constraint `{other}`"
                    )));
                }
            }
        }
        if rule.actions.is_empty() {
            return Err(VaultError::InvalidInput(
                "permission rule needs at least one action".to_string(),
            ));
        }
        Ok(rule)
    }
}

/// A named role: a set of permission rules plus MFA enforcement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDefinition {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub builtin: bool,
    /// Require a verified MFA session for every action granted by this role.
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(default)]
    pub permissions: Vec<PermissionRule>,
}

impl RoleDefinition {
    /// The four built-in roles: `admin`, `operator`, `auditor`,
    /// `restore-only`.
    #[must_use]
    pub fn builtins() -> BTreeMap<String, Self> {
        let mut roles = BTreeMap::new();
        roles.insert(
            "admin".to_string(),
            Self {
                name: "admin".to_string(),
                description: "Full administrative control within the bound scope".to_string(),
                builtin: true,
                mfa_required: false,
                permissions: vec![PermissionRule::allow(&Action::ALL)],
            },
        );
        roles.insert(
            "operator".to_string(),
            Self {
                name: "operator".to_string(),
                description: "Run backups, restores, and exports; no user or tenant administration"
                    .to_string(),
                builtin: true,
                mfa_required: false,
                permissions: vec![PermissionRule::allow(&[
                    Action::Read,
                    Action::Restore,
                    Action::Backup,
                    Action::Write,
                    Action::Export,
                    Action::AuthzCheck,
                    Action::PortalRead,
                ])],
            },
        );
        roles.insert(
            "auditor".to_string(),
            Self {
                name: "auditor".to_string(),
                description: "Read-only access to data, audit logs, usage, and billing".to_string(),
                builtin: true,
                mfa_required: false,
                permissions: vec![PermissionRule::allow(&[
                    Action::Read,
                    Action::AuditRead,
                    Action::UsageRead,
                    Action::BillingRead,
                    Action::AuthzCheck,
                    Action::PortalRead,
                ])],
            },
        );
        roles.insert(
            "restore-only".to_string(),
            Self {
                name: "restore-only".to_string(),
                description: "Restore snapshots only; cannot browse, write, or administer"
                    .to_string(),
                builtin: true,
                mfa_required: false,
                permissions: vec![PermissionRule::allow(&[Action::Restore])],
            },
        );
        roles
    }
}

/// A role assigned to a principal (user id/email/group) within an
/// optional tenant scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBinding {
    pub id: String,
    pub principal: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default)]
    pub created_ms: u64,
}

/// MFA enforcement policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MfaPolicy {
    /// Actions that require an MFA-verified session regardless of role.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_actions: Vec<Action>,
    /// Per-principal TOTP secret references (`principal -> env:/file:/keychain: ref`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub totp_secret_refs: BTreeMap<String, String>,
    /// Allowed TOTP time-step skew (default 1 step = +/- 30 s).
    #[serde(default = "default_totp_window")]
    pub totp_window: u8,
}

fn default_totp_window() -> u8 {
    1
}

/// Dual-control and break-glass policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DualControlPolicy {
    /// Approvals required (default 2).
    pub required_approvals: u32,
    /// How long an approval request stays open (default 24 h).
    pub approval_ttl_ms: u64,
    /// Break-glass session lifetime (default 15 min).
    pub break_glass_ttl_ms: u64,
    /// Actions protected by dual control (`tenant.delete`, `break-glass`,
    /// `api-key.create`, ...).
    pub protected_actions: Vec<String>,
    /// Requester may not approve their own request (default true).
    pub forbid_self_approval: bool,
}

impl Default for DualControlPolicy {
    fn default() -> Self {
        Self {
            required_approvals: 2,
            approval_ttl_ms: 24 * 60 * 60 * 1000,
            break_glass_ttl_ms: 15 * 60 * 1000,
            protected_actions: vec!["tenant.delete".to_string(), "break-glass".to_string()],
            forbid_self_approval: true,
        }
    }
}

/// Opt-in local Prometheus metrics endpoint settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// Enable `GET /metrics` on the admin server (bind loopback only).
    pub enabled: bool,
    /// Optional bearer token reference required for `/metrics`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<String>,
}

/// Administrative security settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminSettings {
    /// SSO session lifetime (default 8 h).
    pub session_ttl_ms: u64,
    /// TOTP window and required actions.
    pub mfa: MfaPolicy,
    /// Dual-control and break-glass policy.
    pub dual_control: DualControlPolicy,
    /// Opt-in local Prometheus metrics endpoint.
    pub metrics: MetricsConfig,
    /// Per-credential API rate limit (requests per minute); `None` =
    /// unlimited.
    pub request_rate_limit_per_minute: Option<u32>,
}

impl Default for AdminSettings {
    fn default() -> Self {
        Self {
            session_ttl_ms: 8 * 60 * 60 * 1000,
            mfa: MfaPolicy {
                totp_window: 1,
                ..MfaPolicy::default()
            },
            dual_control: DualControlPolicy::default(),
            metrics: MetricsConfig::default(),
            request_rate_limit_per_minute: Some(600),
        }
    }
}

/// OIDC identity provider configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcConfig {
    pub display_name: String,
    /// Issuer URL; discovery is fetched from
    /// `<issuer>/.well-known/openid-configuration` unless endpoints are
    /// overridden.
    pub issuer: String,
    pub client_id: String,
    /// Credential reference for the client secret (`env:`, `file:`, or
    /// `keychain:`); never a raw secret.
    pub client_secret_ref: String,
    pub scopes: Vec<String>,
    pub email_claim: String,
    pub name_claim: String,
    pub groups_claim: String,
    /// Map `IdP` group names to Limnium role names.
    pub role_map: BTreeMap<String, String>,
    /// Tenant assigned to sessions from this `IdP`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Roles granted to every authenticated user of this `IdP`.
    pub default_roles: Vec<String>,
    /// Require MFA after SSO login.
    pub mfa_required: bool,
    /// Optional endpoint overrides (skip discovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Allowed clock skew for JWT `exp`/`nbf` (seconds).
    pub clock_skew_secs: u64,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            issuer: String::new(),
            client_id: String::new(),
            client_secret_ref: String::new(),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            email_claim: "email".to_string(),
            name_claim: "name".to_string(),
            groups_claim: "groups".to_string(),
            role_map: BTreeMap::new(),
            tenant: None,
            default_roles: Vec::new(),
            mfa_required: false,
            authorization_endpoint: None,
            token_endpoint: None,
            jwks_uri: None,
            clock_skew_secs: 120,
        }
    }
}

/// SAML 2.0 identity provider configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SamlConfig {
    pub display_name: String,
    /// `IdP` entityID.
    pub entity_id: String,
    /// `IdP` SSO endpoint (HTTP-Redirect binding).
    pub sso_url: String,
    /// `IdP` signing certificate (PEM). Public material only.
    pub certificate_pem: String,
    /// Service provider entityID.
    pub sp_entity_id: String,
    /// Attribute carrying the user's email (fallback: `NameID`).
    pub email_attribute: String,
    /// Attribute carrying group names.
    pub groups_attribute: String,
    /// Map `IdP` group names to Limnium role names.
    pub role_map: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub default_roles: Vec<String>,
    pub mfa_required: bool,
    /// Allowed clock skew for `NotBefore`/`NotOnOrAfter` (seconds).
    pub clock_skew_secs: u64,
}

impl Default for SamlConfig {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            entity_id: String::new(),
            sso_url: String::new(),
            certificate_pem: String::new(),
            sp_entity_id: "urn:limnium:sp".to_string(),
            email_attribute: "email".to_string(),
            groups_attribute: "groups".to_string(),
            role_map: BTreeMap::new(),
            tenant: None,
            default_roles: Vec::new(),
            mfa_required: false,
            clock_skew_secs: 300,
        }
    }
}

/// Configured identity provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum IdpConfig {
    Oidc(OidcConfig),
    Saml(SamlConfig),
}

impl IdpConfig {
    /// Tenant associated with the `IdP`, if any.
    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        match self {
            Self::Oidc(config) => config.tenant.as_deref(),
            Self::Saml(config) => config.tenant.as_deref(),
        }
    }

    /// Display name (falls back to the `IdP` key).
    #[must_use]
    pub fn display_name(&self) -> &str {
        let name = match self {
            Self::Oidc(config) => &config.display_name,
            Self::Saml(config) => &config.display_name,
        };
        if name.is_empty() {
            "identity provider"
        } else {
            name
        }
    }

    /// Whether MFA is required after login.
    #[must_use]
    pub fn mfa_required(&self) -> bool {
        match self {
            Self::Oidc(config) => config.mfa_required,
            Self::Saml(config) => config.mfa_required,
        }
    }

    /// Default roles granted on login.
    #[must_use]
    pub fn default_roles(&self) -> &[String] {
        match self {
            Self::Oidc(config) => &config.default_roles,
            Self::Saml(config) => &config.default_roles,
        }
    }

    /// Group-to-role map.
    #[must_use]
    pub fn role_map(&self) -> &BTreeMap<String, String> {
        match self {
            Self::Oidc(config) => &config.role_map,
            Self::Saml(config) => &config.role_map,
        }
    }

    /// Config kind name (`oidc` or `saml`).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Oidc(_) => "oidc",
            Self::Saml(_) => "saml",
        }
    }
}

/// Persisted enterprise admin configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    pub version: u32,
    pub msp_name: String,
    pub idps: BTreeMap<String, IdpConfig>,
    pub roles: BTreeMap<String, RoleDefinition>,
    pub bindings: Vec<RoleBinding>,
    pub settings: AdminSettings,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            version: ADMIN_VERSION,
            msp_name: "Limnium".to_string(),
            idps: BTreeMap::new(),
            roles: RoleDefinition::builtins(),
            bindings: Vec::new(),
            settings: AdminSettings::default(),
        }
    }
}

impl AdminConfig {
    /// Load `<vault>/admin/config.json`, creating the defaults (with the
    /// built-in roles) when absent.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = super::admin_dir(vault_dir).join(ADMIN_CONFIG_FILE);
        let mut config: Self = load_json_or(&path, Self::default())?;
        for (name, role) in RoleDefinition::builtins() {
            config.roles.entry(name).or_insert(role);
        }
        Ok(config)
    }

    /// Persist to `<vault>/admin/config.json`.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = super::admin_dir(vault_dir).join(ADMIN_CONFIG_FILE);
        save_json(&path, self)
    }

    /// Load the config (creating defaults) and persist it.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn init(vault_dir: &Path, msp_name: Option<&str>) -> Result<Self> {
        let mut config = Self::load(vault_dir)?;
        if let Some(name) = msp_name {
            config.msp_name = name.trim().to_string();
        }
        config.save(vault_dir)?;
        Ok(config)
    }

    /// Define or replace a custom role. Built-in roles are immutable.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an invalid or built-in
    /// role name, or an unknown action.
    pub fn define_role(
        &mut self,
        name: &str,
        rules: Vec<PermissionRule>,
        mfa_required: bool,
        description: &str,
    ) -> Result<RoleDefinition> {
        super::validate_id("role name", name)?;
        if name == DEFAULT_TENANT {
            return Err(VaultError::InvalidInput(
                "role name `default` is reserved".to_string(),
            ));
        }
        if let Some(existing) = self.roles.get(name) {
            if existing.builtin {
                return Err(VaultError::InvalidInput(format!(
                    "built-in role `{name}` cannot be redefined"
                )));
            }
        }
        if rules.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "role `{name}` needs at least one permission rule"
            )));
        }
        let role = RoleDefinition {
            name: name.to_string(),
            description: description.to_string(),
            builtin: false,
            mfa_required,
            permissions: rules,
        };
        self.roles.insert(name.to_string(), role.clone());
        Ok(role)
    }

    /// Role names known to this config, for validation.
    #[must_use]
    pub fn has_role(&self, name: &str) -> bool {
        self.roles.contains_key(name)
    }

    /// Add a role binding; returns the created binding.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for unknown roles or empty
    /// principals.
    pub fn add_binding(
        &mut self,
        principal: &str,
        role: &str,
        tenant: Option<&str>,
        now_ms: u64,
    ) -> Result<RoleBinding> {
        let principal = principal.trim();
        if principal.is_empty() {
            return Err(VaultError::InvalidInput(
                "binding principal must not be empty".to_string(),
            ));
        }
        if !self.has_role(role) {
            return Err(VaultError::InvalidInput(format!("unknown role `{role}`")));
        }
        if let Some(tenant) = tenant {
            super::validate_id("tenant", tenant)?;
        }
        let binding = RoleBinding {
            id: super::random_id("rb-")?,
            principal: principal.to_string(),
            role: role.to_string(),
            tenant: tenant.map(str::to_string),
            created_ms: now_ms,
        };
        self.bindings.push(binding.clone());
        Ok(binding)
    }

    /// Remove a binding by id; returns whether one was removed.
    pub fn remove_binding(&mut self, id: &str) -> bool {
        let before = self.bindings.len();
        self.bindings.retain(|binding| binding.id != id);
        self.bindings.len() != before
    }

    /// Configured `IdP` ids (sorted).
    #[must_use]
    pub fn idp_ids(&self) -> Vec<String> {
        self.idps.keys().cloned().collect()
    }
}
