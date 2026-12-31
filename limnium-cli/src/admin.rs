//! `limnium admin` and `limnium authz` CLI commands for the enterprise
//! admin and MSP multi-tenant control plane (#303).

use std::path::{Path, PathBuf};

use clap::Subcommand;
use limnium_core::enterprise::config::{
    Action as RbacAction, AdminConfig, IdpConfig, OidcConfig, PermissionRule, RoleDefinition,
    SamlConfig,
};
use limnium_core::enterprise::itsm::{self, IntegrationKind, IntegrationTarget, TicketRequest};
use limnium_core::enterprise::rbac::{self, AuthzRequest, Principal};
use limnium_core::enterprise::siem::{self, AdminEvent, SiemConfig, SiemKind, SiemTarget};
use limnium_core::enterprise::sso;
use limnium_core::enterprise::tenant::{
    self, BillingConfig, Branding, MeterMetric, NewTenant, TenantQuota,
};
use limnium_core::enterprise::{approval, audit, delivery, identity, openapi, scim};
use limnium_core::error::{Result, VaultError};
use serde_json::{json, Value};

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum AdminAction {
    /// Initialize admin state (roles, settings) under `<vault>/admin/`.
    Init {
        /// MSP display name.
        #[arg(long)]
        name: Option<String>,
        /// API requests per minute per credential (0 = unlimited).
        #[arg(long = "rate-limit")]
        rate_limit: Option<u32>,
    },
    /// Identity providers (OIDC / SAML).
    Idp {
        #[command(subcommand)]
        action: IdpAction,
    },
    /// SCIM 2.0 users and groups.
    Scim {
        #[command(subcommand)]
        action: ScimAction,
    },
    /// Roles and permission rules.
    Role {
        #[command(subcommand)]
        action: RoleAction,
    },
    /// Role bindings.
    Binding {
        #[command(subcommand)]
        action: BindingAction,
    },
    /// API keys.
    ApiKey {
        #[command(subcommand)]
        action: ApiKeyAction,
    },
    /// SSO sessions.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Hash-chained audit log.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Dual-control approvals.
    Approval {
        #[command(subcommand)]
        action: ApprovalAction,
    },
    /// Break-glass elevated access.
    BreakGlass {
        #[command(subcommand)]
        action: BreakGlassAction,
    },
    /// SIEM / log forwarding targets.
    Siem {
        #[command(subcommand)]
        action: SiemAction,
    },
    /// ITSM / chat integrations.
    Integration {
        #[command(subcommand)]
        action: IntegrationAction,
    },
    /// Create tickets / notifications.
    Ticket {
        #[command(subcommand)]
        action: TicketAction,
    },
    /// MSP tenants, quotas, metering, usage, and billing.
    Tenant {
        #[command(subcommand)]
        action: TenantAction,
    },
    /// Print the `OpenAPI` 3.1 specification.
    Openapi {
        /// Write the spec to this file instead of stdout JSON.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run the admin control-plane REST API server (blocks).
    Serve {
        /// Bind address (default 127.0.0.1:7879; loopback required
        /// when the metrics endpoint is enabled).
        #[arg(long)]
        bind: Option<String>,
    },
}

#[derive(Clone, Subcommand)]
pub enum IdpAction {
    /// Add or replace an OIDC identity provider.
    AddOidc {
        name: String,
        #[arg(long)]
        issuer: String,
        #[arg(long = "client-id")]
        client_id: String,
        /// Credential reference for the client secret (env:, file:, keychain:).
        #[arg(long = "client-secret-ref")]
        client_secret_ref: String,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long = "email-claim")]
        email_claim: Option<String>,
        #[arg(long = "name-claim")]
        name_claim: Option<String>,
        #[arg(long = "groups-claim")]
        groups_claim: Option<String>,
        /// Group-to-role mapping `group=role` (repeatable).
        #[arg(long = "role-map")]
        role_map: Vec<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long = "default-role")]
        default_roles: Vec<String>,
        #[arg(long = "mfa-required")]
        mfa_required: bool,
        #[arg(long = "authorization-endpoint")]
        authorization_endpoint: Option<String>,
        #[arg(long = "token-endpoint")]
        token_endpoint: Option<String>,
        #[arg(long = "jwks-uri")]
        jwks_uri: Option<String>,
    },
    /// Add or replace a SAML 2.0 identity provider.
    AddSaml {
        name: String,
        #[arg(long = "entity-id")]
        entity_id: String,
        #[arg(long = "sso-url")]
        sso_url: String,
        /// `IdP` signing certificate PEM file.
        #[arg(long = "cert-file")]
        cert_file: PathBuf,
        #[arg(long = "sp-entity-id")]
        sp_entity_id: Option<String>,
        #[arg(long = "email-attribute")]
        email_attribute: Option<String>,
        #[arg(long = "groups-attribute")]
        groups_attribute: Option<String>,
        #[arg(long = "role-map")]
        role_map: Vec<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long = "default-role")]
        default_roles: Vec<String>,
        #[arg(long = "mfa-required")]
        mfa_required: bool,
    },
    /// List identity providers.
    List,
    /// Remove an identity provider.
    Remove { name: String },
}

#[derive(Clone, Subcommand)]
pub enum ScimAction {
    /// Manage SCIM users.
    User {
        #[command(subcommand)]
        action: ScimUserAction,
    },
    /// Manage SCIM groups.
    Group {
        #[command(subcommand)]
        action: ScimGroupAction,
    },
}

#[derive(Clone, Subcommand)]
pub enum ScimUserAction {
    Create {
        #[arg(long = "user-name")]
        user_name: String,
        #[arg(long = "display-name")]
        display_name: Option<String>,
        #[arg(long)]
        email: Option<String>,
        #[arg(long = "external-id")]
        external_id: Option<String>,
        #[arg(long)]
        inactive: bool,
        #[arg(long)]
        tenant: Option<String>,
    },
    List {
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
    },
    Get {
        id: String,
        #[arg(long)]
        tenant: Option<String>,
    },
    Patch {
        id: String,
        /// Raw SCIM PATCH JSON (Operations array).
        #[arg(long = "patch-json")]
        patch_json: Option<String>,
        #[arg(long)]
        active: Option<bool>,
        #[arg(long = "display-name")]
        display_name: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
    },
    Delete {
        id: String,
        #[arg(long)]
        tenant: Option<String>,
    },
}

#[derive(Clone, Subcommand)]
pub enum ScimGroupAction {
    Create {
        #[arg(long = "display-name")]
        display_name: String,
        #[arg(long = "member")]
        members: Vec<String>,
        #[arg(long)]
        tenant: Option<String>,
    },
    List {
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
    },
    Get {
        id: String,
        #[arg(long)]
        tenant: Option<String>,
    },
    Patch {
        id: String,
        #[arg(long = "patch-json")]
        patch_json: Option<String>,
        #[arg(long = "add-member")]
        add_members: Vec<String>,
        #[arg(long = "remove-member")]
        remove_members: Vec<String>,
        #[arg(long = "display-name")]
        display_name: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
    },
    Delete {
        id: String,
        #[arg(long)]
        tenant: Option<String>,
    },
}

#[derive(Clone, Subcommand)]
pub enum RoleAction {
    /// Define or replace a custom role.
    Define {
        name: String,
        /// Rule spec `ACTION[,ACTION];path=PREFIX;snapshot=N;source=S;tier=T;vault=V;deny`.
        #[arg(long = "permission")]
        permissions: Vec<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long = "mfa-required")]
        mfa_required: bool,
    },
    List,
    Show {
        name: String,
    },
    Remove {
        name: String,
    },
}

#[derive(Clone, Subcommand)]
pub enum BindingAction {
    Add {
        #[arg(long)]
        principal: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        tenant: Option<String>,
    },
    List,
    Remove {
        id: String,
    },
}

#[derive(Clone, Subcommand)]
pub enum ApiKeyAction {
    Create {
        #[arg(long)]
        label: String,
        #[arg(long = "role")]
        roles: Vec<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long = "expires-in-hours")]
        expires_in_hours: Option<u64>,
    },
    List,
    Revoke {
        id: String,
    },
}

#[derive(Clone, Subcommand)]
pub enum SessionAction {
    List,
    Revoke { id: String },
}

#[derive(Clone, Subcommand)]
pub enum AuditAction {
    List {
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long)]
        outcome: Option<String>,
        #[arg(long = "since-ms")]
        since_ms: Option<u64>,
    },
    Verify,
}

#[derive(Clone, Subcommand)]
pub enum ApprovalAction {
    Request {
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long = "required-approvals")]
        required_approvals: Option<u32>,
        #[arg(long = "requested-by", default_value = "cli")]
        requested_by: String,
    },
    List {
        #[arg(long)]
        status: Option<String>,
    },
    Approve {
        id: String,
        #[arg(long, default_value = "cli:approver")]
        approver: String,
        #[arg(long)]
        comment: Option<String>,
    },
    Deny {
        id: String,
        #[arg(long, default_value = "cli:approver")]
        approver: String,
        #[arg(long)]
        comment: Option<String>,
    },
}

#[derive(Clone, Subcommand)]
pub enum BreakGlassAction {
    Request {
        #[arg(long)]
        reason: String,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long = "requested-by", default_value = "cli")]
        requested_by: String,
    },
    Approve {
        id: String,
        #[arg(long, default_value = "cli:approver")]
        approver: String,
        #[arg(long)]
        comment: Option<String>,
    },
    List {
        #[arg(long, default_value = "cli")]
        principal: String,
    },
}

#[derive(Clone, Subcommand)]
pub enum SiemAction {
    Add {
        name: String,
        /// syslog | cef | webhook | otel | file
        #[arg(long)]
        kind: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long = "min-severity")]
        min_severity: Option<String>,
        #[arg(long = "event")]
        events: Vec<String>,
        #[arg(long = "token-ref")]
        token_ref: Option<String>,
        #[arg(long = "token-header")]
        token_header: Option<String>,
        #[arg(long = "token-prefix")]
        token_prefix: Option<String>,
        #[arg(long = "hmac-ref")]
        hmac_ref: Option<String>,
        #[arg(long)]
        disabled: bool,
    },
    List,
    Remove {
        name: String,
    },
    Test {
        name: String,
    },
    Flush,
    /// Emit a synthetic event to every matching target (synchronous).
    Emit {
        #[arg(long)]
        action: String,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        resource: Option<String>,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long)]
        severity: Option<String>,
        #[arg(long = "detail")]
        details: Vec<String>,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum IntegrationAction {
    Add {
        name: String,
        /// servicenow | jira | slack | teams | pagerduty
        #[arg(long)]
        kind: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long = "endpoint-ref")]
        endpoint_ref: Option<String>,
        #[arg(long = "credential-ref")]
        credential_ref: Option<String>,
        #[arg(long = "routing-key-ref")]
        routing_key_ref: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long = "issue-type")]
        issue_type: Option<String>,
        #[arg(long)]
        table: Option<String>,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long = "title-template")]
        title_template: Option<String>,
        #[arg(long = "body-template")]
        body_template: Option<String>,
    },
    List,
    Remove {
        name: String,
    },
    Test {
        name: String,
    },
    Flush,
}

#[derive(Clone, Subcommand)]
pub enum TicketAction {
    Create {
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: String,
        #[arg(long = "kind", default_value = "incident")]
        ticket_kind: String,
        #[arg(long, default_value = "warning")]
        severity: String,
        #[arg(long)]
        integration: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long = "detail")]
        details: Vec<String>,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum TenantAction {
    /// Onboard a tenant (creates its vault directory).
    Add {
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        slug: Option<String>,
        #[arg(long = "quota-storage")]
        quota_storage: Option<u64>,
        #[arg(long = "quota-egress")]
        quota_egress: Option<u64>,
        #[arg(long = "quota-requests")]
        quota_requests: Option<u64>,
        #[arg(long = "brand-name")]
        brand_name: Option<String>,
        #[arg(long = "brand-accent")]
        brand_accent: Option<String>,
        #[arg(long = "brand-logo")]
        brand_logo: Option<String>,
        #[arg(long = "brand-support")]
        brand_support: Option<String>,
        #[arg(long = "brand-domain")]
        brand_domain: Option<String>,
        #[arg(long = "brand-footer")]
        brand_footer: Option<String>,
        #[arg(long = "storage-rate-cents")]
        storage_rate_cents: Option<u64>,
        #[arg(long = "egress-rate-cents")]
        egress_rate_cents: Option<u64>,
        #[arg(long = "request-rate-cents")]
        request_rate_cents: Option<u64>,
        #[arg(long = "included-storage")]
        included_storage: Option<u64>,
        #[arg(long = "included-egress")]
        included_egress: Option<u64>,
        #[arg(long = "included-requests")]
        included_requests: Option<u64>,
    },
    List,
    Show {
        id: String,
    },
    Suspend {
        id: String,
    },
    Resume {
        id: String,
    },
    Hold {
        id: String,
        #[arg(long)]
        off: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    Offboard {
        id: String,
    },
    Export {
        id: String,
        #[arg(long)]
        out: PathBuf,
    },
    Delete {
        id: String,
        #[arg(long = "confirm")]
        confirm: Option<String>,
    },
    Usage {
        id: String,
        #[arg(long)]
        period: Option<String>,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    UsageRefresh {
        id: String,
    },
    Billing {
        id: String,
        #[arg(long)]
        period: Option<String>,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Quota {
        id: String,
    },
    Meter {
        id: String,
        /// `storage_bytes` | `egress_bytes` | requests
        #[arg(long)]
        metric: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        resource: Option<String>,
        #[arg(long = "ts-ms")]
        ts_ms: Option<u64>,
    },
    Portal {
        id: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Clone, Subcommand)]
pub enum AuthzAction {
    /// Check one permission decision (with optional principal simulation).
    Check {
        /// Principal email/id (or SCIM userName) to simulate; defaults to `cli`.
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        action: String,
        #[arg(long)]
        tenant: Option<String>,
        /// Vault name constraint to simulate (not the vault directory; use the
        /// global `--vault DIR` option for the vault path).
        #[arg(long = "vault-id")]
        vault_id: Option<String>,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        snapshot: Option<u64>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        tier: Option<String>,
        /// Direct roles for the simulated principal (repeatable).
        #[arg(long = "role")]
        roles: Vec<String>,
        /// Group names for the simulated principal (repeatable).
        #[arg(long = "group")]
        groups: Vec<String>,
        #[arg(long = "mfa-verified")]
        mfa_verified: bool,
    },
    /// Print the permission matrix for a principal.
    Simulate {
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long = "role")]
        roles: Vec<String>,
        #[arg(long = "group")]
        groups: Vec<String>,
        #[arg(long = "mfa-verified")]
        mfa_verified: bool,
    },
}

fn now_ms() -> u64 {
    limnium_core::now_ms()
}

fn parse_role_map(entries: &[String]) -> Result<std::collections::BTreeMap<String, String>> {
    let mut map = std::collections::BTreeMap::new();
    for entry in entries {
        let Some((group, role)) = entry.split_once('=') else {
            return Err(VaultError::InvalidInput(format!(
                "invalid --role-map `{entry}` (expected group=role)"
            )));
        };
        if group.trim().is_empty() || role.trim().is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "invalid --role-map `{entry}` (expected group=role)"
            )));
        }
        map.insert(group.trim().to_string(), role.trim().to_string());
    }
    Ok(map)
}

fn parse_details(entries: &[String]) -> Result<std::collections::BTreeMap<String, String>> {
    let mut details = std::collections::BTreeMap::new();
    for entry in entries {
        let Some((key, value)) = entry.split_once('=') else {
            return Err(VaultError::InvalidInput(format!(
                "invalid --detail `{entry}` (expected key=value)"
            )));
        };
        details.insert(key.trim().to_string(), value.to_string());
    }
    Ok(details)
}

fn audit_cli(
    vault_dir: &Path,
    tenant: Option<String>,
    action: &str,
    resource: &str,
    details: &[(&str, &str)],
) {
    let mut record = audit::NewAuditRecord::new(now_ms(), "cli", action, resource, "success")
        .with_tenant(tenant);
    for (key, value) in details {
        record
            .details
            .insert((*key).to_string(), (*value).to_string());
    }
    let _ = audit::record(vault_dir, record);
}

/// Execute an `admin` action and return its JSON result.
///
/// # Errors
///
/// Propagates validation, storage, and delivery errors.
#[allow(clippy::too_many_lines)]
pub fn run(vault_dir: &Path, action: &AdminAction) -> Result<Value> {
    let now = now_ms();
    match action {
        AdminAction::Init { name, rate_limit } => {
            limnium_core::enterprise::ensure_admin_dir(vault_dir)?;
            let mut config = AdminConfig::init(vault_dir, name.as_deref())?;
            if let Some(limit) = rate_limit {
                config.settings.request_rate_limit_per_minute = (*limit > 0).then_some(*limit);
                config.save(vault_dir)?;
            }
            audit_cli(vault_dir, None, "admin.init", "msp", &[]);
            Ok(json!({
                "msp_name": config.msp_name,
                "roles": config.roles.keys().collect::<Vec<_>>(),
                "admin_dir": limnium_core::enterprise::admin_dir(vault_dir).to_string_lossy(),
                "request_rate_limit_per_minute": config.settings.request_rate_limit_per_minute,
            }))
        }
        AdminAction::Idp { action } => run_idp(vault_dir, action, now),
        AdminAction::Scim { action } => run_scim(vault_dir, action, now),
        AdminAction::Role { action } => run_role(vault_dir, action, now),
        AdminAction::Binding { action } => run_binding(vault_dir, action, now),
        AdminAction::ApiKey { action } => run_api_key(vault_dir, action, now),
        AdminAction::Session { action } => run_session(vault_dir, action, now),
        AdminAction::Audit { action } => run_audit(vault_dir, action),
        AdminAction::Approval { action } => run_approval(vault_dir, action, now),
        AdminAction::BreakGlass { action } => run_break_glass(vault_dir, action, now),
        AdminAction::Siem { action } => run_siem(vault_dir, action, now),
        AdminAction::Integration { action } => run_integration(vault_dir, action, now),
        AdminAction::Ticket { action } => run_ticket(vault_dir, action, now),
        AdminAction::Tenant { action } => run_tenant(vault_dir, action, now),
        AdminAction::Openapi { out } => {
            let spec = openapi::spec();
            let paths = spec
                .get("paths")
                .and_then(Value::as_object)
                .map_or(0, serde_json::Map::len);
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(path, openapi::spec_pretty()?)?;
                Ok(json!({
                    "openapi": spec["openapi"],
                    "title": spec["info"]["title"],
                    "paths": paths,
                    "out": path.to_string_lossy(),
                }))
            } else {
                Ok(spec)
            }
        }
        AdminAction::Serve { bind } => {
            let bind = bind.as_deref().unwrap_or("127.0.0.1:7879");
            let mut server = limnium_core::enterprise::api::AdminServer::start(vault_dir, bind)?;
            audit_cli(vault_dir, None, "admin.serve", &server.url(), &[]);
            println!("limnium admin API listening on {}", server.url());
            server.wait();
            Ok(json!({"stopped": true}))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_idp(vault_dir: &Path, action: &IdpAction, now: u64) -> Result<Value> {
    let mut config = AdminConfig::load(vault_dir)?;
    match action {
        IdpAction::AddOidc {
            name,
            issuer,
            client_id,
            client_secret_ref,
            scopes,
            email_claim,
            name_claim,
            groups_claim,
            role_map,
            tenant,
            default_roles,
            mfa_required,
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
        } => {
            limnium_core::enterprise::validate_id("idp name", name)?;
            limnium_core::credentials::CredentialRef::parse(client_secret_ref).map_err(
                |error| {
                    VaultError::InvalidInput(format!("invalid client secret reference: {error}"))
                },
            )?;
            let mut oidc = OidcConfig {
                display_name: name.clone(),
                issuer: issuer.clone(),
                client_id: client_id.clone(),
                client_secret_ref: client_secret_ref.clone(),
                role_map: parse_role_map(role_map)?,
                tenant: tenant.clone(),
                default_roles: default_roles.clone(),
                mfa_required: *mfa_required,
                authorization_endpoint: authorization_endpoint.clone(),
                token_endpoint: token_endpoint.clone(),
                jwks_uri: jwks_uri.clone(),
                ..OidcConfig::default()
            };
            if !scopes.is_empty() {
                oidc.scopes.clone_from(scopes);
            }
            if let Some(email_claim) = email_claim {
                oidc.email_claim.clone_from(email_claim);
            }
            if let Some(name_claim) = name_claim {
                oidc.name_claim.clone_from(name_claim);
            }
            if let Some(groups_claim) = groups_claim {
                oidc.groups_claim.clone_from(groups_claim);
            }
            config.idps.insert(name.clone(), IdpConfig::Oidc(oidc));
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                "idp.create",
                &format!("idp:{name}"),
                &[("kind", "oidc")],
            );
            Ok(json!({"idp": name, "kind": "oidc", "config": config.idps.get(name)}))
        }
        IdpAction::AddSaml {
            name,
            entity_id,
            sso_url,
            cert_file,
            sp_entity_id,
            email_attribute,
            groups_attribute,
            role_map,
            tenant,
            default_roles,
            mfa_required,
        } => {
            limnium_core::enterprise::validate_id("idp name", name)?;
            let certificate_pem = std::fs::read_to_string(cert_file)?;
            sso::spki_from_pem_certificate(&certificate_pem)?;
            let mut saml = SamlConfig {
                display_name: name.clone(),
                entity_id: entity_id.clone(),
                sso_url: sso_url.clone(),
                certificate_pem,
                role_map: parse_role_map(role_map)?,
                tenant: tenant.clone(),
                default_roles: default_roles.clone(),
                mfa_required: *mfa_required,
                ..SamlConfig::default()
            };
            if let Some(value) = sp_entity_id {
                saml.sp_entity_id.clone_from(value);
            }
            if let Some(value) = email_attribute {
                saml.email_attribute.clone_from(value);
            }
            if let Some(value) = groups_attribute {
                saml.groups_attribute.clone_from(value);
            }
            config.idps.insert(name.clone(), IdpConfig::Saml(saml));
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                "idp.create",
                &format!("idp:{name}"),
                &[("kind", "saml")],
            );
            Ok(json!({"idp": name, "kind": "saml"}))
        }
        IdpAction::List => Ok(json!({
            "idps": config.idps.iter().map(|(name, idp)| json!({
                "name": name,
                "kind": idp.kind(),
                "display_name": idp.display_name(),
                "tenant": idp.tenant(),
                "mfa_required": idp.mfa_required(),
                "default_roles": idp.default_roles(),
            })).collect::<Vec<_>>()
        })),
        IdpAction::Remove { name } => {
            if config.idps.remove(name).is_none() {
                return Err(VaultError::PathNotFound(format!(
                    "identity provider `{name}` not found"
                )));
            }
            config.save(vault_dir)?;
            audit_cli(vault_dir, None, "idp.remove", &format!("idp:{name}"), &[]);
            let _ = now;
            Ok(json!({"removed": name}))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_scim(vault_dir: &Path, action: &ScimAction, now: u64) -> Result<Value> {
    match action {
        ScimAction::User { action } => match action {
            ScimUserAction::Create {
                user_name,
                display_name,
                email,
                external_id,
                inactive,
                tenant,
            } => {
                let input = scim::ScimUser {
                    schemas: vec![scim::USER_SCHEMA.to_string()],
                    id: String::new(),
                    external_id: external_id.clone(),
                    user_name: user_name.clone(),
                    display_name: display_name.clone(),
                    name: None,
                    emails: email
                        .iter()
                        .map(|value| scim::ScimEmail {
                            value: value.clone(),
                            kind: Some("work".to_string()),
                            primary: true,
                        })
                        .collect(),
                    active: !inactive,
                    groups: Vec::new(),
                    meta: scim::ScimMeta::default(),
                };
                let user = scim::create_user(vault_dir, tenant.as_deref(), &input, now)
                    .map_err(scim_vault_error)?;
                audit_cli(
                    vault_dir,
                    tenant.clone(),
                    "scim.user.create",
                    &format!("user:{}", user.id),
                    &[],
                );
                Ok(serde_json::to_value(user)?)
            }
            ScimUserAction::List { filter, tenant } => {
                let list =
                    scim::list_users(vault_dir, tenant.as_deref(), filter.as_deref(), None, None)
                        .map_err(scim_vault_error)?;
                Ok(serde_json::to_value(list)?)
            }
            ScimUserAction::Get { id, tenant } => {
                let user =
                    scim::get_user(vault_dir, tenant.as_deref(), id).map_err(scim_vault_error)?;
                Ok(serde_json::to_value(user)?)
            }
            ScimUserAction::Patch {
                id,
                patch_json,
                active,
                display_name,
                tenant,
            } => {
                let mut operations = match patch_json {
                    Some(text) => {
                        let value: Value = serde_json::from_str(text)?;
                        if value.is_array() {
                            serde_json::from_value(value).map_err(|error| {
                                VaultError::InvalidInput(format!("invalid PATCH JSON: {error}"))
                            })?
                        } else {
                            scim::parse_patch_body(text.as_bytes()).map_err(scim_vault_error)?
                        }
                    }
                    None => Vec::new(),
                };
                if let Some(active) = active {
                    operations.push(scim::ScimPatchOperation {
                        op: "replace".to_string(),
                        path: Some("active".to_string()),
                        value: Some(Value::Bool(*active)),
                    });
                }
                if let Some(display_name) = display_name {
                    operations.push(scim::ScimPatchOperation {
                        op: "replace".to_string(),
                        path: Some("displayName".to_string()),
                        value: Some(Value::String(display_name.clone())),
                    });
                }
                if operations.is_empty() {
                    return Err(VaultError::InvalidInput(
                        "provide --patch-json, --active, or --display-name".to_string(),
                    ));
                }
                let user = scim::patch_user(vault_dir, tenant.as_deref(), id, &operations, now)
                    .map_err(scim_vault_error)?;
                audit_cli(
                    vault_dir,
                    tenant.clone(),
                    "scim.user.update",
                    &format!("user:{id}"),
                    &[],
                );
                Ok(serde_json::to_value(user)?)
            }
            ScimUserAction::Delete { id, tenant } => {
                scim::delete_user(vault_dir, tenant.as_deref(), id).map_err(scim_vault_error)?;
                audit_cli(
                    vault_dir,
                    tenant.clone(),
                    "scim.user.delete",
                    &format!("user:{id}"),
                    &[],
                );
                Ok(json!({"deleted": id}))
            }
        },
        ScimAction::Group { action } => match action {
            ScimGroupAction::Create {
                display_name,
                members,
                tenant,
            } => {
                let input = scim::ScimGroup {
                    schemas: vec![scim::GROUP_SCHEMA.to_string()],
                    id: String::new(),
                    display_name: display_name.clone(),
                    members: members
                        .iter()
                        .map(|value| scim::ScimMember {
                            value: value.clone(),
                            display: None,
                            reference: None,
                        })
                        .collect(),
                    meta: scim::ScimMeta::default(),
                };
                let group = scim::create_group(vault_dir, tenant.as_deref(), &input, now)
                    .map_err(scim_vault_error)?;
                audit_cli(
                    vault_dir,
                    tenant.clone(),
                    "scim.group.create",
                    &format!("group:{}", group.id),
                    &[],
                );
                Ok(serde_json::to_value(group)?)
            }
            ScimGroupAction::List { filter, tenant } => {
                let list =
                    scim::list_groups(vault_dir, tenant.as_deref(), filter.as_deref(), None, None)
                        .map_err(scim_vault_error)?;
                Ok(serde_json::to_value(list)?)
            }
            ScimGroupAction::Get { id, tenant } => {
                let group =
                    scim::get_group(vault_dir, tenant.as_deref(), id).map_err(scim_vault_error)?;
                Ok(serde_json::to_value(group)?)
            }
            ScimGroupAction::Patch {
                id,
                patch_json,
                add_members,
                remove_members,
                display_name,
                tenant,
            } => {
                let mut operations = match patch_json {
                    Some(text) => {
                        let value: Value = serde_json::from_str(text)?;
                        if value.is_array() {
                            serde_json::from_value(value).map_err(|error| {
                                VaultError::InvalidInput(format!("invalid PATCH JSON: {error}"))
                            })?
                        } else {
                            scim::parse_patch_body(text.as_bytes()).map_err(scim_vault_error)?
                        }
                    }
                    None => Vec::new(),
                };
                if !add_members.is_empty() {
                    operations.push(scim::ScimPatchOperation {
                        op: "add".to_string(),
                        path: Some("members".to_string()),
                        value: Some(Value::Array(
                            add_members.iter().map(|id| json!({"value": id})).collect(),
                        )),
                    });
                }
                if !remove_members.is_empty() {
                    operations.push(scim::ScimPatchOperation {
                        op: "remove".to_string(),
                        path: Some("members".to_string()),
                        value: Some(Value::Array(
                            remove_members
                                .iter()
                                .map(|id| json!({"value": id}))
                                .collect(),
                        )),
                    });
                }
                if let Some(display_name) = display_name {
                    operations.push(scim::ScimPatchOperation {
                        op: "replace".to_string(),
                        path: Some("displayName".to_string()),
                        value: Some(Value::String(display_name.clone())),
                    });
                }
                if operations.is_empty() {
                    return Err(VaultError::InvalidInput(
                        "provide --patch-json, --add-member, --remove-member, or --display-name"
                            .to_string(),
                    ));
                }
                let group = scim::patch_group(vault_dir, tenant.as_deref(), id, &operations, now)
                    .map_err(scim_vault_error)?;
                audit_cli(
                    vault_dir,
                    tenant.clone(),
                    "scim.group.update",
                    &format!("group:{id}"),
                    &[],
                );
                Ok(serde_json::to_value(group)?)
            }
            ScimGroupAction::Delete { id, tenant } => {
                scim::delete_group(vault_dir, tenant.as_deref(), id).map_err(scim_vault_error)?;
                audit_cli(
                    vault_dir,
                    tenant.clone(),
                    "scim.group.delete",
                    &format!("group:{id}"),
                    &[],
                );
                Ok(json!({"deleted": id}))
            }
        },
    }
}

fn scim_vault_error(error: scim::ScimError) -> VaultError {
    let code = error.status;
    let message = if code == 404 {
        VaultError::PathNotFound(error.detail)
    } else if code == 409 {
        VaultError::InvalidInput(format!("conflict: {}", error.detail))
    } else {
        VaultError::InvalidInput(error.detail)
    };
    message
}

fn run_role(vault_dir: &Path, action: &RoleAction, now: u64) -> Result<Value> {
    let mut config = AdminConfig::load(vault_dir)?;
    match action {
        RoleAction::Define {
            name,
            permissions,
            description,
            mfa_required,
        } => {
            let rules = permissions
                .iter()
                .map(|spec| PermissionRule::parse_spec(spec))
                .collect::<Result<Vec<_>>>()?;
            let role = config.define_role(
                name,
                rules,
                *mfa_required,
                description.as_deref().unwrap_or(""),
            )?;
            config.save(vault_dir)?;
            audit_cli(vault_dir, None, "role.define", &format!("role:{name}"), &[]);
            let _ = now;
            Ok(serde_json::to_value(role)?)
        }
        RoleAction::List => Ok(json!({
            "roles": config.roles.values().cloned().collect::<Vec<_>>()
        })),
        RoleAction::Show { name } => {
            let role: &RoleDefinition = config
                .roles
                .get(name)
                .ok_or_else(|| VaultError::PathNotFound(format!("role `{name}` not found")))?;
            Ok(serde_json::to_value(role)?)
        }
        RoleAction::Remove { name } => {
            let Some(role) = config.roles.get(name) else {
                return Err(VaultError::PathNotFound(format!("role `{name}` not found")));
            };
            if role.builtin {
                return Err(VaultError::InvalidInput(format!(
                    "built-in role `{name}` cannot be removed"
                )));
            }
            config.roles.remove(name);
            config.save(vault_dir)?;
            audit_cli(vault_dir, None, "role.remove", &format!("role:{name}"), &[]);
            Ok(json!({"removed": name}))
        }
    }
}

fn run_binding(vault_dir: &Path, action: &BindingAction, now: u64) -> Result<Value> {
    let mut config = AdminConfig::load(vault_dir)?;
    match action {
        BindingAction::Add {
            principal,
            role,
            tenant,
        } => {
            let binding = config.add_binding(principal, role, tenant.as_deref(), now)?;
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                "binding.add",
                &format!("binding:{}", binding.id),
                &[("principal", principal), ("role", role)],
            );
            Ok(serde_json::to_value(binding)?)
        }
        BindingAction::List => Ok(json!({"bindings": config.bindings})),
        BindingAction::Remove { id } => {
            if !config.remove_binding(id) {
                return Err(VaultError::PathNotFound(format!(
                    "binding `{id}` not found"
                )));
            }
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                None,
                "binding.remove",
                &format!("binding:{id}"),
                &[],
            );
            Ok(json!({"removed": id}))
        }
    }
}

fn run_api_key(vault_dir: &Path, action: &ApiKeyAction, now: u64) -> Result<Value> {
    match action {
        ApiKeyAction::Create {
            label,
            roles,
            tenant,
            expires_in_hours,
        } => {
            let expires_in_ms = expires_in_hours.map(|hours| hours.saturating_mul(3_600_000));
            let created = identity::create_api_key(
                vault_dir,
                label,
                tenant.as_deref(),
                roles,
                expires_in_ms,
                now,
            )?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                "api_key.create",
                &format!("api-key:{}", created.id),
                &[("label", label)],
            );
            Ok(serde_json::to_value(created)?)
        }
        ApiKeyAction::List => {
            let keys = identity::list_api_keys(vault_dir, now)?;
            Ok(json!({"api_keys": keys}))
        }
        ApiKeyAction::Revoke { id } => {
            let summary = identity::revoke_api_key(vault_dir, id, now)?;
            audit_cli(
                vault_dir,
                None,
                "api_key.revoke",
                &format!("api-key:{id}"),
                &[],
            );
            Ok(serde_json::to_value(summary)?)
        }
    }
}

fn run_session(vault_dir: &Path, action: &SessionAction, now: u64) -> Result<Value> {
    match action {
        SessionAction::List => Ok(json!({"sessions": identity::list_sessions(vault_dir, now)?})),
        SessionAction::Revoke { id } => {
            let summary = identity::revoke_session(vault_dir, id, now)?;
            audit_cli(
                vault_dir,
                None,
                "session.revoke",
                &format!("session:{id}"),
                &[],
            );
            Ok(serde_json::to_value(summary)?)
        }
    }
}

fn run_audit(vault_dir: &Path, action: &AuditAction) -> Result<Value> {
    match action {
        AuditAction::List {
            limit,
            action,
            tenant,
            actor,
            outcome,
            since_ms,
        } => {
            let query = audit::AuditQuery {
                limit: *limit,
                action: action.clone(),
                tenant: tenant.clone(),
                actor: actor.clone(),
                outcome: outcome.clone(),
                since_ms: *since_ms,
            };
            let records = audit::query(vault_dir, &query)?;
            Ok(json!({"records": records}))
        }
        AuditAction::Verify => Ok(serde_json::to_value(audit::verify_lenient(vault_dir)?)?),
    }
}

fn run_approval(vault_dir: &Path, action: &ApprovalAction, now: u64) -> Result<Value> {
    match action {
        ApprovalAction::Request {
            action,
            resource,
            reason,
            tenant,
            required_approvals,
            requested_by,
        } => {
            let record = approval::request_approval(
                vault_dir,
                &approval::RequestApproval {
                    action: action.clone(),
                    resource: resource.clone(),
                    tenant: tenant.clone(),
                    requested_by: requested_by.clone(),
                    reason: reason.clone(),
                    required_approvals: *required_approvals,
                    break_glass_ttl_ms: None,
                },
                now,
            )?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                "approval.request",
                &format!("approval:{}", record.id),
                &[("action", action.as_str())],
            );
            Ok(serde_json::to_value(record)?)
        }
        ApprovalAction::List { status } => {
            Ok(json!({"approvals": approval::list_approvals(vault_dir, status.as_deref(), now)?}))
        }
        ApprovalAction::Approve {
            id,
            approver,
            comment,
        } => {
            let record = approval::approve(vault_dir, id, approver, comment.as_deref(), now)?;
            audit_cli(
                vault_dir,
                record.tenant.clone(),
                "approval.approve",
                &format!("approval:{id}"),
                &[],
            );
            Ok(serde_json::to_value(record)?)
        }
        ApprovalAction::Deny {
            id,
            approver,
            comment,
        } => {
            let record = approval::deny(vault_dir, id, approver, comment.as_deref(), now)?;
            audit_cli(
                vault_dir,
                record.tenant.clone(),
                "approval.deny",
                &format!("approval:{id}"),
                &[],
            );
            Ok(serde_json::to_value(record)?)
        }
    }
}

fn run_break_glass(vault_dir: &Path, action: &BreakGlassAction, now: u64) -> Result<Value> {
    match action {
        BreakGlassAction::Request {
            reason,
            tenant,
            requested_by,
        } => {
            let record = approval::request_break_glass(
                vault_dir,
                requested_by,
                tenant.as_deref(),
                reason,
                now,
            )?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                "break_glass.request",
                &format!("approval:{}", record.id),
                &[],
            );
            Ok(serde_json::to_value(record)?)
        }
        BreakGlassAction::Approve {
            id,
            approver,
            comment,
        } => {
            let record = approval::approve(vault_dir, id, approver, comment.as_deref(), now)?;
            audit_cli(
                vault_dir,
                record.tenant.clone(),
                "break_glass.approve",
                &format!("approval:{id}"),
                &[],
            );
            Ok(serde_json::to_value(record)?)
        }
        BreakGlassAction::List { principal } => {
            let grants = approval::active_grants(vault_dir, principal, now)?;
            Ok(json!({"grants": grants}))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_siem(vault_dir: &Path, action: &SiemAction, now: u64) -> Result<Value> {
    match action {
        SiemAction::Add {
            name,
            kind,
            endpoint,
            min_severity,
            events,
            token_ref,
            token_header,
            token_prefix,
            hmac_ref,
            disabled,
        } => {
            let Some(kind) = SiemKind::parse(kind) else {
                return Err(VaultError::InvalidInput(format!(
                    "unknown SIEM kind `{kind}` (syslog | cef | webhook | otel | file)"
                )));
            };
            let target = SiemTarget {
                name: name.clone(),
                kind,
                endpoint: endpoint.clone(),
                enabled: !disabled,
                min_severity: min_severity
                    .clone()
                    .unwrap_or_else(|| "informational".to_string()),
                events: events.clone(),
                token_ref: token_ref.clone(),
                token_header: token_header.clone(),
                token_prefix: token_prefix.clone(),
                hmac_ref: hmac_ref.clone(),
            };
            let mut config = SiemConfig::load(vault_dir)?;
            config.upsert(target)?;
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                None,
                "siem.target.upsert",
                &format!("siem:{name}"),
                &[],
            );
            Ok(json!({"targets": config.targets}))
        }
        SiemAction::List => {
            let config = SiemConfig::load(vault_dir)?;
            Ok(json!({"targets": config.targets}))
        }
        SiemAction::Remove { name } => {
            let mut config = SiemConfig::load(vault_dir)?;
            if !config.remove(name) {
                return Err(VaultError::PathNotFound(format!(
                    "SIEM target `{name}` not found"
                )));
            }
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                None,
                "siem.target.remove",
                &format!("siem:{name}"),
                &[],
            );
            Ok(json!({"removed": name}))
        }
        SiemAction::Test { name } => {
            let outcome = siem::test_target(vault_dir, name, now)?;
            audit_cli(
                vault_dir,
                None,
                "siem.target.test",
                &format!("siem:{name}"),
                &[],
            );
            Ok(serde_json::to_value(outcome)?)
        }
        SiemAction::Flush => Ok(serde_json::to_value(delivery::flush(vault_dir, now)?)?),
        SiemAction::Emit {
            action,
            tenant,
            resource,
            actor,
            severity,
            details,
        } => {
            let event = AdminEvent {
                id: format!("evt-{now}"),
                ts_ms: now,
                tenant: tenant.clone(),
                actor: actor.clone().unwrap_or_else(|| "cli".to_string()),
                action: action.clone(),
                resource: resource.clone().unwrap_or_else(|| "cli".to_string()),
                outcome: "success".to_string(),
                severity: severity
                    .clone()
                    .unwrap_or_else(|| "informational".to_string()),
                details: parse_details(details)?,
            };
            let outcomes = siem::dispatch_event(vault_dir, &event, now)?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                action,
                resource.as_deref().unwrap_or("cli"),
                &[],
            );
            Ok(json!({"event": event, "outcomes": outcomes}))
        }
    }
}

fn run_integration(vault_dir: &Path, action: &IntegrationAction, now: u64) -> Result<Value> {
    match action {
        IntegrationAction::Add {
            name,
            kind,
            endpoint,
            endpoint_ref,
            credential_ref,
            routing_key_ref,
            project,
            issue_type,
            table,
            channel,
            title_template,
            body_template,
        } => {
            let Some(kind) = IntegrationKind::parse(kind) else {
                return Err(VaultError::InvalidInput(format!(
                    "unknown integration kind `{kind}` (servicenow | jira | slack | teams | pagerduty)"
                )));
            };
            let mut target = IntegrationTarget::new(name, kind, endpoint.as_deref().unwrap_or(""));
            target.endpoint_ref.clone_from(endpoint_ref);
            target.credential_ref.clone_from(credential_ref);
            target.routing_key_ref.clone_from(routing_key_ref);
            target.project.clone_from(project);
            target.issue_type.clone_from(issue_type);
            target.table.clone_from(table);
            target.channel.clone_from(channel);
            target.title_template.clone_from(title_template);
            target.body_template.clone_from(body_template);
            let mut config = itsm::IntegrationConfig::load(vault_dir)?;
            config.upsert(target)?;
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                None,
                "integration.upsert",
                &format!("integration:{name}"),
                &[],
            );
            Ok(json!({"targets": itsm::summarize_targets(&config)}))
        }
        IntegrationAction::List => {
            let config = itsm::IntegrationConfig::load(vault_dir)?;
            Ok(json!({"targets": itsm::summarize_targets(&config)}))
        }
        IntegrationAction::Remove { name } => {
            let mut config = itsm::IntegrationConfig::load(vault_dir)?;
            if !config.remove(name) {
                return Err(VaultError::PathNotFound(format!(
                    "integration `{name}` not found"
                )));
            }
            config.save(vault_dir)?;
            audit_cli(
                vault_dir,
                None,
                "integration.remove",
                &format!("integration:{name}"),
                &[],
            );
            Ok(json!({"removed": name}))
        }
        IntegrationAction::Test { name } => {
            let result = itsm::test_target(vault_dir, name, now)?;
            audit_cli(
                vault_dir,
                None,
                "integration.test",
                &format!("integration:{name}"),
                &[],
            );
            Ok(serde_json::to_value(result)?)
        }
        IntegrationAction::Flush => Ok(serde_json::to_value(delivery::flush(vault_dir, now)?)?),
    }
}

fn run_ticket(vault_dir: &Path, action: &TicketAction, now: u64) -> Result<Value> {
    match action {
        TicketAction::Create {
            title,
            body,
            ticket_kind,
            severity,
            integration,
            tenant,
            details,
        } => {
            let request = TicketRequest {
                ticket_kind: ticket_kind.clone(),
                title: title.clone(),
                body: body.clone(),
                severity: severity.clone(),
                tenant: tenant.clone(),
                details: parse_details(details)?,
                ..TicketRequest::default()
            };
            let results = itsm::create_ticket(vault_dir, integration.as_deref(), &request, now)?;
            audit_cli(
                vault_dir,
                tenant.clone(),
                "ticket.create",
                integration.as_deref().unwrap_or("integrations"),
                &[("ticket_kind", ticket_kind.as_str())],
            );
            Ok(json!({"tickets": results}))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_tenant(vault_dir: &Path, action: &TenantAction, now: u64) -> Result<Value> {
    match action {
        TenantAction::Add {
            id,
            name,
            slug,
            quota_storage,
            quota_egress,
            quota_requests,
            brand_name,
            brand_accent,
            brand_logo,
            brand_support,
            brand_domain,
            brand_footer,
            storage_rate_cents,
            egress_rate_cents,
            request_rate_cents,
            included_storage,
            included_egress,
            included_requests,
        } => {
            let mut billing = BillingConfig::default();
            if let Some(rate) = storage_rate_cents {
                billing.storage_cents_per_gb_month = *rate;
            }
            if let Some(rate) = egress_rate_cents {
                billing.egress_cents_per_gb = *rate;
            }
            if let Some(rate) = request_rate_cents {
                billing.requests_cents_per_1000 = *rate;
            }
            if let Some(value) = included_storage {
                billing.included_storage_bytes = *value;
            }
            if let Some(value) = included_egress {
                billing.included_egress_bytes = *value;
            }
            if let Some(value) = included_requests {
                billing.included_requests = *value;
            }
            let branding = Branding {
                display_name: brand_name.clone().unwrap_or_default(),
                accent_color: brand_accent
                    .clone()
                    .unwrap_or_else(|| tenant::DEFAULT_ACCENT_COLOR.to_string()),
                logo_url: brand_logo.clone(),
                support_email: brand_support.clone(),
                custom_domain: brand_domain.clone(),
                footer: brand_footer.clone(),
            };
            let tenant = tenant::add_tenant(
                vault_dir,
                NewTenant {
                    id: id.clone(),
                    name: name.clone(),
                    slug: slug.clone(),
                    quotas: TenantQuota {
                        max_storage_bytes: *quota_storage,
                        max_egress_bytes_month: *quota_egress,
                        max_requests_day: *quota_requests,
                    },
                    billing,
                    branding,
                    metadata: std::collections::BTreeMap::new(),
                },
                now,
            )?;
            audit_cli(
                vault_dir,
                Some(tenant.id.clone()),
                "tenant.create",
                &format!("tenant:{}", tenant.id),
                &[],
            );
            Ok(serde_json::to_value(tenant)?)
        }
        TenantAction::List => Ok(json!({"tenants": tenant::list_tenants(vault_dir)?})),
        TenantAction::Show { id } => {
            let tenant = tenant::get_tenant(vault_dir, id)?;
            let quota = tenant::quota_status(vault_dir, id, now)?;
            Ok(json!({"tenant": tenant, "quota": quota}))
        }
        TenantAction::Suspend { id } => {
            let tenant = tenant::suspend_tenant(vault_dir, id, now)?;
            audit_cli(
                vault_dir,
                Some(id.clone()),
                "tenant.suspend",
                &format!("tenant:{id}"),
                &[],
            );
            Ok(serde_json::to_value(tenant)?)
        }
        TenantAction::Resume { id } => {
            let tenant = tenant::resume_tenant(vault_dir, id, now)?;
            audit_cli(
                vault_dir,
                Some(id.clone()),
                "tenant.resume",
                &format!("tenant:{id}"),
                &[],
            );
            Ok(serde_json::to_value(tenant)?)
        }
        TenantAction::Hold { id, off, reason } => {
            let tenant = tenant::set_legal_hold(vault_dir, id, !*off, reason.as_deref(), now)?;
            audit_cli(
                vault_dir,
                Some(id.clone()),
                if *off {
                    "tenant.release"
                } else {
                    "tenant.hold"
                },
                &format!("tenant:{id}"),
                &[("hold", if *off { "false" } else { "true" })],
            );
            Ok(serde_json::to_value(tenant)?)
        }
        TenantAction::Offboard { id } => {
            let tenant = tenant::offboard_tenant(vault_dir, id, now)?;
            audit_cli(
                vault_dir,
                Some(id.clone()),
                "tenant.offboard",
                &format!("tenant:{id}"),
                &[],
            );
            Ok(serde_json::to_value(tenant)?)
        }
        TenantAction::Export { id, out } => {
            let report = tenant::export_tenant(vault_dir, id, out, now)?;
            audit_cli(
                vault_dir,
                Some(id.clone()),
                "tenant.export",
                &format!("tenant:{id}"),
                &[("sha256", report.sha256.as_str())],
            );
            Ok(serde_json::to_value(report)?)
        }
        TenantAction::Delete { id, confirm } => {
            let confirm = confirm.as_deref().unwrap_or("");
            approval::require_dual_control(vault_dir, "tenant.delete", id, Some(id), now)?;
            let removed = tenant::delete_tenant(vault_dir, id, confirm, now)?;
            audit_cli(
                vault_dir,
                Some(id.clone()),
                "tenant.delete",
                &format!("tenant:{id}"),
                &[],
            );
            Ok(serde_json::to_value(removed)?)
        }
        TenantAction::Usage {
            id,
            period,
            format,
            out,
        } => {
            let report = tenant::usage_report(vault_dir, id, period.as_deref(), now)?;
            if format == "csv" {
                let csv = tenant::usage_csv(&report);
                if let Some(path) = out {
                    write_out(path, csv.as_bytes())?;
                    Ok(json!({"tenant": id, "format": "csv", "out": path.to_string_lossy()}))
                } else {
                    Ok(json!({"tenant": id, "format": "csv", "csv": csv, "report": report}))
                }
            } else {
                if let Some(path) = out {
                    write_out(path, &serde_json::to_vec_pretty(&report)?)?;
                }
                Ok(serde_json::to_value(report)?)
            }
        }
        TenantAction::UsageRefresh { id } => {
            let bytes = tenant::refresh_storage_gauge(vault_dir, id, now)?;
            Ok(json!({"tenant": id, "storage_bytes": bytes}))
        }
        TenantAction::Billing {
            id,
            period,
            format,
            out,
        } => {
            let report = tenant::billing_report(vault_dir, id, period.as_deref(), now)?;
            if format == "csv" {
                let csv = tenant::billing_csv(&report);
                if let Some(path) = out {
                    write_out(path, csv.as_bytes())?;
                    Ok(json!({"tenant": id, "format": "csv", "out": path.to_string_lossy()}))
                } else {
                    Ok(json!({"tenant": id, "format": "csv", "csv": csv, "report": report}))
                }
            } else {
                if let Some(path) = out {
                    write_out(path, &serde_json::to_vec_pretty(&report)?)?;
                }
                Ok(serde_json::to_value(report)?)
            }
        }
        TenantAction::Quota { id } => Ok(serde_json::to_value(tenant::quota_status(
            vault_dir, id, now,
        )?)?),
        TenantAction::Meter {
            id,
            metric,
            amount,
            resource,
            ts_ms,
        } => {
            let Some(metric) = MeterMetric::parse(metric) else {
                return Err(VaultError::InvalidInput(format!(
                    "unknown metric `{metric}` (storage_bytes | egress_bytes | requests)"
                )));
            };
            let record = tenant::record_meter(
                vault_dir,
                id,
                metric,
                *amount,
                resource.as_deref(),
                ts_ms.unwrap_or(now),
            )?;
            Ok(serde_json::to_value(record)?)
        }
        TenantAction::Portal { id, out } => {
            let html = tenant::render_portal_page(vault_dir, id)
                .ok_or_else(|| VaultError::PathNotFound(format!("tenant `{id}` not found")))?;
            if let Some(path) = out {
                write_out(path, html.as_bytes())?;
                Ok(json!({"tenant": id, "out": path.to_string_lossy()}))
            } else {
                Ok(json!({"tenant": id, "html": html}))
            }
        }
    }
}

fn write_out(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

fn build_principal(
    vault_dir: &Path,
    principal: Option<&str>,
    tenant: Option<&str>,
    roles: &[String],
    groups: &[String],
    mfa_verified: bool,
) -> Principal {
    if let Some(name) = principal {
        let scim_groups = scim::find_user_by_name(vault_dir, tenant, name)
            .ok()
            .map(|user| {
                let mut names =
                    scim::user_group_names(vault_dir, tenant, &user).unwrap_or_default();
                names.push(user.display_name.unwrap_or_default());
                (user.id, user.user_name, names)
            });
        if let Some((id, email, mut resolved_groups)) = scim_groups {
            for group in groups {
                if !resolved_groups.contains(group) {
                    resolved_groups.push(group.clone());
                }
            }
            return Principal {
                id,
                email,
                name: name.to_string(),
                tenant: tenant.map(str::to_string),
                roles: roles.to_vec(),
                groups: resolved_groups,
                mfa_verified,
                break_glass: false,
                source: "cli-simulation".to_string(),
            };
        }
        Principal {
            id: name.to_string(),
            email: name.to_string(),
            name: name.to_string(),
            tenant: tenant.map(str::to_string),
            roles: roles.to_vec(),
            groups: groups.to_vec(),
            mfa_verified,
            break_glass: false,
            source: "cli-simulation".to_string(),
        }
    } else {
        Principal {
            id: "cli".to_string(),
            email: String::new(),
            name: "cli".to_string(),
            tenant: tenant.map(str::to_string),
            roles: roles.to_vec(),
            groups: groups.to_vec(),
            mfa_verified,
            break_glass: false,
            source: "cli".to_string(),
        }
    }
}

/// Execute an `authz` action.
///
/// # Errors
///
/// Propagates configuration and validation errors.
pub fn run_authz(vault_dir: &Path, action: &AuthzAction) -> Result<Value> {
    let config = AdminConfig::load(vault_dir)?;
    match action {
        AuthzAction::Check {
            principal,
            action,
            tenant,
            vault_id,
            path,
            snapshot,
            source,
            tier,
            roles,
            groups,
            mfa_verified,
        } => {
            let Some(parsed_action) = RbacAction::parse(action) else {
                return Err(VaultError::InvalidInput(format!(
                    "unknown RBAC action `{action}`"
                )));
            };
            let parsed_tier = match tier {
                Some(text) => Some(text.parse::<limnium_core::tier::RetrievalTier>()?),
                None => None,
            };
            let principal = build_principal(
                vault_dir,
                principal.as_deref(),
                tenant.as_deref(),
                roles,
                groups,
                *mfa_verified,
            );
            let request = AuthzRequest {
                action: parsed_action,
                tenant: tenant.clone(),
                vault: vault_id.clone(),
                path: path.clone(),
                snapshot: *snapshot,
                source: source.clone(),
                tier: parsed_tier,
                mfa_verified: Some(*mfa_verified),
            };
            let decision = rbac::authorize(&config, &principal, &request);
            Ok(serde_json::to_value(decision)?)
        }
        AuthzAction::Simulate {
            principal,
            tenant,
            roles,
            groups,
            mfa_verified,
        } => {
            let principal = build_principal(
                vault_dir,
                principal.as_deref(),
                tenant.as_deref(),
                roles,
                groups,
                *mfa_verified,
            );
            let matrix = rbac::action_matrix(&config, &principal, tenant.as_deref());
            Ok(json!({
                "principal": if principal.email.is_empty() {
                    principal.id.clone()
                } else {
                    principal.email.clone()
                },
                "roles": rbac::resolved_roles(&config, &principal, tenant.as_deref()),
                "permissions": matrix,
            }))
        }
    }
}
