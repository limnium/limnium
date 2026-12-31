//! OIDC and SAML 2.0 single sign-on for the enterprise control plane
//! (#303): authorization-code + PKCE-less confidential-client OIDC
//! (HS256 client-secret or RS256 JWKS id-token validation, discovery,
//! nonce/audience/issuer/expiry checks) and SAML 2.0 HTTP-Redirect
//! `AuthnRequest` / HTTP-POST response with exclusive XML canonicalization
//! and RSA-SHA256 XML signature verification.
//!
//! Pending login state (`state`, `nonce`, SAML request id / relay state,
//! ACS URL) is single-use and expires after [`PENDING_AUTH_TTL_MS`].
//! Successful logins provision/refresh a SCIM user and create an SSO
//! session; every success and failure is audited.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use base64::Engine as _;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac as _};
use rsa::sha2::{Digest as _, Sha256 as RsaSha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::error::{Result, VaultError};
use crate::http::HttpClient;

use super::config::{AdminConfig, IdpConfig, OidcConfig, SamlConfig};
use super::identity::{create_session, NewSession};
use super::{admin_dir, load_json_or, random_id, random_token, save_json, PENDING_AUTH_FILE};

type HmacSha256 = Hmac<Sha256>;

/// Pending SSO login state lifetime (10 minutes).
pub const PENDING_AUTH_TTL_MS: u64 = 10 * 60 * 1000;
const SIGNED_DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SIGNATURE_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// Resolved OIDC endpoints (from discovery or configuration overrides).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcEndpoints {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
}

/// Result of starting an OIDC login (redirect URL + state).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcLoginStart {
    pub idp: String,
    pub authorize_url: String,
    pub state: String,
}

/// Result of starting a SAML login (redirect URL + request id).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlLoginStart {
    pub idp: String,
    pub request_id: String,
    pub relay_state: String,
    pub authorize_url: String,
}

/// Result of a completed SSO login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoLoginResult {
    pub session_token: String,
    pub session_id: String,
    pub expires_ms: u64,
    pub principal: String,
    pub email: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub mfa_required: bool,
    pub mfa_verified: bool,
    pub created: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingOidc {
    state: String,
    nonce: String,
    idp: String,
    redirect_uri: String,
    created_ms: u64,
    expires_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingSaml {
    request_id: String,
    relay_state: String,
    idp: String,
    acs_url: String,
    created_ms: u64,
    expires_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PendingFile {
    #[serde(default)]
    oidc: Vec<PendingOidc>,
    #[serde(default)]
    saml: Vec<PendingSaml>,
}

fn pending_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(PENDING_AUTH_FILE)
}

fn load_pending(vault_dir: &Path, now_ms: u64) -> Result<PendingFile> {
    let mut file: PendingFile = load_json_or(&pending_path(vault_dir), PendingFile::default())?;
    file.oidc.retain(|entry| entry.expires_ms > now_ms);
    file.saml.retain(|entry| entry.expires_ms > now_ms);
    Ok(file)
}

fn save_pending(vault_dir: &Path, file: &PendingFile) -> Result<()> {
    save_json(&pending_path(vault_dir), file)
}

fn resolve_secret(reference: &str) -> Result<String> {
    crate::credentials::resolve_reference(reference)
        .map(|secret| secret.expose().to_string())
        .map_err(|error| VaultError::Corrupt(format!("credential: {error}")))
}

fn base64url_decode(text: &str) -> Result<Vec<u8>> {
    let normalized: String = text
        .trim()
        .chars()
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let mut padded = normalized;
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|error| VaultError::Corrupt(format!("base64url: {error}")))
}

fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|error| VaultError::Corrupt(format!("base64: {error}")))
}

fn base64url_encode(bytes: &[u8]) -> String {
    crate::oauth::base64url_nopad(bytes)
}

// ---------------------------------------------------------------------------
// OIDC
// ---------------------------------------------------------------------------

/// Fetch OIDC discovery metadata (or use configured endpoint overrides).
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for network, HTTP, JSON, or issuer
/// mismatch errors.
pub fn oidc_discovery(config: &OidcConfig) -> Result<OidcEndpoints> {
    if let (Some(authorization_endpoint), Some(token_endpoint)) = (
        config.authorization_endpoint.clone(),
        config.token_endpoint.clone(),
    ) {
        return Ok(OidcEndpoints {
            issuer: config.issuer.clone(),
            authorization_endpoint,
            token_endpoint,
            jwks_uri: config.jwks_uri.clone(),
        });
    }
    let issuer = config.issuer.trim().trim_end_matches('/');
    let url = format!("{issuer}/.well-known/openid-configuration");
    let client = HttpClient::new(&url, None)?;
    let response = client.get("")?;
    response.error_for_status("OIDC discovery")?;
    let value: Value = serde_json::from_slice(&response.body)
        .map_err(|error| VaultError::Corrupt(format!("OIDC discovery JSON: {error}")))?;
    let discovered_issuer = value
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::Corrupt("OIDC discovery lacks issuer".to_string()))?;
    if discovered_issuer.trim_end_matches('/') != issuer {
        return Err(VaultError::Corrupt(format!(
            "OIDC discovery issuer `{discovered_issuer}` does not match configured issuer `{issuer}`"
        )));
    }
    let authorization_endpoint = value
        .get("authorization_endpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            VaultError::Corrupt("OIDC discovery lacks authorization_endpoint".to_string())
        })?
        .to_string();
    let token_endpoint = value
        .get("token_endpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::Corrupt("OIDC discovery lacks token_endpoint".to_string()))?
        .to_string();
    let jwks_uri = value
        .get("jwks_uri")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(OidcEndpoints {
        issuer: discovered_issuer.to_string(),
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
    })
}

fn append_query(base: &str, query: &str) -> String {
    if base.contains('?') {
        format!("{base}&{query}")
    } else {
        format!("{base}?{query}")
    }
}

/// Begin an OIDC authorization-code login for `idp_name`.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown `IdP`,
/// [`VaultError::InvalidInput`] for a wrong `IdP` kind or empty redirect
/// URI, or propagates discovery/storage errors.
pub fn oidc_login_start(
    vault_dir: &Path,
    idp_name: &str,
    redirect_uri: &str,
    now_ms: u64,
) -> Result<OidcLoginStart> {
    if redirect_uri.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "OIDC login requires a redirect_uri".to_string(),
        ));
    }
    let config = AdminConfig::load(vault_dir)?;
    let Some(IdpConfig::Oidc(oidc)) = config.idps.get(idp_name) else {
        return Err(VaultError::PathNotFound(format!(
            "OIDC identity provider `{idp_name}` not found"
        )));
    };
    let endpoints = oidc_discovery(oidc)?;
    let state = random_token("st_", 16)?;
    let nonce = random_token("nc_", 16)?;
    let mut pending = load_pending(vault_dir, now_ms)?;
    pending.oidc.push(PendingOidc {
        state: state.clone(),
        nonce: nonce.clone(),
        idp: idp_name.to_string(),
        redirect_uri: redirect_uri.to_string(),
        created_ms: now_ms,
        expires_ms: now_ms.saturating_add(PENDING_AUTH_TTL_MS),
    });
    save_pending(vault_dir, &pending)?;
    let scope = oidc.scopes.join(" ");
    let query = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
        crate::oauth::url_encode(&oidc.client_id),
        crate::oauth::url_encode(redirect_uri),
        crate::oauth::url_encode(&scope),
        crate::oauth::url_encode(&state),
        crate::oauth::url_encode(&nonce),
    );
    Ok(OidcLoginStart {
        idp: idp_name.to_string(),
        authorize_url: append_query(&endpoints.authorization_endpoint, &query),
        state,
    })
}

/// Resolve a value that may be a JSON string or an array of strings.
fn claim_strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => text
            .split(',')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn claim_string(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(str::to_string)
}

struct JwtParts {
    header: Value,
    claims: Value,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
}

fn parse_jwt(token: &str) -> Result<JwtParts> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VaultError::Corrupt(
            "id_token is not a three-part JWT".to_string(),
        ));
    };
    let header: Value = serde_json::from_slice(&base64url_decode(header_b64)?)
        .map_err(|error| VaultError::Corrupt(format!("id_token header: {error}")))?;
    let claims: Value = serde_json::from_slice(&base64url_decode(payload_b64)?)
        .map_err(|error| VaultError::Corrupt(format!("id_token payload: {error}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}").into_bytes();
    let signature = base64url_decode(signature_b64)?;
    Ok(JwtParts {
        header,
        claims,
        signing_input,
        signature,
    })
}

fn verify_hmac_jwt(parts: &JwtParts, secret: &str) -> Result<()> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|error| VaultError::Corrupt(format!("HMAC key: {error}")))?;
    mac.update(&parts.signing_input);
    let expected = mac.finalize().into_bytes();
    if !super::constant_time_eq(&expected, &parts.signature) {
        return Err(VaultError::PolicyRefused(
            "id_token HS256 signature verification failed".to_string(),
        ));
    }
    Ok(())
}

fn big_uint_from_bytes(value: &[u8]) -> Result<rsa::BoxedUint> {
    let start = value
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(value.len());
    let positive = &value[start..];
    if positive.is_empty() {
        return Err(VaultError::Corrupt("empty RSA integer in JWKS".to_string()));
    }
    let bits = u32::try_from(positive.len() * 8)
        .map_err(|_| VaultError::Corrupt("RSA integer too large".to_string()))?;
    rsa::BoxedUint::from_be_slice(positive, bits)
        .map_err(|_| VaultError::Corrupt("invalid RSA integer in JWKS".to_string()))
}

fn rsa_public_key_from_jwk(key: &Value) -> Result<rsa::PublicKey> {
    let n = key
        .get("n")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::Corrupt("JWKS key lacks n".to_string()))?;
    let e = key
        .get("e")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::Corrupt("JWKS key lacks e".to_string()))?;
    let n_bytes = base64url_decode(n)?;
    let e_bytes = base64url_decode(e)?;
    rsa::PublicKey::new(
        big_uint_from_bytes(&n_bytes)?,
        big_uint_from_bytes(&e_bytes)?,
    )
    .map_err(|error| VaultError::Corrupt(format!("JWKS RSA key: {error}")))
}

fn verify_rs256_jwt(parts: &JwtParts, jwks_uri: Option<&str>) -> Result<()> {
    let jwks_uri = jwks_uri
        .ok_or_else(|| VaultError::Corrupt("RS256 id_token requires a jwks_uri".to_string()))?;
    let client = HttpClient::new(jwks_uri, None)?;
    let response = client.get("")?;
    response.error_for_status("OIDC JWKS")?;
    let jwks: Value = serde_json::from_slice(&response.body)
        .map_err(|error| VaultError::Corrupt(format!("JWKS JSON: {error}")))?;
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| VaultError::Corrupt("JWKS lacks keys".to_string()))?;
    let kid = parts.header.get("kid").and_then(Value::as_str);
    let candidates: Vec<&Value> = keys
        .iter()
        .filter(|key| key.get("kty").and_then(Value::as_str) == Some("RSA"))
        .filter(|key| match kid {
            Some(kid) => key.get("kid").and_then(Value::as_str) == Some(kid),
            None => true,
        })
        .collect();
    let key = candidates
        .first()
        .ok_or_else(|| VaultError::PolicyRefused("no matching RSA JWK for id_token".to_string()))?;
    let public = rsa_public_key_from_jwk(key)?;
    let digest = RsaSha256::digest(&parts.signing_input);
    public
        .verify(
            rsa::Pkcs1v15Sign::new::<RsaSha256>(),
            digest.as_slice(),
            &parts.signature,
        )
        .map_err(|_| {
            VaultError::PolicyRefused("id_token RS256 signature verification failed".to_string())
        })
}

fn validate_id_token_claims(
    claims: &Value,
    oidc: &OidcConfig,
    nonce: &str,
    now_ms: u64,
) -> Result<()> {
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::PolicyRefused("id_token lacks iss".to_string()))?;
    if issuer.trim_end_matches('/') != oidc.issuer.trim().trim_end_matches('/') {
        return Err(VaultError::PolicyRefused(format!(
            "id_token issuer `{issuer}` does not match `{}`",
            oidc.issuer
        )));
    }
    let audiences: Vec<String> = match claims.get("aud") {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    };
    if !audiences.iter().any(|aud| aud == &oidc.client_id) {
        return Err(VaultError::PolicyRefused(
            "id_token audience does not include this client_id".to_string(),
        ));
    }
    let skew_ms = oidc.clock_skew_secs.saturating_mul(1000);
    let now_unix = i64::try_from(now_ms / 1000).unwrap_or(i64::MAX);
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| VaultError::PolicyRefused("id_token lacks exp".to_string()))?;
    if i64::try_from(now_ms.saturating_add(skew_ms) / 1000).unwrap_or(i64::MAX) >= exp {
        return Err(VaultError::PolicyRefused(
            "id_token has expired".to_string(),
        ));
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64) {
        if now_unix + i64::try_from(oidc.clock_skew_secs).unwrap_or(i64::MAX) < nbf {
            return Err(VaultError::PolicyRefused(
                "id_token is not valid yet (nbf)".to_string(),
            ));
        }
    }
    let token_nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::PolicyRefused("id_token lacks nonce".to_string()))?;
    if !super::constant_time_eq(token_nonce.as_bytes(), nonce.as_bytes()) {
        return Err(VaultError::PolicyRefused(
            "id_token nonce mismatch".to_string(),
        ));
    }
    if claims
        .get("sub")
        .and_then(Value::as_str)
        .is_none_or(|sub| sub.trim().is_empty())
    {
        return Err(VaultError::PolicyRefused("id_token lacks sub".to_string()));
    }
    Ok(())
}

fn exchange_oidc_code(
    endpoints: &OidcEndpoints,
    oidc: &OidcConfig,
    code: &str,
    redirect_uri: &str,
) -> Result<String> {
    let client_secret = resolve_secret(&oidc.client_secret_ref)?;
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}",
        crate::oauth::url_encode(code),
        crate::oauth::url_encode(redirect_uri),
        crate::oauth::url_encode(&oidc.client_id),
        crate::oauth::url_encode(&client_secret),
    );
    let client = HttpClient::new(&endpoints.token_endpoint, None)?;
    let headers = vec![
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let response = client.send("POST", "", &headers, Some(body.as_bytes()))?;
    response.error_for_status("OIDC token exchange")?;
    let value: Value = serde_json::from_slice(&response.body)
        .map_err(|error| VaultError::Corrupt(format!("OIDC token response: {error}")))?;
    if let Some(token_type) = value.get("token_type").and_then(Value::as_str) {
        if !token_type.eq_ignore_ascii_case("Bearer") {
            return Err(VaultError::Corrupt(format!(
                "unexpected OIDC token_type `{token_type}`"
            )));
        }
    }
    value
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| VaultError::Corrupt("OIDC token response lacks id_token".to_string()))
}

#[allow(clippy::too_many_arguments)]
fn complete_login_identity(
    vault_dir: &Path,
    idp_name: &str,
    tenant: Option<&str>,
    external_id: Option<&str>,
    email: &str,
    name: &str,
    idp_groups: &[String],
    default_roles: &[String],
    role_map: &BTreeMap<String, String>,
    mfa_required: bool,
    now_ms: u64,
) -> Result<SsoLoginResult> {
    let config = AdminConfig::load(vault_dir)?;
    let (user, created) = super::scim::upsert_from_sso(
        vault_dir,
        tenant,
        external_id,
        email,
        Some(name),
        Some(email),
        now_ms,
    )
    .map_err(|error| VaultError::PolicyRefused(format!("SCIM provisioning: {error}")))?;
    if !user.active {
        return Err(VaultError::PolicyRefused(
            "user is deactivated and cannot sign in".to_string(),
        ));
    }
    let scim_groups = super::scim::user_group_names(vault_dir, tenant, &user)
        .map_err(|error| VaultError::Corrupt(format!("SCIM groups: {error}")))?;
    let mut groups: Vec<String> = idp_groups.to_vec();
    for group in scim_groups {
        if !groups.contains(&group) {
            groups.push(group);
        }
    }
    let mut roles: Vec<String> = Vec::new();
    let mut push_role = |role: &str| {
        if config.has_role(role) && !roles.iter().any(|existing| existing == role) {
            roles.push(role.to_string());
        }
    };
    for role in default_roles {
        push_role(role);
    }
    for group in &groups {
        if let Some(role) = role_map.get(group) {
            push_role(role);
        }
    }
    let session = create_session(
        vault_dir,
        &NewSession {
            principal: user.id.clone(),
            email: user.user_name.clone(),
            name: user
                .display_name
                .clone()
                .unwrap_or_else(|| user.user_name.clone()),
            tenant: tenant.map(str::to_string),
            roles: roles.clone(),
            groups: groups.clone(),
            idp: Some(idp_name.to_string()),
            mfa_verified: false,
            ttl_ms: None,
            break_glass_expires_ms: None,
            break_glass_approval: None,
        },
        now_ms,
    )?;
    Ok(SsoLoginResult {
        session_token: session.session_token,
        session_id: session.session_id,
        expires_ms: session.expires_ms,
        principal: user.id,
        email: user.user_name,
        name: user.display_name.unwrap_or_else(|| email.to_string()),
        tenant: tenant.map(str::to_string),
        roles,
        groups,
        mfa_required,
        mfa_verified: false,
        created,
    })
}

fn audit_login(
    vault_dir: &Path,
    actor: &str,
    tenant: Option<&str>,
    idp: &str,
    outcome: &str,
    detail: Option<&str>,
    now_ms: u64,
) {
    let mut record = super::audit::NewAuditRecord::new(
        now_ms,
        actor,
        "auth.login",
        format!("idp:{idp}"),
        outcome,
    )
    .with_tenant(tenant.map(str::to_string))
    .with_detail("idp", idp);
    if let Some(detail) = detail {
        record
            .details
            .insert("error".to_string(), detail.to_string());
    }
    let _ = super::audit::record(vault_dir, record);
}

/// Complete an OIDC login: exchange the code, verify the `id_token`,
/// provision the SCIM user, and create a session.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] for invalid/expired state,
/// failed token/signature/claim validation, or a deactivated user, and
/// propagates HTTP/storage errors. Every outcome is audited.
pub fn oidc_complete_login(
    vault_dir: &Path,
    idp_name: &str,
    code: &str,
    state: &str,
    now_ms: u64,
) -> Result<SsoLoginResult> {
    let result = oidc_complete_login_inner(vault_dir, idp_name, code, state, now_ms);
    match &result {
        Ok(login) => audit_login(
            vault_dir,
            &login.email,
            login.tenant.as_deref(),
            idp_name,
            "success",
            None,
            now_ms,
        ),
        Err(error) => audit_login(
            vault_dir,
            "anonymous",
            None,
            idp_name,
            "failure",
            Some(&error.to_string()),
            now_ms,
        ),
    }
    result
}

fn oidc_complete_login_inner(
    vault_dir: &Path,
    idp_name: &str,
    code: &str,
    state: &str,
    now_ms: u64,
) -> Result<SsoLoginResult> {
    if code.trim().is_empty() || state.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "OIDC callback requires code and state".to_string(),
        ));
    }
    let config = AdminConfig::load(vault_dir)?;
    let Some(IdpConfig::Oidc(oidc)) = config.idps.get(idp_name) else {
        return Err(VaultError::PathNotFound(format!(
            "OIDC identity provider `{idp_name}` not found"
        )));
    };
    let mut pending = load_pending(vault_dir, now_ms)?;
    let position = pending
        .oidc
        .iter()
        .position(|entry| entry.state == state && entry.idp == idp_name);
    let Some(position) = position else {
        return Err(VaultError::PolicyRefused(
            "unknown or expired OIDC state".to_string(),
        ));
    };
    let entry = pending.oidc.remove(position);
    save_pending(vault_dir, &pending)?;
    let endpoints = oidc_discovery(oidc)?;
    let id_token = exchange_oidc_code(&endpoints, oidc, code, &entry.redirect_uri)?;
    let parts = parse_jwt(&id_token)?;
    let alg = parts
        .header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::PolicyRefused("id_token header lacks alg".to_string()))?;
    match alg {
        "HS256" => {
            let secret = resolve_secret(&oidc.client_secret_ref)?;
            verify_hmac_jwt(&parts, &secret)?;
        }
        "RS256" => verify_rs256_jwt(&parts, endpoints.jwks_uri.as_deref())?,
        other => {
            return Err(VaultError::PolicyRefused(format!(
                "unsupported id_token alg `{other}` (HS256 or RS256 only)"
            )));
        }
    }
    validate_id_token_claims(&parts.claims, oidc, &entry.nonce, now_ms)?;
    let email = claim_string(parts.claims.get(&oidc.email_claim))
        .or_else(|| claim_string(parts.claims.get("email")))
        .ok_or_else(|| {
            VaultError::PolicyRefused(format!(
                "id_token lacks the `{}` email claim",
                oidc.email_claim
            ))
        })?;
    let name = claim_string(parts.claims.get(&oidc.name_claim))
        .or_else(|| claim_string(parts.claims.get("name")))
        .unwrap_or_else(|| email.clone());
    let groups = claim_strings(parts.claims.get(&oidc.groups_claim));
    let external_id = claim_string(parts.claims.get("sub"));
    complete_login_identity(
        vault_dir,
        idp_name,
        oidc.tenant.as_deref(),
        external_id.as_deref(),
        &email,
        &name,
        &groups,
        &oidc.default_roles,
        &oidc.role_map,
        oidc.mfa_required,
        now_ms,
    )
}

// ---------------------------------------------------------------------------
// SAML 2.0
// ---------------------------------------------------------------------------

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Build the SAML 2.0 `AuthnRequest` and pending state for `idp_name`.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown `IdP`,
/// [`VaultError::InvalidInput`] for an empty ACS URL or wrong kind.
pub fn saml_login_start(
    vault_dir: &Path,
    idp_name: &str,
    acs_url: &str,
    now_ms: u64,
) -> Result<SamlLoginStart> {
    if acs_url.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "SAML login requires an ACS URL".to_string(),
        ));
    }
    let config = AdminConfig::load(vault_dir)?;
    let Some(IdpConfig::Saml(saml)) = config.idps.get(idp_name) else {
        return Err(VaultError::PathNotFound(format!(
            "SAML identity provider `{idp_name}` not found"
        )));
    };
    let request_id = random_id("_")?;
    let relay_state = random_token("rs_", 16)?;
    let issue_instant = crate::civil_time::iso8601_utc(now_ms);
    let request_xml = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{id}\" Version=\"2.0\" \
         IssueInstant=\"{instant}\" Destination=\"{destination}\" \
         AssertionConsumerServiceURL=\"{acs}\" \
         ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">\
         <saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>",
        id = xml_escape(&request_id),
        instant = xml_escape(&issue_instant),
        destination = xml_escape(&saml.sso_url),
        acs = xml_escape(acs_url),
        issuer = xml_escape(&saml.sp_entity_id),
    );
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut encoder, request_xml.as_bytes())?;
    let compressed = encoder.finish()?;
    let encoded_request = base64::engine::general_purpose::STANDARD.encode(compressed);
    let mut pending = load_pending(vault_dir, now_ms)?;
    pending.saml.push(PendingSaml {
        request_id: request_id.clone(),
        relay_state: relay_state.clone(),
        idp: idp_name.to_string(),
        acs_url: acs_url.to_string(),
        created_ms: now_ms,
        expires_ms: now_ms.saturating_add(PENDING_AUTH_TTL_MS),
    });
    save_pending(vault_dir, &pending)?;
    let query = format!(
        "SAMLRequest={}&RelayState={}",
        crate::oauth::url_encode(&encoded_request),
        crate::oauth::url_encode(&relay_state)
    );
    Ok(SamlLoginStart {
        idp: idp_name.to_string(),
        request_id,
        relay_state,
        authorize_url: append_query(&saml.sso_url, &query),
    })
}

/// Render the service provider metadata XML for a SAML `IdP`.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown `IdP`.
pub fn saml_metadata_xml(vault_dir: &Path, idp_name: &str, acs_url: &str) -> Result<String> {
    let config = AdminConfig::load(vault_dir)?;
    let Some(IdpConfig::Saml(saml)) = config.idps.get(idp_name) else {
        return Err(VaultError::PathNotFound(format!(
            "SAML identity provider `{idp_name}` not found"
        )));
    };
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
         entityID=\"{entity}\"><md:SPSSODescriptor \
         AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" \
         protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\
         <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>\
         <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
         Location=\"{acs}\" index=\"0\" isDefault=\"true\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>",
        entity = xml_escape(&saml.sp_entity_id),
        acs = xml_escape(acs_url),
    ))
}

// ---------------------------------------------------------------------------
// Minimal XML DOM + exclusive canonicalization (XMLDSig SAML subset)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct XmlElement {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlChild>,
}

#[derive(Clone, Debug)]
enum XmlChild {
    Element(XmlElement),
    Text(String),
}

fn decode_entities(text: &str) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let Some(end) = after.find(';') else {
            return Err(VaultError::Corrupt("unterminated XML entity".to_string()));
        };
        let entity = &after[..end];
        let decoded = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let code = u32::from_str_radix(&entity[2..], 16)
                    .map_err(|_| VaultError::Corrupt("invalid XML hex entity".to_string()))?;
                char::from_u32(code)
                    .ok_or_else(|| VaultError::Corrupt("invalid XML codepoint".to_string()))?
            }
            _ if entity.starts_with('#') => {
                let code: u32 = entity[1..]
                    .parse()
                    .map_err(|_| VaultError::Corrupt("invalid XML decimal entity".to_string()))?;
                char::from_u32(code)
                    .ok_or_else(|| VaultError::Corrupt("invalid XML codepoint".to_string()))?
            }
            other => {
                return Err(VaultError::Corrupt(format!(
                    "unsupported XML entity `&{other};`"
                )));
            }
        };
        out.push(decoded);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

struct XmlParser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn skip_whitespace(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn skip_misc(&mut self) -> Result<()> {
        loop {
            self.skip_whitespace();
            let rest = self.rest();
            if rest.starts_with("<?") {
                let end = rest.find("?>").ok_or_else(|| {
                    VaultError::Corrupt("unterminated XML declaration".to_string())
                })?;
                self.pos += end + 2;
            } else if rest.starts_with("<!--") {
                let end = rest
                    .find("-->")
                    .ok_or_else(|| VaultError::Corrupt("unterminated XML comment".to_string()))?;
                self.pos += end + 3;
            } else if rest.starts_with("<!DOCTYPE") || rest.starts_with("<!ENTITY") {
                return Err(VaultError::PolicyRefused(
                    "XML DOCTYPE/ENTITY declarations are rejected".to_string(),
                ));
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_name(&mut self) -> Result<String> {
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_alphanumeric() || matches!(ch, ':' | '_' | '-' | '.') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(VaultError::Corrupt(format!(
                "expected XML name at offset {}",
                self.pos
            )));
        }
        Ok(self.input[start..self.pos].to_string())
    }

    #[allow(clippy::too_many_lines)]
    fn parse_element(&mut self) -> Result<XmlElement> {
        if !self.rest().starts_with('<') {
            return Err(VaultError::Corrupt("expected XML element".to_string()));
        }
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attrs = Vec::new();
        loop {
            self.skip_whitespace();
            let rest = self.rest();
            if rest.starts_with("/>") {
                self.pos += 2;
                return Ok(XmlElement {
                    name,
                    attrs,
                    children: Vec::new(),
                });
            }
            if rest.starts_with('>') {
                self.pos += 1;
                break;
            }
            let attr_name = self.parse_name()?;
            self.skip_whitespace();
            if !self.rest().starts_with('=') {
                return Err(VaultError::Corrupt(format!(
                    "XML attribute `{attr_name}` lacks `=`"
                )));
            }
            self.pos += 1;
            self.skip_whitespace();
            let quote = self
                .rest()
                .chars()
                .next()
                .filter(|ch| *ch == '"' || *ch == '\'')
                .ok_or_else(|| {
                    VaultError::Corrupt("XML attribute value must be quoted".to_string())
                })?;
            self.pos += 1;
            let start = self.pos;
            let end = self.rest().find(quote).ok_or_else(|| {
                VaultError::Corrupt(format!("unterminated XML attribute `{attr_name}`"))
            })?;
            let raw = &self.input[start..start + end];
            self.pos = start + end + 1;
            if attrs.iter().any(|(existing, _)| existing == &attr_name) {
                return Err(VaultError::PolicyRefused(format!(
                    "duplicate XML attribute `{attr_name}` (possible wrapping attack)"
                )));
            }
            attrs.push((attr_name, decode_entities(raw)?));
        }
        let mut children = Vec::new();
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "unclosed XML element `<{name}>`"
                )));
            }
            if rest.starts_with("</") {
                self.pos += 2;
                let close = self.parse_name()?;
                self.skip_whitespace();
                if !self.rest().starts_with('>') {
                    return Err(VaultError::Corrupt("malformed XML closing tag".to_string()));
                }
                self.pos += 1;
                if close != name {
                    return Err(VaultError::Corrupt(format!(
                        "XML mismatched close tag `</{close}>` for `<{name}>`"
                    )));
                }
                break;
            }
            if rest.starts_with("<!--") {
                let end = rest
                    .find("-->")
                    .ok_or_else(|| VaultError::Corrupt("unterminated XML comment".to_string()))?;
                self.pos += end + 3;
                continue;
            }
            if rest.starts_with("<![CDATA[") {
                let end = rest
                    .find("]]>")
                    .ok_or_else(|| VaultError::Corrupt("unterminated CDATA".to_string()))?;
                children.push(XmlChild::Text(rest[9..end].to_string()));
                self.pos += end + 3;
                continue;
            }
            if rest.starts_with("<?") {
                let end = rest.find("?>").ok_or_else(|| {
                    VaultError::Corrupt("unterminated processing instruction".to_string())
                })?;
                self.pos += end + 2;
                continue;
            }
            if rest.starts_with("<!DOCTYPE") || rest.starts_with("<!ENTITY") {
                return Err(VaultError::PolicyRefused(
                    "XML DOCTYPE/ENTITY declarations are rejected".to_string(),
                ));
            }
            if rest.starts_with('<') {
                children.push(XmlChild::Element(self.parse_element()?));
            } else {
                let end = rest.find('<').unwrap_or(rest.len());
                children.push(XmlChild::Text(decode_entities(&rest[..end])?));
                self.pos += end;
            }
        }
        Ok(XmlElement {
            name,
            attrs,
            children,
        })
    }
}

fn parse_xml(input: &str) -> Result<XmlElement> {
    let mut parser = XmlParser::new(input);
    parser.skip_misc()?;
    let element = parser.parse_element()?;
    parser.skip_misc()?;
    if !parser.rest().trim().is_empty() {
        return Err(VaultError::Corrupt(
            "trailing content after XML root element".to_string(),
        ));
    }
    Ok(element)
}

impl XmlElement {
    fn local_name(&self) -> &str {
        local_name(&self.name)
    }

    fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(name, _)| local_name(name) == local)
            .map(|(_, value)| value.as_str())
    }

    fn child(&self, local: &str) -> Option<&XmlElement> {
        self.children.iter().find_map(|child| match child {
            XmlChild::Element(element) if element.local_name() == local => Some(element),
            _ => None,
        })
    }

    fn children_named(&self, local: &str) -> Vec<&XmlElement> {
        self.children
            .iter()
            .filter_map(|child| match child {
                XmlChild::Element(element) if element.local_name() == local => Some(element),
                _ => None,
            })
            .collect()
    }

    fn descendants_named(&self, local: &str) -> Vec<&XmlElement> {
        let mut found = Vec::new();
        for child in &self.children {
            if let XmlChild::Element(element) = child {
                if element.local_name() == local {
                    found.push(element);
                }
                found.extend(element.descendants_named(local));
            }
        }
        found
    }

    fn text(&self) -> String {
        let mut out = String::new();
        for child in &self.children {
            match child {
                XmlChild::Text(text) => out.push_str(text),
                XmlChild::Element(element) => out.push_str(&element.text()),
            }
        }
        out
    }
}

fn local_name(qname: &str) -> &str {
    qname.rsplit_once(':').map_or(qname, |(_, local)| local)
}

fn prefix_of(qname: &str) -> Option<&str> {
    qname.split_once(':').map(|(prefix, _)| prefix)
}

fn collect_ns_attrs(element: &XmlElement, scope: &mut BTreeMap<String, String>) {
    for (name, value) in &element.attrs {
        if name == "xmlns" {
            scope.insert(String::new(), value.clone());
        } else if let Some(prefix) = name.strip_prefix("xmlns:") {
            scope.insert(prefix.to_string(), value.clone());
        }
    }
}

fn find_path<'a>(
    root: &'a XmlElement,
    predicate: &dyn Fn(&XmlElement) -> bool,
    path: &mut Vec<&'a XmlElement>,
) -> bool {
    path.push(root);
    if predicate(root) {
        return true;
    }
    for child in &root.children {
        if let XmlChild::Element(element) = child {
            if find_path(element, predicate, path) {
                return true;
            }
        }
    }
    path.pop();
    false
}

fn scope_from_path(path: &[&XmlElement]) -> BTreeMap<String, String> {
    let mut scope = BTreeMap::new();
    for element in path {
        collect_ns_attrs(element, &mut scope);
    }
    scope
}

fn escape_c14n_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    out
}

fn escape_c14n_attr(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    out
}

fn canonicalize_element(
    element: &XmlElement,
    parent_scope: &BTreeMap<String, String>,
    rendered: &mut BTreeMap<String, String>,
    exclude_enveloped_signature: bool,
    inclusive_prefixes: &[String],
) -> String {
    let mut scope = parent_scope.clone();
    collect_ns_attrs(element, &mut scope);
    let mut out = String::new();
    out.push('<');
    out.push_str(&element.name);

    // Visibly utilized prefixes: element's own prefix (or "" when unprefixed)
    // and every non-xmlns attribute prefix.
    let mut visible: Vec<String> = Vec::new();
    let elem_prefix = prefix_of(&element.name).unwrap_or("").to_string();
    visible.push(elem_prefix);
    for (name, _) in &element.attrs {
        if name == "xmlns" || name.starts_with("xmlns:") {
            continue;
        }
        if let Some(prefix) = prefix_of(name) {
            if prefix != "xml" {
                visible.push(prefix.to_string());
            }
        }
    }
    for prefix in inclusive_prefixes {
        visible.push(prefix.clone());
    }
    visible.sort();
    visible.dedup();

    // Namespace declarations (default first, then sorted prefixes).
    let mut decls: BTreeMap<String, String> = BTreeMap::new();
    for prefix in &visible {
        if let Some(uri) = scope.get(prefix) {
            if rendered.get(prefix) != Some(uri) {
                decls.insert(prefix.clone(), uri.clone());
                rendered.insert(prefix.clone(), uri.clone());
            }
        }
    }
    // Child scopes must start from this element's namespace declarations.
    for (prefix, uri) in &decls {
        if prefix.is_empty() {
            let _ = write!(out, " xmlns=\"{}\"", escape_c14n_attr(uri));
        } else {
            let _ = write!(out, " xmlns:{prefix}=\"{}\"", escape_c14n_attr(uri));
        }
    }

    let mut attrs: Vec<(String, String, String, String)> = element
        .attrs
        .iter()
        .filter(|(name, _)| name != "xmlns" && !name.starts_with("xmlns:"))
        .map(|(name, value)| {
            let ns = prefix_of(name)
                .and_then(|prefix| scope.get(prefix))
                .cloned()
                .unwrap_or_default();
            let local = local_name(name).to_string();
            (ns, local, name.clone(), value.clone())
        })
        .collect();
    attrs.sort_by(|a, b| (a.0.as_str(), a.1.as_str()).cmp(&(b.0.as_str(), b.1.as_str())));
    for (_, _, qualified, value) in attrs {
        let _ = write!(out, " {qualified}=\"{}\"", escape_c14n_attr(&value));
    }
    out.push('>');
    for child in &element.children {
        match child {
            XmlChild::Text(text) => out.push_str(&escape_c14n_text(text)),
            XmlChild::Element(child_element) => {
                if exclude_enveloped_signature && child_element.local_name() == "Signature" {
                    continue;
                }
                out.push_str(&canonicalize_element(
                    child_element,
                    &scope,
                    rendered,
                    exclude_enveloped_signature,
                    inclusive_prefixes,
                ));
            }
        }
    }
    let _ = write!(out, "</{}>", element.name);
    out
}

fn canonicalize_subtree(
    root: &XmlElement,
    path: &[&XmlElement],
    exclude_enveloped_signature: bool,
    inclusive_prefixes: &[String],
) -> String {
    let parent_scope = if path.len() > 1 {
        scope_from_path(&path[..path.len() - 1])
    } else {
        BTreeMap::new()
    };
    let target = path.last().copied().unwrap_or(root);
    let mut rendered = BTreeMap::new();
    canonicalize_element(
        target,
        &parent_scope,
        &mut rendered,
        exclude_enveloped_signature,
        inclusive_prefixes,
    )
}

// ---------------------------------------------------------------------------
// X.509 DER -> SubjectPublicKeyInfo -> RSA public key
// ---------------------------------------------------------------------------

fn der_read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let first_len = *input.get(1)?;
    let (length, header_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut length = 0usize;
        for byte in &input[2..2 + count] {
            length = (length << 8) | usize::from(*byte);
        }
        (length, 2 + count)
    };
    if input.len() < header_len + length {
        return None;
    }
    Some((
        tag,
        &input[header_len..header_len + length],
        &input[header_len + length..],
    ))
}

#[allow(clippy::type_complexity)]
fn parse_der_children(mut input: &[u8]) -> Option<Vec<(u8, &[u8], &[u8])>> {
    let mut children = Vec::new();
    while !input.is_empty() {
        let (tag, content, rest) = der_read_tlv(input)?;
        let full_len = input.len() - rest.len();
        let full = &input[..full_len];
        children.push((tag, content, full));
        input = rest;
    }
    Some(children)
}

/// Extract the DER `SubjectPublicKeyInfo` from a PEM X.509 certificate.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for malformed PEM/DER structure.
pub fn spki_from_pem_certificate(pem: &str) -> Result<Vec<u8>> {
    let begin = pem
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or_else(|| VaultError::Corrupt("certificate PEM lacks BEGIN block".to_string()))?;
    let after_begin = &pem[begin + "-----BEGIN CERTIFICATE-----".len()..];
    let end = after_begin
        .find("-----END CERTIFICATE-----")
        .ok_or_else(|| VaultError::Corrupt("certificate PEM lacks END block".to_string()))?;
    let der = base64_decode(&after_begin[..end])?;
    let (tag, cert_body, _) = der_read_tlv(&der)
        .ok_or_else(|| VaultError::Corrupt("certificate DER: truncated".to_string()))?;
    if tag != 0x30 {
        return Err(VaultError::Corrupt(
            "certificate DER is not a SEQUENCE".to_string(),
        ));
    }
    let cert_children = parse_der_children(cert_body)
        .ok_or_else(|| VaultError::Corrupt("certificate DER: malformed children".to_string()))?;
    let tbs = cert_children
        .first()
        .filter(|(tag, _, _)| *tag == 0x30)
        .ok_or_else(|| VaultError::Corrupt("certificate DER lacks tbsCertificate".to_string()))?;
    let tbs_children = parse_der_children(tbs.1)
        .ok_or_else(|| VaultError::Corrupt("tbsCertificate DER malformed".to_string()))?;
    let mut index = 0;
    if tbs_children.first().is_some_and(|(tag, _, _)| *tag == 0xa0) {
        index = 1;
    }
    // serialNumber, signature, issuer, validity, subject => SPKI.
    let spki_index = index + 5;
    let spki = tbs_children
        .get(spki_index)
        .filter(|(tag, _, _)| *tag == 0x30)
        .ok_or_else(|| {
            VaultError::Corrupt("certificate DER lacks subjectPublicKeyInfo".to_string())
        })?;
    Ok(spki.2.to_vec())
}

fn rsa_key_from_certificate_pem(pem: &str) -> Result<rsa::PublicKey> {
    use rsa::pkcs8::DecodePublicKey as _;
    let spki = spki_from_pem_certificate(pem)?;
    rsa::PublicKey::from_public_key_der(&spki)
        .map_err(|error| VaultError::Corrupt(format!("IdP certificate public key: {error}")))
}

fn parse_saml_time_ms(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    let (date, time) = trimmed
        .split_once('T')
        .ok_or_else(|| VaultError::Corrupt(format!("invalid SAML timestamp `{text}`")))?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| VaultError::Corrupt(format!("invalid SAML date `{text}`")))?;
    let month: i64 = date_parts
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| VaultError::Corrupt(format!("invalid SAML month `{text}`")))?;
    let day: i64 = date_parts
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| VaultError::Corrupt(format!("invalid SAML day `{text}`")))?;
    let time = time.trim_end_matches('Z');
    let time_part = time.split(['+', '-']).next().unwrap_or(time);
    let mut time_parts = time_part.split(':');
    let hour: i64 = time_parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let minute: i64 = time_parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let second_text = time_parts.next().unwrap_or("0");
    let second: f64 = second_text.parse().unwrap_or(0.0);
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second.floor() as i64;
    let ms = u64::try_from(secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000)
        + ((second.fract() * 1000.0).round() as u64);
    Ok(ms)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn inclusive_prefix_list(signed_info: &XmlElement) -> Vec<String> {
    let mut prefixes = Vec::new();
    for canonicalization in signed_info.descendants_named("CanonicalizationMethod") {
        if let Some(list) = canonicalization.attr("PrefixList") {
            for prefix in list.split_whitespace() {
                prefixes.push(prefix.to_string());
            }
        }
    }
    prefixes
}

struct SamlSignedData<'a> {
    signature: &'a XmlElement,
    signed_info: &'a XmlElement,
    signature_value: &'a XmlElement,
    references: Vec<&'a XmlElement>,
}

fn locate_saml_signature(root: &XmlElement) -> Result<SamlSignedData<'_>> {
    let signatures = root.descendants_named("Signature");
    if signatures.len() != 1 {
        return Err(VaultError::PolicyRefused(format!(
            "SAML response must carry exactly one XML signature (found {})",
            signatures.len()
        )));
    }
    let signature = signatures[0];
    let signed_info = signature
        .child("SignedInfo")
        .ok_or_else(|| VaultError::PolicyRefused("XML signature lacks SignedInfo".to_string()))?;
    let signature_value = signature.child("SignatureValue").ok_or_else(|| {
        VaultError::PolicyRefused("XML signature lacks SignatureValue".to_string())
    })?;
    let references = signed_info.children_named("Reference");
    if references.is_empty() {
        return Err(VaultError::PolicyRefused(
            "XML signature has no Reference".to_string(),
        ));
    }
    Ok(SamlSignedData {
        signature,
        signed_info,
        signature_value,
        references,
    })
}

fn verify_saml_signature(root: &XmlElement, saml: &SamlConfig) -> Result<()> {
    let signed = locate_saml_signature(root)?;
    let digest_methods: Vec<&XmlElement> = signed.signed_info.descendants_named("DigestMethod");
    for method in &digest_methods {
        let algorithm = method.attr("Algorithm").unwrap_or("");
        if algorithm != SIGNED_DIGEST_SHA256 {
            return Err(VaultError::PolicyRefused(format!(
                "unsupported SAML digest algorithm `{algorithm}`"
            )));
        }
    }
    let sig_method = signed
        .signed_info
        .child("SignatureMethod")
        .ok_or_else(|| VaultError::PolicyRefused("SignedInfo lacks SignatureMethod".to_string()))?;
    let algorithm = sig_method.attr("Algorithm").unwrap_or("");
    if algorithm != SIGNATURE_RSA_SHA256 {
        return Err(VaultError::PolicyRefused(format!(
            "unsupported SAML signature algorithm `{algorithm}` (rsa-sha256 required)"
        )));
    }
    let inclusive_prefixes = inclusive_prefix_list(signed.signed_info);
    for reference in &signed.references {
        let uri = reference.attr("URI").unwrap_or("");
        let id = uri.strip_prefix('#').ok_or_else(|| {
            VaultError::PolicyRefused("SAML Reference URI must be `#id`".to_string())
        })?;
        let mut target_path = Vec::new();
        let found = find_path(
            root,
            &|element| element.attr("ID") == Some(id) || element.attr("Id") == Some(id),
            &mut target_path,
        );
        if !found {
            return Err(VaultError::PolicyRefused(format!(
                "SAML signature reference `#{id}` does not match any element"
            )));
        }
        let transforms: Vec<String> = reference
            .child("Transforms")
            .map(|transforms| {
                transforms
                    .children_named("Transform")
                    .into_iter()
                    .filter_map(|transform| transform.attr("Algorithm").map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let exclude_enveloped = transforms.iter().any(|t| t == TRANSFORM_ENVELOPED);
        let canonical =
            canonicalize_subtree(root, &target_path, exclude_enveloped, &inclusive_prefixes);
        let digest = RsaSha256::digest(canonical.as_bytes());
        let expected = reference
            .child("DigestValue")
            .map(XmlElement::text)
            .unwrap_or_default();
        let expected_bytes = base64_decode(expected.trim())?;
        if !super::constant_time_eq(digest.as_slice(), &expected_bytes) {
            return Err(VaultError::PolicyRefused(
                "SAML assertion digest does not match signed reference".to_string(),
            ));
        }
    }
    // Canonicalize SignedInfo in the scope of its ancestors (Signature's parent).
    let mut signature_path = Vec::new();
    let found = find_path(
        root,
        &|element| std::ptr::eq(element, signed.signature),
        &mut signature_path,
    );
    if !found {
        return Err(VaultError::Corrupt(
            "SAML signature path vanished".to_string(),
        ));
    }
    let mut signed_info_path = signature_path;
    signed_info_path.push(signed.signed_info);
    let canonical_signed_info =
        canonicalize_subtree(root, &signed_info_path, false, &inclusive_prefixes);
    let signature_bytes = base64_decode(signed.signature_value.text().trim())?;
    let public = rsa_key_from_certificate_pem(&saml.certificate_pem)?;
    let digest = RsaSha256::digest(canonical_signed_info.as_bytes());
    public
        .verify(
            rsa::Pkcs1v15Sign::new::<RsaSha256>(),
            digest.as_slice(),
            &signature_bytes,
        )
        .map_err(|_| {
            VaultError::PolicyRefused("SAML XML signature verification failed".to_string())
        })?;
    Ok(())
}

fn saml_attributes(assertion: &XmlElement) -> BTreeMap<String, Vec<String>> {
    let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for statement in assertion.descendants_named("AttributeStatement") {
        for attribute in statement.children_named("Attribute") {
            let Some(name) = attribute
                .attr("Name")
                .or_else(|| attribute.attr("FriendlyName"))
            else {
                continue;
            };
            let values: Vec<String> = attribute
                .children_named("AttributeValue")
                .into_iter()
                .map(|value| value.text().trim().to_string())
                .collect();
            attributes
                .entry(name.to_string())
                .or_default()
                .extend(values);
        }
    }
    attributes
}

fn attribute_by_name<'a>(
    attributes: &'a BTreeMap<String, Vec<String>>,
    wanted: &str,
) -> Option<&'a Vec<String>> {
    if let Some(values) = attributes.get(wanted) {
        return Some(values);
    }
    let wanted_lower = wanted.to_ascii_lowercase();
    for (name, values) in attributes {
        let local = local_name(name).to_ascii_lowercase();
        if local == wanted_lower || name.eq_ignore_ascii_case(wanted) {
            return Some(values);
        }
    }
    attributes.iter().find_map(|(name, values)| {
        let local = local_name(name).to_ascii_lowercase();
        if local.ends_with(&format!("/{wanted_lower}")) || local == wanted_lower {
            Some(values)
        } else {
            None
        }
    })
}

/// Complete a SAML login from the HTTP-POST `SAMLResponse` and
/// `RelayState` values. Verifies the XML signature, reference digest,
/// conditions/audience/recipient/timestamps, provisions the SCIM user,
/// and creates a session. Every outcome is audited.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] for any validation failure and
/// [`VaultError::PathNotFound`] for an unknown `IdP`.
pub fn saml_complete_login(
    vault_dir: &Path,
    idp_name: &str,
    saml_response_b64: &str,
    relay_state: &str,
    now_ms: u64,
) -> Result<SsoLoginResult> {
    let result =
        saml_complete_login_inner(vault_dir, idp_name, saml_response_b64, relay_state, now_ms);
    match &result {
        Ok(login) => audit_login(
            vault_dir,
            &login.email,
            login.tenant.as_deref(),
            idp_name,
            "success",
            None,
            now_ms,
        ),
        Err(error) => audit_login(
            vault_dir,
            "anonymous",
            None,
            idp_name,
            "failure",
            Some(&error.to_string()),
            now_ms,
        ),
    }
    result
}

#[allow(clippy::too_many_lines)]
fn saml_complete_login_inner(
    vault_dir: &Path,
    idp_name: &str,
    saml_response_b64: &str,
    relay_state: &str,
    now_ms: u64,
) -> Result<SsoLoginResult> {
    if saml_response_b64.trim().is_empty() || relay_state.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "SAML ACS requires SAMLResponse and RelayState".to_string(),
        ));
    }
    let config = AdminConfig::load(vault_dir)?;
    let Some(IdpConfig::Saml(saml)) = config.idps.get(idp_name) else {
        return Err(VaultError::PathNotFound(format!(
            "SAML identity provider `{idp_name}` not found"
        )));
    };
    let mut pending = load_pending(vault_dir, now_ms)?;
    let position = pending
        .saml
        .iter()
        .position(|entry| entry.relay_state == relay_state && entry.idp == idp_name);
    let Some(position) = position else {
        return Err(VaultError::PolicyRefused(
            "unknown or expired SAML RelayState".to_string(),
        ));
    };
    let entry = pending.saml.remove(position);
    save_pending(vault_dir, &pending)?;
    let raw_xml_bytes = base64_decode(saml_response_b64)?;
    let xml = String::from_utf8(raw_xml_bytes)
        .map_err(|_| VaultError::Corrupt("SAMLResponse is not UTF-8".to_string()))?;
    let root = parse_xml(&xml)?;
    if root.local_name() != "Response" {
        return Err(VaultError::PolicyRefused(
            "SAMLResponse root element must be Response".to_string(),
        ));
    }
    let in_response_to = root.attr("InResponseTo").unwrap_or("");
    if in_response_to != entry.request_id {
        return Err(VaultError::PolicyRefused(
            "SAML Response InResponseTo does not match the pending request".to_string(),
        ));
    }
    if let Some(destination) = root.attr("Destination") {
        if destination != entry.acs_url {
            return Err(VaultError::PolicyRefused(
                "SAML Response Destination does not match the ACS URL".to_string(),
            ));
        }
    }
    let status_code = root
        .child("Status")
        .and_then(|status| status.child("StatusCode"))
        .and_then(|code| code.attr("Value"))
        .unwrap_or("");
    if !status_code.ends_with(":Success") {
        return Err(VaultError::PolicyRefused(format!(
            "SAML Response status is not success: `{status_code}`"
        )));
    }
    let assertions = root.children_named("Assertion");
    if assertions.len() != 1 {
        return Err(VaultError::PolicyRefused(format!(
            "SAML Response must contain exactly one Assertion (found {})",
            assertions.len()
        )));
    }
    let assertion = assertions[0];
    verify_saml_signature(&root, saml)?;

    // Issuer.
    let issuer = root
        .child("Issuer")
        .or_else(|| assertion.child("Issuer"))
        .map(XmlElement::text)
        .unwrap_or_default();
    if issuer.trim() != saml.entity_id.trim() {
        return Err(VaultError::PolicyRefused(format!(
            "SAML Issuer `{issuer}` does not match configured entity_id `{}`",
            saml.entity_id
        )));
    }
    let skew_ms = saml.clock_skew_secs.saturating_mul(1000);
    // Conditions: time window + audience.
    let conditions = assertion
        .child("Conditions")
        .ok_or_else(|| VaultError::PolicyRefused("SAML Assertion lacks Conditions".to_string()))?;
    if let Some(not_before) = conditions.attr("NotBefore") {
        let ms = parse_saml_time_ms(not_before)?;
        if now_ms.saturating_add(skew_ms) < ms {
            return Err(VaultError::PolicyRefused(
                "SAML Assertion is not valid yet (NotBefore)".to_string(),
            ));
        }
    }
    if let Some(not_on_or_after) = conditions.attr("NotOnOrAfter") {
        let ms = parse_saml_time_ms(not_on_or_after)?;
        if now_ms >= ms.saturating_add(skew_ms) {
            return Err(VaultError::PolicyRefused(
                "SAML Assertion has expired (NotOnOrAfter)".to_string(),
            ));
        }
    }
    let audiences = conditions
        .descendants_named("Audience")
        .into_iter()
        .map(|element| element.text().trim().to_string())
        .collect::<Vec<_>>();
    if !audiences.iter().any(|aud| aud == saml.sp_entity_id.trim()) {
        return Err(VaultError::PolicyRefused(
            "SAML Assertion audience does not include this SP entityID".to_string(),
        ));
    }
    // Subject confirmation: recipient + NotOnOrAfter.
    let confirmations = assertion.descendants_named("SubjectConfirmationData");
    if !confirmations.is_empty() {
        let mut valid = false;
        for confirmation in &confirmations {
            let recipient_ok = confirmation
                .attr("Recipient")
                .is_none_or(|recipient| recipient == entry.acs_url);
            let not_after_ok = match confirmation.attr("NotOnOrAfter") {
                Some(value) => {
                    let ms = parse_saml_time_ms(value)?;
                    now_ms < ms.saturating_add(skew_ms)
                }
                None => true,
            };
            if recipient_ok && not_after_ok {
                valid = true;
                break;
            }
        }
        if !valid {
            return Err(VaultError::PolicyRefused(
                "SAML SubjectConfirmationData is not valid for this recipient/time".to_string(),
            ));
        }
    }
    let name_id = assertion
        .descendants_named("NameID")
        .first()
        .map(|element| element.text().trim().to_string())
        .unwrap_or_default();
    let attributes = saml_attributes(assertion);
    let email = attribute_by_name(&attributes, &saml.email_attribute)
        .and_then(|values| values.first().cloned())
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            if name_id.contains('@') {
                Some(name_id.clone())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            VaultError::PolicyRefused(format!(
                "SAML Assertion lacks the `{}` attribute or an email NameID",
                saml.email_attribute
            ))
        })?;
    let groups = attribute_by_name(&attributes, &saml.groups_attribute)
        .cloned()
        .unwrap_or_default();
    let display_name = attribute_by_name(&attributes, "displayName")
        .and_then(|values| values.first().cloned())
        .unwrap_or_else(|| email.clone());
    complete_login_identity(
        vault_dir,
        idp_name,
        saml.tenant.as_deref(),
        (!name_id.is_empty()).then_some(name_id.as_str()),
        &email,
        &display_name,
        &groups,
        &saml.default_roles,
        &saml.role_map,
        saml.mfa_required,
        now_ms,
    )
}

/// Encode a base64url JWT payload/header for test fixtures (no signature).
#[must_use]
pub fn base64url_json(value: &Value) -> String {
    base64url_encode(value.to_string().as_bytes())
}
