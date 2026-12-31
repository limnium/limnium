//! SCIM 2.0 user and group provisioning (`/scim/v2/Users`,
//! `/scim/v2/Groups`) with per-tenant isolation, filtering, PATCH
//! support, and RFC 7644 error payloads (#303).
//!
//! The store is `<vault>/admin/scim.json`: `{ "tenants": { "<tenant>":
//! { "users": [...], "groups": [...] } } }`. Users are keyed by SCIM id
//! and `userName` is unique case-insensitively within a tenant. Groups
//! reference users by id; user `groups` are derived on read.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{admin_dir, load_json_or, save_json, SCIM_FILE};

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// SCIM 2.0 error with status and optional `scimType`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimError {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scim_type: Option<String>,
    pub detail: String,
}

impl ScimError {
    #[must_use]
    pub fn new(status: u16, scim_type: Option<&str>, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type: scim_type.map(str::to_string),
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(404, None, detail)
    }

    #[must_use]
    pub fn invalid_value(detail: impl Into<String>) -> Self {
        Self::new(400, Some("invalidValue"), detail)
    }

    #[must_use]
    pub fn invalid_filter(detail: impl Into<String>) -> Self {
        Self::new(400, Some("invalidFilter"), detail)
    }

    #[must_use]
    pub fn uniqueness(detail: impl Into<String>) -> Self {
        Self::new(409, Some("uniqueness"), detail)
    }

    #[must_use]
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(400, None, detail)
    }

    /// RFC 7644 error payload.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut payload = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.to_string(),
            "detail": self.detail,
        });
        if let Some(scim_type) = &self.scim_type {
            payload["scimType"] = Value::String(scim_type.clone());
        }
        payload
    }
}

impl std::fmt::Display for ScimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SCIM {}: {}", self.status, self.detail)
    }
}

impl std::error::Error for ScimError {}

impl From<crate::error::VaultError> for ScimError {
    fn from(error: crate::error::VaultError) -> Self {
        Self::new(500, None, error.to_string())
    }
}

fn user_schemas() -> Vec<String> {
    vec![USER_SCHEMA.to_string()]
}

fn group_schemas() -> Vec<String> {
    vec![GROUP_SCHEMA.to_string()]
}

fn default_true() -> bool {
    true
}

/// SCIM `name` object.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimName {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub given_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub family_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
}

/// SCIM `emails` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimEmail {
    pub value: String,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default)]
    pub primary: bool,
}

/// SCIM group reference on a user.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupRef {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(default, rename = "$ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// SCIM resource metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimMeta {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_modified: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
}

/// SCIM 2.0 `User` resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUser {
    #[serde(default = "user_schemas")]
    pub schemas: Vec<String>,
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ScimName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<ScimEmail>,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<ScimGroupRef>,
    #[serde(default)]
    pub meta: ScimMeta,
}

impl ScimUser {
    /// Primary email (the primary entry, or the first email).
    #[must_use]
    pub fn primary_email(&self) -> Option<&str> {
        self.emails
            .iter()
            .find(|email| email.primary)
            .or_else(|| self.emails.first())
            .map(|email| email.value.as_str())
    }
}

/// SCIM group member reference.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimMember {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(default, rename = "$ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// SCIM 2.0 `Group` resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroup {
    #[serde(default = "group_schemas")]
    pub schemas: Vec<String>,
    #[serde(default)]
    pub id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<ScimMember>,
    #[serde(default)]
    pub meta: ScimMeta,
}

/// One SCIM PATCH operation (`Op`/`op`, `path`, `value`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimPatchOperation {
    #[serde(rename = "op", alias = "Op")]
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

/// SCIM PATCH request body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimPatchRequest {
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default, rename = "Operations")]
    pub operations: Vec<ScimPatchOperation>,
}

/// SCIM list response (`ListResponse`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimListResponse<T: Serialize> {
    pub schemas: Vec<String>,
    pub total_results: usize,
    pub start_index: usize,
    pub items_per_page: usize,
    #[serde(rename = "Resources")]
    pub resources: Vec<T>,
}

/// Per-tenant SCIM store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimStore {
    #[serde(default)]
    pub users: Vec<ScimUser>,
    #[serde(default)]
    pub groups: Vec<ScimGroup>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ScimDatabase {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    tenants: BTreeMap<String, ScimStore>,
}

fn store_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(SCIM_FILE)
}

fn load_database(vault_dir: &Path) -> Result<ScimDatabase, ScimError> {
    let mut database: ScimDatabase =
        load_json_or(&store_path(vault_dir), ScimDatabase::default()).map_err(ScimError::from)?;
    database.version = 1;
    Ok(database)
}

fn save_database(vault_dir: &Path, database: &ScimDatabase) -> Result<(), ScimError> {
    save_json(&store_path(vault_dir), database).map_err(ScimError::from)
}

fn normalize_tenant(tenant: Option<&str>) -> &str {
    tenant.unwrap_or(super::DEFAULT_TENANT)
}

fn version_for<T: Serialize>(resource: &T) -> String {
    let bytes = serde_json::to_vec(resource).unwrap_or_default();
    let hash = super::sha256_hex(&bytes);
    format!("W/\"{}\"", &hash[..16])
}

fn user_location(id: &str) -> String {
    format!("/scim/v2/Users/{id}")
}

fn group_location(id: &str) -> String {
    format!("/scim/v2/Groups/{id}")
}

fn refresh_user_meta(user: &mut ScimUser, created_ms: u64, modified_ms: u64) {
    user.schemas = user_schemas();
    user.meta.resource_type = "User".to_string();
    if user.meta.created.is_empty() {
        user.meta.created = crate::civil_time::iso8601_utc(created_ms);
    }
    user.meta.last_modified = crate::civil_time::iso8601_utc(modified_ms);
    user.meta.location = user_location(&user.id);
    let mut for_hash = user.clone();
    for_hash.meta.version.clear();
    user.meta.version = version_for(&for_hash);
}

fn refresh_group_meta(group: &mut ScimGroup, created_ms: u64, modified_ms: u64) {
    group.schemas = group_schemas();
    group.meta.resource_type = "Group".to_string();
    if group.meta.created.is_empty() {
        group.meta.created = crate::civil_time::iso8601_utc(created_ms);
    }
    group.meta.last_modified = crate::civil_time::iso8601_utc(modified_ms);
    group.meta.location = group_location(&group.id);
    let mut for_hash = group.clone();
    for_hash.meta.version.clear();
    group.meta.version = version_for(&for_hash);
}

fn decode_time_ms(iso: &str) -> u64 {
    let trimmed = iso.trim();
    let (date, time) = trimmed.split_once('T').unwrap_or((trimmed, "00:00:00"));
    let mut date_parts = date.split('-');
    let year: i64 = date_parts
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1970);
    let month: i64 = date_parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
    let day: i64 = date_parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
    let time = time.trim_end_matches('Z');
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let minute: i64 = time_parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let second: i64 = time_parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second;
    u64::try_from(secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000)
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

/// Filter expression parsed from the SCIM `filter` query parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimFilter {
    pub attribute: String,
    pub operator: String,
    pub value: String,
}

impl ScimFilter {
    /// Parse one simple `attribute op value` expression. Supports `eq`,
    /// `ne`, `co`, `sw`, `ew`, `pr` (with `and`/`or` rejected as
    /// unsupported by the simple parser).
    ///
    /// # Errors
    ///
    /// Returns a SCIM `invalidFilter` error for malformed filters.
    pub fn parse(text: &str) -> Result<Self, ScimError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(ScimError::invalid_filter("empty filter"));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(" and ") || lower.contains(" or ") || trimmed.contains('(') {
            return Err(ScimError::invalid_filter(
                "compound filters are not supported by this endpoint",
            ));
        }
        let mut parts = trimmed.splitn(3, char::is_whitespace);
        let attribute = parts.next().unwrap_or("").trim().to_string();
        let operator = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let raw_value = parts.next().unwrap_or("").trim();
        if attribute.is_empty()
            || !matches!(operator.as_str(), "eq" | "ne" | "co" | "sw" | "ew" | "pr")
        {
            return Err(ScimError::invalid_filter(format!(
                "invalid filter `{text}` (expected: attribute eq \"value\")"
            )));
        }
        let value = if operator == "pr" {
            String::new()
        } else if let Some(inner) = raw_value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
        {
            inner.replace("\\\"", "\"")
        } else if raw_value.eq_ignore_ascii_case("true") || raw_value.eq_ignore_ascii_case("false")
        {
            raw_value.to_ascii_lowercase()
        } else {
            return Err(ScimError::invalid_filter(format!(
                "filter value must be quoted or boolean: `{raw_value}`"
            )));
        };
        Ok(Self {
            attribute: attribute.to_ascii_lowercase(),
            operator,
            value,
        })
    }

    fn matches_text(&self, candidate: Option<&str>) -> bool {
        let candidate = candidate.unwrap_or("");
        let candidate = candidate.to_ascii_lowercase();
        let value = self.value.to_ascii_lowercase();
        match self.operator.as_str() {
            "eq" => candidate == value,
            "ne" => candidate != value,
            "co" => candidate.contains(&value),
            "sw" => candidate.starts_with(&value),
            "ew" => candidate.ends_with(&value),
            "pr" => !candidate.is_empty(),
            _ => false,
        }
    }

    fn matches_bool(&self, candidate: bool) -> bool {
        let expected = self.value == "true";
        match self.operator.as_str() {
            "eq" => candidate == expected,
            "ne" => candidate != expected,
            "pr" => true,
            _ => false,
        }
    }
}

fn user_matches(user: &ScimUser, filter: &ScimFilter) -> bool {
    match filter.attribute.as_str() {
        "username" => filter.matches_text(Some(&user.user_name)),
        "displayname" => filter.matches_text(user.display_name.as_deref()),
        "externalid" => filter.matches_text(user.external_id.as_deref()),
        "active" => filter.matches_bool(user.active),
        "id" => filter.matches_text(Some(&user.id)),
        "emails.value" => user
            .emails
            .iter()
            .any(|email| filter.matches_text(Some(&email.value))),
        "name.givenname" => {
            filter.matches_text(user.name.as_ref().map(|name| name.given_name.as_str()))
        }
        "name.familyname" => {
            filter.matches_text(user.name.as_ref().map(|name| name.family_name.as_str()))
        }
        _ => false,
    }
}

fn group_matches(group: &ScimGroup, filter: &ScimFilter) -> bool {
    match filter.attribute.as_str() {
        "displayname" => filter.matches_text(Some(&group.display_name)),
        "id" => filter.matches_text(Some(&group.id)),
        "members.value" => group
            .members
            .iter()
            .any(|member| filter.matches_text(Some(&member.value))),
        _ => false,
    }
}

fn paginate<T: Clone>(
    items: &[T],
    start_index: Option<usize>,
    count: Option<usize>,
) -> (Vec<T>, usize, usize) {
    let total = items.len();
    let start = start_index.unwrap_or(1).max(1);
    let offset = start.saturating_sub(1).min(total);
    let remaining = items.len() - offset;
    let limit = count.unwrap_or(remaining);
    let page = items[offset..offset + limit.min(remaining)].to_vec();
    (page, total, start)
}

fn list_response<T: Serialize + Clone>(
    items: Vec<T>,
    total: usize,
    start: usize,
) -> ScimListResponse<T> {
    let items_per_page = items.len();
    ScimListResponse {
        schemas: vec![LIST_SCHEMA.to_string()],
        total_results: total,
        start_index: start,
        items_per_page,
        resources: items,
    }
}

fn validate_user_input(input: &ScimUser) -> Result<(), ScimError> {
    if input.user_name.trim().is_empty() {
        return Err(ScimError::invalid_value("userName is required"));
    }
    if input.user_name.len() > 256 {
        return Err(ScimError::invalid_value("userName is too long"));
    }
    if input
        .emails
        .iter()
        .any(|email| email.value.trim().is_empty())
    {
        return Err(ScimError::invalid_value("email value must not be empty"));
    }
    Ok(())
}

fn tenant_store_mut<'a>(database: &'a mut ScimDatabase, tenant: &str) -> &'a mut ScimStore {
    database.tenants.entry(tenant.to_string()).or_default()
}

fn derive_user_groups(store: &ScimStore, user_id: &str) -> Vec<ScimGroupRef> {
    store
        .groups
        .iter()
        .filter(|group| group.members.iter().any(|member| member.value == user_id))
        .map(|group| ScimGroupRef {
            value: group.id.clone(),
            display: Some(group.display_name.clone()),
            reference: Some(group_location(&group.id)),
        })
        .collect()
}

fn hydrate_user(store: &ScimStore, user: &ScimUser) -> ScimUser {
    let mut hydrated = user.clone();
    hydrated.groups = derive_user_groups(store, &user.id);
    hydrated
}

/// Create a SCIM user in `tenant`.
///
/// # Errors
///
/// Returns SCIM 400/409 errors for invalid or duplicate users.
pub fn create_user(
    vault_dir: &Path,
    tenant: Option<&str>,
    input: &ScimUser,
    now_ms: u64,
) -> Result<ScimUser, ScimError> {
    validate_user_input(input)?;
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let name_lower = input.user_name.to_ascii_lowercase();
    if store
        .users
        .iter()
        .any(|user| user.user_name.to_ascii_lowercase() == name_lower)
    {
        return Err(ScimError::uniqueness(format!(
            "userName `{}` already exists",
            input.user_name
        )));
    }
    let mut user = input.clone();
    user.id = super::random_id("u-").map_err(ScimError::from)?;
    user.meta = ScimMeta::default();
    user.groups.clear();
    refresh_user_meta(&mut user, now_ms, now_ms);
    store.users.push(user.clone());
    let hydrated = hydrate_user(store, &user);
    save_database(vault_dir, &database)?;
    Ok(hydrated)
}

/// List users with optional SCIM filter and pagination.
///
/// # Errors
///
/// Returns SCIM 400/500 errors.
pub fn list_users(
    vault_dir: &Path,
    tenant: Option<&str>,
    filter: Option<&str>,
    start_index: Option<usize>,
    count: Option<usize>,
) -> Result<ScimListResponse<ScimUser>, ScimError> {
    let parsed = filter.map(ScimFilter::parse).transpose()?;
    let database = load_database(vault_dir)?;
    let store = database
        .tenants
        .get(normalize_tenant(tenant))
        .cloned()
        .unwrap_or_default();
    let mut users: Vec<ScimUser> = store
        .users
        .iter()
        .filter(|user| {
            parsed
                .as_ref()
                .is_none_or(|filter| user_matches(user, filter))
        })
        .map(|user| hydrate_user(&store, user))
        .collect();
    users.sort_by(|a, b| a.user_name.cmp(&b.user_name));
    let (page, total, start) = paginate(&users, start_index, count);
    Ok(list_response(page, total, start))
}

/// Fetch one user by id.
///
/// # Errors
///
/// Returns a SCIM 404 when absent.
pub fn get_user(vault_dir: &Path, tenant: Option<&str>, id: &str) -> Result<ScimUser, ScimError> {
    let database = load_database(vault_dir)?;
    let store = database
        .tenants
        .get(normalize_tenant(tenant))
        .cloned()
        .unwrap_or_default();
    store
        .users
        .iter()
        .find(|user| user.id == id)
        .map(|user| hydrate_user(&store, user))
        .ok_or_else(|| ScimError::not_found(format!("User {id} not found")))
}

/// Find a user by `userName` (case-insensitive).
///
/// # Errors
///
/// Returns SCIM 404 when absent.
pub fn find_user_by_name(
    vault_dir: &Path,
    tenant: Option<&str>,
    user_name: &str,
) -> Result<ScimUser, ScimError> {
    let database = load_database(vault_dir)?;
    let store = database
        .tenants
        .get(normalize_tenant(tenant))
        .cloned()
        .unwrap_or_default();
    let lower = user_name.to_ascii_lowercase();
    store
        .users
        .iter()
        .find(|user| user.user_name.to_ascii_lowercase() == lower)
        .map(|user| hydrate_user(&store, user))
        .ok_or_else(|| ScimError::not_found(format!("User {user_name} not found")))
}

/// Replace one user (PUT semantics; id and creation metadata preserved).
///
/// # Errors
///
/// Returns SCIM 400/404/409 errors.
pub fn replace_user(
    vault_dir: &Path,
    tenant: Option<&str>,
    id: &str,
    input: &ScimUser,
    now_ms: u64,
) -> Result<ScimUser, ScimError> {
    validate_user_input(input)?;
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let name_lower = input.user_name.to_ascii_lowercase();
    if store
        .users
        .iter()
        .any(|user| user.id != id && user.user_name.to_ascii_lowercase() == name_lower)
    {
        return Err(ScimError::uniqueness(format!(
            "userName `{}` already exists",
            input.user_name
        )));
    }
    let Some(position) = store.users.iter().position(|user| user.id == id) else {
        return Err(ScimError::not_found(format!("User {id} not found")));
    };
    let created_ms = decode_time_ms(&store.users[position].meta.created);
    let mut user = input.clone();
    user.id = id.to_string();
    user.meta = ScimMeta {
        created: store.users[position].meta.created.clone(),
        ..ScimMeta::default()
    };
    user.groups.clear();
    refresh_user_meta(&mut user, created_ms, now_ms);
    store.users[position] = user.clone();
    let hydrated = hydrate_user(store, &user);
    save_database(vault_dir, &database)?;
    Ok(hydrated)
}

fn require_string(value: &Value, what: &str) -> Result<String, ScimError> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| ScimError::invalid_value(format!("{what} must be a string")))
}

#[allow(clippy::too_many_lines)]
fn apply_user_attribute(
    user: &mut ScimUser,
    path: &str,
    op: &str,
    value: Option<&Value>,
) -> Result<(), ScimError> {
    let normalized = path.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "active" => match op {
            "replace" | "add" => {
                let flag = value
                    .and_then(Value::as_bool)
                    .ok_or_else(|| ScimError::invalid_value("active must be a boolean"))?;
                user.active = flag;
            }
            "remove" => user.active = false,
            _ => {
                return Err(ScimError::invalid_value(format!(
                    "unsupported PATCH op `{op}`"
                )))
            }
        },
        "displayname" => match op {
            "replace" | "add" => {
                user.display_name = Some(require_string(
                    value.ok_or_else(|| ScimError::invalid_value("displayName needs a value"))?,
                    "displayName",
                )?);
            }
            "remove" => user.display_name = None,
            _ => {
                return Err(ScimError::invalid_value(format!(
                    "unsupported PATCH op `{op}`"
                )))
            }
        },
        "externalid" => match op {
            "replace" | "add" => {
                user.external_id = Some(require_string(
                    value.ok_or_else(|| ScimError::invalid_value("externalId needs a value"))?,
                    "externalId",
                )?);
            }
            "remove" => user.external_id = None,
            _ => {
                return Err(ScimError::invalid_value(format!(
                    "unsupported PATCH op `{op}`"
                )))
            }
        },
        "username" => match op {
            "replace" => {
                let name = require_string(
                    value.ok_or_else(|| ScimError::invalid_value("userName needs a value"))?,
                    "userName",
                )?;
                if name.trim().is_empty() {
                    return Err(ScimError::invalid_value("userName must not be empty"));
                }
                user.user_name = name;
            }
            _ => {
                return Err(ScimError::invalid_value("userName supports only replace"));
            }
        },
        "name.givenname" => {
            let name = user.name.get_or_insert_with(ScimName::default);
            match op {
                "replace" | "add" => {
                    name.given_name = require_string(
                        value.ok_or_else(|| ScimError::invalid_value("givenName needs a value"))?,
                        "name.givenName",
                    )?;
                }
                "remove" => name.given_name.clear(),
                _ => {
                    return Err(ScimError::invalid_value(format!(
                        "unsupported PATCH op `{op}`"
                    )))
                }
            }
        }
        "name.familyname" => {
            let name = user.name.get_or_insert_with(ScimName::default);
            match op {
                "replace" | "add" => {
                    name.family_name = require_string(
                        value
                            .ok_or_else(|| ScimError::invalid_value("familyName needs a value"))?,
                        "name.familyName",
                    )?;
                }
                "remove" => name.family_name.clear(),
                _ => {
                    return Err(ScimError::invalid_value(format!(
                        "unsupported PATCH op `{op}`"
                    )))
                }
            }
        }
        "name.formatted" => {
            let name = user.name.get_or_insert_with(ScimName::default);
            match op {
                "replace" | "add" => {
                    name.formatted = Some(require_string(
                        value.ok_or_else(|| ScimError::invalid_value("formatted needs a value"))?,
                        "name.formatted",
                    )?);
                }
                "remove" => name.formatted = None,
                _ => {
                    return Err(ScimError::invalid_value(format!(
                        "unsupported PATCH op `{op}`"
                    )))
                }
            }
        }
        "emails" => {
            match op {
                "replace" | "add" => {
                    let items = value
                        .and_then(Value::as_array)
                        .ok_or_else(|| ScimError::invalid_value("emails must be an array"))?;
                    let mut emails = Vec::new();
                    for item in items {
                        emails.push(serde_json::from_value::<ScimEmail>(item.clone()).map_err(
                            |error| ScimError::invalid_value(format!("emails: {error}")),
                        )?);
                    }
                    user.emails = emails;
                }
                "remove" => user.emails.clear(),
                _ => {
                    return Err(ScimError::invalid_value(format!(
                        "unsupported PATCH op `{op}`"
                    )))
                }
            }
        }
        other => {
            return Err(ScimError::invalid_value(format!(
                "unsupported PATCH path `{other}` on User"
            )));
        }
    }
    Ok(())
}

/// Apply a SCIM PATCH to a user.
///
/// # Errors
///
/// Returns SCIM 400/404/409 errors.
pub fn patch_user(
    vault_dir: &Path,
    tenant: Option<&str>,
    id: &str,
    operations: &[ScimPatchOperation],
    now_ms: u64,
) -> Result<ScimUser, ScimError> {
    if operations.is_empty() {
        return Err(ScimError::invalid_value(
            "PATCH needs at least one operation",
        ));
    }
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let Some(position) = store.users.iter().position(|user| user.id == id) else {
        return Err(ScimError::not_found(format!("User {id} not found")));
    };
    let created_ms = decode_time_ms(&store.users[position].meta.created);
    let mut user = store.users[position].clone();
    for operation in operations {
        let op = operation.op.trim().to_ascii_lowercase();
        if !matches!(op.as_str(), "add" | "replace" | "remove") {
            return Err(ScimError::invalid_value(format!(
                "unsupported PATCH op `{}`",
                operation.op
            )));
        }
        match (&operation.path, &operation.value) {
            (Some(path), value) => apply_user_attribute(&mut user, path, &op, value.as_ref())?,
            (None, Some(Value::Object(map))) => {
                for (key, value) in map {
                    apply_user_attribute(&mut user, key, &op, Some(value))?;
                }
            }
            (None, Some(Value::String(key))) if op == "remove" => {
                apply_user_attribute(&mut user, key, &op, None)?;
            }
            (None, _) => {
                return Err(ScimError::invalid_value(
                    "PATCH operation with no path needs an object value",
                ));
            }
        }
    }
    validate_user_input(&user)?;
    let name_lower = user.user_name.to_ascii_lowercase();
    let duplicate = store
        .users
        .iter()
        .any(|other| other.id != id && other.user_name.to_ascii_lowercase() == name_lower);
    if duplicate {
        return Err(ScimError::uniqueness(format!(
            "userName `{}` already exists",
            user.user_name
        )));
    }
    user.groups.clear();
    refresh_user_meta(&mut user, created_ms, now_ms);
    store.users[position] = user.clone();
    let hydrated = hydrate_user(store, &user);
    save_database(vault_dir, &database)?;
    Ok(hydrated)
}

/// Delete a user and remove it from every group.
///
/// # Errors
///
/// Returns SCIM 404 when absent.
pub fn delete_user(vault_dir: &Path, tenant: Option<&str>, id: &str) -> Result<(), ScimError> {
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let before = store.users.len();
    store.users.retain(|user| user.id != id);
    if store.users.len() == before {
        return Err(ScimError::not_found(format!("User {id} not found")));
    }
    for group in &mut store.groups {
        group.members.retain(|member| member.value != id);
    }
    save_database(vault_dir, &database)
}

/// Provision or refresh a user from SSO claims and return the stored user.
/// Existing users keep their `id`, `active` flag, and custom fields.
///
/// # Errors
///
/// Returns SCIM validation/storage errors.
pub fn upsert_from_sso(
    vault_dir: &Path,
    tenant: Option<&str>,
    external_id: Option<&str>,
    user_name: &str,
    display_name: Option<&str>,
    email: Option<&str>,
    now_ms: u64,
) -> Result<(ScimUser, bool), ScimError> {
    let tenant_key = normalize_tenant(tenant);
    let database = load_database(vault_dir)?;
    let existing = database
        .tenants
        .get(tenant_key)
        .and_then(|store| {
            store.users.iter().find(|user| {
                external_id
                    .filter(|ext| !ext.is_empty())
                    .is_some_and(|ext| user.external_id.as_deref() == Some(ext))
                    || user.user_name.eq_ignore_ascii_case(user_name)
            })
        })
        .cloned();
    if let Some(mut user) = existing {
        let mut changed = false;
        if let Some(display) = display_name {
            if user.display_name.as_deref() != Some(display) {
                user.display_name = Some(display.to_string());
                changed = true;
            }
        }
        if let Some(email) = email {
            let has_email = user
                .emails
                .iter()
                .any(|entry| entry.value.eq_ignore_ascii_case(email));
            if !has_email {
                user.emails.push(ScimEmail {
                    value: email.to_string(),
                    kind: Some("work".to_string()),
                    primary: true,
                });
                changed = true;
            }
        }
        let id = user.id.clone();
        if changed {
            let tenant = normalize_tenant(tenant);
            let mut database = load_database(vault_dir)?;
            let store = tenant_store_mut(&mut database, tenant);
            if let Some(position) = store.users.iter().position(|candidate| candidate.id == id) {
                let created_ms = decode_time_ms(&store.users[position].meta.created);
                refresh_user_meta(&mut user, created_ms, now_ms);
                store.users[position] = user.clone();
                save_database(vault_dir, &database)?;
            }
        }
        let database = load_database(vault_dir)?;
        let store = database
            .tenants
            .get(tenant_key)
            .cloned()
            .unwrap_or_default();
        let hydrated = hydrate_user(&store, &user);
        return Ok((hydrated, false));
    }
    let mut input = ScimUser {
        schemas: user_schemas(),
        id: String::new(),
        external_id: external_id.map(str::to_string),
        user_name: user_name.to_string(),
        display_name: display_name.map(str::to_string),
        name: None,
        emails: email.map_or_else(Vec::new, |value| {
            vec![ScimEmail {
                value: value.to_string(),
                kind: Some("work".to_string()),
                primary: true,
            }]
        }),
        active: true,
        groups: Vec::new(),
        meta: ScimMeta::default(),
    };
    input.active = true;
    let created = create_user(vault_dir, Some(tenant_key), &input, now_ms)?;
    Ok((created, true))
}

fn validate_group_input(input: &ScimGroup) -> Result<(), ScimError> {
    if input.display_name.trim().is_empty() {
        return Err(ScimError::invalid_value("displayName is required"));
    }
    Ok(())
}

/// Create a SCIM group in `tenant`.
///
/// # Errors
///
/// Returns SCIM 400/409 errors; members must reference existing users.
pub fn create_group(
    vault_dir: &Path,
    tenant: Option<&str>,
    input: &ScimGroup,
    now_ms: u64,
) -> Result<ScimGroup, ScimError> {
    validate_group_input(input)?;
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let display_lower = input.display_name.to_ascii_lowercase();
    if store
        .groups
        .iter()
        .any(|group| group.display_name.to_ascii_lowercase() == display_lower)
    {
        return Err(ScimError::uniqueness(format!(
            "displayName `{}` already exists",
            input.display_name
        )));
    }
    let mut members = Vec::new();
    for member in &input.members {
        if !store.users.iter().any(|user| user.id == member.value) {
            return Err(ScimError::invalid_value(format!(
                "member `{}` is not a user in this tenant",
                member.value
            )));
        }
        if !members
            .iter()
            .any(|existing: &ScimMember| existing.value == member.value)
        {
            let display = store
                .users
                .iter()
                .find(|user| user.id == member.value)
                .and_then(|user| user.display_name.clone());
            members.push(ScimMember {
                value: member.value.clone(),
                display,
                reference: Some(user_location(&member.value)),
            });
        }
    }
    let mut group = input.clone();
    group.id = super::random_id("g-").map_err(ScimError::from)?;
    group.members = members;
    group.meta = ScimMeta::default();
    refresh_group_meta(&mut group, now_ms, now_ms);
    store.groups.push(group.clone());
    save_database(vault_dir, &database)?;
    Ok(group)
}

/// List groups with optional filter and pagination.
///
/// # Errors
///
/// Returns SCIM 400/500 errors.
pub fn list_groups(
    vault_dir: &Path,
    tenant: Option<&str>,
    filter: Option<&str>,
    start_index: Option<usize>,
    count: Option<usize>,
) -> Result<ScimListResponse<ScimGroup>, ScimError> {
    let parsed = filter.map(ScimFilter::parse).transpose()?;
    let database = load_database(vault_dir)?;
    let store = database
        .tenants
        .get(normalize_tenant(tenant))
        .cloned()
        .unwrap_or_default();
    let mut groups: Vec<ScimGroup> = store
        .groups
        .into_iter()
        .filter(|group| {
            parsed
                .as_ref()
                .is_none_or(|filter| group_matches(group, filter))
        })
        .collect();
    groups.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    let (page, total, start) = paginate(&groups, start_index, count);
    Ok(list_response(page, total, start))
}

/// Fetch one group by id.
///
/// # Errors
///
/// Returns SCIM 404 when absent.
pub fn get_group(vault_dir: &Path, tenant: Option<&str>, id: &str) -> Result<ScimGroup, ScimError> {
    let database = load_database(vault_dir)?;
    database
        .tenants
        .get(normalize_tenant(tenant))
        .and_then(|store| store.groups.iter().find(|group| group.id == id))
        .cloned()
        .ok_or_else(|| ScimError::not_found(format!("Group {id} not found")))
}

/// Replace one group (PUT semantics).
///
/// # Errors
///
/// Returns SCIM 400/404/409 errors.
pub fn replace_group(
    vault_dir: &Path,
    tenant: Option<&str>,
    id: &str,
    input: &ScimGroup,
    now_ms: u64,
) -> Result<ScimGroup, ScimError> {
    validate_group_input(input)?;
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let display_lower = input.display_name.to_ascii_lowercase();
    if store
        .groups
        .iter()
        .any(|group| group.id != id && group.display_name.to_ascii_lowercase() == display_lower)
    {
        return Err(ScimError::uniqueness(format!(
            "displayName `{}` already exists",
            input.display_name
        )));
    }
    let Some(position) = store.groups.iter().position(|group| group.id == id) else {
        return Err(ScimError::not_found(format!("Group {id} not found")));
    };
    let mut members = Vec::new();
    for member in &input.members {
        if !store.users.iter().any(|user| user.id == member.value) {
            return Err(ScimError::invalid_value(format!(
                "member `{}` is not a user in this tenant",
                member.value
            )));
        }
        if !members
            .iter()
            .any(|existing: &ScimMember| existing.value == member.value)
        {
            let display = store
                .users
                .iter()
                .find(|user| user.id == member.value)
                .and_then(|user| user.display_name.clone());
            members.push(ScimMember {
                value: member.value.clone(),
                display,
                reference: Some(user_location(&member.value)),
            });
        }
    }
    let created = store.groups[position].meta.created.clone();
    let mut group = input.clone();
    group.id = id.to_string();
    group.members = members;
    group.meta = ScimMeta {
        created,
        ..ScimMeta::default()
    };
    refresh_group_meta(&mut group, now_ms, now_ms);
    store.groups[position] = group.clone();
    save_database(vault_dir, &database)?;
    Ok(group)
}

fn apply_group_attribute(
    users: &[ScimUser],
    group: &mut ScimGroup,
    path: &str,
    op: &str,
    value: Option<&Value>,
) -> Result<(), ScimError> {
    let normalized = path.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "displayname" => match op {
            "replace" | "add" => {
                let name = require_string(
                    value.ok_or_else(|| ScimError::invalid_value("displayName needs a value"))?,
                    "displayName",
                )?;
                if name.trim().is_empty() {
                    return Err(ScimError::invalid_value("displayName must not be empty"));
                }
                group.display_name = name;
            }
            _ => {
                return Err(ScimError::invalid_value(
                    "displayName supports only replace/add",
                ));
            }
        },
        "members" => match op {
            "replace" | "add" => {
                let items = value
                    .and_then(Value::as_array)
                    .ok_or_else(|| ScimError::invalid_value("members must be an array"))?;
                if op == "replace" {
                    group.members.clear();
                }
                for item in items {
                    let member: ScimMember = serde_json::from_value(item.clone())
                        .map_err(|error| ScimError::invalid_value(format!("members: {error}")))?;
                    if !users.iter().any(|user| user.id == member.value) {
                        return Err(ScimError::invalid_value(format!(
                            "member `{}` is not a user in this tenant",
                            member.value
                        )));
                    }
                    if !group
                        .members
                        .iter()
                        .any(|existing| existing.value == member.value)
                    {
                        let display = users
                            .iter()
                            .find(|user| user.id == member.value)
                            .and_then(|user| user.display_name.clone());
                        group.members.push(ScimMember {
                            value: member.value.clone(),
                            display,
                            reference: Some(user_location(&member.value)),
                        });
                    }
                }
            }
            "remove" => {
                if let Some(Value::Array(items)) = value {
                    for item in items {
                        let id = item
                            .get("value")
                            .and_then(Value::as_str)
                            .or_else(|| item.as_str())
                            .unwrap_or("");
                        group.members.retain(|member| member.value != id);
                    }
                } else if let Some(Value::String(id)) = value {
                    group.members.retain(|member| member.value != *id);
                } else if let Some(path_id) = path.strip_prefix("members[value eq \"") {
                    if let Some(id) = path_id.strip_suffix("\"]") {
                        group.members.retain(|member| member.value != id);
                    }
                }
            }
            _ => {
                return Err(ScimError::invalid_value(format!(
                    "unsupported PATCH op `{op}`"
                )))
            }
        },
        "members.value" if op == "remove" => {
            let id = require_string(
                value.ok_or_else(|| ScimError::invalid_value("member value required"))?,
                "members.value",
            )?;
            group.members.retain(|member| member.value != id);
        }
        other => {
            return Err(ScimError::invalid_value(format!(
                "unsupported PATCH path `{other}` on Group"
            )));
        }
    }
    Ok(())
}

/// Apply a SCIM PATCH to a group.
///
/// # Errors
///
/// Returns SCIM 400/404/409 errors.
pub fn patch_group(
    vault_dir: &Path,
    tenant: Option<&str>,
    id: &str,
    operations: &[ScimPatchOperation],
    now_ms: u64,
) -> Result<ScimGroup, ScimError> {
    if operations.is_empty() {
        return Err(ScimError::invalid_value(
            "PATCH needs at least one operation",
        ));
    }
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let Some(position) = store.groups.iter().position(|group| group.id == id) else {
        return Err(ScimError::not_found(format!("Group {id} not found")));
    };
    let created_ms = decode_time_ms(&store.groups[position].meta.created);
    let mut group = store.groups[position].clone();
    let users_snapshot = store.users.clone();
    for operation in operations {
        let op = operation.op.trim().to_ascii_lowercase();
        if !matches!(op.as_str(), "add" | "replace" | "remove") {
            return Err(ScimError::invalid_value(format!(
                "unsupported PATCH op `{}`",
                operation.op
            )));
        }
        match (&operation.path, &operation.value) {
            (Some(path), value) => {
                apply_group_attribute(&users_snapshot, &mut group, path, &op, value.as_ref())?;
            }
            (None, Some(Value::Object(map))) => {
                for (key, value) in map {
                    apply_group_attribute(&users_snapshot, &mut group, key, &op, Some(value))?;
                }
            }
            (None, _) => {
                return Err(ScimError::invalid_value(
                    "PATCH operation with no path needs an object value",
                ));
            }
        }
    }
    let display_lower = group.display_name.to_ascii_lowercase();
    if store
        .groups
        .iter()
        .any(|other| other.id != id && other.display_name.to_ascii_lowercase() == display_lower)
    {
        return Err(ScimError::uniqueness(format!(
            "displayName `{}` already exists",
            group.display_name
        )));
    }
    refresh_group_meta(&mut group, created_ms, now_ms);
    store.groups[position] = group.clone();
    save_database(vault_dir, &database)?;
    Ok(group)
}

/// Delete a group.
///
/// # Errors
///
/// Returns SCIM 404 when absent.
pub fn delete_group(vault_dir: &Path, tenant: Option<&str>, id: &str) -> Result<(), ScimError> {
    let tenant = normalize_tenant(tenant);
    let mut database = load_database(vault_dir)?;
    let store = tenant_store_mut(&mut database, tenant);
    let before = store.groups.len();
    store.groups.retain(|group| group.id != id);
    if store.groups.len() == before {
        return Err(ScimError::not_found(format!("Group {id} not found")));
    }
    save_database(vault_dir, &database)
}

/// Group display names a user belongs to in `tenant` (for RBAC bindings).
///
/// # Errors
///
/// Propagates storage errors.
pub fn user_group_names(
    vault_dir: &Path,
    tenant: Option<&str>,
    user: &ScimUser,
) -> Result<Vec<String>, ScimError> {
    let mut names = Vec::new();
    for group_ref in &user.groups {
        if let Some(display) = &group_ref.display {
            names.push(display.clone());
        }
    }
    let database = load_database(vault_dir)?;
    if let Some(store) = database.tenants.get(normalize_tenant(tenant)) {
        for group in &store.groups {
            if group.members.iter().any(|member| member.value == user.id) {
                names.push(group.display_name.clone());
            }
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Parse a SCIM PATCH body, accepting `Operations` or `operations`.
///
/// # Errors
///
/// Returns a SCIM 400 error for malformed bodies.
pub fn parse_patch_body(body: &[u8]) -> Result<Vec<ScimPatchOperation>, ScimError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| ScimError::bad_request(format!("invalid JSON: {error}")))?;
    let request: ScimPatchRequest = serde_json::from_value(value)
        .map_err(|error| ScimError::bad_request(format!("invalid PATCH body: {error}")))?;
    if request.operations.is_empty() {
        return Err(ScimError::invalid_value(
            "PATCH needs at least one operation",
        ));
    }
    Ok(request.operations)
}
