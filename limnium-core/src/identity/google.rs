//! Google Workspace Directory read-only export (#298).
//!
//! Fetches users, groups, group members, organizational units, roles,
//! role assignments, and domains from the Google Admin Directory API
//! (`https://admin.googleapis.com/admin/directory/v1/...`), following
//! `nextPageToken` pagination. Resources are redacted and canonicalized;
//! the export layer computes change deltas and tombstones locally.

use serde_json::Value;

use super::redact::redact_and_canonicalize;
use super::{strip_volatile, AuthClient, FetchResult, IdentityObject, ObjectRef};
use crate::error::{Result, VaultError};
use crate::oauth::url_encode;

const API: &str = "/admin/directory/v1";

fn append_query(base: &str, key: &str, value: &str) -> String {
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{key}={value}")
}

fn collect_pages(client: &AuthClient, path: &str, key: &str) -> Result<Vec<Value>> {
    let mut url = path.to_string();
    let mut items = Vec::new();
    for _ in 0..10_000 {
        let response = client.get_json(&url)?;
        let page = response.get(key).and_then(Value::as_array).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "google directory: response for `{path}` has no `{key}` array"
            ))
        })?;
        items.extend(page.iter().cloned());
        if let Some(token) = response.get("nextPageToken").and_then(Value::as_str) {
            url = append_query(path, "pageToken", &url_encode(token));
            continue;
        }
        break;
    }
    Ok(items)
}

fn push_resource(
    kind: &str,
    id: &str,
    item: &Value,
    objects: &mut Vec<IdentityObject>,
    redacted_fields: &mut usize,
) {
    let stripped = strip_volatile(item, &["etag", "kind"]);
    let (resource, redacted) = redact_and_canonicalize(stripped);
    *redacted_fields += redacted;
    objects.push(IdentityObject {
        kind: kind.to_string(),
        id: id.to_string(),
        dn: None,
        attributes: None,
        resource: Some(resource),
    });
}

#[allow(clippy::too_many_lines)]
fn fetch_with_customer(
    client: &AuthClient,
    customer: &str,
    objects: &mut Vec<IdentityObject>,
    redacted_fields: &mut usize,
) -> Result<()> {
    // Users.
    let users_path = append_query(&format!("{API}/users"), "customer", &url_encode(customer));
    for item in collect_pages(client, &users_path, "users")? {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| item.get("primaryEmail").and_then(Value::as_str))
            .ok_or_else(|| {
                VaultError::Corrupt("google directory: user without id/email".to_string())
            })?;
        push_resource("user", id, &item, objects, redacted_fields);
    }
    // Groups and their members.
    let groups_path = append_query(&format!("{API}/groups"), "customer", &url_encode(customer));
    let groups = collect_pages(client, &groups_path, "groups")?;
    for group in &groups {
        let group_id = group
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| group.get("email").and_then(Value::as_str))
            .ok_or_else(|| {
                VaultError::Corrupt("google directory: group without id/email".to_string())
            })?;
        push_resource("group", group_id, group, objects, redacted_fields);
        let group_key = group
            .get("email")
            .and_then(Value::as_str)
            .unwrap_or(group_id);
        let members_path = format!("{API}/groups/{}/members", url_encode(group_key));
        for member in collect_pages(client, &members_path, "members")? {
            let member_id = member
                .get("id")
                .and_then(Value::as_str)
                .or_else(|| member.get("email").and_then(Value::as_str))
                .ok_or_else(|| {
                    VaultError::Corrupt("google directory: member without id/email".to_string())
                })?;
            let mut enriched = member.clone();
            if let Value::Object(map) = &mut enriched {
                map.insert("groupKey".to_string(), Value::String(group_key.to_string()));
            }
            push_resource(
                "group_member",
                &format!("{group_key}:{member_id}"),
                &enriched,
                objects,
                redacted_fields,
            );
        }
    }
    for (path, key, kind, id_fields) in [
        (
            format!("{API}/customer/{}/orgunits", url_encode(customer)),
            "organizationUnits",
            "organizational_unit",
            &["orgUnitPath", "name"][..],
        ),
        (
            format!("{API}/customer/{}/roles", url_encode(customer)),
            "items",
            "role",
            &["roleId", "roleName"][..],
        ),
        (
            format!("{API}/customer/{}/roleassignments", url_encode(customer)),
            "items",
            "role_assignment",
            &["roleAssignmentId"][..],
        ),
        (
            format!("{API}/customer/{}/domains", url_encode(customer)),
            "domains",
            "domain",
            &["domainName"][..],
        ),
    ] {
        for item in collect_pages(client, &path, key)? {
            let id = id_fields
                .iter()
                .find_map(|field| item.get(*field).and_then(Value::as_str))
                .ok_or_else(|| {
                    VaultError::Corrupt(format!("google directory: `{kind}` object without an id"))
                })?;
            push_resource(kind, id, &item, objects, redacted_fields);
        }
    }
    Ok(())
}

/// Fetch the Google Workspace Directory using `cursor`
/// (`{ "customer": "<id>" }` overrides the configured tenant).
///
/// # Errors
///
/// Returns an error on HTTP failure, malformed responses, or objects
/// without an identifier.
pub(crate) fn fetch_directory(
    client: &AuthClient,
    cursor: &Value,
    tenant: Option<&str>,
) -> Result<FetchResult> {
    let customer = cursor
        .get("customer")
        .and_then(Value::as_str)
        .or(tenant)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("my_customer");
    let mut objects = Vec::new();
    let mut redacted_fields = 0usize;
    fetch_with_customer(client, customer, &mut objects, &mut redacted_fields)?;
    objects.sort_by(|a, b| (a.kind.as_str(), a.id.as_str()).cmp(&(b.kind.as_str(), b.id.as_str())));
    let tombstones: Vec<ObjectRef> = Vec::new();
    Ok(FetchResult {
        objects,
        tombstones,
        cursor: serde_json::json!({ "customer": customer }),
        redacted_fields,
        full_kinds: vec![
            "user".to_string(),
            "group".to_string(),
            "group_member".to_string(),
            "organizational_unit".to_string(),
            "role".to_string(),
            "role_assignment".to_string(),
            "domain".to_string(),
        ],
    })
}
