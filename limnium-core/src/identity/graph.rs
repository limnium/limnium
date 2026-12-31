//! Microsoft Graph / Entra ID read-only directory export (#298).
//!
//! Uses Graph `$delta` queries for users and groups (following
//! `@odata.nextLink` and persisting `@odata.deltaLink` as the cursor;
//! `@removed` entries become tombstones) and full collections for
//! applications, service principals, directory roles, role assignments,
//! app role assignments, and policies. Resources are stripped of
//! `@odata.*` metadata, redacted (credentials, tokens, password
//! profiles), canonicalized (sorted keys), and returned as
//! [`IdentityObject`] values.

use serde_json::{Map, Value};

use super::redact::{redact_and_canonicalize, REDACTED};
use super::{AuthClient, FetchResult, IdentityObject, ObjectRef};
use crate::error::{Result, VaultError};

struct CollectionSpec {
    key: &'static str,
    path: &'static str,
    kind: &'static str,
    delta: bool,
}

const COLLECTIONS: &[CollectionSpec] = &[
    CollectionSpec {
        key: "users",
        path: "/users",
        kind: "user",
        delta: true,
    },
    CollectionSpec {
        key: "groups",
        path: "/groups",
        kind: "group",
        delta: true,
    },
    CollectionSpec {
        key: "applications",
        path: "/applications",
        kind: "application",
        delta: false,
    },
    CollectionSpec {
        key: "servicePrincipals",
        path: "/servicePrincipals",
        kind: "service_principal",
        delta: false,
    },
    CollectionSpec {
        key: "directoryRoles",
        path: "/directoryRoles",
        kind: "role",
        delta: false,
    },
    CollectionSpec {
        key: "roleAssignments",
        path: "/roleManagement/directory/roleAssignments",
        kind: "role_assignment",
        delta: false,
    },
    CollectionSpec {
        key: "appRoleAssignments",
        path: "/appRoleAssignments",
        kind: "app_assignment",
        delta: false,
    },
    CollectionSpec {
        key: "policies",
        path: "/policies",
        kind: "policy",
        delta: false,
    },
];

const API_PREFIX: &str = "/v1.0";

fn strip_odata(item: &Value) -> Value {
    match item {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, value) in map {
                if key.starts_with("@odata.") || key == "@removed" {
                    continue;
                }
                out.insert(key.clone(), value.clone());
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Convert a Graph `@odata.nextLink` / `@odata.deltaLink` (absolute URL
/// or path) into a request path rooted at the client's base URL.
fn link_path(link: &str, base_url: &str) -> Result<String> {
    let base = base_url.trim_end_matches('/');
    if let Some(rest) = link.strip_prefix(base) {
        return Ok(if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        });
    }
    if let Some(rest) = link
        .strip_prefix("http://")
        .or_else(|| link.strip_prefix("https://"))
    {
        let path = match rest.find('/') {
            Some(index) => &rest[index..],
            None => "/",
        };
        return Ok(path.to_string());
    }
    if link.starts_with('/') {
        return Ok(link.to_string());
    }
    Err(VaultError::Corrupt(format!(
        "graph: unsupported link `{link}` (expected a path or absolute URL)"
    )))
}

fn push_item(
    spec: &CollectionSpec,
    item: &Value,
    objects: &mut Vec<IdentityObject>,
    tombstones: &mut Vec<ObjectRef>,
    redacted_fields: &mut usize,
) -> Result<()> {
    let id = item
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| {
            VaultError::Corrupt(format!("graph: object in `{}` has no `id`", spec.key))
        })?;
    if item.get("@removed").is_some() {
        tombstones.push(ObjectRef {
            kind: spec.kind.to_string(),
            id: id.to_string(),
        });
        return Ok(());
    }
    let stripped = strip_odata(item);
    let (resource, redacted) = redact_and_canonicalize(stripped);
    *redacted_fields += redacted;
    objects.push(IdentityObject {
        kind: spec.kind.to_string(),
        id: id.to_string(),
        dn: None,
        attributes: None,
        resource: Some(resource),
    });
    Ok(())
}

fn fetch_collection(
    client: &AuthClient,
    spec: &CollectionSpec,
    existing_link: Option<&str>,
) -> Result<(Vec<Value>, Option<String>)> {
    let mut url = match existing_link {
        Some(link) => link_path(link, &client.base_url)?,
        None if spec.delta => format!("{API_PREFIX}{}/delta", spec.path),
        None => format!("{API_PREFIX}{}", spec.path),
    };
    let mut items = Vec::new();
    let mut delta_link = None;
    for _ in 0..10_000 {
        let response = client.get_json(&url)?;
        let page = response
            .get("value")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "graph: response for `{}` has no `value` array",
                    spec.key
                ))
            })?;
        items.extend(page.iter().cloned());
        if let Some(next) = response.get("@odata.nextLink").and_then(Value::as_str) {
            url = link_path(next, &client.base_url)?;
            continue;
        }
        if let Some(link) = response.get("@odata.deltaLink").and_then(Value::as_str) {
            delta_link = Some(link.to_string());
        }
        break;
    }
    Ok((items, delta_link))
}

/// Fetch all configured Entra ID / Graph collections using `cursor`
/// (`{ "<collection>": "<delta link>" }`).
///
/// # Errors
///
/// Returns an error on HTTP failure, malformed responses, or objects
/// without an `id`.
pub(crate) fn fetch_directory(client: &AuthClient, cursor: &Value) -> Result<FetchResult> {
    let mut objects = Vec::new();
    let mut tombstones = Vec::new();
    let mut redacted_fields = 0usize;
    let mut cursor_out = Map::new();
    let mut full_kinds: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for spec in COLLECTIONS {
        let existing = cursor.get(spec.key).and_then(Value::as_str);
        if !spec.delta || existing.is_none() {
            full_kinds.insert(spec.kind.to_string());
        }
        let (items, delta_link) = fetch_collection(client, spec, existing)?;
        for item in &items {
            push_item(
                spec,
                item,
                &mut objects,
                &mut tombstones,
                &mut redacted_fields,
            )?;
        }
        if let Some(link) = delta_link {
            cursor_out.insert(spec.key.to_string(), Value::String(link));
        } else if let Some(previous) = existing {
            cursor_out.insert(spec.key.to_string(), Value::String(previous.to_string()));
        }
    }
    objects.sort_by(|a, b| (a.kind.as_str(), a.id.as_str()).cmp(&(b.kind.as_str(), b.id.as_str())));
    tombstones
        .sort_by(|a, b| (a.kind.as_str(), a.id.as_str()).cmp(&(b.kind.as_str(), b.id.as_str())));
    tombstones.dedup();
    Ok(FetchResult {
        objects,
        tombstones,
        cursor: Value::Object(cursor_out),
        redacted_fields,
        full_kinds: full_kinds.into_iter().collect(),
    })
}

/// Secret placeholder value used by tests to assert redaction.
pub const GRAPH_REDACTED: &str = REDACTED;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_path_accepts_absolute_and_relative_links() {
        assert_eq!(
            link_path(
                "http://127.0.0.1:9000/v1.0/users/delta?token=7",
                "http://127.0.0.1:9000"
            )
            .expect("absolute"),
            "/v1.0/users/delta?token=7"
        );
        assert_eq!(
            link_path("/v1.0/groups/delta?token=3", "http://127.0.0.1:9000").expect("path"),
            "/v1.0/groups/delta?token=3"
        );
        assert!(link_path("relative", "http://127.0.0.1:9000").is_err());
    }

    #[test]
    fn strips_odata_metadata_and_redacts_password_profiles() {
        let item = serde_json::json!({
            "id": "u1",
            "displayName": "Alice",
            "@odata.etag": "W/\"1\"",
            "passwordProfile": {"password": "hunter2"},
            "userPrincipalName": "alice@example.test"
        });
        let mut objects = Vec::new();
        let mut tombstones = Vec::new();
        let mut redacted = 0usize;
        let spec = &COLLECTIONS[0];
        push_item(spec, &item, &mut objects, &mut tombstones, &mut redacted).expect("item");
        assert_eq!(objects.len(), 1);
        let text = serde_json::to_string(&objects[0].resource).expect("json");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("@odata"), "{text}");
        assert!(text.contains(REDACTED), "{text}");
    }
}
