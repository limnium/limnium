//! Okta read-only directory export (#298).
//!
//! Fetches Okta users, groups, applications, policies, and IAM roles
//! from the Okta API (`/api/v1/users`, `/api/v1/groups`, `/api/v1/apps`,
//! `/api/v1/policies`, `/api/v1/iam/roles`). Authentication uses an API
//! token (`Authorization: SSWS <token>`) or an OAuth client-credentials
//! bearer token. Resources are stripped of `_links`, redacted, and
//! canonicalized. The export layer computes change deltas and tombstones
//! against the previous mirror (full listings make deletions visible).

use serde_json::Value;

use super::redact::redact_and_canonicalize;
use super::{strip_volatile, AuthClient, FetchResult, IdentityObject, ObjectRef};
use crate::error::{Result, VaultError};

struct CollectionSpec {
    key: &'static str,
    path: &'static str,
    kind: &'static str,
}

const COLLECTIONS: &[CollectionSpec] = &[
    CollectionSpec {
        key: "users",
        path: "/api/v1/users",
        kind: "user",
    },
    CollectionSpec {
        key: "groups",
        path: "/api/v1/groups",
        kind: "group",
    },
    CollectionSpec {
        key: "apps",
        path: "/api/v1/apps",
        kind: "application",
    },
    CollectionSpec {
        key: "policies",
        path: "/api/v1/policies",
        kind: "policy",
    },
    CollectionSpec {
        key: "roles",
        path: "/api/v1/iam/roles",
        kind: "role",
    },
];

fn fetch_collection(client: &AuthClient, spec: &CollectionSpec) -> Result<Vec<Value>> {
    let response = client.get_json(spec.path)?;
    match response {
        Value::Array(items) => Ok(items),
        Value::Object(map) => map
            .get("value")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| {
                VaultError::Corrupt(format!("okta: response for `{}` is not an array", spec.key))
            }),
        other => Err(VaultError::Corrupt(format!(
            "okta: unexpected response for `{}`: {other}",
            spec.key
        ))),
    }
}

/// Fetch every configured Okta collection. The cursor is empty (Okta's
/// full listings are diffed locally by the export layer).
///
/// # Errors
///
/// Returns an error on HTTP failure, malformed responses, or objects
/// without an `id`.
pub(crate) fn fetch_directory(client: &AuthClient, _cursor: &Value) -> Result<FetchResult> {
    let mut objects = Vec::new();
    let mut tombstones: Vec<ObjectRef> = Vec::new();
    let mut redacted_fields = 0usize;
    for spec in COLLECTIONS {
        for item in fetch_collection(client, spec)? {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty())
                .ok_or_else(|| {
                    VaultError::Corrupt(format!("okta: object in `{}` has no `id`", spec.key))
                })?;
            let stripped = strip_volatile(&item, &["_links"]);
            let (resource, redacted) = redact_and_canonicalize(stripped);
            redacted_fields += redacted;
            objects.push(IdentityObject {
                kind: spec.kind.to_string(),
                id: id.to_string(),
                dn: None,
                attributes: None,
                resource: Some(resource),
            });
        }
    }
    objects.sort_by(|a, b| (a.kind.as_str(), a.id.as_str()).cmp(&(b.kind.as_str(), b.id.as_str())));
    tombstones
        .sort_by(|a, b| (a.kind.as_str(), a.id.as_str()).cmp(&(b.kind.as_str(), b.id.as_str())));
    let full_kinds: std::collections::BTreeSet<String> = COLLECTIONS
        .iter()
        .map(|spec| spec.kind.to_string())
        .collect();
    Ok(FetchResult {
        objects,
        tombstones,
        cursor: serde_json::json!({}),
        redacted_fields,
        full_kinds: full_kinds.into_iter().collect(),
    })
}
