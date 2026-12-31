//! Cloud workload provider adapters (#301): AWS (EC2/EBS/RDS), Azure
//! (VM/disk/SQL), and GCP (Compute disk/images + Cloud SQL), with
//! region/account inventory discovery, snapshot creation, and snapshot
//! export downloads. All calls go through [`WorkloadHttp`] (keychain
//! credential refs, bounded retry/backoff, `Retry-After`).

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::http::WorkloadHttp;
use super::{WorkloadEndpoint, WorkloadError, WorkloadItem, WorkloadKind, WorkloadResult};
use crate::credentials::KeychainBackend;
use crate::oauth::url_encode;

/// A provider-side snapshot handle plus its exported raw payload.
#[derive(Clone, Debug)]
pub(crate) struct ProviderSnapshot {
    pub handle: Option<String>,
    pub bytes: Vec<u8>,
    pub notes: Vec<String>,
}

pub(crate) struct CloudClient {
    kind: WorkloadKind,
    base: String,
    http: WorkloadHttp,
}

fn join(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn parse_items(value: &Value, default_kind: &str) -> Vec<WorkloadItem> {
    let array = value
        .get("items")
        .or_else(|| value.get("value"))
        .or_else(|| value.get("results"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut items = Vec::new();
    for entry in array {
        let Some(id) = entry
            .get("id")
            .or_else(|| entry.get("name"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .unwrap_or(id)
            .to_string();
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .filter(|kind| !kind.is_empty())
            .unwrap_or(default_kind)
            .to_string();
        let size_bytes = entry
            .get("size_bytes")
            .or_else(|| entry.get("size"))
            .and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
            })
            .unwrap_or(0);
        let location = entry
            .get("location")
            .or_else(|| entry.get("region"))
            .or_else(|| entry.get("zone"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut tags = BTreeMap::new();
        if let Some(map) = entry.get("tags").and_then(Value::as_object) {
            for (key, value) in map {
                if let Some(text) = value.as_str() {
                    tags.insert(key.clone(), text.to_string());
                } else if value.is_number() || value.is_boolean() {
                    tags.insert(key.clone(), value.to_string());
                }
            }
        }
        items.push(WorkloadItem {
            id: id.to_string(),
            name,
            kind,
            size_bytes,
            location,
            tags,
            source_format: entry
                .get("format")
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    items
}

pub(crate) fn include_matches(endpoint: &WorkloadEndpoint, item: &WorkloadItem) -> bool {
    endpoint.include.is_empty()
        || endpoint
            .include
            .iter()
            .any(|entry| entry == &item.id || entry == &item.name)
}

pub(crate) fn include_matches_name(endpoint: &WorkloadEndpoint, name: &str) -> bool {
    endpoint.include.is_empty() || endpoint.include.iter().any(|entry| entry == name)
}

impl CloudClient {
    pub fn new(endpoint: &WorkloadEndpoint, backend: &dyn KeychainBackend) -> WorkloadResult<Self> {
        let base = endpoint
            .api_base
            .as_deref()
            .map(str::trim)
            .filter(|base| !base.is_empty())
            .ok_or_else(|| {
                WorkloadError::Config(format!(
                    "{} requires api_base (the provider adapter endpoint)",
                    endpoint.kind
                ))
            })?
            .trim_end_matches('/')
            .to_string();
        let http = WorkloadHttp::new(endpoint, backend)?;
        Ok(Self {
            kind: endpoint.kind,
            base,
            http,
        })
    }

    pub fn retries(&self) -> u64 {
        self.http.retries()
    }

    pub fn inventory(&self, endpoint: &WorkloadEndpoint) -> WorkloadResult<Vec<WorkloadItem>> {
        let paths: Vec<(&str, &str)> = match self.kind {
            WorkloadKind::Aws => vec![
                ("aws/ec2/instances", "vm"),
                ("aws/ebs/volumes", "disk"),
                ("aws/rds/instances", "database"),
            ],
            WorkloadKind::Azure => vec![
                ("azure/vms", "vm"),
                ("azure/disks", "disk"),
                ("azure/sql/databases", "database"),
            ],
            WorkloadKind::Gcp => vec![
                ("gcp/instances", "vm"),
                ("gcp/disks", "disk"),
                ("gcp/sql/instances", "database"),
            ],
            other => {
                return Err(WorkloadError::Config(format!(
                    "{other} is not a cloud provider"
                )));
            }
        };
        let mut items = Vec::new();
        for (path, default_kind) in paths {
            let url = join(&self.base, path);
            let value = self
                .http
                .get_json(&format!("{} inventory {path}", self.kind), &url)?;
            let mut found = parse_items(&value, default_kind);
            found.retain(|item| include_matches(endpoint, item));
            items.extend(found);
        }
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    pub fn snapshot_item(
        &self,
        item: &WorkloadItem,
        quiesced: bool,
        description: &str,
    ) -> WorkloadResult<ProviderSnapshot> {
        let (snapshot_path, body) = match self.kind {
            WorkloadKind::Aws => {
                let path = match item.kind.as_str() {
                    "database" => "aws/rds/snapshots",
                    "disk" => "aws/ebs/snapshots",
                    _ => "aws/ec2/snapshots",
                };
                let body = json!({
                    "instance_id": item.id,
                    "volume_id": item.id,
                    "db_instance_identifier": item.id,
                    "description": description,
                    "quiesce": quiesced,
                });
                (path, body)
            }
            WorkloadKind::Azure | WorkloadKind::Gcp => {
                let prefix = if self.kind == WorkloadKind::Azure {
                    "azure"
                } else {
                    "gcp"
                };
                (
                    match self.kind {
                        WorkloadKind::Azure => "azure/snapshots",
                        _ => "gcp/snapshots",
                    },
                    json!({
                        "prefix": prefix,
                        "resource_id": item.id,
                        "resource_type": item.kind,
                        "description": description,
                        "quiesce": quiesced,
                    }),
                )
            }
            other => {
                return Err(WorkloadError::Config(format!(
                    "{other} is not a cloud provider"
                )));
            }
        };
        let response = self.http.post_json(
            &format!("{} snapshot {}", self.kind, item.id),
            &join(&self.base, snapshot_path),
            &body,
        )?;
        let handle = response
            .get("snapshot_id")
            .or_else(|| response.get("id"))
            .and_then(Value::as_str)
            .filter(|handle| !handle.is_empty())
            .ok_or_else(|| {
                WorkloadError::Protocol(format!(
                    "{} snapshot response for `{}` has no snapshot_id",
                    self.kind, item.id
                ))
            })?
            .to_string();
        let prefix = match self.kind {
            WorkloadKind::Aws => "aws",
            WorkloadKind::Azure => "azure",
            _ => "gcp",
        };
        let data_url = join(
            &self.base,
            &format!("{prefix}/snapshots/{}/data", url_encode(&handle)),
        );
        let bytes = self.http.get_bytes(
            &format!("{} snapshot download {handle}", self.kind),
            &data_url,
        )?;
        let mut notes = Vec::new();
        if let Some(status) = response.get("status").and_then(Value::as_str) {
            notes.push(format!("provider snapshot status: {status}"));
        }
        Ok(ProviderSnapshot {
            handle: Some(handle),
            bytes,
            notes,
        })
    }
}
