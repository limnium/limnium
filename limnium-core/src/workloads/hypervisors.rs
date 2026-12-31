//! Hypervisor workload providers (#301): `VMware` vCenter REST,
//! `Proxmox` VE API, and local `Hyper-V` / KVM-libvirt image stores. Snapshots are
//! quiesce-aware: when a provider rejects a quiesced snapshot the
//! adapter falls back to a crash-consistent snapshot and records that
//! in the item notes. Application-consistent hooks run around the
//! snapshot in the orchestrator.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::cloud::{include_matches, ProviderSnapshot};
use super::http::WorkloadHttp;
use super::{WorkloadEndpoint, WorkloadError, WorkloadItem, WorkloadKind, WorkloadResult};
use crate::credentials::KeychainBackend;
use crate::oauth::url_encode;

fn join(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn quiesce_fallback(error: &WorkloadError) -> bool {
    match error {
        WorkloadError::Status { code, message } => {
            matches!(code, 400 | 409 | 422 | 500 | 501)
                && message.to_ascii_lowercase().contains("quiesce")
        }
        _ => false,
    }
}

enum HypervisorInner {
    Http {
        kind: WorkloadKind,
        base: String,
        node: String,
        http: WorkloadHttp,
    },
    Local {
        kind: WorkloadKind,
        root: std::path::PathBuf,
    },
}

pub(crate) struct HypervisorClient {
    inner: HypervisorInner,
}

impl HypervisorClient {
    pub fn new(endpoint: &WorkloadEndpoint, backend: &dyn KeychainBackend) -> WorkloadResult<Self> {
        match endpoint.kind {
            WorkloadKind::Vmware | WorkloadKind::Proxmox => {
                let base = endpoint
                    .api_base
                    .as_deref()
                    .map(str::trim)
                    .filter(|base| !base.is_empty())
                    .ok_or_else(|| {
                        WorkloadError::Config(format!("{} requires api_base", endpoint.kind))
                    })?
                    .trim_end_matches('/')
                    .to_string();
                let http = WorkloadHttp::new(endpoint, backend)?;
                let node = endpoint.scope.clone().unwrap_or_else(|| "pve".to_string());
                Ok(Self {
                    inner: HypervisorInner::Http {
                        kind: endpoint.kind,
                        base,
                        node,
                        http,
                    },
                })
            }
            WorkloadKind::HyperV | WorkloadKind::Libvirt => {
                let root = endpoint
                    .root_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|root| !root.is_empty())
                    .ok_or_else(|| {
                        WorkloadError::Config(format!(
                            "{} requires root_path (local image directory)",
                            endpoint.kind
                        ))
                    })?;
                Ok(Self {
                    inner: HypervisorInner::Local {
                        kind: endpoint.kind,
                        root: std::path::PathBuf::from(root),
                    },
                })
            }
            other => Err(WorkloadError::Config(format!(
                "{other} is not a hypervisor provider"
            ))),
        }
    }

    pub fn retries(&self) -> u64 {
        match &self.inner {
            HypervisorInner::Http { http, .. } => http.retries(),
            HypervisorInner::Local { .. } => 0,
        }
    }

    #[allow(clippy::too_many_lines, clippy::single_match_else)]
    pub fn inventory(&self, endpoint: &WorkloadEndpoint) -> WorkloadResult<Vec<WorkloadItem>> {
        let mut items = match &self.inner {
            HypervisorInner::Http {
                kind,
                base,
                node,
                http,
            } => match kind {
                WorkloadKind::Vmware => {
                    let value =
                        http.get_json("VMware inventory", &join(base, "rest/vcenter/vm"))?;
                    let list = value
                        .get("value")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let mut items = Vec::new();
                    for entry in list {
                        let Some(id) = entry
                            .get("vm")
                            .or_else(|| entry.get("id"))
                            .and_then(Value::as_str)
                            .filter(|id| !id.is_empty())
                        else {
                            continue;
                        };
                        let mut size_bytes =
                            entry.get("size_bytes").and_then(Value::as_u64).unwrap_or(0);
                        if let Some(disks) = entry.get("disks").and_then(Value::as_array) {
                            let sum: u64 = disks
                                .iter()
                                .map(|disk| {
                                    disk.get("capacity_bytes")
                                        .or_else(|| disk.get("size_bytes"))
                                        .and_then(Value::as_u64)
                                        .unwrap_or(0)
                                })
                                .sum();
                            if sum > 0 {
                                size_bytes = sum;
                            }
                        }
                        let mut tags = BTreeMap::new();
                        if let Some(state) = entry.get("power_state").and_then(Value::as_str) {
                            tags.insert("power_state".to_string(), state.to_string());
                        }
                        items.push(WorkloadItem {
                            id: id.to_string(),
                            name: entry
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|name| !name.is_empty())
                                .unwrap_or(id)
                                .to_string(),
                            kind: "vm".to_string(),
                            size_bytes,
                            location: Some("vcenter".to_string()),
                            tags,
                            source_format: Some("raw".to_string()),
                        });
                    }
                    items
                }
                _ => {
                    let value = http.get_json(
                        "Proxmox inventory",
                        &join(base, &format!("api2/json/nodes/{node}/qemu")),
                    )?;
                    let list = value
                        .get("data")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let mut items = Vec::new();
                    for entry in list {
                        let Some(vmid) = entry.get("vmid").and_then(Value::as_u64) else {
                            continue;
                        };
                        let id = vmid.to_string();
                        let mut tags = BTreeMap::new();
                        if let Some(status) = entry.get("status").and_then(Value::as_str) {
                            tags.insert("status".to_string(), status.to_string());
                        }
                        items.push(WorkloadItem {
                            id: id.clone(),
                            name: entry
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|name| !name.is_empty())
                                .unwrap_or(id.as_str())
                                .to_string(),
                            kind: "vm".to_string(),
                            size_bytes: entry.get("maxdisk").and_then(Value::as_u64).unwrap_or(0),
                            location: Some(node.clone()),
                            tags,
                            source_format: Some("raw".to_string()),
                        });
                    }
                    items
                }
            },
            HypervisorInner::Local { kind, root } => {
                let allowed: &[&str] = match kind {
                    WorkloadKind::HyperV => &["vhdx", "vhd"],
                    _ => &["qcow2", "raw", "img"],
                };
                let mut items = Vec::new();
                if !root.is_dir() {
                    return Err(WorkloadError::NotFound(format!(
                        "local image directory {} does not exist",
                        root.display()
                    )));
                }
                let mut entries: Vec<_> = std::fs::read_dir(root)?
                    .filter_map(std::result::Result::ok)
                    .collect();
                entries.sort_by_key(std::fs::DirEntry::file_name);
                for entry in entries {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
                        continue;
                    };
                    if file_name.starts_with('.') {
                        continue;
                    }
                    let extension = path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !allowed.contains(&extension.as_str()) {
                        continue;
                    }
                    let size_bytes = std::fs::metadata(&path)?.len();
                    let mut tags = BTreeMap::new();
                    tags.insert("format".to_string(), extension.clone());
                    items.push(WorkloadItem {
                        id: file_name.to_string(),
                        name: file_name.to_string(),
                        kind: "disk".to_string(),
                        size_bytes,
                        location: Some(root.to_string_lossy().to_string()),
                        tags,
                        source_format: Some(extension),
                    });
                }
                items
            }
        };
        items.retain(|item| include_matches(endpoint, item));
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    #[allow(clippy::too_many_lines, clippy::single_match_else)]
    pub fn snapshot_item(
        &self,
        item: &WorkloadItem,
        quiesced: bool,
        description: &str,
    ) -> WorkloadResult<ProviderSnapshot> {
        match &self.inner {
            HypervisorInner::Http {
                kind,
                base,
                node,
                http,
            } => match kind {
                WorkloadKind::Vmware => {
                    let snapshot_url = join(
                        base,
                        &format!("rest/vcenter/vm/{}/snapshot", url_encode(&item.id)),
                    );
                    let body = json!({
                        "name": description,
                        "description": description,
                        "quiesce": quiesced,
                    });
                    let mut notes = Vec::new();
                    let response = match http.post_json("VMware snapshot", &snapshot_url, &body) {
                        Ok(response) => response,
                        Err(error) if quiesced && quiesce_fallback(&error) => {
                            notes.push(
                                "provider rejected quiesced snapshot; crash-consistent fallback used"
                                    .to_string(),
                            );
                            let mut fallback = body.clone();
                            fallback["quiesce"] = json!(false);
                            http.post_json("VMware snapshot", &snapshot_url, &fallback)?
                        }
                        Err(error) => return Err(error),
                    };
                    let handle = response
                        .get("snapshot_id")
                        .or_else(|| response.get("snapshot"))
                        .or_else(|| response.get("id"))
                        .and_then(Value::as_str)
                        .filter(|handle| !handle.is_empty())
                        .ok_or_else(|| {
                            WorkloadError::Protocol(
                                "VMware snapshot response has no snapshot id".to_string(),
                            )
                        })?
                        .to_string();
                    let data_url = join(
                        base,
                        &format!(
                            "rest/vcenter/vm/{}/snapshot/{}/data",
                            url_encode(&item.id),
                            url_encode(&handle)
                        ),
                    );
                    let bytes = http.get_bytes("VMware snapshot data", &data_url)?;
                    Ok(ProviderSnapshot {
                        handle: Some(handle),
                        bytes,
                        notes,
                    })
                }
                _ => {
                    let snapshot_url = join(
                        base,
                        &format!("api2/json/nodes/{node}/qemu/{}/snapshot", item.id),
                    );
                    let body = json!({
                        "snapname": "limnium-backup",
                        "description": description,
                        "quiesce": quiesced,
                    });
                    let mut notes = Vec::new();
                    let response = match http.post_json("Proxmox snapshot", &snapshot_url, &body) {
                        Ok(response) => response,
                        Err(error) if quiesced && quiesce_fallback(&error) => {
                            notes.push(
                                "provider rejected quiesced snapshot; crash-consistent fallback used"
                                    .to_string(),
                            );
                            let mut fallback = body.clone();
                            fallback["quiesce"] = json!(false);
                            http.post_json("Proxmox snapshot", &snapshot_url, &fallback)?
                        }
                        Err(error) => return Err(error),
                    };
                    let handle = response
                        .get("snapshot_id")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| {
                            response
                                .get("data")
                                .and_then(|data| {
                                    data.get("snapname")
                                        .or_else(|| data.get("snapshot_id"))
                                        .or_else(|| data.get("id"))
                                })
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                        .filter(|handle| !handle.is_empty())
                        .unwrap_or_else(|| "limnium-backup".to_string());
                    let data_url = join(
                        base,
                        &format!(
                            "api2/json/nodes/{node}/qemu/{}/snapshot/{}/data",
                            item.id,
                            url_encode(&handle)
                        ),
                    );
                    let bytes = http.get_bytes("Proxmox snapshot data", &data_url)?;
                    Ok(ProviderSnapshot {
                        handle: Some(handle),
                        bytes,
                        notes,
                    })
                }
            },
            HypervisorInner::Local { root, .. } => {
                let path = root.join(&item.id);
                let bytes = std::fs::read(&path)?;
                Ok(ProviderSnapshot {
                    handle: None,
                    bytes,
                    notes: vec![format!("local image read from {}", path.display())],
                })
            }
        }
    }
}
