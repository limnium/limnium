//! Local mock servers for cloud workload / hypervisor / Kubernetes
//! provider APIs (#301): AWS (`EC2`/`EBS`/`RDS`), Azure, GCP, `VMware`
//! vCenter, Proxmox VE, and Kubernetes. Std TCP only, reusing the
//! shared HTTP mock harness; records requests and supports failure
//! injection and quiesce-rejection simulation.

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::{
    percent_decode, respond, respond_json, spawn_http_mock, MockHttpState, RecordedRequest,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MockProviderKind {
    Aws,
    Azure,
    Gcp,
    Vmware,
    Proxmox,
}

struct MockItem {
    id: String,
    name: String,
    kind: String,
    size_bytes: u64,
    location: String,
    data: Vec<u8>,
}

struct MockState {
    provider: MockProviderKind,
    base: String,
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    items: Vec<MockItem>,
    snapshots: BTreeMap<String, Vec<u8>>,
    next_snapshot: u64,
    quiesce_supported: bool,
    quiesce_flags: Vec<bool>,
    snapshot_calls: u64,
    // Kubernetes state
    namespace: String,
    configmaps: Vec<Value>,
    secrets: Vec<Value>,
    pvcs: Vec<Value>,
    pvc_data: BTreeMap<String, Vec<u8>>,
    k8s_snapshots: BTreeMap<String, Vec<u8>>,
    applied: Vec<Value>,
    applied_volumes: BTreeMap<String, Vec<u8>>,
}

impl MockHttpState for MockState {
    fn requests_mut(&mut self) -> &mut Vec<RecordedRequest> {
        &mut self.requests
    }

    fn fail_next_mut(&mut self) -> &mut VecDeque<u16> {
        &mut self.fail_next
    }

    fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
}

/// Handle to a local workload provider mock (cloud, hypervisor, or
/// Kubernetes).
#[derive(Clone)]
pub struct MockWorkloadApi {
    base: String,
    state: Arc<Mutex<MockState>>,
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

impl MockWorkloadApi {
    fn start_with(provider: Option<MockProviderKind>) -> Self {
        let state = Arc::new(Mutex::new(MockState {
            provider: provider.unwrap_or(MockProviderKind::Aws),
            base: String::new(),
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            token: None,
            items: Vec::new(),
            snapshots: BTreeMap::new(),
            next_snapshot: 0,
            quiesce_supported: true,
            quiesce_flags: Vec::new(),
            snapshot_calls: 0,
            namespace: String::new(),
            configmaps: Vec::new(),
            secrets: Vec::new(),
            pvcs: Vec::new(),
            pvc_data: BTreeMap::new(),
            k8s_snapshots: BTreeMap::new(),
            applied: Vec::new(),
            applied_volumes: BTreeMap::new(),
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_workload);
        state
            .lock()
            .expect("workload mock state")
            .base
            .clone_from(&base);
        Self { base, state }
    }

    pub fn start_aws() -> Self {
        Self::start_with(Some(MockProviderKind::Aws))
    }

    pub fn start_azure() -> Self {
        Self::start_with(Some(MockProviderKind::Azure))
    }

    pub fn start_gcp() -> Self {
        Self::start_with(Some(MockProviderKind::Gcp))
    }

    pub fn start_vmware() -> Self {
        Self::start_with(Some(MockProviderKind::Vmware))
    }

    pub fn start_proxmox() -> Self {
        Self::start_with(Some(MockProviderKind::Proxmox))
    }

    pub fn start_kubernetes(namespace: &str) -> Self {
        let mock = Self::start_with(None);
        mock.state.lock().expect("workload mock state").namespace = namespace.to_string();
        mock
    }

    pub fn endpoint(&self) -> &str {
        &self.base
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("workload mock state").token = Some(token.to_string());
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("workload mock state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .expect("workload mock state")
            .requests
            .clone()
    }

    pub fn reset_requests(&self) {
        self.state
            .lock()
            .expect("workload mock state")
            .requests
            .clear();
    }

    pub fn snapshot_calls(&self) -> u64 {
        self.state
            .lock()
            .expect("workload mock state")
            .snapshot_calls
    }

    pub fn quiesce_flags(&self) -> Vec<bool> {
        self.state
            .lock()
            .expect("workload mock state")
            .quiesce_flags
            .clone()
    }

    pub fn set_quiesce_supported(&self, supported: bool) {
        self.state
            .lock()
            .expect("workload mock state")
            .quiesce_supported = supported;
    }

    pub fn put_item(&self, id: &str, name: &str, kind: &str, size_bytes: u64, data: &[u8]) {
        let mut state = self.state.lock().expect("workload mock state");
        state.items.push(MockItem {
            id: id.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
            size_bytes,
            location: "us-east-1".to_string(),
            data: data.to_vec(),
        });
    }

    pub fn put_configmap(&self, name: &str, data: &Value) {
        let mut state = self.state.lock().expect("workload mock state");
        let namespace = state.namespace.clone();
        state.configmaps.push(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": namespace},
            "data": data,
        }));
    }

    pub fn put_secret(&self, name: &str, data: &BTreeMap<String, Vec<u8>>) {
        let encoded: BTreeMap<String, String> = data
            .iter()
            .map(|(key, bytes)| (key.clone(), base64_encode(bytes)))
            .collect();
        let mut state = self.state.lock().expect("workload mock state");
        let namespace = state.namespace.clone();
        state.secrets.push(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": name, "namespace": namespace},
            "type": "Opaque",
            "data": encoded,
        }));
    }

    pub fn put_pvc(&self, name: &str, storage: &str, data: &[u8]) {
        let mut state = self.state.lock().expect("workload mock state");
        let namespace = state.namespace.clone();
        state.pvcs.push(json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {"resources": {"requests": {"storage": storage}}},
            "status": {"capacity": {"storage": storage}},
        }));
        state.pvc_data.insert(name.to_string(), data.to_vec());
    }

    pub fn applied_objects(&self) -> Vec<Value> {
        self.state
            .lock()
            .expect("workload mock state")
            .applied
            .clone()
    }

    pub fn applied_volume_data(&self) -> BTreeMap<String, Vec<u8>> {
        self.state
            .lock()
            .expect("workload mock state")
            .applied_volumes
            .clone()
    }
}

fn item_json(item: &MockItem) -> Value {
    json!({
        "id": item.id,
        "name": item.name,
        "kind": item.kind,
        "size_bytes": item.size_bytes,
        "location": item.location,
        "tags": {"env": "test"},
    })
}

fn find_item<'a>(state: &'a MockState, id: &str) -> Option<&'a MockItem> {
    state.items.iter().find(|item| item.id == id)
}

fn create_snapshot(
    state: &mut MockState,
    id: &str,
    quiesce: bool,
) -> Result<String, (u16, String)> {
    state.quiesce_flags.push(quiesce);
    state.snapshot_calls += 1;
    if quiesce && !state.quiesce_supported {
        return Err((
            400,
            "quiesce is not supported for this workload".to_string(),
        ));
    }
    let Some(item) = find_item(state, id) else {
        return Err((404, format!("workload {id} not found")));
    };
    let data = item.data.clone();
    state.next_snapshot += 1;
    let handle = format!("snap-{}", state.next_snapshot);
    state.snapshots.insert(handle.clone(), data);
    Ok(handle)
}

fn handle_workload(
    stream: &mut dyn std::io::Write,
    state: &mut MockState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let method = request.method.as_str();
    let path = request.path.as_str();
    if method == "GET" {
        // Cloud inventory paths.
        let cloud_paths: [(&str, MockProviderKind, &str); 9] = [
            ("/aws/ec2/instances", MockProviderKind::Aws, "vm"),
            ("/aws/ebs/volumes", MockProviderKind::Aws, "disk"),
            ("/aws/rds/instances", MockProviderKind::Aws, "database"),
            ("/azure/vms", MockProviderKind::Azure, "vm"),
            ("/azure/disks", MockProviderKind::Azure, "disk"),
            ("/azure/sql/databases", MockProviderKind::Azure, "database"),
            ("/gcp/instances", MockProviderKind::Gcp, "vm"),
            ("/gcp/disks", MockProviderKind::Gcp, "disk"),
            ("/gcp/sql/instances", MockProviderKind::Gcp, "database"),
        ];
        for (route, provider, kind) in cloud_paths {
            if path == route && state.provider == provider {
                let items: Vec<Value> = state
                    .items
                    .iter()
                    .filter(|item| item.kind == kind)
                    .map(item_json)
                    .collect();
                return respond_json(stream, 200, &json!({"items": items}));
            }
        }
        // Cloud snapshot data.
        for prefix in ["/aws", "/azure", "/gcp"] {
            if let Some(rest) = path.strip_prefix(&format!("{prefix}/snapshots/")) {
                if let Some(handle) = rest.strip_suffix("/data") {
                    let handle = percent_decode(handle);
                    if let Some(bytes) = state.snapshots.get(&handle) {
                        return respond(stream, 200, vec![], bytes);
                    }
                    return respond_json(
                        stream,
                        404,
                        &json!({"error": {"message": "snapshot not found"}}),
                    );
                }
            }
        }
        // VMware inventory + snapshot data.
        if state.provider == MockProviderKind::Vmware {
            if path == "/rest/vcenter/vm" {
                let value: Vec<Value> = state
                    .items
                    .iter()
                    .map(|item| {
                        json!({
                            "vm": item.id,
                            "name": item.name,
                            "power_state": "POWERED_ON",
                            "disks": [{"disk": "disk-1", "capacity_bytes": item.size_bytes}],
                        })
                    })
                    .collect();
                return respond_json(stream, 200, &json!({"value": value}));
            }
            if let Some(rest) = path.strip_prefix("/rest/vcenter/vm/") {
                if let Some((vm_encoded, tail)) = rest.split_once("/snapshot/") {
                    if let Some(handle) = tail.strip_suffix("/data") {
                        let _ = percent_decode(vm_encoded);
                        let handle = percent_decode(handle);
                        if let Some(bytes) = state.snapshots.get(&handle) {
                            return respond(stream, 200, vec![], bytes);
                        }
                    }
                }
            }
        }
        // Proxmox inventory + snapshot data.
        if state.provider == MockProviderKind::Proxmox {
            if let Some(rest) = path.strip_prefix("/api2/json/nodes/") {
                let parts: Vec<&str> = rest.split('/').collect();
                if parts.len() == 2 && parts[1] == "qemu" {
                    let data: Vec<Value> = state
                        .items
                        .iter()
                        .map(|item| {
                            json!({
                                "vmid": item.id.parse::<u64>().unwrap_or(100),
                                "name": item.name,
                                "status": "running",
                                "maxdisk": item.size_bytes,
                            })
                        })
                        .collect();
                    return respond_json(stream, 200, &json!({"data": data}));
                }
                if parts.len() == 5 && parts[1] == "qemu" && parts[3] == "snapshot" {
                    let _ = parts[2];
                    let handle = percent_decode(parts[4].strip_suffix("/data").unwrap_or(parts[4]));
                    let _ = handle;
                }
                if let Some((tail, handle)) = rest.rsplit_once("/snapshot/") {
                    let handle = handle.strip_suffix("/data").unwrap_or(handle);
                    let _ = tail;
                    let handle = percent_decode(handle);
                    if let Some(bytes) = state.snapshots.get(&handle) {
                        return respond(stream, 200, vec![], bytes);
                    }
                }
            }
        }
        // Kubernetes GETs.
        if let Some(rest) = path.strip_prefix("/api/v1/namespaces/") {
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() == 2 {
                let namespace = percent_decode(parts[0]);
                if namespace == state.namespace {
                    let items = match parts[1] {
                        "configmaps" => state.configmaps.clone(),
                        "secrets" => state.secrets.clone(),
                        "persistentvolumeclaims" => state.pvcs.clone(),
                        _ => Vec::new(),
                    };
                    return respond_json(stream, 200, &json!({"items": items}));
                }
                return respond_json(stream, 200, &json!({"items": []}));
            }
        }
        if let Some(rest) = path.strip_prefix("/apis/snapshot.storage.k8s.io/v1/namespaces/") {
            if let Some((_ns, tail)) = rest.split_once("/volumesnapshots/") {
                if let Some(name) = tail.strip_suffix("/data") {
                    let name = percent_decode(name);
                    if let Some(bytes) = state.k8s_snapshots.get(&name) {
                        return respond(stream, 200, vec![], bytes);
                    }
                }
            }
        }
        return respond_json(stream, 404, &json!({"error": {"message": "not found"}}));
    }
    if method == "POST" {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let quiesce = body
            .get("quiesce")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // Cloud snapshot creation.
        let aws_paths: [(&str, &str); 3] = [
            ("/aws/ec2/snapshots", "instance_id"),
            ("/aws/ebs/snapshots", "volume_id"),
            ("/aws/rds/snapshots", "db_instance_identifier"),
        ];
        for (route, field) in aws_paths {
            if path == route {
                let id = body.get(field).and_then(Value::as_str).unwrap_or("");
                return match create_snapshot(state, id, quiesce) {
                    Ok(handle) => respond_json(
                        stream,
                        200,
                        &json!({"snapshot_id": handle, "status": "completed"}),
                    ),
                    Err((code, message)) => {
                        respond_json(stream, code, &json!({"error": {"message": message}}))
                    }
                };
            }
        }
        if path == "/azure/snapshots" || path == "/gcp/snapshots" {
            let id = body
                .get("resource_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            return match create_snapshot(state, id, quiesce) {
                Ok(handle) => respond_json(
                    stream,
                    200,
                    &json!({"snapshot_id": handle, "status": "completed"}),
                ),
                Err((code, message)) => {
                    respond_json(stream, code, &json!({"error": {"message": message}}))
                }
            };
        }
        // VMware snapshot.
        if let Some(rest) = path.strip_prefix("/rest/vcenter/vm/") {
            if let Some(vm_encoded) = rest.strip_suffix("/snapshot") {
                let vm = percent_decode(vm_encoded);
                return match create_snapshot(state, &vm, quiesce) {
                    Ok(handle) => respond_json(
                        stream,
                        200,
                        &json!({"snapshot_id": handle, "status": "completed"}),
                    ),
                    Err((code, message)) => {
                        respond_json(stream, code, &json!({"error": {"message": message}}))
                    }
                };
            }
        }
        // Proxmox snapshot.
        if let Some(rest) = path.strip_prefix("/api2/json/nodes/") {
            if let Some((prefix, _)) = rest.split_once("/snapshot") {
                let parts: Vec<&str> = prefix.split('/').collect();
                if parts.len() == 3 && parts[1] == "qemu" {
                    return match create_snapshot(state, parts[2], quiesce) {
                        Ok(handle) => {
                            respond_json(stream, 200, &json!({"data": {"snapname": handle}}))
                        }
                        Err((code, message)) => {
                            respond_json(stream, code, &json!({"error": {"message": message}}))
                        }
                    };
                }
            }
        }
        // Kubernetes POSTs.
        if let Some(rest) = path.strip_prefix("/apis/snapshot.storage.k8s.io/v1/namespaces/") {
            if let Some((_ns, tail)) = rest.split_once("/volumesnapshots") {
                if tail.is_empty() {
                    let name = body["metadata"]["name"]
                        .as_str()
                        .unwrap_or("snap")
                        .to_string();
                    let pvc = body["spec"]["source"]["persistentVolumeClaimName"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    state.snapshot_calls += 1;
                    let data = state.pvc_data.get(&pvc).cloned().unwrap_or_default();
                    state.k8s_snapshots.insert(name.clone(), data);
                    let mut response = body.clone();
                    response["status"] = json!({"readyToUse": true});
                    return respond_json(stream, 200, &response);
                }
            }
        }
        if let Some(rest) = path.strip_prefix("/api/v1/namespaces/") {
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.contains(&"data") && parts.len() >= 4 && parts[1] == "persistentvolumeclaims" {
                let pvc = percent_decode(parts[2]);
                state.applied_volumes.insert(pvc, request.body.clone());
                return respond_json(stream, 200, &json!({"ok": true}));
            }
            if parts.len() == 2 {
                state.applied.push(body.clone());
                return respond_json(stream, 200, &body);
            }
        }
        return respond_json(stream, 404, &json!({"error": {"message": "not found"}}));
    }
    respond_json(stream, 404, &json!({"error": {"message": "not found"}}))
}
