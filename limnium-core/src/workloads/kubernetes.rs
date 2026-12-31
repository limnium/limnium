//! Kubernetes workload backups (#301): CSI `VolumeSnapshot` PVC backup,
//! namespace-level manifest backup (`ConfigMap`s, `Secret`s, PVCs),
//! secrets redaction (values replaced by SHA-256 commitments — never
//! stored in plaintext), volume data capture, restore-to-directory and
//! RBAC-scoped apply back to a namespace. Credentials are keychain-only
//! service-account tokens.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::http::WorkloadHttp;
use super::{WorkloadEndpoint, WorkloadError, WorkloadItem, WorkloadItemSnapshot, WorkloadResult};
use crate::credentials::KeychainBackend;
use crate::oauth::url_encode;
use crate::sigv4::sha256_hex;
use crate::vault::{SnapshotOptions, Vault};

const SNAPSHOT_GROUP: &str = "apis/snapshot.storage.k8s.io/v1";

fn join(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn safe_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'
            )
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim_matches('.').trim();
    if trimmed.is_empty() {
        "_".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_quantity(text: &str) -> u64 {
    let trimmed = text.trim();
    let suffixes: [(&str, u64); 10] = [
        ("Ki", 1024),
        ("Mi", 1024 * 1024),
        ("Gi", 1024 * 1024 * 1024),
        ("Ti", 1024u64 * 1024 * 1024 * 1024),
        ("K", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
        ("m", 1),
        ("", 1),
    ];
    for (suffix, multiplier) in suffixes {
        if let Some(number) = trimmed.strip_suffix(suffix) {
            if suffix == "m" {
                return number
                    .trim()
                    .parse::<u64>()
                    .map(|milli| milli / 1_000)
                    .unwrap_or(0);
            }
            if let Ok(value) = number.trim().parse::<u64>() {
                return value.saturating_mul(multiplier);
            }
        }
    }
    0
}

fn item_size(item: &Value) -> u64 {
    let text = item
        .get("status")
        .and_then(|status| status.get("capacity"))
        .and_then(|capacity| capacity.get("storage"))
        .or_else(|| {
            item.get("spec")
                .and_then(|spec| spec.get("resources"))
                .and_then(|resources| resources.get("requests"))
                .and_then(|requests| requests.get("storage"))
        })
        .and_then(Value::as_str)
        .unwrap_or("0");
    parse_quantity(text)
}

fn object_name(item: &Value) -> Option<String> {
    item.get("metadata")
        .and_then(|metadata| metadata.get("name"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

/// Redact secret values: base64 `data` and `stringData` values become
/// `limnium:redacted` with a `_limnium_redacted_sha256` commitment map;
/// plaintext is never written to the mirror.
fn redact_secret(mut object: Value) -> Value {
    let mut hashes: BTreeMap<String, String> = BTreeMap::new();
    if let Some(data) = object.get_mut("data").and_then(Value::as_object_mut) {
        for (key, value) in data.iter_mut() {
            if let Some(encoded) = value.as_str() {
                let bytes = crate::saas::base64url_decode(encoded).unwrap_or_default();
                hashes.insert(key.clone(), sha256_hex(&bytes));
                *value = json!("limnium:redacted");
            }
        }
    }
    if let Some(data) = object.get_mut("stringData").and_then(Value::as_object_mut) {
        for (key, value) in data.iter_mut() {
            if let Some(text) = value.as_str() {
                hashes.insert(key.clone(), sha256_hex(text.as_bytes()));
                *value = json!("limnium:redacted");
            }
        }
    }
    if let Some(map) = object.as_object_mut() {
        if !hashes.is_empty() {
            map.insert(
                "_limnium_redacted_sha256".to_string(),
                serde_json::to_value(hashes).unwrap_or(Value::Null),
            );
        }
    }
    object
}

fn secret_is_redacted(object: &Value) -> bool {
    object.get("_limnium_redacted_sha256").is_some()
}

/// Backup result for a Kubernetes namespace.
pub(crate) struct K8sBackup {
    pub snapshot_seq: u64,
    pub items: Vec<WorkloadItemSnapshot>,
    pub new_drops: u64,
    pub new_slabs: u64,
    pub logical_bytes: u64,
    pub notes: Vec<String>,
}

/// Apply report for restoring a namespace to a cluster.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct K8sApplyReport {
    pub applied: u64,
    pub skipped_secrets: u64,
    pub volumes_restored: u64,
}

pub(crate) struct KubernetesClient {
    base: String,
    namespace: String,
    http: WorkloadHttp,
}

impl KubernetesClient {
    pub fn new(endpoint: &WorkloadEndpoint, backend: &dyn KeychainBackend) -> WorkloadResult<Self> {
        let base = endpoint
            .api_base
            .as_deref()
            .map(str::trim)
            .filter(|base| !base.is_empty())
            .ok_or_else(|| {
                WorkloadError::Config("kubernetes requires api_base (cluster API URL)".to_string())
            })?
            .trim_end_matches('/')
            .to_string();
        let namespace = endpoint
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|namespace| !namespace.is_empty())
            .ok_or_else(|| WorkloadError::Config("kubernetes requires namespace".to_string()))?
            .to_string();
        let http = WorkloadHttp::new(endpoint, backend)?;
        Ok(Self {
            base,
            namespace,
            http,
        })
    }

    pub fn retries(&self) -> u64 {
        self.http.retries()
    }

    fn url(&self, path: &str) -> String {
        join(&self.base, path)
    }

    fn list(&self, namespace: &str, resource: &str) -> WorkloadResult<Vec<Value>> {
        let url = self.url(&format!(
            "api/v1/namespaces/{}/{}",
            url_encode(namespace),
            resource
        ));
        let value = self
            .http
            .get_json(&format!("kubernetes {resource} list"), &url)?;
        Ok(value
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    pub fn inventory(&self, endpoint: &WorkloadEndpoint) -> WorkloadResult<Vec<WorkloadItem>> {
        let namespace = &self.namespace;
        let mut items = Vec::new();
        for object in self.list(namespace, "configmaps")? {
            if let Some(name) = object_name(&object) {
                if !super::cloud::include_matches_name(endpoint, &name) {
                    continue;
                }
                let redacted = redact_secret(object);
                let bytes = serde_json::to_vec(&redacted).unwrap_or_default();
                items.push(WorkloadItem {
                    id: format!("configmap:{name}"),
                    name,
                    kind: "configmap".to_string(),
                    size_bytes: u64::try_from(bytes.len()).unwrap_or(0),
                    location: Some(namespace.clone()),
                    tags: BTreeMap::new(),
                    source_format: Some("json".to_string()),
                });
            }
        }
        for object in self.list(namespace, "secrets")? {
            if let Some(name) = object_name(&object) {
                if !super::cloud::include_matches_name(endpoint, &name) {
                    continue;
                }
                let redacted = redact_secret(object);
                let bytes = serde_json::to_vec(&redacted).unwrap_or_default();
                items.push(WorkloadItem {
                    id: format!("secret:{name}"),
                    name,
                    kind: "secret".to_string(),
                    size_bytes: u64::try_from(bytes.len()).unwrap_or(0),
                    location: Some(namespace.clone()),
                    tags: BTreeMap::new(),
                    source_format: Some("json".to_string()),
                });
            }
        }
        for object in self.list(namespace, "persistentvolumeclaims")? {
            if let Some(name) = object_name(&object) {
                if !super::cloud::include_matches_name(endpoint, &name) {
                    continue;
                }
                items.push(WorkloadItem {
                    id: format!("pvc:{name}"),
                    name,
                    kind: "pvc".to_string(),
                    size_bytes: item_size(&object),
                    location: Some(namespace.clone()),
                    tags: BTreeMap::new(),
                    source_format: Some("raw".to_string()),
                });
            }
        }
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    fn create_volume_snapshot(
        &self,
        namespace: &str,
        pvc: &str,
        snapshot_name: &str,
    ) -> WorkloadResult<Value> {
        let url = self.url(&format!(
            "{SNAPSHOT_GROUP}/namespaces/{}/volumesnapshots",
            url_encode(namespace)
        ));
        self.http.post_json(
            "kubernetes volumesnapshot create",
            &url,
            &json!({
                "apiVersion": "snapshot.storage.k8s.io/v1",
                "kind": "VolumeSnapshot",
                "metadata": {"name": snapshot_name, "namespace": namespace},
                "spec": {
                    "source": {"persistentVolumeClaimName": pvc},
                    "volumeSnapshotClassName": "limnium",
                },
            }),
        )
    }

    fn volume_snapshot_data(
        &self,
        namespace: &str,
        snapshot_name: &str,
    ) -> WorkloadResult<Vec<u8>> {
        let url = self.url(&format!(
            "{SNAPSHOT_GROUP}/namespaces/{}/volumesnapshots/{}/data",
            url_encode(namespace),
            url_encode(snapshot_name)
        ));
        self.http.get_bytes("kubernetes volumesnapshot data", &url)
    }

    pub fn apply_object(&self, namespace: &str, object: &Value) -> WorkloadResult<()> {
        let kind = object.get("kind").and_then(Value::as_str).unwrap_or("");
        let resource = match kind {
            "ConfigMap" => "configmaps",
            "Secret" => "secrets",
            "PersistentVolumeClaim" => "persistentvolumeclaims",
            other => {
                return Err(WorkloadError::Protocol(format!(
                    "kubernetes restore: unsupported object kind `{other}`"
                )));
            }
        };
        let mut object = object.clone();
        if let Some(metadata) = object.get_mut("metadata").and_then(Value::as_object_mut) {
            metadata.insert("namespace".to_string(), json!(namespace));
        }
        let url = self.url(&format!(
            "api/v1/namespaces/{}/{}",
            url_encode(namespace),
            resource
        ));
        self.http
            .post_json(&format!("kubernetes apply {kind}"), &url, &object)?;
        Ok(())
    }

    pub fn apply_volume_data(
        &self,
        namespace: &str,
        pvc: &str,
        bytes: &[u8],
    ) -> WorkloadResult<()> {
        let url = self.url(&format!(
            "api/v1/namespaces/{}/persistentvolumeclaims/{}/data",
            url_encode(namespace),
            url_encode(pvc)
        ));
        let headers = vec![
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        self.http.request_bytes(
            "kubernetes pvc data restore",
            "POST",
            &url,
            &headers,
            Some(bytes),
        )?;
        Ok(())
    }
}

/// Back up one namespace's manifests, redacted secrets, and CSI
/// VolumeSnapshot PVC data into a fresh staging tree, then snapshot it
/// into the vault.
#[allow(clippy::too_many_lines)]
pub(crate) fn backup_namespace(
    client: &KubernetesClient,
    endpoint: &WorkloadEndpoint,
    vault: &mut Vault,
    tag: &str,
    now_ms: u64,
) -> WorkloadResult<K8sBackup> {
    let namespace = endpoint
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|namespace| !namespace.is_empty())
        .ok_or_else(|| WorkloadError::Config("kubernetes requires namespace".to_string()))?;
    let staging = crate::device::TempStaging::new()
        .map_err(|error| WorkloadError::Protocol(format!("staging: {error}")))?;
    let root = staging.path().join("k8s");
    std::fs::create_dir_all(&root)?;
    let mut items = Vec::new();
    let mut notes = Vec::new();

    let mut configmaps = client.list(namespace, "configmaps")?;
    configmaps.sort_by_key(|item| object_name(item));
    for object in &configmaps {
        let Some(name) = object_name(object) else {
            continue;
        };
        if !super::cloud::include_matches_name(endpoint, &name) {
            continue;
        }
        let relative = format!(
            "k8s/{namespace}/manifests/configmaps/{}.json",
            safe_component(&name)
        );
        let path = staging.path().join(&relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut text = serde_json::to_string_pretty(object)
            .map_err(|error| WorkloadError::Protocol(error.to_string()))?;
        text.push('\n');
        std::fs::write(&path, text.as_bytes())?;
        items.push(WorkloadItemSnapshot {
            item_id: format!("configmap:{name}"),
            name,
            kind: "configmap".to_string(),
            snapshot_seq: 0,
            tag: tag.to_string(),
            sha256: sha256_hex(text.as_bytes()),
            size_bytes: u64::try_from(text.len()).unwrap_or(0),
            provider_snapshot: None,
            format: "json".to_string(),
            path: Some(relative),
            notes: Vec::new(),
        });
    }

    let mut secrets = client.list(namespace, "secrets")?;
    secrets.sort_by_key(|item| object_name(item));
    for object in &secrets {
        let Some(name) = object_name(object) else {
            continue;
        };
        if !super::cloud::include_matches_name(endpoint, &name) {
            continue;
        }
        let redacted = redact_secret(object.clone());
        let relative = format!(
            "k8s/{namespace}/manifests/secrets/{}.json",
            safe_component(&name)
        );
        let path = staging.path().join(&relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut text = serde_json::to_string_pretty(&redacted)
            .map_err(|error| WorkloadError::Protocol(error.to_string()))?;
        text.push('\n');
        std::fs::write(&path, text.as_bytes())?;
        items.push(WorkloadItemSnapshot {
            item_id: format!("secret:{name}"),
            name,
            kind: "secret".to_string(),
            snapshot_seq: 0,
            tag: tag.to_string(),
            sha256: sha256_hex(text.as_bytes()),
            size_bytes: u64::try_from(text.len()).unwrap_or(0),
            provider_snapshot: None,
            format: "json".to_string(),
            path: Some(relative),
            notes: vec!["secret values redacted (sha256 commitments stored)".to_string()],
        });
    }

    let mut pvcs = client.list(namespace, "persistentvolumeclaims")?;
    pvcs.sort_by_key(|item| object_name(item));
    for object in &pvcs {
        let Some(name) = object_name(object) else {
            continue;
        };
        if !super::cloud::include_matches_name(endpoint, &name) {
            continue;
        }
        let relative = format!(
            "k8s/{namespace}/manifests/persistentvolumeclaims/{}.json",
            safe_component(&name)
        );
        let path = staging.path().join(&relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut text = serde_json::to_string_pretty(object)
            .map_err(|error| WorkloadError::Protocol(error.to_string()))?;
        text.push('\n');
        std::fs::write(&path, text.as_bytes())?;
        items.push(WorkloadItemSnapshot {
            item_id: format!("pvc:{name}"),
            name: name.clone(),
            kind: "pvc".to_string(),
            snapshot_seq: 0,
            tag: tag.to_string(),
            sha256: sha256_hex(text.as_bytes()),
            size_bytes: u64::try_from(text.len()).unwrap_or(0),
            provider_snapshot: None,
            format: "json".to_string(),
            path: Some(relative),
            notes: Vec::new(),
        });
        let snapshot_name = format!("limnium-{}-{now_ms}", safe_component(&name));
        let snapshot = client.create_volume_snapshot(namespace, &name, &snapshot_name)?;
        let snapshot_rel = format!(
            "k8s/{namespace}/manifests/volumesnapshots/{}.json",
            safe_component(&name)
        );
        let snapshot_path = staging.path().join(&snapshot_rel);
        if let Some(parent) = snapshot_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut snapshot_text = serde_json::to_string_pretty(&snapshot)
            .map_err(|error| WorkloadError::Protocol(error.to_string()))?;
        snapshot_text.push('\n');
        std::fs::write(&snapshot_path, snapshot_text.as_bytes())?;
        let bytes = client.volume_snapshot_data(namespace, &snapshot_name)?;
        let data_rel = format!("k8s/{namespace}/volumes/{}/data.img", safe_component(&name));
        let data_path = staging.path().join(&data_rel);
        if let Some(parent) = data_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&data_path, &bytes)?;
        items.push(WorkloadItemSnapshot {
            item_id: format!("pvc-volume:{name}"),
            name: name.clone(),
            kind: "pvc-volume".to_string(),
            snapshot_seq: 0,
            tag: tag.to_string(),
            sha256: sha256_hex(&bytes),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(0),
            provider_snapshot: Some(snapshot_name.clone()),
            format: "raw".to_string(),
            path: Some(data_rel),
            notes: vec!["CSI VolumeSnapshot export".to_string()],
        });
        notes.push(format!("pvc {name}: CSI VolumeSnapshot {snapshot_name}"));
    }

    let entry = vault
        .snapshot(
            staging.path(),
            tag,
            &SnapshotOptions {
                carry_forward: false,
                capture_extended_metadata: false,
                ..SnapshotOptions::default()
            },
        )
        .map_err(|error| WorkloadError::Protocol(format!("snapshot failed: {error}")))?;
    for item in &mut items {
        item.snapshot_seq = entry.seq;
    }
    Ok(K8sBackup {
        snapshot_seq: entry.seq,
        items,
        new_drops: entry.new_drops,
        new_slabs: entry.new_slabs,
        logical_bytes: entry.logical_bytes,
        notes,
    })
}

/// Restore a Kubernetes manifest tree to `namespace` via the cluster
/// API. Redacted secrets are skipped (their plaintext never left the
/// cluster), config maps, PVC manifests, and PVC volume data are applied.
pub(crate) fn apply_restore(
    client: &KubernetesClient,
    endpoint: &WorkloadEndpoint,
    root: &Path,
) -> WorkloadResult<K8sApplyReport> {
    let namespace = endpoint
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|namespace| !namespace.is_empty())
        .ok_or_else(|| WorkloadError::Config("kubernetes requires namespace".to_string()))?;
    let mut report = K8sApplyReport::default();
    let manifests = root.join("k8s").join(namespace).join("manifests");
    let mut files = Vec::new();
    collect_json_files(&manifests, &mut files)?;
    files.sort();
    for file in files {
        let text = std::fs::read_to_string(&file)?;
        let object: Value = serde_json::from_str(&text)
            .map_err(|error| WorkloadError::Protocol(format!("manifest JSON: {error}")))?;
        if object.get("kind").and_then(Value::as_str) == Some("Secret")
            && secret_is_redacted(&object)
        {
            report.skipped_secrets += 1;
            continue;
        }
        if object.get("kind").and_then(Value::as_str) == Some("VolumeSnapshot") {
            continue;
        }
        client.apply_object(namespace, &object)?;
        report.applied += 1;
    }
    let volumes = root.join("k8s").join(namespace).join("volumes");
    if volumes.is_dir() {
        let mut pvc_dirs: Vec<PathBuf> = std::fs::read_dir(&volumes)?
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        pvc_dirs.sort();
        for dir in pvc_dirs {
            let Some(pvc) = dir.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let data_path = dir.join("data.img");
            if !data_path.is_file() {
                continue;
            }
            let bytes = std::fs::read(&data_path)?;
            if !bytes.is_empty() {
                client.apply_volume_data(namespace, pvc, &bytes)?;
                report.volumes_restored += 1;
            }
        }
    }
    Ok(report)
}

fn collect_json_files(dir: &Path, out: &mut Vec<PathBuf>) -> WorkloadResult<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(std::result::Result::ok)
        .collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_json_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "json") {
            out.push(path);
        }
    }
    Ok(())
}
