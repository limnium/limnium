//! Kubernetes PVC restore export (#305): `limnium restore <seq>
//! --export k8s-pvc --to <dir|file.tar>` writes a self-contained restore
//! package:
//!
//! * `data.tar.gz` — deterministic gzip-compressed USTAR archive of the
//!   snapshot tree (root-relative paths, mtime 0, uid/gid 0);
//! * `pvc.yaml` — a `PersistentVolumeClaim` sized from the snapshot;
//! * `restore-pod.yaml` — a helper Pod mounting the PVC at `/pvc` and an
//!   `emptyDir` transfer volume at `/transfer`;
//! * `restore.sh` — `kubectl` steps that apply the manifests, copy
//!   `data.tar.gz` into the Pod, extract it into the PVC, and clean up;
//! * `manifest.json` — machine-readable export metadata and digests.
//!
//! No secrets or kubeconfigs are embedded. `--to` ending in `.tar`
//! produces a deterministic archive of the same package files.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{Result, VaultError};
use crate::vault::{NodeKind, Vault};

/// Format tag in reports.
pub const K8S_PVC_FORMAT: &str = "k8s-pvc";
/// Export package version.
pub const K8S_PVC_VERSION: u32 = 1;

/// Optional export settings.
#[derive(Clone, Debug, Default)]
pub struct PvcExportOptions {
    /// PVC/helper Pod name (default derived from the target path).
    pub name: Option<String>,
    /// Namespace for the PVC and helper Pod (default `default`).
    pub namespace: Option<String>,
    /// Optional `storageClassName` for the PVC.
    pub storage_class: Option<String>,
    /// Replace an existing package directory/file.
    pub overwrite: bool,
}

/// Outcome of a Kubernetes PVC restore export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sPvcReport {
    pub format: String,
    pub snapshot: u64,
    pub target: String,
    pub archive: bool,
    pub pvc_name: String,
    pub namespace: String,
    pub storage_request: String,
    pub files: u64,
    pub logical_bytes: u64,
    pub data_tar_gz_bytes: u64,
    pub data_tar_gz_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_sha256: Option<String>,
    pub package_files: Vec<String>,
}

fn gzip_deterministic(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn sha256_hex(bytes: &[u8]) -> String {
    crate::vault::hex(&Sha256::digest(bytes))
}

fn validate_dns_label(kind: &str, value: &str) -> Result<()> {
    let valid = !value.is_empty()
        && value.len() <= 63
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !value.starts_with('-')
        && !value.ends_with('-');
    if !valid {
        return Err(VaultError::InvalidInput(format!(
            "{kind} must be a lowercase DNS-1123 label (a-z0-9-, max 63): `{value}`"
        )));
    }
    Ok(())
}

fn validate_storage_class(value: &str) -> Result<()> {
    let valid = !value.is_empty()
        && value.len() <= 253
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(VaultError::InvalidInput(format!(
            "storage class must be 1-253 characters of [A-Za-z0-9._-]: `{value}`"
        )));
    }
    Ok(())
}

fn derive_name(to: &Path) -> String {
    let stem = to
        .file_stem()
        .map_or_else(String::new, |value| value.to_string_lossy().to_lowercase());
    let mut name = String::new();
    let mut last_dash = false;
    for ch in stem.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            name.push(ch);
            last_dash = false;
        } else if !last_dash && !name.is_empty() {
            name.push('-');
            last_dash = true;
        }
    }
    let name = name.trim_matches('-').to_string();
    if name.is_empty() {
        "limnium-restore".to_string()
    } else if name.len() > 63 {
        name.chars()
            .take(63)
            .collect::<String>()
            .trim_end_matches('-')
            .to_string()
    } else {
        name
    }
}

fn storage_request(logical_bytes: u64) -> String {
    let with_headroom = logical_bytes
        .saturating_add(logical_bytes / 5)
        .saturating_add(64 * 1024 * 1024);
    if with_headroom >= 1024 * 1024 * 1024 {
        let gib = with_headroom.div_ceil(1024 * 1024 * 1024);
        format!("{gib}Gi")
    } else {
        let mib = with_headroom.div_ceil(1024 * 1024);
        format!("{mib}Mi")
    }
}

#[allow(clippy::format_push_string)]
fn pvc_yaml(name: &str, namespace: &str, storage_class: Option<&str>, storage: &str) -> String {
    let mut out = format!(
        "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata:\n  name: {name}\n  namespace: {namespace}\n  labels:\n    app.kubernetes.io/name: limnium-restore\nspec:\n  accessModes:\n    - ReadWriteOnce\n"
    );
    if let Some(class) = storage_class {
        out.push_str(&format!("  storageClassName: {class}\n"));
    }
    out.push_str(&format!(
        "  resources:\n    requests:\n      storage: {storage}\n"
    ));
    out
}

fn pod_yaml(name: &str, namespace: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}-restore\n  namespace: {namespace}\n  labels:\n    app.kubernetes.io/name: limnium-restore\nspec:\n  restartPolicy: Never\n  containers:\n    - name: restore\n      image: busybox:1.36\n      command: [\"sh\", \"-c\", \"sleep 3600\"]\n      volumeMounts:\n        - name: pvc\n          mountPath: /pvc\n        - name: transfer\n          mountPath: /transfer\n  volumes:\n    - name: pvc\n      persistentVolumeClaim:\n        claimName: {name}\n    - name: transfer\n      emptyDir: {{}}\n"
    )
}

fn restore_script(name: &str, namespace: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # Restore a Limnium snapshot export into Kubernetes PVC `{name}` (#305).\n\
         # Run from the directory containing pvc.yaml, restore-pod.yaml, and data.tar.gz.\n\
         set -eu\n\
         NAMESPACE=\"${{NAMESPACE:-{namespace}}}\"\n\
         PVC=\"{name}\"\n\
         POD=\"{name}-restore\"\n\
         kubectl apply -n \"$NAMESPACE\" -f pvc.yaml\n\
         kubectl apply -n \"$NAMESPACE\" -f restore-pod.yaml\n\
         kubectl wait -n \"$NAMESPACE\" --for=condition=Ready \"pod/$POD\" --timeout=120s\n\
         kubectl cp data.tar.gz \"$NAMESPACE/$POD:/transfer/data.tar.gz\"\n\
         kubectl exec -n \"$NAMESPACE\" \"$POD\" -- tar -xzf /transfer/data.tar.gz -C /pvc\n\
         kubectl delete pod -n \"$NAMESPACE\" \"$POD\" --wait=false\n\
         echo \"restored Limnium snapshot into PVC $PVC in namespace $NAMESPACE\"\n"
    )
}

/// Export snapshot `seq` as a Kubernetes PVC restore package.
///
/// # Errors
///
/// Returns an error for a missing snapshot, invalid names/storage class,
/// an existing target without `overwrite`, or I/O/archive failures.
#[allow(clippy::too_many_lines)]
pub fn export_k8s_pvc(
    vault: &mut Vault,
    seq: u64,
    to: &Path,
    options: &PvcExportOptions,
) -> Result<K8sPvcReport> {
    let archive = to
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"));
    if to.exists() && !options.overwrite {
        return Err(VaultError::InvalidInput(format!(
            "{} already exists; pass --overwrite to replace it",
            to.display()
        )));
    }
    let name = match &options.name {
        Some(name) => {
            validate_dns_label("PVC name", name)?;
            name.clone()
        }
        None => derive_name(to),
    };
    let namespace = options
        .namespace
        .clone()
        .unwrap_or_else(|| "default".to_string());
    validate_dns_label("namespace", &namespace)?;
    if let Some(class) = &options.storage_class {
        validate_storage_class(class)?;
    }

    let listing = vault.restore_listing(seq)?;
    let mut rows: Vec<(String, u64)> = listing
        .rows
        .into_iter()
        .filter(|row| row.kind == NodeKind::File)
        .map(|row| (row.path, row.size))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let files = rows.len() as u64;
    let logical_bytes: u64 = rows.iter().map(|(_, size)| *size).sum();
    let mut data_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(rows.len());
    for (path, _) in &rows {
        let normalized = path.replace('\\', "/").trim_start_matches('/').to_string();
        if normalized.is_empty()
            || normalized
                .split('/')
                .any(|part| part == ".." || part == ".")
        {
            return Err(VaultError::Corrupt(format!(
                "unsafe snapshot path for Kubernetes export: {path}"
            )));
        }
        let mut bytes = Vec::new();
        vault.cat(seq, path, &mut bytes)?;
        data_files.push((normalized, bytes));
    }
    let data_tar = crate::serve_ui::build_tar(&data_files)
        .map_err(|error| VaultError::Corrupt(format!("PVC data tar: {error}")))?;
    let data_gz = gzip_deterministic(&data_tar)?;
    let data_sha256 = sha256_hex(&data_gz);
    let storage = storage_request(logical_bytes);
    let manifest = serde_json::json!({
        "version": K8S_PVC_VERSION,
        "format": K8S_PVC_FORMAT,
        "snapshot": seq,
        "pvc_name": name,
        "namespace": namespace,
        "storage_request": storage,
        "files": files,
        "logical_bytes": logical_bytes,
        "data_tar_gz_bytes": data_gz.len(),
        "data_tar_gz_sha256": data_sha256,
        "package_files": ["data.tar.gz", "pvc.yaml", "restore-pod.yaml", "restore.sh", "manifest.json"],
        "restore": [
            "kubectl apply -f pvc.yaml",
            "kubectl apply -f restore-pod.yaml",
            "kubectl cp data.tar.gz <namespace>/<name>-restore:/transfer/data.tar.gz",
            "kubectl exec <namespace>/<name>-restore -- tar -xzf /transfer/data.tar.gz -C /pvc"
        ]
    });
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');
    let package: Vec<(String, Vec<u8>)> = vec![
        ("data.tar.gz".to_string(), data_gz),
        (
            "pvc.yaml".to_string(),
            pvc_yaml(
                &name,
                &namespace,
                options.storage_class.as_deref(),
                &storage,
            )
            .into_bytes(),
        ),
        (
            "restore-pod.yaml".to_string(),
            pod_yaml(&name, &namespace).into_bytes(),
        ),
        (
            "restore.sh".to_string(),
            restore_script(&name, &namespace).into_bytes(),
        ),
        ("manifest.json".to_string(), manifest_bytes),
    ];
    let package_files: Vec<String> = package.iter().map(|(name, _)| name.clone()).collect();
    let package_sha256 = if archive {
        let tar = crate::serve_ui::build_tar(&package)
            .map_err(|error| VaultError::Corrupt(format!("PVC package tar: {error}")))?;
        if let Some(parent) = to.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut file = File::create(to)?;
        file.write_all(&tar)?;
        file.sync_all()?;
        Some(sha256_hex(&tar))
    } else {
        if to.is_dir() {
            std::fs::remove_dir_all(to)?;
        } else if to.exists() {
            std::fs::remove_file(to)?;
        }
        std::fs::create_dir_all(to)?;
        for (file_name, bytes) in &package {
            std::fs::write(to.join(file_name), bytes)?;
        }
        // Mark the restore helper executable on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(
                to.join("restore.sh"),
                std::fs::Permissions::from_mode(0o755),
            );
        }
        None
    };
    let data_tar_gz_bytes = package[0].1.len() as u64;
    Ok(K8sPvcReport {
        format: K8S_PVC_FORMAT.to_string(),
        snapshot: seq,
        target: to.to_string_lossy().to_string(),
        archive,
        pvc_name: name,
        namespace,
        storage_request: storage,
        files,
        logical_bytes,
        data_tar_gz_bytes,
        data_tar_gz_sha256: data_sha256,
        package_sha256,
        package_files,
    })
}
