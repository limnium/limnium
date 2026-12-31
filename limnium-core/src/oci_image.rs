//! Container image restore export (#305): `limnium restore <seq>
//! --export oci-image --to <file.tar>` builds a deterministic OCI image
//! layout archive (`oci-layout`, `index.json`, `blobs/sha256/...`)
//! containing one gzip-compressed layer with the snapshot tree under
//! `/data` and a minimal Linux config.
//!
//! Load with `podman load -i <file.tar>`, `skopeo copy
//! oci-archive:<file.tar> docker-daemon:<repo>:<tag>`, `ctr images
//! import`, or `docker load` (Docker Engine with OCI-layout archive
//! support).
//!
//! Determinism: no timestamps, fixed uid/gid/mode, fixed gzip mtime 0,
//! sorted file order, and canonical (compact) JSON for every blob.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{Result, VaultError};
use crate::vault::{NodeKind, Vault};

/// Format tag in reports.
pub const OCI_IMAGE_FORMAT: &str = "oci-image";
/// Media type for the image config blob.
pub const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
/// Media type for the gzip layer blob.
pub const OCI_LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
/// Media type for the image manifest.
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
/// Media type for the image index.
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
/// Directory inside the container image holding the restored files.
pub const OCI_DATA_DIR: &str = "data";

/// Outcome of an OCI container image export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageReport {
    pub format: String,
    pub snapshot: u64,
    pub target: String,
    pub repo_tag: String,
    pub files: u64,
    pub logical_bytes: u64,
    /// Compressed layer size in bytes.
    pub layer_bytes: u64,
    /// SHA-256 of the compressed layer (`blobs/sha256/<digest>`).
    pub layer_sha256: String,
    /// SHA-256 of the uncompressed layer tar (`diff_id`).
    pub diff_id: String,
    pub config_sha256: String,
    pub manifest_sha256: String,
    pub index_sha256: String,
    pub file_size: u64,
    /// SHA-256 of the complete archive file.
    pub sha256: String,
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", crate::vault::hex(&digest))
}

fn gzip_deterministic(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

/// Sanitize a repository tag: keep `[a-z0-9._/-]`, lowercase the repo
/// part, reject empty/leading separators.
fn default_repo_tag(seq: u64) -> String {
    format!("limnium/restore:snapshot-{seq}")
}

/// Validate a user-supplied repo tag loosely (Docker reference syntax:
/// lowercase repo path + optional `:tag`).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an invalid reference.
pub fn validate_repo_tag(repo_tag: &str) -> Result<()> {
    let trimmed = repo_tag.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(VaultError::InvalidInput(
            "repo tag must be 1-255 characters".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(VaultError::InvalidInput(
            "repo tag must not contain whitespace or control characters".to_string(),
        ));
    }
    let (repo, tag) = trimmed
        .rsplit_once(':')
        .filter(|(repo, _)| !repo.contains('/') || !repo.ends_with(':'))
        .map_or((trimmed, "latest"), |(repo, tag)| (repo, tag));
    let _ = tag;
    if repo.is_empty() || repo.starts_with('/') || repo.ends_with('/') || repo.contains("//") {
        return Err(VaultError::InvalidInput(format!(
            "invalid repository reference `{repo_tag}`"
        )));
    }
    Ok(())
}

/// Export snapshot `seq` as an OCI image layout archive.
///
/// # Errors
///
/// Returns an error for a missing snapshot, an unreadable file, an
/// existing target without `overwrite`, or invalid `repo_tag`.
#[allow(clippy::too_many_lines)]
pub fn export_oci_image(
    vault: &mut Vault,
    seq: u64,
    to: &Path,
    overwrite: bool,
    repo_tag: Option<&str>,
) -> Result<OciImageReport> {
    if to.exists() && !overwrite {
        return Err(VaultError::InvalidInput(format!(
            "{} already exists; pass --overwrite to replace it",
            to.display()
        )));
    }
    let repo_tag = repo_tag.map_or_else(|| default_repo_tag(seq), str::to_string);
    validate_repo_tag(&repo_tag)?;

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

    // Build the layer tar with files under `data/<path>` in sorted order.
    let mut layer_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(rows.len());
    for (path, _) in &rows {
        let normalized = path.replace('\\', "/").trim_start_matches('/').to_string();
        let mut bytes = Vec::new();
        vault.cat(seq, path, &mut bytes)?;
        layer_files.push((format!("{OCI_DATA_DIR}/{normalized}"), bytes));
    }
    let layer_tar = crate::serve_ui::build_tar(&layer_files)
        .map_err(|error| VaultError::Corrupt(format!("OCI layer tar: {error}")))?;
    let diff_id = sha256_prefixed(&layer_tar);
    let layer_gz = gzip_deterministic(&layer_tar)?;
    let layer_bytes = layer_gz.len() as u64;
    let layer_digest = sha256_prefixed(&layer_gz);

    let config = serde_json::json!({
        "created": "1970-01-01T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Cmd": ["/bin/sh"],
            "WorkingDir": format!("/{OCI_DATA_DIR}"),
            "Labels": {
                "org.opencontainers.image.title": "Limnium restored snapshot",
                "org.opencontainers.image.description": format!("Limnium snapshot {seq} restore image"),
            }
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [diff_id]
        },
        "history": [{
            "created": "1970-01-01T00:00:00Z",
            "created_by": format!("limnium restore --export oci-image (snapshot {seq})"),
            "comment": format!("{files} file(s), {logical_bytes} logical bytes")
        }]
    });
    let config_bytes = serde_json::to_vec(&config)?;
    let config_digest = sha256_prefixed(&config_bytes);

    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": OCI_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": config_bytes.len(),
        },
        "layers": [{
            "mediaType": OCI_LAYER_MEDIA_TYPE,
            "digest": layer_digest,
            "size": layer_gz.len(),
        }],
        "annotations": {
            "org.opencontainers.image.ref.name": repo_tag,
            "org.opencontainers.image.title": "Limnium restored snapshot",
        }
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let manifest_digest = sha256_prefixed(&manifest_bytes);

    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX_MEDIA_TYPE,
        "manifests": [{
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "digest": manifest_digest,
            "size": manifest_bytes.len(),
            "annotations": {
                "org.opencontainers.image.ref.name": repo_tag,
            }
        }]
    });
    let index_bytes = serde_json::to_vec(&index)?;
    let index_digest = sha256_prefixed(&index_bytes);
    let oci_layout = br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec();

    let blob = |digest: &str| digest.trim_start_matches("sha256:").to_string();
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    entries.insert("oci-layout".to_string(), oci_layout);
    entries.insert("index.json".to_string(), index_bytes);
    entries.insert(
        format!("blobs/sha256/{}", blob(&config_digest)),
        config_bytes,
    );
    entries.insert(
        format!("blobs/sha256/{}", blob(&manifest_digest)),
        manifest_bytes,
    );
    entries.insert(format!("blobs/sha256/{}", blob(&layer_digest)), layer_gz);
    let files_for_archive: Vec<(String, Vec<u8>)> = entries.into_iter().collect();
    let archive = crate::serve_ui::build_tar(&files_for_archive)
        .map_err(|error| VaultError::Corrupt(format!("OCI archive tar: {error}")))?;

    if let Some(parent) = to.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut output = File::create(to)?;
    output.write_all(&archive)?;
    output.sync_all()?;

    let sha256 = crate::vault::hex(&Sha256::digest(&archive));
    Ok(OciImageReport {
        format: OCI_IMAGE_FORMAT.to_string(),
        snapshot: seq,
        target: to.to_string_lossy().to_string(),
        repo_tag,
        files,
        logical_bytes,
        layer_bytes,
        layer_sha256: layer_digest.trim_start_matches("sha256:").to_string(),
        diff_id: diff_id.trim_start_matches("sha256:").to_string(),
        config_sha256: config_digest.trim_start_matches("sha256:").to_string(),
        manifest_sha256: manifest_digest.trim_start_matches("sha256:").to_string(),
        index_sha256: index_digest.trim_start_matches("sha256:").to_string(),
        file_size: archive.len() as u64,
        sha256,
    })
}
