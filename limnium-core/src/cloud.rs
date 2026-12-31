//! Cloud provider onboarding, connection test, bucket/layout bootstrap,
//! and resumable slab sync with cost previews (#89, #90).
//!
//! Everything here is explicit and opt-in: `cloud_sync` only runs when
//! a caller (CLI, daemon schedule) invokes it on configured providers.
//! Sync uploads **slab objects only** — snapshot manifests and the
//! vault index never leave the hot vault tier (cost honesty law #11).
//! Every sync reports a projected upload cost before/with the result,
//! and `dry_run` performs zero uploads.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::azure::{AzureClient, AzureError};
use crate::cost::{CostConfig, PriceBook, StorageClass};
use crate::dropbox::{DropboxClient, DropboxError};
use crate::error::{Result, VaultError};
use crate::gcs::{GcsClient, GcsError};
use crate::gdrive::{GoogleDriveClient, GoogleDriveError};
use crate::onedrive::{OneDriveClient, OneDriveError};
use crate::provider_route::{
    parse_provider_locator, provider_locator, ProviderConfig, ProviderEndpoint, ProviderTransport,
};
use crate::s3::S3Client;
use crate::sftp::{SftpClient, SftpError};
use crate::smb::{SmbClient, SmbError};
use crate::vault::Vault;
use crate::webdav_client::{WebDavClient, WebDavError};
use crate::worm::{WormObjectKind, WormUploadContext};

/// Result of a provider connection test.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionTestReport {
    pub provider: String,
    /// `local-dir`, `http`, or `s3`.
    pub transport: String,
    pub ok: bool,
    pub objects_seen: usize,
    pub latency_ms: u64,
    pub message: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Result of bucket/layout bootstrap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapReport {
    pub provider: String,
    pub transport: String,
    pub bucket: String,
    pub prefix: String,
    pub bucket_existed: bool,
    pub bucket_created: bool,
    pub existing_objects: usize,
    pub existing_bytes: u64,
    pub layout_ok: bool,
    pub warnings: Vec<String>,
}

fn map_s3_error(provider: &str, error: &crate::s3::S3Error) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_webdav_error(provider: &str, error: &WebDavError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_dropbox_error(provider: &str, error: &DropboxError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_gdrive_error(provider: &str, error: &GoogleDriveError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_onedrive_error(provider: &str, error: &OneDriveError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_sftp_error(provider: &str, error: &SftpError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_smb_error(provider: &str, error: &SmbError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_gcs_error(provider: &str, error: &GcsError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

fn map_azure_error(provider: &str, error: &AzureError) -> VaultError {
    VaultError::Corrupt(format!("provider `{provider}`: {error}"))
}

/// Connection test for the OAuth consumer backends (shared probe flow).
#[allow(clippy::too_many_arguments)]
fn test_consumer_backend(
    endpoint: &ProviderEndpoint,
    transport: &str,
    message: String,
    started: Instant,
    write_probe: bool,
    list: impl FnOnce() -> Result<Vec<(String, u64)>>,
    put: impl Fn(&str, &[u8]) -> Result<()>,
    head: impl Fn(&str) -> Result<Option<u64>>,
    delete: impl Fn(&str) -> Result<()>,
) -> Result<ConnectionTestReport> {
    let listed = list()?;
    let mut warnings = Vec::new();
    if write_probe {
        let probe = format!(
            ".limnium-probe-{}-{}",
            std::process::id(),
            crate::vault::now_ms()
        );
        let probe_bytes = b"limnium connection probe";
        put(&probe, probe_bytes)?;
        let len = head(&probe)?;
        let expected = Some(probe_bytes.len() as u64);
        if len != expected {
            warnings.push(format!(
                "write probe length mismatch: expected {expected:?}, got {len:?}"
            ));
        }
        if let Err(error) = delete(&probe) {
            warnings.push(format!("write probe cleanup failed: {error}"));
        }
    }
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ConnectionTestReport {
        provider: endpoint.id.clone(),
        transport: transport.to_string(),
        ok: true,
        objects_seen: listed.len(),
        latency_ms,
        message,
        warnings,
    })
}

/// Validate metadata-like object placement for a listed provider prefix.
fn audit_listed_layout(
    objects: &[(String, u64)],
    retrieval_class: bool,
    warnings: &mut Vec<String>,
) -> bool {
    let mut layout_ok = true;
    for (name, _) in objects {
        if !looks_like_metadata(name) {
            continue;
        }
        if retrieval_class {
            layout_ok = false;
            warnings.push(format!(
                "metadata-like object `{name}` found on a retrieval-class tier; \
                 manifests and the vault index must stay on a hot tier"
            ));
        } else {
            warnings.push(format!(
                "metadata-like object `{name}` found under the slab prefix; Limnium \
                 sync uploads slab objects only"
            ));
        }
    }
    layout_ok
}

/// Test connectivity and credentials for one configured endpoint.
/// S3: lists the configured prefix (and optionally round-trips a
/// probe object). Local-dir: verifies the root is usable.
#[allow(clippy::too_many_lines)]
pub fn test_provider_endpoint(
    vault_dir: &Path,
    endpoint: &ProviderEndpoint,
    write_probe: bool,
) -> Result<ConnectionTestReport> {
    match &endpoint.transport {
        ProviderTransport::S3(transport) => {
            let started = Instant::now();
            let client = S3Client::from_transport(transport)
                .map_err(|error| map_s3_error(&endpoint.id, &error))?;
            let listed = client
                .list_objects("")
                .map_err(|error| map_s3_error(&endpoint.id, &error))?;
            let mut warnings = Vec::new();
            if write_probe {
                let probe = format!(
                    ".limnium-probe-{}-{}",
                    std::process::id(),
                    crate::vault::now_ms()
                );
                let probe_bytes = b"limnium connection probe";
                client
                    .put_object(&probe, probe_bytes)
                    .map_err(|error| map_s3_error(&endpoint.id, &error))?;
                let len = client
                    .head_object(&probe)
                    .map_err(|error| map_s3_error(&endpoint.id, &error))?;
                let expected = Some(probe_bytes.len() as u64);
                if len != expected {
                    warnings.push(format!(
                        "write probe length mismatch: expected {expected:?}, got {len:?}"
                    ));
                }
                if let Err(error) = client.delete_object(&probe) {
                    warnings.push(format!("write probe cleanup failed: {error}"));
                }
            }
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(ConnectionTestReport {
                provider: endpoint.id.clone(),
                transport: "s3".to_string(),
                ok: true,
                objects_seen: listed.len(),
                latency_ms,
                message: format!(
                    "connected to {} (bucket {}, region {})",
                    transport.endpoint, transport.bucket, transport.region
                ),
                warnings,
            })
        }
        ProviderTransport::LocalDir { root } => {
            let root = if root.is_absolute() {
                root.clone()
            } else {
                vault_dir.join(root)
            };
            let started = Instant::now();
            let existed = root.is_dir();
            if !existed {
                std::fs::create_dir_all(&root)?;
            }
            let mut warnings = Vec::new();
            if write_probe {
                let probe = root.join(format!(".limnium-probe-{}", std::process::id()));
                std::fs::write(&probe, b"limnium connection probe")?;
                std::fs::remove_file(&probe)?;
            }
            let objects_seen = std::fs::read_dir(&root).map_or(0, |entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
                    .count()
            });
            if !existed {
                warnings.push(format!(
                    "created local provider directory {}",
                    root.display()
                ));
            }
            Ok(ConnectionTestReport {
                provider: endpoint.id.clone(),
                transport: "local-dir".to_string(),
                ok: true,
                objects_seen,
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                message: format!("local directory {} is ready", root.display()),
                warnings,
            })
        }
        ProviderTransport::WebDav(transport) => {
            let started = Instant::now();
            let client = WebDavClient::from_transport(transport)
                .map_err(|error| map_webdav_error(&endpoint.id, &error))?;
            let mut warnings = Vec::new();
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(WebDavError::ListingUnsupported) => {
                    warnings.push(
                        "server does not support PROPFIND listing; sync resume falls back to \
                         HEAD probes"
                            .to_string(),
                    );
                    Vec::new()
                }
                Err(error) => return Err(map_webdav_error(&endpoint.id, &error)),
            };
            if write_probe {
                let probe = format!(
                    ".limnium-probe-{}-{}",
                    std::process::id(),
                    crate::vault::now_ms()
                );
                let probe_bytes = b"limnium connection probe";
                client
                    .put_object(&probe, probe_bytes)
                    .map_err(|error| map_webdav_error(&endpoint.id, &error))?;
                let len = client
                    .head_object(&probe)
                    .map_err(|error| map_webdav_error(&endpoint.id, &error))?;
                let expected = Some(probe_bytes.len() as u64);
                if len != expected {
                    warnings.push(format!(
                        "write probe length mismatch: expected {expected:?}, got {len:?}"
                    ));
                }
                if let Err(error) = client.delete_object(&probe) {
                    warnings.push(format!("write probe cleanup failed: {error}"));
                }
            }
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(ConnectionTestReport {
                provider: endpoint.id.clone(),
                transport: "webdav".to_string(),
                ok: true,
                objects_seen: listed.len(),
                latency_ms,
                message: format!(
                    "connected to {} (prefix {})",
                    transport.endpoint, transport.prefix
                ),
                warnings,
            })
        }
        ProviderTransport::Dropbox(transport) => {
            let started = Instant::now();
            let client = DropboxClient::from_transport(transport)
                .map_err(|error| map_dropbox_error(&endpoint.id, &error))?;
            test_consumer_backend(
                endpoint,
                "dropbox",
                format!(
                    "connected to {} (prefix {})",
                    transport.api_base, transport.prefix
                ),
                started,
                write_probe,
                || {
                    client
                        .list_objects("")
                        .map(|list| {
                            list.into_iter()
                                .map(|object| (object.name, object.size))
                                .collect()
                        })
                        .map_err(|error| map_dropbox_error(&endpoint.id, &error))
                },
                |name, bytes| {
                    client
                        .put_object(name, bytes)
                        .map_err(|error| map_dropbox_error(&endpoint.id, &error))
                },
                |name| {
                    client
                        .head_object(name)
                        .map_err(|error| map_dropbox_error(&endpoint.id, &error))
                },
                |name| {
                    client
                        .delete_object(name)
                        .map_err(|error| map_dropbox_error(&endpoint.id, &error))
                },
            )
        }
        ProviderTransport::GoogleDrive(transport) => {
            let started = Instant::now();
            let client = GoogleDriveClient::from_transport(transport)
                .map_err(|error| map_gdrive_error(&endpoint.id, &error))?;
            test_consumer_backend(
                endpoint,
                "google-drive",
                format!(
                    "connected to {} (prefix {})",
                    transport.drive_base, transport.prefix
                ),
                started,
                write_probe,
                || {
                    client
                        .list_objects("")
                        .map(|list| {
                            list.into_iter()
                                .map(|object| (object.name, object.size))
                                .collect()
                        })
                        .map_err(|error| map_gdrive_error(&endpoint.id, &error))
                },
                |name, bytes| {
                    client
                        .put_object(name, bytes)
                        .map_err(|error| map_gdrive_error(&endpoint.id, &error))
                },
                |name| {
                    client
                        .head_object(name)
                        .map_err(|error| map_gdrive_error(&endpoint.id, &error))
                },
                |name| {
                    client
                        .delete_object(name)
                        .map_err(|error| map_gdrive_error(&endpoint.id, &error))
                },
            )
        }
        ProviderTransport::OneDrive(transport) => {
            let started = Instant::now();
            let client = OneDriveClient::from_transport(transport)
                .map_err(|error| map_onedrive_error(&endpoint.id, &error))?;
            test_consumer_backend(
                endpoint,
                "onedrive",
                format!(
                    "connected to {} (prefix {})",
                    transport.graph_base, transport.prefix
                ),
                started,
                write_probe,
                || {
                    client
                        .list_objects("")
                        .map(|list| {
                            list.into_iter()
                                .map(|object| (object.name, object.size))
                                .collect()
                        })
                        .map_err(|error| map_onedrive_error(&endpoint.id, &error))
                },
                |name, bytes| {
                    client
                        .put_object(name, bytes)
                        .map_err(|error| map_onedrive_error(&endpoint.id, &error))
                },
                |name| {
                    client
                        .head_object(name)
                        .map_err(|error| map_onedrive_error(&endpoint.id, &error))
                },
                |name| {
                    client
                        .delete_object(name)
                        .map_err(|error| map_onedrive_error(&endpoint.id, &error))
                },
            )
        }
        ProviderTransport::Sftp(transport) => {
            let started = Instant::now();
            let client = SftpClient::from_transport(transport)
                .map_err(|error| map_sftp_error(&endpoint.id, &error))?;
            let listed = client
                .list_objects("")
                .map_err(|error| map_sftp_error(&endpoint.id, &error))?;
            let mut warnings = Vec::new();
            if write_probe {
                let probe = format!(
                    ".limnium-probe-{}-{}",
                    std::process::id(),
                    crate::vault::now_ms()
                );
                let probe_bytes = b"limnium connection probe";
                client
                    .put_object(&probe, probe_bytes)
                    .map_err(|error| map_sftp_error(&endpoint.id, &error))?;
                let len = client
                    .head_object(&probe)
                    .map_err(|error| map_sftp_error(&endpoint.id, &error))?;
                let expected = Some(probe_bytes.len() as u64);
                if len != expected {
                    warnings.push(format!(
                        "write probe length mismatch: expected {expected:?}, got {len:?}"
                    ));
                }
                if let Err(error) = client.delete_object(&probe) {
                    warnings.push(format!("write probe cleanup failed: {error}"));
                }
            }
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(ConnectionTestReport {
                provider: endpoint.id.clone(),
                transport: "sftp".to_string(),
                ok: true,
                objects_seen: listed.len(),
                latency_ms,
                message: format!(
                    "connected to {}@{}:{} (prefix {})",
                    transport.username, transport.host, transport.port, transport.prefix
                ),
                warnings,
            })
        }
        ProviderTransport::Smb(transport) => {
            let started = Instant::now();
            let client = SmbClient::from_transport(transport)
                .map_err(|error| map_smb_error(&endpoint.id, &error))?;
            let listed = client
                .list_objects("")
                .map_err(|error| map_smb_error(&endpoint.id, &error))?;
            let mut warnings = Vec::new();
            if write_probe {
                let probe = format!(
                    ".limnium-probe-{}-{}",
                    std::process::id(),
                    crate::vault::now_ms()
                );
                let probe_bytes = b"limnium connection probe";
                client
                    .put_object(&probe, probe_bytes)
                    .map_err(|error| map_smb_error(&endpoint.id, &error))?;
                let len = client
                    .head_object(&probe)
                    .map_err(|error| map_smb_error(&endpoint.id, &error))?;
                let expected = Some(probe_bytes.len() as u64);
                if len != expected {
                    warnings.push(format!(
                        "write probe length mismatch: expected {expected:?}, got {len:?}"
                    ));
                }
                if let Err(error) = client.delete_object(&probe) {
                    warnings.push(format!("write probe cleanup failed: {error}"));
                }
            }
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(ConnectionTestReport {
                provider: endpoint.id.clone(),
                transport: "smb".to_string(),
                ok: true,
                objects_seen: listed.len(),
                latency_ms,
                message: format!(
                    "connected to {}@{}:{} share `{}` (prefix {})",
                    transport.username,
                    transport.host,
                    transport.port,
                    transport.share,
                    transport.root_path()
                ),
                warnings,
            })
        }
        ProviderTransport::Gcs(transport) => {
            let started = Instant::now();
            let client = GcsClient::from_transport(transport)
                .map_err(|error| map_gcs_error(&endpoint.id, &error))?;
            let listed = client
                .list_objects("")
                .map_err(|error| map_gcs_error(&endpoint.id, &error))?;
            let mut warnings = Vec::new();
            if write_probe {
                let probe = format!(
                    ".limnium-probe-{}-{}",
                    std::process::id(),
                    crate::vault::now_ms()
                );
                let probe_bytes = b"limnium connection probe";
                client
                    .put_object(&probe, probe_bytes)
                    .map_err(|error| map_gcs_error(&endpoint.id, &error))?;
                let len = client
                    .head_object(&probe)
                    .map_err(|error| map_gcs_error(&endpoint.id, &error))?;
                let expected = Some(probe_bytes.len() as u64);
                if len != expected {
                    warnings.push(format!(
                        "write probe length mismatch: expected {expected:?}, got {len:?}"
                    ));
                }
                if let Err(error) = client.delete_object(&probe) {
                    warnings.push(format!("write probe cleanup failed: {error}"));
                }
            }
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(ConnectionTestReport {
                provider: endpoint.id.clone(),
                transport: "gcs".to_string(),
                ok: true,
                objects_seen: listed.len(),
                latency_ms,
                message: format!(
                    "connected to {} (bucket {}, prefix {})",
                    transport.endpoint, transport.bucket, transport.prefix
                ),
                warnings,
            })
        }
        ProviderTransport::Azure(transport) => {
            let started = Instant::now();
            let client = AzureClient::from_transport(transport)
                .map_err(|error| map_azure_error(&endpoint.id, &error))?;
            let listed = client
                .list_blobs("")
                .map_err(|error| map_azure_error(&endpoint.id, &error))?;
            let mut warnings = Vec::new();
            if write_probe {
                let probe = format!(
                    ".limnium-probe-{}-{}",
                    std::process::id(),
                    crate::vault::now_ms()
                );
                let probe_bytes = b"limnium connection probe";
                client
                    .put_object(&probe, probe_bytes)
                    .map_err(|error| map_azure_error(&endpoint.id, &error))?;
                let len = client
                    .head_object(&probe)
                    .map_err(|error| map_azure_error(&endpoint.id, &error))?;
                let expected = Some(probe_bytes.len() as u64);
                if len != expected {
                    warnings.push(format!(
                        "write probe length mismatch: expected {expected:?}, got {len:?}"
                    ));
                }
                if let Err(error) = client.delete_object(&probe) {
                    warnings.push(format!("write probe cleanup failed: {error}"));
                }
            }
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(ConnectionTestReport {
                provider: endpoint.id.clone(),
                transport: "azure".to_string(),
                ok: true,
                objects_seen: listed.len(),
                latency_ms,
                message: format!(
                    "connected to {} (account {}, container {}, prefix {})",
                    transport.endpoint, transport.account, transport.container, transport.prefix
                ),
                warnings,
            })
        }
        ProviderTransport::Http { base_url, .. } => Ok(ConnectionTestReport {
            provider: endpoint.id.clone(),
            transport: "http".to_string(),
            ok: true,
            objects_seen: 0,
            latency_ms: 0,
            message: format!(
                "http range endpoint {base_url} is read-only; no write probe attempted"
            ),
            warnings: vec![
                "http provider transport is read-only: connection test does not contact the server"
                    .to_string(),
            ],
        }),
    }
}

/// Names that look like manifests or the vault index. Sync never
/// uploads them; bootstrap flags them if found on a retrieval-class
/// tier.
fn looks_like_metadata(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    std::path::Path::new(&lowered)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
        || lowered.contains("manifest")
        || lowered.starts_with("snapshots/")
        || lowered.starts_with("index/")
        || lowered == "index"
        || lowered.contains("vault-index")
}

/// Validate the bucket/key layout and optionally create a missing
/// bucket. Never writes manifests/index; rejects a layout where
/// metadata-like objects sit on a retrieval-class tier.
#[allow(clippy::too_many_lines)]
pub fn bootstrap_provider(
    vault_dir: &Path,
    endpoint: &ProviderEndpoint,
    create_bucket: bool,
) -> Result<BootstrapReport> {
    match &endpoint.transport {
        ProviderTransport::S3(transport) => {
            let client = S3Client::from_transport(transport)
                .map_err(|error| map_s3_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() || is_missing_bucket(&error) => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` bucket `{}` does not exist; pass --create-bucket to create it",
                            endpoint.id, transport.bucket
                        )));
                    }
                    client
                        .create_bucket()
                        .map_err(|error| map_s3_error(&endpoint.id, &error))?;
                    bucket_created = true;
                    client
                        .list_objects("")
                        .map_err(|error| map_s3_error(&endpoint.id, &error))?
                }
                Err(error) => return Err(map_s3_error(&endpoint.id, &error)),
            };
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class =
                transport.needs_restore() || endpoint.storage_class == Some(StorageClass::Cold);
            let mut warnings = Vec::new();
            let mut layout_ok = true;
            for object in &listed {
                if looks_like_metadata(&object.name) {
                    if retrieval_class {
                        layout_ok = false;
                        warnings.push(format!(
                            "metadata-like object `{}` found on a retrieval-class tier; \
                             manifests and the vault index must stay on a hot tier",
                            object.key
                        ));
                    } else {
                        warnings.push(format!(
                            "metadata-like object `{}` found under the slab prefix; Limnium \
                             sync uploads slab objects only",
                            object.key
                        ));
                    }
                }
            }
            if bucket_created {
                warnings.push(format!("created bucket `{}`", transport.bucket));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "s3".to_string(),
                bucket: transport.bucket.clone(),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::LocalDir { root } => {
            let root = if root.is_absolute() {
                root.clone()
            } else {
                vault_dir.join(root)
            };
            let bucket_existed = root.is_dir();
            let mut bucket_created = false;
            if !bucket_existed {
                if !create_bucket {
                    return Err(VaultError::Corrupt(format!(
                        "provider `{}` directory {} does not exist; pass --create-bucket to create it",
                        endpoint.id,
                        root.display()
                    )));
                }
                std::fs::create_dir_all(&root)?;
                bucket_created = true;
            }
            let mut existing_objects = 0usize;
            let mut existing_bytes = 0u64;
            let mut warnings = Vec::new();
            let mut layout_ok = true;
            for entry in std::fs::read_dir(&root)?.flatten() {
                if !entry.file_type().is_ok_and(|t| t.is_file()) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if std::path::Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
                {
                    continue;
                }
                existing_objects += 1;
                existing_bytes += entry.metadata().map_or(0, |meta| meta.len());
                if looks_like_metadata(&name) {
                    if endpoint.storage_class == Some(StorageClass::Cold) {
                        layout_ok = false;
                        warnings.push(format!(
                            "metadata-like object `{name}` found on a retrieval-class tier; \
                             manifests and the vault index must stay on a hot tier"
                        ));
                    } else {
                        warnings.push(format!(
                            "metadata-like object `{name}` found under the slab root"
                        ));
                    }
                }
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "local-dir".to_string(),
                bucket: root.display().to_string(),
                prefix: String::new(),
                bucket_existed,
                bucket_created,
                existing_objects,
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::WebDav(transport) => {
            let client = WebDavClient::from_transport(transport)
                .map_err(|error| map_webdav_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` WebDAV collection `{}` does not exist; pass \
                             --create-bucket to create it",
                            endpoint.id,
                            transport.prefix.trim_matches('/')
                        )));
                    }
                    bucket_created = client
                        .ensure_collection("")
                        .map_err(|error| map_webdav_error(&endpoint.id, &error))?;
                    match client.list_objects("") {
                        Ok(listed) => listed,
                        Err(error) if error.is_not_found() => Vec::new(),
                        Err(error) => return Err(map_webdav_error(&endpoint.id, &error)),
                    }
                }
                Err(error) => return Err(map_webdav_error(&endpoint.id, &error)),
            };
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold);
            let mut warnings = Vec::new();
            let mut layout_ok = true;
            for object in &listed {
                if looks_like_metadata(&object.name) {
                    if retrieval_class {
                        layout_ok = false;
                        warnings.push(format!(
                            "metadata-like object `{}` found on a retrieval-class tier; \
                             manifests and the vault index must stay on a hot tier",
                            object.name
                        ));
                    } else {
                        warnings.push(format!(
                            "metadata-like object `{}` found under the slab prefix; Limnium \
                             sync uploads slab objects only",
                            object.name
                        ));
                    }
                }
            }
            if bucket_created {
                warnings.push(format!(
                    "created WebDAV collection `{}`",
                    transport.prefix.trim_matches('/')
                ));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "webdav".to_string(),
                bucket: transport.endpoint.clone(),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::Dropbox(transport) => {
            let client = DropboxClient::from_transport(transport)
                .map_err(|error| map_dropbox_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` Dropbox folder `{}` does not exist; pass \
                             --create-bucket to create it",
                            endpoint.id,
                            transport.prefix.trim_matches('/')
                        )));
                    }
                    bucket_created = client
                        .ensure_folder()
                        .map_err(|error| map_dropbox_error(&endpoint.id, &error))?;
                    match client.list_objects("") {
                        Ok(listed) => listed,
                        Err(error) if error.is_not_found() => Vec::new(),
                        Err(error) => {
                            return Err(map_dropbox_error(&endpoint.id, &error));
                        }
                    }
                }
                Err(error) => return Err(map_dropbox_error(&endpoint.id, &error)),
            };
            let objects: Vec<(String, u64)> = listed
                .iter()
                .map(|object| (object.name.clone(), object.size))
                .collect();
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold);
            let mut warnings = Vec::new();
            let layout_ok = audit_listed_layout(&objects, retrieval_class, &mut warnings);
            if bucket_created {
                warnings.push(format!(
                    "created Dropbox folder `{}`",
                    transport.prefix.trim_matches('/')
                ));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "dropbox".to_string(),
                bucket: transport.api_base.clone(),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::GoogleDrive(transport) => {
            let client = GoogleDriveClient::from_transport(transport)
                .map_err(|error| map_gdrive_error(&endpoint.id, &error))?;
            let listed = client
                .list_objects("")
                .map_err(|error| map_gdrive_error(&endpoint.id, &error))?;
            let objects: Vec<(String, u64)> = listed
                .iter()
                .map(|object| (object.name.clone(), object.size))
                .collect();
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold);
            let mut warnings = Vec::new();
            let layout_ok = audit_listed_layout(&objects, retrieval_class, &mut warnings);
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "google-drive".to_string(),
                bucket: transport.drive_base.clone(),
                prefix: transport.prefix.clone(),
                bucket_existed: true,
                bucket_created: false,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::OneDrive(transport) => {
            let client = OneDriveClient::from_transport(transport)
                .map_err(|error| map_onedrive_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` OneDrive folder `{}` does not exist; pass \
                             --create-bucket to create it",
                            endpoint.id,
                            transport.prefix.trim_matches('/')
                        )));
                    }
                    bucket_created = client
                        .ensure_folder()
                        .map_err(|error| map_onedrive_error(&endpoint.id, &error))?;
                    match client.list_objects("") {
                        Ok(listed) => listed,
                        Err(error) if error.is_not_found() => Vec::new(),
                        Err(error) => {
                            return Err(map_onedrive_error(&endpoint.id, &error));
                        }
                    }
                }
                Err(error) => return Err(map_onedrive_error(&endpoint.id, &error)),
            };
            let objects: Vec<(String, u64)> = listed
                .iter()
                .map(|object| (object.name.clone(), object.size))
                .collect();
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold);
            let mut warnings = Vec::new();
            let layout_ok = audit_listed_layout(&objects, retrieval_class, &mut warnings);
            if bucket_created {
                warnings.push(format!(
                    "created OneDrive folder `{}`",
                    transport.prefix.trim_matches('/')
                ));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "onedrive".to_string(),
                bucket: transport.graph_base.clone(),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::Sftp(transport) => {
            let client = SftpClient::from_transport(transport)
                .map_err(|error| map_sftp_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` SFTP directory `{}` does not exist; pass                              --create-bucket to create it",
                            endpoint.id,
                            transport.root_path()
                        )));
                    }
                    bucket_created = client
                        .ensure_root()
                        .map_err(|error| map_sftp_error(&endpoint.id, &error))?;
                    match client.list_objects("") {
                        Ok(listed) => listed,
                        Err(error) if error.is_not_found() => Vec::new(),
                        Err(error) => return Err(map_sftp_error(&endpoint.id, &error)),
                    }
                }
                Err(error) => return Err(map_sftp_error(&endpoint.id, &error)),
            };
            let objects: Vec<(String, u64)> = listed
                .iter()
                .map(|object| (object.name.clone(), object.size))
                .collect();
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold);
            let mut warnings = Vec::new();
            let layout_ok = audit_listed_layout(&objects, retrieval_class, &mut warnings);
            if bucket_created {
                warnings.push(format!(
                    "created SFTP directory `{}`",
                    transport.root_path()
                ));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "sftp".to_string(),
                bucket: format!(
                    "{}@{}:{}",
                    transport.username, transport.host, transport.port
                ),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::Smb(transport) => {
            let client = SmbClient::from_transport(transport)
                .map_err(|error| map_smb_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` SMB directory `{}` on share `{}` does not exist;                              pass --create-bucket to create it",
                            endpoint.id,
                            transport.root_path(),
                            transport.share
                        )));
                    }
                    bucket_created = client
                        .ensure_root()
                        .map_err(|error| map_smb_error(&endpoint.id, &error))?;
                    match client.list_objects("") {
                        Ok(listed) => listed,
                        Err(error) if error.is_not_found() => Vec::new(),
                        Err(error) => return Err(map_smb_error(&endpoint.id, &error)),
                    }
                }
                Err(error) => return Err(map_smb_error(&endpoint.id, &error)),
            };
            let objects: Vec<(String, u64)> = listed
                .iter()
                .map(|object| (object.name.clone(), object.size))
                .collect();
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold);
            let mut warnings = Vec::new();
            let layout_ok = audit_listed_layout(&objects, retrieval_class, &mut warnings);
            if bucket_created {
                warnings.push(format!(
                    "created SMB directory `{}`",
                    transport.root_path()
                ));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "smb".to_string(),
                bucket: format!("//{}/{}", transport.host, transport.share),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::Gcs(transport) => {
            let client = GcsClient::from_transport(transport)
                .map_err(|error| map_gcs_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_objects("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` GCS bucket `{}` does not exist; pass --create-bucket to create it",
                            endpoint.id, transport.bucket
                        )));
                    }
                    client
                        .create_bucket()
                        .map_err(|error| map_gcs_error(&endpoint.id, &error))?;
                    bucket_created = true;
                    client
                        .list_objects("")
                        .map_err(|error| map_gcs_error(&endpoint.id, &error))?
                }
                Err(error) => return Err(map_gcs_error(&endpoint.id, &error)),
            };
            let objects: Vec<(String, u64)> = listed
                .iter()
                .map(|object| (object.name.clone(), object.size))
                .collect();
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold)
                || transport.storage_class.as_deref().is_some_and(|class| {
                    matches!(
                        class.trim().to_ascii_uppercase().as_str(),
                        "COLDLINE" | "ARCHIVE"
                    )
                });
            let mut warnings = Vec::new();
            let layout_ok = audit_listed_layout(&objects, retrieval_class, &mut warnings);
            if bucket_created {
                warnings.push(format!("created GCS bucket `{}`", transport.bucket));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "gcs".to_string(),
                bucket: transport.bucket.clone(),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::Azure(transport) => {
            let client = AzureClient::from_transport(transport)
                .map_err(|error| map_azure_error(&endpoint.id, &error))?;
            let mut bucket_existed = true;
            let mut bucket_created = false;
            let listed = match client.list_blobs("") {
                Ok(listed) => listed,
                Err(error) if error.is_not_found() => {
                    bucket_existed = false;
                    if !create_bucket {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` Azure container `{}` does not exist; pass --create-bucket to create it",
                            endpoint.id, transport.container
                        )));
                    }
                    client
                        .create_container()
                        .map_err(|error| map_azure_error(&endpoint.id, &error))?;
                    bucket_created = true;
                    client
                        .list_blobs("")
                        .map_err(|error| map_azure_error(&endpoint.id, &error))?
                }
                Err(error) => return Err(map_azure_error(&endpoint.id, &error)),
            };
            let objects: Vec<(String, u64)> = listed
                .iter()
                .map(|object| (object.name.clone(), object.size))
                .collect();
            let existing_bytes: u64 = listed.iter().map(|object| object.size).sum();
            let retrieval_class = endpoint.storage_class == Some(StorageClass::Cold)
                || transport.needs_restore();
            let mut warnings = Vec::new();
            let layout_ok = audit_listed_layout(&objects, retrieval_class, &mut warnings);
            if bucket_created {
                warnings.push(format!(
                    "created Azure container `{}`",
                    transport.container
                ));
            }
            Ok(BootstrapReport {
                provider: endpoint.id.clone(),
                transport: "azure".to_string(),
                bucket: transport.container.clone(),
                prefix: transport.prefix.clone(),
                bucket_existed,
                bucket_created,
                existing_objects: listed.len(),
                existing_bytes,
                layout_ok,
                warnings,
            })
        }
        ProviderTransport::Http { .. } => Err(VaultError::Unavailable(format!(
            "provider `{}` uses the read-only http transport; bootstrap supports s3, webdav, gcs, azure, and local-dir",
            endpoint.id
        ))),
    }
}

fn is_missing_bucket(error: &crate::s3::S3Error) -> bool {
    error.is_no_such_bucket()
}

/// True when a provider-list error is a `WebDAV` server refusing `PROPFIND`
/// (405/501): resume falls back to `HEAD` probes for planned slab names.
fn is_webdav_listing_unsupported(
    transport: &ProviderTransport,
    error: &crate::locator::LocateError,
) -> bool {
    if !matches!(transport, ProviderTransport::WebDav(_)) {
        return false;
    }
    matches!(
        error,
        crate::locator::LocateError::Locator(limnifs_core::fetch::LocatorError::Status {
            code: 405 | 501,
            ..
        })
    )
}

/// Add or replace one provider endpoint in `<vault>/providers.json`
/// (validates that the id has a price row and persists atomically).
pub fn set_provider_endpoint(
    vault: &mut Vault,
    endpoint: ProviderEndpoint,
    allow_archive: bool,
) -> Result<ProviderConfig> {
    let cost = crate::cost::CostConfig::load(vault.dir())?;
    if cost.price_book().provider(&endpoint.id).is_none() {
        return Err(VaultError::Corrupt(format!(
            "unknown provider `{}`: add a price row to cost.json first",
            endpoint.id
        )));
    }
    let mut config = vault.provider_config()?;
    config
        .providers
        .retain(|existing| existing.id != endpoint.id);
    config.providers.push(endpoint);
    config.providers.sort_by(|a, b| a.id.cmp(&b.id));
    if allow_archive {
        config.allow_archive = true;
    }
    config.validate()?;
    vault.set_provider_config(&config)?;
    Ok(config)
}

/// Remove one provider endpoint from `<vault>/providers.json`.
pub fn remove_provider_endpoint(vault: &mut Vault, id: &str) -> Result<ProviderConfig> {
    let mut config = vault.provider_config()?;
    let before = config.providers.len();
    config.providers.retain(|existing| existing.id != id);
    if config.providers.len() == before {
        return Err(VaultError::Corrupt(format!(
            "provider `{id}` is not configured in providers.json"
        )));
    }
    config.validate()?;
    vault.set_provider_config(&config)?;
    Ok(config)
}

/// Options for [`cloud_sync`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudSyncOptions {
    /// Provider ids to sync to (empty = every configured provider).
    #[serde(default)]
    pub providers: Vec<String>,
    /// Plan + cost preview only: no uploads, no network.
    #[serde(default)]
    pub dry_run: bool,
    /// List remote objects first and skip bytes already present
    /// (records locators without re-uploading).
    #[serde(default)]
    pub resume: bool,
    /// Required to sync slabs to retrieval-class (cold) providers.
    #[serde(default)]
    pub allow_archive: bool,
    /// Bound the number of uploads in this run (bounded work; rerun to
    /// continue).
    #[serde(default)]
    pub max_objects: Option<usize>,
    /// Optional upload rate limit in bytes per second.
    #[serde(default)]
    pub bytes_per_second: Option<u64>,
}

/// Projected cost for syncing one provider's pending slabs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CloudSyncCostPreview {
    pub provider: String,
    pub name: String,
    pub tier: StorageClass,
    pub objects: u64,
    pub bytes: u64,
    pub storage_usd: f64,
    pub request_usd: f64,
    pub total_usd: f64,
}

/// One failed upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudSyncFailure {
    pub slab: String,
    pub provider: String,
    pub error: String,
}

/// Progress event emitted per upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudSyncProgress {
    pub provider: String,
    pub object: String,
    pub index: usize,
    pub total: usize,
    pub bytes: u64,
    pub done: usize,
}

/// Result of a cloud sync (or dry-run preview).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CloudSyncReport {
    pub providers: Vec<String>,
    pub dry_run: bool,
    pub resume: bool,
    pub slabs_total: usize,
    /// Slab replicas missing locators (planned work).
    pub replicas_planned: u64,
    /// Replicas uploaded in this run.
    pub replicas_written: u64,
    /// Replicas that needed no upload (already recorded, or found
    /// remote via `resume`).
    pub replicas_skipped: u64,
    /// Planned uploads deferred by `max_objects`.
    pub replicas_deferred: u64,
    pub bytes_planned: u64,
    pub bytes_written: u64,
    pub cost_preview: Vec<CloudSyncCostPreview>,
    pub cost_preview_total_usd: f64,
    pub failures: Vec<CloudSyncFailure>,
    pub complete: bool,
    /// Always `slabs-only`: manifests/index never leave the hot vault.
    pub metadata_policy: String,
    pub warnings: Vec<String>,
}

pub(crate) fn storage_class_of(
    endpoint: &ProviderEndpoint,
    book: &PriceBook,
) -> Result<StorageClass> {
    let pricing = book.provider(&endpoint.id).ok_or_else(|| {
        VaultError::Corrupt(format!(
            "provider `{}` has no price row in cost.json / the default table",
            endpoint.id
        ))
    })?;
    Ok(endpoint.storage_class.unwrap_or(pricing.tier))
}

/// Read a slab's byte size without materializing the whole slab when
/// possible (local sidecar metadata, then provider length).
fn slab_size(vault: &Vault, locators: &[String]) -> u64 {
    for uri in locators {
        if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
            let path = vault.dir().join(name);
            if let Ok(meta) = std::fs::metadata(path) {
                return meta.len();
            }
        }
    }
    for uri in locators {
        if let Ok(Some(len)) = vault.registry().length(uri) {
            return len;
        }
    }
    0
}

struct PlannedUpload {
    slab_index: usize,
    provider: String,
}

/// Upload missing slabs to the configured provider(s), recording
/// `provider:<id>/<name>` replica locators.
///
/// * `dry_run` returns the plan + cost preview and touches nothing.
/// * `resume` lists remote objects first and records locators for
///   objects already uploaded by an interrupted run without re-uploading.
/// * Failures are reported per slab/provider and do not abort the run;
///   `complete` is false when any upload failed or was deferred.
#[allow(clippy::too_many_lines)]
pub fn cloud_sync(
    vault: &mut Vault,
    options: &CloudSyncOptions,
    progress: &mut dyn FnMut(&CloudSyncProgress),
) -> Result<CloudSyncReport> {
    let config = ProviderConfig::load(vault.dir())?;
    config.validate()?;
    let book = CostConfig::load(vault.dir())?.price_book();
    let worm_now = crate::now_ms();
    let mut worm_ctx = WormUploadContext::for_vault(vault.dir(), worm_now)?;

    let target_ids: Vec<String> = if options.providers.is_empty() {
        config.providers.iter().map(|e| e.id.clone()).collect()
    } else {
        let mut unique = Vec::new();
        for id in &options.providers {
            if config.endpoint(id).is_none() {
                return Err(VaultError::Corrupt(format!(
                    "provider `{id}` is not configured in providers.json"
                )));
            }
            if !unique.contains(id) {
                unique.push(id.clone());
            }
        }
        unique
    };
    if target_ids.is_empty() {
        return Err(VaultError::Corrupt(
            "no providers configured for cloud sync (run `limnium provider add` first)".to_string(),
        ));
    }
    let mut targets: Vec<(ProviderEndpoint, StorageClass)> = Vec::new();
    for id in &target_ids {
        let endpoint = config
            .endpoint(id)
            .cloned()
            .ok_or_else(|| VaultError::Corrupt(format!("provider `{id}` is not configured")))?;
        let class = storage_class_of(&endpoint, &book)?;
        if class == StorageClass::Cold && !options.allow_archive {
            return Err(VaultError::Corrupt(format!(
                "provider `{id}` is a retrieval-class ({class}) tier: pass --allow-archive to \
                 upload slabs there; manifests and the vault index always stay hot"
            )));
        }
        targets.push((endpoint, class));
    }

    let slabs = vault.slab_locators();
    let slab_names: Vec<String> = slabs
        .iter()
        .map(|(slab_id, locators, _)| crate::provider_route::slab_object_name(slab_id, locators))
        .collect();

    // Resume: list remote objects for each target before planning. A
    // WebDAV server that refuses PROPFIND falls back to HEAD probes for
    // the planned slab names.
    let mut remote_existing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if options.resume && !options.dry_run {
        for (endpoint, _) in &targets {
            let listed = match vault.registry().list_provider_objects(&endpoint.id, "") {
                Ok(listed) => Some(listed),
                Err(error) if is_webdav_listing_unsupported(&endpoint.transport, &error) => None,
                Err(error) => {
                    return Err(VaultError::Locator(format!(
                        "provider `{}` list for resume: {error}",
                        endpoint.id
                    )));
                }
            };
            let mut names = BTreeSet::new();
            if let Some(listed) = listed {
                names.extend(listed.into_iter().map(|object| object.name));
            } else {
                for name in &slab_names {
                    let uri = provider_locator(&endpoint.id, name)?;
                    match vault.registry().length(&uri) {
                        Ok(Some(_)) => {
                            names.insert(name.clone());
                        }
                        Ok(None) => {}
                        Err(error) => {
                            return Err(VaultError::Locator(format!(
                                "provider `{}` HEAD probe for resume: {error}",
                                endpoint.id
                            )));
                        }
                    }
                }
            }
            remote_existing.insert(endpoint.id.clone(), names);
        }
    }

    // Plan per slab/provider.
    let mut uploads: Vec<PlannedUpload> = Vec::new();
    let mut recovered: Vec<Vec<String>> = vec![Vec::new(); slabs.len()];
    let mut per_provider_bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut per_provider_objects: BTreeMap<String, u64> = BTreeMap::new();
    let mut replicas_skipped: u64 = 0;
    let mut has_upload = false;

    for (slab_index, (_, locators, _)) in slabs.iter().enumerate() {
        let name = &slab_names[slab_index];
        for (endpoint, _) in &targets {
            let already = locators.iter().any(|uri| {
                parse_provider_locator(uri).is_some_and(|(provider, _)| provider == endpoint.id)
            });
            if already {
                replicas_skipped += 1;
                continue;
            }
            let remote_has = remote_existing
                .get(&endpoint.id)
                .is_some_and(|set| set.contains(name));
            if remote_has {
                // Present remotely from an interrupted run: record the
                // locator without re-uploading.
                recovered[slab_index].push(endpoint.id.clone());
                replicas_skipped += 1;
                continue;
            }
            has_upload = true;
            uploads.push(PlannedUpload {
                slab_index,
                provider: endpoint.id.clone(),
            });
            *per_provider_bytes.entry(endpoint.id.clone()).or_insert(0) +=
                slab_size(vault, locators);
            *per_provider_objects.entry(endpoint.id.clone()).or_insert(0) += 1;
        }
    }

    // Cost preview: upload bytes at each provider's price row
    // (first-month storage + one PUT-class request per object).
    let mut cost_preview = Vec::new();
    let mut total_usd = 0.0;
    for (endpoint, class) in &targets {
        let objects = per_provider_objects.get(&endpoint.id).copied().unwrap_or(0);
        let bytes = per_provider_bytes.get(&endpoint.id).copied().unwrap_or(0);
        let pricing = book.provider(&endpoint.id).ok_or_else(|| {
            VaultError::Corrupt(format!("provider `{}` has no price row", endpoint.id))
        })?;
        let line = pricing.line(bytes, 0, 0, objects);
        total_usd += line.total_usd;
        cost_preview.push(CloudSyncCostPreview {
            provider: endpoint.id.clone(),
            name: pricing.name.clone(),
            tier: *class,
            objects,
            bytes,
            storage_usd: line.storage_usd,
            request_usd: line.request_usd,
            total_usd: line.total_usd,
        });
    }
    let bytes_planned: u64 = per_provider_bytes.values().sum();
    let replicas_planned = u64::try_from(uploads.len()).unwrap_or(u64::MAX);

    let mut warnings = vec![
        "metadata policy: only slab objects are synced; snapshot manifests and the vault \
         index stay on the hot vault tier"
            .to_string(),
    ];
    for (endpoint, class) in &targets {
        if *class == StorageClass::Cold {
            warnings.push(format!(
                "provider `{}` is a retrieval-class tier: restores require a restore request \
                 before GET (cost preview excludes retrieval/egress fees)",
                endpoint.id
            ));
        }
    }

    let mut report = CloudSyncReport {
        providers: target_ids,
        dry_run: options.dry_run,
        resume: options.resume,
        slabs_total: slabs.len(),
        replicas_planned,
        replicas_written: 0,
        replicas_skipped,
        replicas_deferred: 0,
        bytes_planned,
        bytes_written: 0,
        cost_preview,
        cost_preview_total_usd: total_usd,
        failures: Vec::new(),
        complete: true,
        metadata_policy: "slabs-only".to_string(),
        warnings,
    };

    if options.dry_run || !has_upload {
        // Still record locators recovered by resume.
        apply_recovered_locators(vault, &slabs, &recovered, &slab_names)?;
        report.complete = report.failures.is_empty() && report.replicas_deferred == 0;
        return Ok(report);
    }

    // WORM / Object Lock providers: validate/prepare buckets before any
    // upload so a policy that cannot be enforced fails cleanly up front.
    let mut worm_transports: BTreeMap<String, ProviderTransport> = BTreeMap::new();
    for (endpoint, _) in &targets {
        worm_transports.insert(endpoint.id.clone(), endpoint.transport.clone());
        worm_ctx.prepare_provider(&endpoint.id, &endpoint.transport)?;
    }

    // Execute uploads (sequential: bounded concurrency = 1), building
    // per-slab locator lists and persisting each changed slab.
    let max_objects = options.max_objects.unwrap_or(usize::MAX);
    let total_uploads = uploads.len();
    let mut uploads_by_slab: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut deferred: u64 = 0;
    let mut done_count = 0usize;
    let start = Instant::now();
    let mut uploaded_bytes_for_rate: u64 = 0;

    for (upload_index, planned) in uploads.iter().enumerate() {
        if upload_index >= max_objects {
            deferred += 1;
            continue;
        }
        let slab = &slabs[planned.slab_index];
        let name = &slab_names[planned.slab_index];
        let bytes = match crate::provider_route::read_slab_bytes(vault, &slab.1) {
            Ok(bytes) => bytes,
            Err(error) => {
                report.failures.push(CloudSyncFailure {
                    slab: name.clone(),
                    provider: planned.provider.clone(),
                    error: error.to_string(),
                });
                continue;
            }
        };
        done_count += 1;
        progress(&CloudSyncProgress {
            provider: planned.provider.clone(),
            object: name.clone(),
            index: upload_index + 1,
            total: total_uploads,
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            done: done_count,
        });
        let outcome = vault
            .registry()
            .write_provider_object(&planned.provider, name, &bytes);
        match outcome {
            Ok(()) => {
                let transport = worm_transports.get(&planned.provider).ok_or_else(|| {
                    VaultError::Corrupt(format!(
                        "internal: missing transport for provider `{}`",
                        planned.provider
                    ))
                })?;
                let ledger_name = crate::tierpolicy::slab_key(&slab.0);
                let lock_result = worm_ctx.lock_uploaded_as(
                    &planned.provider,
                    transport,
                    WormObjectKind::Slab,
                    name,
                    &ledger_name,
                    worm_now,
                );
                if let Err(error) = lock_result {
                    report.failures.push(CloudSyncFailure {
                        slab: name.clone(),
                        provider: planned.provider.clone(),
                        error: error.to_string(),
                    });
                    continue;
                }
                let written = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                report.replicas_written += 1;
                report.bytes_written += written;
                uploaded_bytes_for_rate += written;
                uploads_by_slab
                    .entry(planned.slab_index)
                    .or_default()
                    .push(planned.provider.clone());
                if let Some(rate) = options.bytes_per_second.filter(|rate| *rate > 0) {
                    let expected =
                        Duration::from_secs_f64(uploaded_bytes_for_rate as f64 / rate as f64);
                    let elapsed = start.elapsed();
                    if expected > elapsed {
                        std::thread::sleep(expected.saturating_sub(elapsed));
                    }
                }
            }
            Err(error) => {
                report.failures.push(CloudSyncFailure {
                    slab: name.clone(),
                    provider: planned.provider.clone(),
                    error: error.to_string(),
                });
            }
        }
    }
    report.replicas_deferred = deferred;

    // Persist recovered + uploaded locators per slab.
    let mut changed_any = false;
    for (slab_index, (slab_id, locators, storage_class)) in slabs.iter().enumerate() {
        let mut new_locators = locators.clone();
        let mut changed = false;
        for provider in &recovered[slab_index] {
            if let Ok(uri) = provider_locator(provider, &slab_names[slab_index]) {
                if !new_locators.contains(&uri) {
                    new_locators.push(uri);
                    changed = true;
                }
            }
        }
        if let Some(providers) = uploads_by_slab.get(&slab_index) {
            for provider in providers {
                if let Ok(uri) = provider_locator(provider, &slab_names[slab_index]) {
                    if !new_locators.contains(&uri) {
                        new_locators.push(uri);
                        changed = true;
                    }
                }
            }
        }
        if changed {
            vault.set_slab_placement(slab_id, new_locators, *storage_class)?;
            changed_any = true;
        }
    }
    if changed_any {
        vault.sync_provider_ledger();
    }
    // Persist the WORM ledger mirroring provider locks recorded above.
    worm_ctx.finish()?;
    // Persist provider usage counters + ledger even if locators did not
    // change (failed uploads still count).
    vault.checkpoint()?;

    if deferred > 0 {
        report.warnings.push(format!(
            "{deferred} upload(s) deferred by max_objects; rerun to continue"
        ));
    }
    report.complete = report.failures.is_empty() && report.replicas_deferred == 0;
    Ok(report)
}

fn apply_recovered_locators(
    vault: &mut Vault,
    slabs: &[(limnifs_format::SlabId, Vec<String>, Option<u8>)],
    recovered: &[Vec<String>],
    slab_names: &[String],
) -> Result<()> {
    let mut changed_any = false;
    for (slab_index, (slab_id, locators, storage_class)) in slabs.iter().enumerate() {
        if recovered[slab_index].is_empty() {
            continue;
        }
        let mut new_locators = locators.clone();
        let mut changed = false;
        for provider in &recovered[slab_index] {
            let uri = provider_locator(provider, &slab_names[slab_index])?;
            if !new_locators.contains(&uri) {
                new_locators.push(uri);
                changed = true;
            }
        }
        if changed {
            vault.set_slab_placement(slab_id, new_locators, *storage_class)?;
            changed_any = true;
        }
    }
    if changed_any {
        vault.sync_provider_ledger();
        vault.checkpoint()?;
    }
    Ok(())
}
