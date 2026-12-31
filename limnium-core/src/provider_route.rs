//! Multi-provider vault configuration, replica placement and
//! egress-aware routed reads (#20).
//!
//! A vault can span several storage providers: provider endpoints are
//! declared in `<vault>/providers.json` ([`ProviderConfig`]), slab
//! replica locators use the `provider:<id>/<name>` scheme, and reads
//! route to the cheapest eligible replica (the cost model lives in
//! [`crate::cost`]: free egress allowance, then zero-egress providers,
//! then cheapest paid egress, with deterministic latency/id tie-breaks).
//!
//! Transport is deliberately dependency-free: local-directory object
//! stores (`<root>/<name>`), an HTTP(S) range endpoint
//! (`<base_url>/<name>` over [`crate::http::HttpClient`], so `https://`
//! works through the same pure-Rust TLS layer as S3/WebDAV), or a
//! custom in-process [`SlabProvider`] (tests, mocks). The ledger and
//! counters record what was actually fetched so restores are billable
//! line by line.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use limnifs_core::fetch::LocatorError;
use serde::{Deserialize, Serialize};

use crate::azure::{AzureClient, AzureError, AzureTransport};
use crate::cost::{
    self, EgressLedger, PriceBook, ProviderPricing, Replica, SlabProvider, StorageClass,
};
use crate::dropbox::{DropboxClient, DropboxError, DropboxTransport};
use crate::error::{Result, VaultError};
use crate::gcs::{GcsClient, GcsError, GcsTransport};
use crate::gdrive::{GoogleDriveClient, GoogleDriveError, GoogleDriveTransport};
use crate::http::{ClientTlsOptions, HttpClient};
use crate::locator::{LocateError, RestoreJobState, RestoreJournal};
use crate::onedrive::{OneDriveClient, OneDriveError, OneDriveTransport};
use crate::ratelimit::{RateLimitConfig, RateLimiter, TransferDirection};
use crate::residency::{
    Direction as ResidencyDirection, ResidencyEnforcer, ResidencyPolicy, ResidencyRequest,
};
use crate::s3::{RestoreProgress, S3Client, S3Error, S3ObjectInfo, S3Transport};
use crate::sftp::{SftpClient, SftpError, SftpTransport};
use crate::smb::{SmbClient, SmbError, SmbTransport};
use crate::tier::RetrievalTier;
use crate::vault::Vault;
use crate::webdav_client::{WebDavClient, WebDavError, WebDavTransport};
use crate::worm::{WormObjectKind, WormUploadContext};

/// Provider configuration file inside the vault directory.
pub const PROVIDER_CONFIG_FILE: &str = "providers.json";

/// Persisted routed-read counters + month-to-date egress ledger.
pub const PROVIDER_USAGE_FILE: &str = "provider-usage.json";

/// Journal of S3 archive restore jobs (never re-pay a restore).
pub const S3_RESTORE_JOBS_FILE: &str = "restore-jobs.json";

/// Locator URI scheme for a provider replica: `provider:<id>/<name>`.
pub const PROVIDER_LOCATOR_SCHEME: &str = "provider";

/// Transport backing one configured provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(clippy::large_enum_variant)]
pub enum ProviderTransport {
    /// Local-directory object store: objects live at `<root>/<name>`.
    LocalDir { root: PathBuf },
    /// HTTP(S) range endpoint: object `name` lives at `<base_url>/<name>`.
    /// `ca_file` adds private/enterprise CA trust anchors and
    /// `client_cert`/`client_key` (both or neither) present an mTLS
    /// client identity for `https://` endpoints.
    Http {
        base_url: String,
        #[serde(
            default,
            alias = "tls_ca_file",
            alias = "ca_cert_path",
            skip_serializing_if = "Option::is_none"
        )]
        ca_file: Option<PathBuf>,
        #[serde(
            default,
            alias = "tls_client_cert",
            skip_serializing_if = "Option::is_none"
        )]
        client_cert: Option<PathBuf>,
        #[serde(
            default,
            alias = "tls_client_key",
            skip_serializing_if = "Option::is_none"
        )]
        client_key: Option<PathBuf>,
    },
    /// S3-compatible object store (AWS S3, B2, R2, `MinIO`, Ceph RGW,
    /// Garage): SigV4-signed list/put/ranged-get/delete (#89).
    S3(S3Transport),
    /// `WebDAV` collection (/self-hosted NAS target): Basic-auth
    /// list/put/ranged-get/delete (#105).
    #[serde(rename = "webdav")]
    WebDav(WebDavTransport),
    /// Dropbox consumer storage (`OAuth2` token-file reference) (#105).
    #[serde(rename = "dropbox")]
    Dropbox(DropboxTransport),
    /// Google Drive consumer storage (`OAuth2` token-file reference)
    /// (#105).
    #[serde(rename = "google-drive")]
    GoogleDrive(GoogleDriveTransport),
    /// `OneDrive` / Microsoft Graph consumer storage (`OAuth2` token-file
    /// reference) (#105).
    #[serde(rename = "onedrive")]
    OneDrive(OneDriveTransport),
    /// SFTP v3 over the pure-Rust SSH-2 client (password, publickey
    /// Ed25519/ECDSA/RSA, or keyboard-interactive auth; fingerprint/
    /// `known_hosts` host-key checks) (#105).
    #[serde(rename = "sftp")]
    Sftp(SftpTransport),
    /// SMB2/3 over the pure-Rust `smb2` client (named-account NTLM,
    /// signed sessions, share-relative prefix) (wave 19).
    #[serde(rename = "smb")]
    Smb(SmbTransport),
    /// Google Cloud Storage native JSON API transport (service-account
    /// JWT or workload-identity token exchange, resumable uploads,
    /// object holds and retention, soft-delete awareness) (#206).
    #[serde(rename = "gcs")]
    Gcs(GcsTransport),
    /// Azure Blob Storage native REST transport (`OAuth2` client
    /// credentials or SAS, block blob staging, immutability policies
    /// and legal holds) (#206).
    #[serde(rename = "azure")]
    Azure(AzureTransport),
}

/// One provider endpoint. `id` matches a price-book row in
/// [`crate::cost::PriceBook`] (default 2026 rows or `cost.json`
/// overrides).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderEndpoint {
    pub id: String,
    pub transport: ProviderTransport,
    /// Tie-break latency in milliseconds (default 0).
    #[serde(default)]
    pub latency_ms: u32,
    /// Optional storage-class override for routing eligibility
    /// (default: the price row's tier).
    #[serde(default)]
    pub storage_class: Option<StorageClass>,
}

/// Vault-level provider configuration (`<vault>/providers.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfig {
    #[serde(default)]
    pub providers: Vec<ProviderEndpoint>,
    /// Allow cold/archive provider replicas in routed reads (#20:
    /// never archive unless asked).
    #[serde(default)]
    pub allow_archive: bool,
    /// Bandwidth limits and pause windows for provider transfers
    /// (#97); serde-defaulted so existing `providers.json` files load.
    #[serde(default)]
    pub limits: RateLimitConfig,
}

impl ProviderConfig {
    /// Load `<vault>/providers.json`, or defaults when absent.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = vault_dir.join(PROVIDER_CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Persist atomically (temp + rename).
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = vault_dir.join(PROVIDER_CONFIG_FILE);
        let text = serde_json::to_string_pretty(self)?;
        crate::vault::atomic_write(&path, text.as_bytes())
    }

    /// Validate ids, transports, and membership.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<()> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for endpoint in &self.providers {
            if !valid_provider_id(&endpoint.id) {
                return Err(VaultError::Corrupt(format!(
                    "invalid provider id `{}` (letters, digits, '-', '_', '.' only)",
                    endpoint.id
                )));
            }
            if !seen.insert(endpoint.id.as_str()) {
                return Err(VaultError::Corrupt(format!(
                    "duplicate provider id `{}` in {PROVIDER_CONFIG_FILE}",
                    endpoint.id
                )));
            }
            match &endpoint.transport {
                ProviderTransport::LocalDir { root } => {
                    if root.as_os_str().is_empty() {
                        return Err(VaultError::Corrupt(format!(
                            "provider `{}` has an empty local-dir root",
                            endpoint.id
                        )));
                    }
                }
                ProviderTransport::Http {
                    base_url,
                    ca_file,
                    client_cert,
                    client_key,
                } => {
                    let tls = ClientTlsOptions {
                        ca_file: ca_file.clone(),
                        client_cert: client_cert.clone(),
                        client_key: client_key.clone(),
                        kx_policy: None,
                    };
                    validate_http_transport(&endpoint.id, base_url, &tls)?;
                }
                ProviderTransport::S3(s3) => {
                    s3.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` S3 transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::WebDav(webdav) => {
                    webdav.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` WebDAV transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::Dropbox(dropbox) => {
                    dropbox.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` Dropbox transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::GoogleDrive(drive) => {
                    drive.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` Google Drive transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::OneDrive(onedrive) => {
                    onedrive.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` OneDrive transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::Sftp(sftp) => {
                    sftp.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` SFTP transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::Smb(smb) => {
                    smb.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` SMB transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::Gcs(gcs) => {
                    gcs.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` GCS transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
                ProviderTransport::Azure(azure) => {
                    azure.validate().map_err(|error| {
                        VaultError::Corrupt(format!(
                            "provider `{}` Azure transport: {error}",
                            endpoint.id
                        ))
                    })?;
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn endpoint(&self, id: &str) -> Option<&ProviderEndpoint> {
        self.providers.iter().find(|endpoint| endpoint.id == id)
    }
}

fn validate_http_transport(id: &str, base_url: &str, tls: &ClientTlsOptions) -> Result<()> {
    if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
        return Err(VaultError::Corrupt(format!(
            "provider `{id}` http base_url must start with http:// or https://: {base_url}"
        )));
    }
    if tls.is_empty() {
        return Ok(());
    }
    if !base_url.starts_with("https://") {
        return Err(VaultError::Corrupt(format!(
            "provider `{id}` http TLS options require an https:// base_url (got {})",
            crate::target::redact_url(base_url)
        )));
    }
    tls.validate()
        .map_err(|error| VaultError::Corrupt(format!("provider `{id}` http TLS options: {error}")))
}

fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_object_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':', '\0'])
}

/// Build the replica locator URI `provider:<id>/<name>`.
pub fn provider_locator(provider: &str, name: &str) -> Result<String> {
    if !valid_provider_id(provider) {
        return Err(VaultError::Corrupt(format!(
            "invalid provider id `{provider}`"
        )));
    }
    if !valid_object_name(name) {
        return Err(VaultError::Corrupt(format!(
            "invalid slab object name `{name}`"
        )));
    }
    Ok(format!("{PROVIDER_LOCATOR_SCHEME}:{provider}/{name}"))
}

/// Parse a `provider:<id>/<name>` replica locator. Returns `None` for
/// other schemes or malformed names.
#[must_use]
pub fn parse_provider_locator(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix("provider:")?;
    let (provider, name) = rest.split_once('/')?;
    if !valid_provider_id(provider) || !valid_object_name(name) {
        return None;
    }
    Some((provider, name))
}

fn provider_retrieval_tier(provider_id: &str, class: StorageClass) -> RetrievalTier {
    match class {
        StorageClass::Hot | StorageClass::Warm => RetrievalTier::Warm,
        StorageClass::Cold => {
            if provider_id.contains("deep") {
                RetrievalTier::Deep
            } else {
                RetrievalTier::Cold
            }
        }
    }
}

fn io_to_locator(error: io::Error) -> LocatorError {
    if error.kind() == io::ErrorKind::NotFound {
        LocatorError::NotFound
    } else {
        LocatorError::Io(error)
    }
}

fn invalid_name(name: &str) -> LocatorError {
    LocatorError::InvalidUri {
        reason: format!("invalid provider object name `{name}`"),
    }
}

fn s3_to_locator(error: S3Error) -> LocatorError {
    LocatorError::from(error)
}

fn webdav_to_locator(error: WebDavError) -> LocatorError {
    LocatorError::from(error)
}

fn webdav_client(transport: &WebDavTransport) -> std::result::Result<WebDavClient, LocatorError> {
    WebDavClient::from_transport(transport)
        .map_err(|error| LocatorError::Io(io::Error::other(format!("WebDAV provider: {error}"))))
}

fn dropbox_to_locator(error: DropboxError) -> LocatorError {
    LocatorError::from(error)
}

fn gdrive_to_locator(error: GoogleDriveError) -> LocatorError {
    LocatorError::from(error)
}

fn onedrive_to_locator(error: OneDriveError) -> LocatorError {
    LocatorError::from(error)
}

fn sftp_to_locator(error: SftpError) -> LocatorError {
    LocatorError::from(error)
}

fn sftp_client(transport: &SftpTransport) -> std::result::Result<SftpClient, LocatorError> {
    SftpClient::from_transport(transport)
        .map_err(|error| LocatorError::Io(io::Error::other(format!("SFTP provider: {error}"))))
}

fn smb_to_locator(error: SmbError) -> LocatorError {
    LocatorError::from(error)
}

fn smb_client(transport: &SmbTransport) -> std::result::Result<SmbClient, LocatorError> {
    SmbClient::from_transport(transport)
        .map_err(|error| LocatorError::Io(io::Error::other(format!("SMB provider: {error}"))))
}

fn gcs_to_locator(error: GcsError) -> LocatorError {
    LocatorError::from(error)
}

fn azure_to_locator(error: AzureError) -> LocatorError {
    LocatorError::from(error)
}

/// Lazily constructed GCS client so token exchange is cached across
/// routed operations while vault open still never requires credentials.
#[derive(Clone)]
struct GcsBackend {
    transport: GcsTransport,
    client: Arc<Mutex<Option<Arc<GcsClient>>>>,
}

impl GcsBackend {
    fn new(transport: GcsTransport) -> Self {
        Self {
            transport,
            client: Arc::new(Mutex::new(None)),
        }
    }

    fn client(&self) -> std::result::Result<Arc<GcsClient>, LocatorError> {
        let mut guard = self
            .client
            .lock()
            .map_err(|_| LocatorError::Io(io::Error::other("GCS provider lock poisoned")))?;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
        let client = Arc::new(GcsClient::from_transport(&self.transport).map_err(|error| {
            LocatorError::Io(io::Error::other(format!("GCS provider: {error}")))
        })?);
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }
}

/// Lazily constructed Azure client (token exchange cached across routed
/// operations; vault open requires no credentials).
#[derive(Clone)]
struct AzureBackend {
    transport: AzureTransport,
    client: Arc<Mutex<Option<Arc<AzureClient>>>>,
}

impl AzureBackend {
    fn new(transport: AzureTransport) -> Self {
        Self {
            transport,
            client: Arc::new(Mutex::new(None)),
        }
    }

    fn client(&self) -> std::result::Result<Arc<AzureClient>, LocatorError> {
        let mut guard = self
            .client
            .lock()
            .map_err(|_| LocatorError::Io(io::Error::other("Azure provider lock poisoned")))?;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
        let client = Arc::new(
            AzureClient::from_transport(&self.transport).map_err(|error| {
                LocatorError::Io(io::Error::other(format!("Azure provider: {error}")))
            })?,
        );
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }
}

fn dropbox_client(
    transport: &DropboxTransport,
) -> std::result::Result<DropboxClient, LocatorError> {
    DropboxClient::from_transport(transport)
        .map_err(|error| LocatorError::Io(io::Error::other(format!("Dropbox provider: {error}"))))
}

fn gdrive_client(
    transport: &GoogleDriveTransport,
) -> std::result::Result<GoogleDriveClient, LocatorError> {
    GoogleDriveClient::from_transport(transport).map_err(|error| {
        LocatorError::Io(io::Error::other(format!("Google Drive provider: {error}")))
    })
}

fn onedrive_client(
    transport: &OneDriveTransport,
) -> std::result::Result<OneDriveClient, LocatorError> {
    OneDriveClient::from_transport(transport)
        .map_err(|error| LocatorError::Io(io::Error::other(format!("OneDrive provider: {error}"))))
}

/// S3-compatible provider backend: lazily resolves credentials on each
/// operation so opening a vault never requires network access or
/// credentials to be present.
#[derive(Clone)]
struct S3Backend {
    transport: S3Transport,
    journal: RestoreJournal,
}

impl S3Backend {
    fn client(&self) -> std::result::Result<S3Client, LocatorError> {
        S3Client::from_transport(&self.transport)
            .map_err(|error| LocatorError::Io(io::Error::other(format!("S3 provider: {error}"))))
    }

    fn journal_uri(&self, name: &str) -> String {
        format!(
            "s3://{}/{}",
            self.transport.bucket,
            self.transport.full_key(name)
        )
    }

    /// For archive-class objects (`GLACIER`/`DEEP_ARCHIVE`): issue one
    /// journaled `RestoreObject` request, then poll `HeadObject` up to
    /// `restore.poll_attempts` times. Returns a "pending" error when the
    /// copy is not ready yet (a later read continues polling without
    /// paying for a second restore request).
    fn ensure_restored(
        &self,
        client: &S3Client,
        name: &str,
    ) -> std::result::Result<(), LocatorError> {
        if !self.transport.needs_restore() {
            return Ok(());
        }
        let uri = self.journal_uri(name);
        if self.journal.is_available(&uri) {
            return Ok(());
        }
        let restore = self.transport.restore.clone().unwrap_or_default();
        let already_pending = self
            .journal
            .get(&uri)
            .is_some_and(|entry| entry.state == RestoreJobState::Pending);
        let fresh_request = if already_pending {
            // A previous read may have requested the restore; check the
            // object status first and only re-request when S3 reports
            // no restore job at all.
            match client.restore_progress(name).map_err(s3_to_locator)? {
                Some(RestoreProgress::Available) => {
                    self.journal
                        .mark_available(&uri)
                        .map_err(|error| LocatorError::Io(io::Error::other(error.to_string())))?;
                    return Ok(());
                }
                Some(RestoreProgress::Ongoing) => false,
                None => {
                    client.request_restore(name).map_err(s3_to_locator)?;
                    true
                }
            }
        } else {
            let fresh = self
                .journal
                .record_request(&uri, RetrievalTier::Deep, crate::vault::now_ms())
                .map_err(|error| LocatorError::Io(io::Error::other(error.to_string())))?;
            if fresh {
                client.request_restore(name).map_err(s3_to_locator)?;
            }
            true
        };
        let _ = fresh_request;
        let attempts = restore.poll_attempts.max(1);
        for attempt in 0..attempts {
            match client.restore_progress(name).map_err(s3_to_locator)? {
                Some(RestoreProgress::Available) => {
                    self.journal
                        .mark_available(&uri)
                        .map_err(|error| LocatorError::Io(io::Error::other(error.to_string())))?;
                    return Ok(());
                }
                Some(RestoreProgress::Ongoing) | None => {
                    if attempt + 1 < attempts && restore.poll_interval_ms > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(
                            restore.poll_interval_ms,
                        ));
                    }
                }
            }
        }
        Err(LocatorError::Io(io::Error::other(format!(
            "archive restore pending for {uri}; retry the read later"
        ))))
    }
}

/// One object listed from a provider transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderObject {
    /// Object name relative to the provider's configured prefix/root.
    pub name: String,
    /// Object size in bytes.
    pub size: u64,
}

#[derive(Clone)]
struct HttpBackend {
    base_url: String,
    tls: ClientTlsOptions,
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum Backend {
    LocalDir(PathBuf),
    Http(HttpBackend),
    S3(S3Backend),
    WebDav(WebDavTransport),
    Dropbox(DropboxTransport),
    GoogleDrive(GoogleDriveTransport),
    OneDrive(OneDriveTransport),
    Sftp(SftpTransport),
    Smb(SmbTransport),
    Gcs(GcsBackend),
    Azure(AzureBackend),
    Custom(Arc<dyn SlabProvider>),
}

impl Backend {
    fn read(&self, name: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        if !valid_object_name(name) {
            return Err(invalid_name(name));
        }
        match self {
            Self::LocalDir(root) => std::fs::read(root.join(name)).map_err(io_to_locator),
            Self::Http(http) => http_fetch(&http.base_url, &http.tls, name),
            Self::S3(s3) => {
                let client = s3.client()?;
                s3.ensure_restored(&client, name)?;
                client.get_object(name).map_err(s3_to_locator)
            }
            Self::WebDav(webdav) => {
                let client = webdav_client(webdav)?;
                client.get_object(name).map_err(webdav_to_locator)
            }
            Self::Dropbox(dropbox) => {
                let client = dropbox_client(dropbox)?;
                client.get_object(name).map_err(dropbox_to_locator)
            }
            Self::GoogleDrive(drive) => {
                let client = gdrive_client(drive)?;
                client.get_object(name).map_err(gdrive_to_locator)
            }
            Self::OneDrive(onedrive) => {
                let client = onedrive_client(onedrive)?;
                client.get_object(name).map_err(onedrive_to_locator)
            }
            Self::Sftp(sftp) => {
                let client = sftp_client(sftp)?;
                client.get_object(name).map_err(sftp_to_locator)
            }
            Self::Smb(smb) => {
                let client = smb_client(smb)?;
                client.get_object(name).map_err(smb_to_locator)
            }
            Self::Gcs(gcs) => {
                let client = gcs.client()?;
                client.get_object(name).map_err(gcs_to_locator)
            }
            Self::Azure(azure) => {
                let client = azure.client()?;
                client.get_object(name).map_err(azure_to_locator)
            }
            Self::Custom(provider) => provider.read(name).map_err(io_to_locator),
        }
    }

    fn read_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        if !valid_object_name(name) {
            return Err(invalid_name(name));
        }
        match self {
            Self::LocalDir(root) => local_range(&root.join(name), offset, length),
            Self::Http(http) => http_fetch_range(&http.base_url, &http.tls, name, offset, length),
            Self::S3(s3) => {
                let client = s3.client()?;
                s3.ensure_restored(&client, name)?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(s3_to_locator)
            }
            Self::WebDav(webdav) => {
                let client = webdav_client(webdav)?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(webdav_to_locator)
            }
            Self::Dropbox(dropbox) => {
                let client = dropbox_client(dropbox)?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(dropbox_to_locator)
            }
            Self::GoogleDrive(drive) => {
                let client = gdrive_client(drive)?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(gdrive_to_locator)
            }
            Self::OneDrive(onedrive) => {
                let client = onedrive_client(onedrive)?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(onedrive_to_locator)
            }
            Self::Sftp(sftp) => {
                let client = sftp_client(sftp)?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(sftp_to_locator)
            }
            Self::Smb(smb) => {
                let client = smb_client(smb)?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(smb_to_locator)
            }
            Self::Gcs(gcs) => {
                let client = gcs.client()?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(gcs_to_locator)
            }
            Self::Azure(azure) => {
                let client = azure.client()?;
                client
                    .get_object_range(name, offset, length)
                    .map_err(azure_to_locator)
            }
            Self::Custom(provider) => provider
                .read_range(name, offset, length)
                .map_err(io_to_locator),
        }
    }

    fn length(&self, name: &str) -> std::result::Result<Option<u64>, LocatorError> {
        if !valid_object_name(name) {
            return Err(invalid_name(name));
        }
        match self {
            Self::LocalDir(root) => match std::fs::metadata(root.join(name)) {
                Ok(meta) => Ok(Some(meta.len())),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(io_to_locator(error)),
            },
            Self::Http(_) => Ok(None),
            Self::S3(s3) => {
                let client = s3.client()?;
                client.head_object(name).map_err(s3_to_locator)
            }
            Self::WebDav(webdav) => {
                let client = webdav_client(webdav)?;
                client.head_object(name).map_err(webdav_to_locator)
            }
            Self::Dropbox(dropbox) => {
                let client = dropbox_client(dropbox)?;
                client.head_object(name).map_err(dropbox_to_locator)
            }
            Self::GoogleDrive(drive) => {
                let client = gdrive_client(drive)?;
                client.head_object(name).map_err(gdrive_to_locator)
            }
            Self::OneDrive(onedrive) => {
                let client = onedrive_client(onedrive)?;
                client.head_object(name).map_err(onedrive_to_locator)
            }
            Self::Sftp(sftp) => {
                let client = sftp_client(sftp)?;
                client.head_object(name).map_err(sftp_to_locator)
            }
            Self::Smb(smb) => {
                let client = smb_client(smb)?;
                client.head_object(name).map_err(smb_to_locator)
            }
            Self::Gcs(gcs) => {
                let client = gcs.client()?;
                client.head_object(name).map_err(gcs_to_locator)
            }
            Self::Azure(azure) => {
                let client = azure.client()?;
                client.head_object(name).map_err(azure_to_locator)
            }
            Self::Custom(provider) => provider.length(name).map_err(io_to_locator),
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> std::result::Result<(), LocatorError> {
        if !valid_object_name(name) {
            return Err(invalid_name(name));
        }
        match self {
            Self::LocalDir(root) => {
                std::fs::create_dir_all(root).map_err(io_to_locator)?;
                let tmp = root.join(format!("{name}.tmp"));
                let target = root.join(name);
                std::fs::write(&tmp, bytes).map_err(io_to_locator)?;
                std::fs::rename(&tmp, &target).map_err(io_to_locator)
            }
            Self::Http(_) => Err(LocatorError::InvalidUri {
                reason: "HTTP provider transport is read-only (no PUT support)".to_string(),
            }),
            Self::S3(s3) => {
                let client = s3.client()?;
                client.put_object(name, bytes).map_err(s3_to_locator)
            }
            Self::WebDav(webdav) => {
                let client = webdav_client(webdav)?;
                client.put_object(name, bytes).map_err(webdav_to_locator)
            }
            Self::Dropbox(dropbox) => {
                let client = dropbox_client(dropbox)?;
                client.put_object(name, bytes).map_err(dropbox_to_locator)
            }
            Self::GoogleDrive(drive) => {
                let client = gdrive_client(drive)?;
                client.put_object(name, bytes).map_err(gdrive_to_locator)
            }
            Self::OneDrive(onedrive) => {
                let client = onedrive_client(onedrive)?;
                client.put_object(name, bytes).map_err(onedrive_to_locator)
            }
            Self::Sftp(sftp) => {
                let client = sftp_client(sftp)?;
                client.put_object(name, bytes).map_err(sftp_to_locator)
            }
            Self::Smb(smb) => {
                let client = smb_client(smb)?;
                client.put_object(name, bytes).map_err(smb_to_locator)
            }
            Self::Gcs(gcs) => {
                let client = gcs.client()?;
                client.put_object(name, bytes).map_err(gcs_to_locator)
            }
            Self::Azure(azure) => {
                let client = azure.client()?;
                client.put_object(name, bytes).map_err(azure_to_locator)
            }
            Self::Custom(provider) => provider.write(name, bytes).map_err(io_to_locator),
        }
    }

    fn delete(&self, name: &str) -> std::result::Result<(), LocatorError> {
        if !valid_object_name(name) {
            return Err(invalid_name(name));
        }
        match self {
            Self::LocalDir(root) => match std::fs::remove_file(root.join(name)) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(io_to_locator(error)),
            },
            Self::Http(_) => Err(LocatorError::InvalidUri {
                reason: "HTTP provider transport does not support delete".to_string(),
            }),
            Self::S3(s3) => {
                let client = s3.client()?;
                client.delete_object(name).map_err(s3_to_locator)
            }
            Self::WebDav(webdav) => {
                let client = webdav_client(webdav)?;
                client.delete_object(name).map_err(webdav_to_locator)
            }
            Self::Dropbox(dropbox) => {
                let client = dropbox_client(dropbox)?;
                client.delete_object(name).map_err(dropbox_to_locator)
            }
            Self::GoogleDrive(drive) => {
                let client = gdrive_client(drive)?;
                client.delete_object(name).map_err(gdrive_to_locator)
            }
            Self::OneDrive(onedrive) => {
                let client = onedrive_client(onedrive)?;
                client.delete_object(name).map_err(onedrive_to_locator)
            }
            Self::Sftp(sftp) => {
                let client = sftp_client(sftp)?;
                client.delete_object(name).map_err(sftp_to_locator)
            }
            Self::Smb(smb) => {
                let client = smb_client(smb)?;
                client.delete_object(name).map_err(smb_to_locator)
            }
            Self::Gcs(gcs) => {
                let client = gcs.client()?;
                client.delete_object(name).map_err(gcs_to_locator)
            }
            Self::Azure(azure) => {
                let client = azure.client()?;
                client.delete_object(name).map_err(azure_to_locator)
            }
            Self::Custom(provider) => provider.delete(name).map_err(io_to_locator),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn list(&self, prefix: &str) -> std::result::Result<Vec<ProviderObject>, LocatorError> {
        match self {
            Self::LocalDir(root) => {
                let mut out = Vec::new();
                let entries = match std::fs::read_dir(root) {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(out),
                    Err(error) => return Err(io_to_locator(error)),
                };
                for entry in entries.flatten() {
                    let Ok(file_type) = entry.file_type() else {
                        continue;
                    };
                    if !file_type.is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().to_string();
                    if std::path::Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
                        || !name.starts_with(prefix)
                    {
                        continue;
                    }
                    let size = entry.metadata().map_or(0, |meta| meta.len());
                    out.push(ProviderObject { name, size });
                }
                out.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(out)
            }
            Self::S3(s3) => {
                let client = s3.client()?;
                let list: Vec<S3ObjectInfo> = client.list_objects(prefix).map_err(s3_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::WebDav(webdav) => {
                let client = webdav_client(webdav)?;
                let list = client.list_objects(prefix).map_err(webdav_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::Dropbox(dropbox) => {
                let client = dropbox_client(dropbox)?;
                let list = client.list_objects(prefix).map_err(dropbox_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::GoogleDrive(drive) => {
                let client = gdrive_client(drive)?;
                let list = client.list_objects(prefix).map_err(gdrive_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::OneDrive(onedrive) => {
                let client = onedrive_client(onedrive)?;
                let list = client.list_objects(prefix).map_err(onedrive_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::Sftp(sftp) => {
                let client = sftp_client(sftp)?;
                let list = client.list_objects(prefix).map_err(sftp_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::Smb(smb) => {
                let client = smb_client(smb)?;
                let list = client.list_objects(prefix).map_err(smb_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::Gcs(gcs) => {
                let client = gcs.client()?;
                let list = client.list_objects(prefix).map_err(gcs_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::Azure(azure) => {
                let client = azure.client()?;
                let list = client.list_blobs(prefix).map_err(azure_to_locator)?;
                Ok(list
                    .into_iter()
                    .map(|object| ProviderObject {
                        name: object.name,
                        size: object.size,
                    })
                    .collect())
            }
            Self::Http(_) => Err(LocatorError::InvalidUri {
                reason: "HTTP provider transport does not support listing".to_string(),
            }),
            Self::Custom(_) => Err(LocatorError::InvalidUri {
                reason: "custom provider transport does not support listing".to_string(),
            }),
        }
    }
}

fn http_request_error(error: VaultError) -> LocatorError {
    match error {
        VaultError::Io(io) => LocatorError::Io(io::Error::new(io.kind(), io.to_string())),
        other => LocatorError::Io(io::Error::other(other.to_string())),
    }
}

fn http_client(
    base: &str,
    tls: &ClientTlsOptions,
) -> std::result::Result<HttpClient, LocatorError> {
    HttpClient::new_with_tls(base, None, tls).map_err(|error| match error {
        VaultError::Io(io) => LocatorError::Io(io),
        other => LocatorError::InvalidUri {
            reason: other.to_string(),
        },
    })
}

fn http_fetch(
    base: &str,
    tls: &ClientTlsOptions,
    name: &str,
) -> std::result::Result<Vec<u8>, LocatorError> {
    let client = http_client(base, tls)?;
    let response = client
        .get(&format!("/{name}"))
        .map_err(http_request_error)?;
    match response.status {
        200 | 206 => Ok(response.body),
        404 => Err(LocatorError::NotFound),
        code => Err(LocatorError::Status {
            code,
            body: response.body_text(),
        }),
    }
}

fn http_fetch_range(
    base: &str,
    tls: &ClientTlsOptions,
    name: &str,
    offset: u64,
    length: u64,
) -> std::result::Result<Vec<u8>, LocatorError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| LocatorError::InvalidUri {
            reason: format!("offset ({offset}) + length ({length}) overflows u64"),
        })?
        .saturating_sub(1);
    let client = http_client(base, tls)?;
    let response = client
        .get_range(&format!("/{name}"), offset, end)
        .map_err(http_request_error)?;
    // 206 Partial Content is expected for a range request; a server
    // that ignores Range (returning 200) is tolerated and sliced in
    // memory, and 416 (past EOF) returns empty per the Locator contract.
    match response.status {
        200 => {
            let body = response.body;
            let start = offset.min(body.len() as u64);
            let end = start.saturating_add(length).min(body.len() as u64);
            let s = usize::try_from(start).unwrap_or(usize::MAX);
            let e = usize::try_from(end).unwrap_or(usize::MAX);
            Ok(body[s..e].to_vec())
        }
        206 => Ok(response.body),
        416 => Ok(Vec::new()),
        code => Err(LocatorError::Status {
            code,
            body: response.body_text(),
        }),
    }
}

fn local_range(
    path: &Path,
    offset: u64,
    length: u64,
) -> std::result::Result<Vec<u8>, LocatorError> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut file = std::fs::File::open(path).map_err(io_to_locator)?;
    let total = file.metadata().map_err(io_to_locator)?.len();
    if offset >= total || length == 0 {
        return Ok(Vec::new());
    }
    let want = length.min(total - offset);
    let want_usize = usize::try_from(want).unwrap_or(usize::MAX);
    let mut out = vec![0u8; want_usize];
    file.seek(SeekFrom::Start(offset)).map_err(io_to_locator)?;
    file.read_exact(&mut out).map_err(io_to_locator)?;
    Ok(out)
}

#[derive(Clone)]
struct ProviderRuntime {
    latency_ms: u32,
    storage_class: Option<StorageClass>,
    backend: Backend,
}

#[derive(Default)]
struct RouterState {
    runtimes: BTreeMap<String, ProviderRuntime>,
    ledger: EgressLedger,
    stats: BTreeMap<String, ProviderUsage>,
}

/// Per-provider routed-read counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderUsage {
    /// Successful fetches served by this provider (billable requests).
    pub requests: u64,
    /// Bytes fetched from this provider.
    pub bytes_fetched: u64,
    /// Failed fetch attempts (fallback trials; not billed).
    pub failures: u64,
    /// Successful object writes (sync / placement uploads).
    #[serde(default)]
    pub objects_written: u64,
    /// Bytes written to this provider.
    #[serde(default)]
    pub bytes_written: u64,
}

/// Result of a routed provider read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderFetch {
    pub provider: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct UsageFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    ledger: EgressLedger,
    #[serde(default)]
    stats: BTreeMap<String, ProviderUsage>,
}

struct Candidate {
    provider: String,
    name: String,
    runtime: ProviderRuntime,
    storage_class: StorageClass,
}

/// Egress-aware provider router: holds the configured transports, the
/// price book, the month-to-date egress ledger, and per-provider
/// counters. Clones share the same live state.
#[derive(Clone)]
pub struct ProviderRouter {
    book: Arc<PriceBook>,
    allow_archive: bool,
    state: Arc<Mutex<RouterState>>,
    limits: Option<Arc<RateLimiter>>,
    /// Optional data-residency enforcer (#295), loaded from
    /// `<vault>/residency.json`; every remote read/write is authorized
    /// and recorded in `<vault>/egress-ledger.jsonl` when present.
    residency: Option<Arc<ResidencyEnforcer>>,
}

impl ProviderRouter {
    /// Empty router over `book` (no endpoints configured).
    #[must_use]
    pub fn new(book: PriceBook) -> Self {
        Self {
            book: Arc::new(book),
            allow_archive: false,
            state: Arc::new(Mutex::new(RouterState::default())),
            limits: None,
            residency: None,
        }
    }

    /// Attach shared transfer bandwidth limits / pause windows (#97).
    pub fn set_limiter(&mut self, limiter: Arc<RateLimiter>) {
        self.limits = Some(limiter);
    }

    /// Build from `<vault>/providers.json`; relative local-dir roots
    /// resolve against `vault_dir`.
    pub fn from_config(
        vault_dir: &Path,
        config: &ProviderConfig,
        book: &PriceBook,
    ) -> Result<Self> {
        config.validate()?;
        let mut runtimes = BTreeMap::new();
        for endpoint in &config.providers {
            let backend = match &endpoint.transport {
                ProviderTransport::LocalDir { root } => {
                    let root = if root.is_absolute() {
                        root.clone()
                    } else {
                        vault_dir.join(root)
                    };
                    Backend::LocalDir(root)
                }
                ProviderTransport::Http {
                    base_url,
                    ca_file,
                    client_cert,
                    client_key,
                } => Backend::Http(HttpBackend {
                    base_url: base_url.clone(),
                    tls: ClientTlsOptions {
                        ca_file: ca_file.clone(),
                        client_cert: client_cert.clone(),
                        client_key: client_key.clone(),
                        kx_policy: None,
                    },
                }),
                ProviderTransport::S3(transport) => Backend::S3(S3Backend {
                    transport: transport.clone(),
                    journal: RestoreJournal::open(&vault_dir.join(S3_RESTORE_JOBS_FILE))?,
                }),
                ProviderTransport::WebDav(transport) => Backend::WebDav(transport.clone()),
                ProviderTransport::Dropbox(transport) => Backend::Dropbox(transport.clone()),
                ProviderTransport::GoogleDrive(transport) => {
                    Backend::GoogleDrive(transport.clone())
                }
                ProviderTransport::OneDrive(transport) => Backend::OneDrive(transport.clone()),
                ProviderTransport::Sftp(transport) => Backend::Sftp(transport.clone()),
                ProviderTransport::Smb(transport) => Backend::Smb(transport.clone()),
                ProviderTransport::Gcs(transport) => {
                    Backend::Gcs(GcsBackend::new(transport.clone()))
                }
                ProviderTransport::Azure(transport) => {
                    Backend::Azure(AzureBackend::new(transport.clone()))
                }
            };
            runtimes.insert(
                endpoint.id.clone(),
                ProviderRuntime {
                    latency_ms: endpoint.latency_ms,
                    storage_class: endpoint.storage_class,
                    backend,
                },
            );
        }
        let residency = ResidencyPolicy::load(vault_dir)?
            .map(|policy| Arc::new(ResidencyEnforcer::new(vault_dir, policy)));
        Ok(Self {
            book: Arc::new(book.clone()),
            allow_archive: config.allow_archive,
            state: Arc::new(Mutex::new(RouterState {
                runtimes,
                ledger: EgressLedger::default(),
                stats: BTreeMap::new(),
            })),
            limits: if config.limits.is_unlimited() {
                None
            } else {
                Some(Arc::new(RateLimiter::from_config(&config.limits)?))
            },
            residency,
        })
    }

    /// Install (or replace) the residency policy enforced on every
    /// provider operation. The policy is recorded relative to
    /// `vault_dir` (`egress-ledger.jsonl` lives there).
    pub fn set_residency_policy(&mut self, vault_dir: &Path, policy: ResidencyPolicy) {
        self.residency = Some(Arc::new(ResidencyEnforcer::new(vault_dir, policy)));
    }

    /// Disable residency enforcement for this router.
    pub fn clear_residency_policy(&mut self) {
        self.residency = None;
    }

    /// The active residency policy, if any.
    #[must_use]
    pub fn residency_policy(&self) -> Option<&ResidencyPolicy> {
        self.residency.as_deref().map(ResidencyEnforcer::policy)
    }

    fn authorize_residency(
        &self,
        provider_id: &str,
        direction: ResidencyDirection,
        bytes: u64,
    ) -> std::result::Result<(), LocateError> {
        let Some(enforcer) = &self.residency else {
            return Ok(());
        };
        let request = ResidencyRequest::new(provider_id, direction, None, bytes);
        let decision = enforcer
            .enforce(&request, crate::now_ms())
            .map_err(|error| LocateError::Provider(format!("residency policy: {error}")))?;
        if decision.allowed {
            Ok(())
        } else {
            Err(LocateError::Provider(format!(
                "residency policy refused {} on provider `{provider_id}`: {}",
                decision.direction.as_str(),
                decision.reason
            )))
        }
    }

    /// Register an in-process provider transport (overrides a
    /// configured endpoint with the same id).
    pub fn register_custom(
        &mut self,
        provider: Arc<dyn SlabProvider>,
        latency_ms: u32,
        storage_class: Option<StorageClass>,
    ) {
        if let Ok(mut state) = self.state.lock() {
            state.runtimes.insert(
                provider.id().to_string(),
                ProviderRuntime {
                    latency_ms,
                    storage_class,
                    backend: Backend::Custom(provider),
                },
            );
        }
    }

    #[must_use]
    pub fn has_provider(&self, provider_id: &str) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.runtimes.contains_key(provider_id))
    }

    /// Retrieval tier used for ceilings and caching.
    #[must_use]
    pub fn retrieval_tier(&self, provider_id: &str) -> Option<RetrievalTier> {
        let state = self.state.lock().ok()?;
        let runtime = state.runtimes.get(provider_id)?;
        let pricing = self.book.provider(provider_id)?;
        let class = runtime.storage_class.unwrap_or(pricing.tier);
        Some(provider_retrieval_tier(provider_id, class))
    }

    /// Object length on a provider when cheaply known.
    pub fn length(
        &self,
        provider_id: &str,
        name: &str,
    ) -> std::result::Result<Option<u64>, LocateError> {
        let runtime = self.runtime(provider_id)?;
        runtime.backend.length(name).map_err(LocateError::Locator)
    }

    /// Write an object to a provider transport (placement path) and
    /// record the upload in the usage counters.
    pub fn write_object(
        &self,
        provider_id: &str,
        name: &str,
        bytes: &[u8],
    ) -> std::result::Result<(), LocateError> {
        let runtime = self.runtime(provider_id)?;
        self.authorize_residency(
            provider_id,
            ResidencyDirection::Write,
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        )?;
        // Provider uploads respect the configured upload limit (#97).
        if let Some(limits) = &self.limits {
            limits.throttle(TransferDirection::Upload, bytes.len() as u64);
        }
        let outcome = runtime
            .backend
            .write(name, bytes)
            .map_err(LocateError::Locator);
        if let Ok(mut state) = self.state.lock() {
            if outcome.is_ok() {
                let usage = state.stats.entry(provider_id.to_string()).or_default();
                usage.objects_written = usage.objects_written.saturating_add(1);
                usage.bytes_written = usage
                    .bytes_written
                    .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            } else {
                state
                    .stats
                    .entry(provider_id.to_string())
                    .or_default()
                    .failures += 1;
            }
        }
        outcome
    }

    /// Read one object from a single named provider transport, without
    /// replica ranking or fallback, recording the read in the usage
    /// counters and egress ledger. Used for read-back verification and
    /// explicit tier transitions.
    pub fn read_object(
        &self,
        provider_id: &str,
        name: &str,
    ) -> std::result::Result<Vec<u8>, LocateError> {
        let runtime = self.runtime(provider_id)?;
        let expected = if self.residency.is_some() {
            runtime.backend.length(name).ok().flatten().unwrap_or(0)
        } else {
            0
        };
        self.authorize_residency(provider_id, ResidencyDirection::Read, expected)?;
        match runtime.backend.read(name) {
            Ok(bytes) => {
                let fetched = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                if let Some(limits) = &self.limits {
                    limits.throttle(TransferDirection::Download, fetched);
                }
                if let Ok(mut state) = self.state.lock() {
                    let usage = state.stats.entry(provider_id.to_string()).or_default();
                    usage.requests = usage.requests.saturating_add(1);
                    usage.bytes_fetched = usage.bytes_fetched.saturating_add(fetched);
                    state.ledger.charge(provider_id, fetched);
                }
                Ok(bytes)
            }
            Err(error) => {
                if let Ok(mut state) = self.state.lock() {
                    state
                        .stats
                        .entry(provider_id.to_string())
                        .or_default()
                        .failures += 1;
                }
                Err(LocateError::Locator(error))
            }
        }
    }

    /// Read a byte range `[offset, offset + length)` from one object on
    /// a single named provider transport, without replica ranking or
    /// fallback, recording the read in the usage counters and egress
    /// ledger. This is the range-read seam behind the engine
    /// [`limnifs_core::fetch::Locator`] adapter
    /// ([`crate::remote_read::ProviderLocator`]): failover across
    /// mirrors happens above it, in the engine reader.
    pub fn read_object_range(
        &self,
        provider_id: &str,
        name: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocateError> {
        let runtime = self.runtime(provider_id)?;
        self.authorize_residency(provider_id, ResidencyDirection::Read, length)?;
        match runtime.backend.read_range(name, offset, length) {
            Ok(bytes) => {
                let fetched = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                if let Some(limits) = &self.limits {
                    limits.throttle(TransferDirection::Download, fetched);
                }
                if let Ok(mut state) = self.state.lock() {
                    let usage = state.stats.entry(provider_id.to_string()).or_default();
                    usage.requests = usage.requests.saturating_add(1);
                    usage.bytes_fetched = usage.bytes_fetched.saturating_add(fetched);
                    state.ledger.charge(provider_id, fetched);
                }
                Ok(bytes)
            }
            Err(error) => {
                if let Ok(mut state) = self.state.lock() {
                    state
                        .stats
                        .entry(provider_id.to_string())
                        .or_default()
                        .failures += 1;
                }
                Err(LocateError::Locator(error))
            }
        }
    }

    /// List objects on a provider transport under `prefix` (names are
    /// relative to the provider's root/key prefix).
    pub fn list_objects(
        &self,
        provider_id: &str,
        prefix: &str,
    ) -> std::result::Result<Vec<ProviderObject>, LocateError> {
        let runtime = self.runtime(provider_id)?;
        runtime.backend.list(prefix).map_err(LocateError::Locator)
    }

    /// Delete an object from a provider transport.
    pub fn delete_object(
        &self,
        provider_id: &str,
        name: &str,
    ) -> std::result::Result<(), LocateError> {
        let runtime = self.runtime(provider_id)?;
        self.authorize_residency(provider_id, ResidencyDirection::Write, 0)?;
        runtime.backend.delete(name).map_err(LocateError::Locator)
    }

    fn runtime(&self, provider_id: &str) -> std::result::Result<ProviderRuntime, LocateError> {
        let state = self
            .state
            .lock()
            .map_err(|_| LocateError::Provider("provider router lock poisoned".to_string()))?;
        state.runtimes.get(provider_id).cloned().ok_or_else(|| {
            LocateError::Provider(format!(
                "provider `{provider_id}` is not configured in {PROVIDER_CONFIG_FILE}"
            ))
        })
    }

    #[must_use]
    pub fn stats(&self) -> BTreeMap<String, ProviderUsage> {
        self.state
            .lock()
            .map_or_else(|_| BTreeMap::new(), |state| state.stats.clone())
    }

    #[must_use]
    pub fn ledger(&self) -> EgressLedger {
        self.state
            .lock()
            .map_or_else(|_| EgressLedger::default(), |state| state.ledger.clone())
    }

    /// Replace the stored-bytes base of the free-egress allowance.
    pub fn set_stored_bytes(&self, stored: BTreeMap<String, u64>) {
        if let Ok(mut state) = self.state.lock() {
            state.ledger.stored_bytes = stored;
        }
    }

    /// Load persisted egress ledger + counters (`provider-usage.json`).
    pub fn load_usage(&self, vault_dir: &Path) -> Result<()> {
        let path = vault_dir.join(PROVIDER_USAGE_FILE);
        if !path.exists() {
            return Ok(());
        }
        let text = std::fs::read_to_string(&path)?;
        let usage: UsageFile = serde_json::from_str(&text)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| VaultError::Corrupt("provider router lock poisoned".to_string()))?;
        state.ledger.egressed_bytes = usage.ledger.egressed_bytes;
        state.ledger.stored_bytes = usage.ledger.stored_bytes;
        state.stats = usage.stats;
        Ok(())
    }

    /// Persist the egress ledger + counters atomically. Vaults with no
    /// provider activity never create the file.
    pub fn save_usage(&self, vault_dir: &Path) -> Result<()> {
        let usage = {
            let state = self
                .state
                .lock()
                .map_err(|_| VaultError::Corrupt("provider router lock poisoned".to_string()))?;
            if state.ledger.stored_bytes.is_empty()
                && state.ledger.egressed_bytes.is_empty()
                && state.stats.is_empty()
            {
                return Ok(());
            }
            UsageFile {
                version: 1,
                ledger: state.ledger.clone(),
                stats: state.stats.clone(),
            }
        };
        let path = vault_dir.join(PROVIDER_USAGE_FILE);
        let text = serde_json::to_string_pretty(&usage)?;
        crate::vault::atomic_write(&path, text.as_bytes())
    }

    /// Fetch the object from the cheapest eligible provider replica,
    /// falling back to the next-ranked replica on failure. `range`
    /// selects a byte range (`None` fetches the whole object).
    pub fn fetch(
        &self,
        locators: &[String],
        range: Option<(u64, u64)>,
        ceiling: Option<RetrievalTier>,
        allow_archive: bool,
    ) -> std::result::Result<Option<ProviderFetch>, LocateError> {
        let parsed = provider_replicas(locators);
        if parsed.is_empty() {
            return Ok(None);
        }
        let (candidates, issues, ceiling_block) = self.resolve_candidates(&parsed, ceiling);
        if candidates.is_empty() {
            if let Some((uri, required)) = ceiling_block {
                return Err(LocateError::Ceiling {
                    uri,
                    required,
                    ceiling: ceiling.unwrap_or(required),
                });
            }
            return Err(LocateError::Provider(format!(
                "no usable provider replica ({})",
                if issues.is_empty() {
                    locators.join(", ")
                } else {
                    issues.join("; ")
                }
            )));
        }
        let bytes_for_rank = match range {
            Some((_, length)) => length,
            None => candidates
                .iter()
                .filter_map(|c| c.runtime.backend.length(&c.name).ok().flatten())
                .max()
                .unwrap_or(0),
        };
        let replicas: Vec<Replica> = candidates
            .iter()
            .map(|c| Replica {
                provider: c.provider.clone(),
                storage_class: c.storage_class,
                latency_ms: c.runtime.latency_ms,
            })
            .collect();
        let ledger = self.ledger();
        let ranked = cost::rank_replicas(
            &replicas,
            &self.book,
            &ledger,
            bytes_for_rank,
            allow_archive || self.allow_archive,
        );
        if ranked.is_empty() {
            return Err(LocateError::Provider(format!(
                "no eligible provider replica for {bytes_for_rank} byte(s) \
                 (archive replicas need allow_archive)"
            )));
        }
        let ranked_ids: Vec<String> = ranked.into_iter().map(|r| r.provider.clone()).collect();
        self.fetch_ranked(&candidates, &ranked_ids, range)
    }

    fn resolve_candidates(
        &self,
        parsed: &[(String, String, String)],
        ceiling: Option<RetrievalTier>,
    ) -> (Vec<Candidate>, Vec<String>, Option<(String, RetrievalTier)>) {
        let Ok(state) = self.state.lock() else {
            return (
                Vec::new(),
                vec!["provider router lock poisoned".to_string()],
                None,
            );
        };
        let mut candidates = Vec::new();
        let mut issues = Vec::new();
        let mut ceiling_block = None;
        for (uri, provider, name) in parsed {
            let Some(runtime) = state.runtimes.get(provider).cloned() else {
                issues.push(format!("provider `{provider}` is not configured"));
                continue;
            };
            let Some(pricing): Option<ProviderPricing> = self.book.provider(provider).cloned()
            else {
                issues.push(format!("provider `{provider}` has no price row"));
                continue;
            };
            let storage_class = runtime.storage_class.unwrap_or(pricing.tier);
            let tier = provider_retrieval_tier(provider, storage_class);
            if let Some(max) = ceiling {
                if tier > max {
                    ceiling_block = Some((uri.clone(), tier));
                    continue;
                }
            }
            candidates.push(Candidate {
                provider: provider.clone(),
                name: name.clone(),
                runtime,
                storage_class,
            });
        }
        (candidates, issues, ceiling_block)
    }

    fn fetch_ranked(
        &self,
        candidates: &[Candidate],
        ranked_ids: &[String],
        range: Option<(u64, u64)>,
    ) -> std::result::Result<Option<ProviderFetch>, LocateError> {
        let mut failures: Vec<String> = Vec::new();
        for provider_id in ranked_ids {
            let Some(candidate) = candidates.iter().find(|c| c.provider == *provider_id) else {
                continue;
            };
            let bytes_estimate = match range {
                Some((_, length)) => length,
                None => {
                    if self.residency.is_some() {
                        candidate
                            .runtime
                            .backend
                            .length(&candidate.name)
                            .ok()
                            .flatten()
                            .unwrap_or(0)
                    } else {
                        0
                    }
                }
            };
            if let Err(error) =
                self.authorize_residency(provider_id, ResidencyDirection::Read, bytes_estimate)
            {
                failures.push(format!("{provider_id}: {error}"));
                continue;
            }
            let outcome = match range {
                Some((offset, length)) => {
                    candidate
                        .runtime
                        .backend
                        .read_range(&candidate.name, offset, length)
                }
                None => candidate.runtime.backend.read(&candidate.name),
            };
            match outcome {
                Ok(bytes) => {
                    let fetched = bytes.len() as u64;
                    // Downloaded provider bytes respect the configured
                    // download limit (#97); pacing happens before the
                    // bytes are returned to the restore path.
                    if let Some(limits) = &self.limits {
                        limits.throttle(TransferDirection::Download, fetched);
                    }
                    if let Ok(mut state) = self.state.lock() {
                        let usage = state.stats.entry(candidate.provider.clone()).or_default();
                        usage.requests = usage.requests.saturating_add(1);
                        usage.bytes_fetched = usage.bytes_fetched.saturating_add(fetched);
                        state.ledger.charge(&candidate.provider, fetched);
                    }
                    return Ok(Some(ProviderFetch {
                        provider: candidate.provider.clone(),
                        bytes,
                    }));
                }
                Err(error) => {
                    if let Ok(mut state) = self.state.lock() {
                        state
                            .stats
                            .entry(candidate.provider.clone())
                            .or_default()
                            .failures += 1;
                    }
                    failures.push(format!("{}: {error}", candidate.provider));
                }
            }
        }
        Err(LocateError::Provider(format!(
            "all provider replicas failed: {}",
            failures.join("; ")
        )))
    }
}

fn provider_replicas(locators: &[String]) -> Vec<(String, String, String)> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::new();
    for uri in locators {
        let Some((provider, name)) = parse_provider_locator(uri) else {
            continue;
        };
        if !seen.insert(provider) {
            continue;
        }
        out.push((uri.clone(), provider.to_string(), name.to_string()));
    }
    out
}

/// Outcome of [`place_replicas`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderPlacementReport {
    pub providers: Vec<String>,
    pub slabs: u64,
    pub replicas_written: u64,
    pub bytes_written: u64,
}

/// Copy every slab object to each listed provider and record
/// `provider:<id>/<name>` replica locators in the vault index.
pub fn place_replicas(
    vault: &mut Vault,
    provider_ids: &[String],
) -> Result<ProviderPlacementReport> {
    if provider_ids.is_empty() {
        return Err(VaultError::Corrupt(
            "at least one provider id is required".to_string(),
        ));
    }
    let mut unique: Vec<String> = Vec::new();
    for id in provider_ids {
        if !vault.registry().has_provider(id) {
            return Err(VaultError::Corrupt(format!(
                "provider `{id}` is not configured in {PROVIDER_CONFIG_FILE}"
            )));
        }
        if !unique.contains(id) {
            unique.push(id.clone());
        }
    }
    let target: BTreeSet<&str> = unique.iter().map(String::as_str).collect();
    let provider_config = vault.provider_config()?;
    let worm_now = crate::now_ms();
    let mut worm_ctx = WormUploadContext::for_vault(vault.dir(), worm_now)?;
    for id in &unique {
        if let Some(endpoint) = provider_config.endpoint(id) {
            worm_ctx.prepare_provider(id, &endpoint.transport)?;
        } else if worm_ctx.provider_eligible(id) {
            return Err(VaultError::Corrupt(format!(
                "provider `{id}` is configured for Object Lock but has no entry in {PROVIDER_CONFIG_FILE}"
            )));
        }
    }
    let slabs = vault.slab_locators();
    let mut report = ProviderPlacementReport {
        providers: unique.clone(),
        slabs: 0,
        replicas_written: 0,
        bytes_written: 0,
    };
    for (slab_id, locators, storage_class) in slabs {
        let name = slab_object_name(&slab_id, &locators);
        let bytes = read_slab_bytes(vault, &locators)?;
        for id in &unique {
            vault
                .registry()
                .write_provider_object(id, &name, &bytes)
                .map_err(|error| locate_to_vault(&error))?;
            if let Some(endpoint) = provider_config.endpoint(id) {
                let ledger_name = crate::tierpolicy::slab_key(&slab_id);
                worm_ctx.lock_uploaded_as(
                    id,
                    &endpoint.transport,
                    WormObjectKind::Slab,
                    &name,
                    &ledger_name,
                    worm_now,
                )?;
            }
            report.replicas_written += 1;
            report.bytes_written += bytes.len() as u64;
        }
        let mut new_locators: Vec<String> = locators
            .iter()
            .filter(|uri| {
                parse_provider_locator(uri).is_none_or(|(provider, _)| !target.contains(provider))
            })
            .cloned()
            .collect();
        for id in &unique {
            let uri = provider_locator(id, &name)?;
            if !new_locators.contains(&uri) {
                new_locators.push(uri);
            }
        }
        if new_locators != locators {
            vault.set_slab_placement(&slab_id, new_locators, storage_class)?;
        }
        report.slabs += 1;
    }
    worm_ctx.finish()?;
    Ok(report)
}

fn locate_to_vault(error: &LocateError) -> VaultError {
    VaultError::Locator(error.to_string())
}

pub(crate) fn slab_object_name(slab_id: &limnifs_format::SlabId, locators: &[String]) -> String {
    for uri in locators {
        if let Some((_, name)) = parse_provider_locator(uri) {
            return name.to_string();
        }
        if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
            return name.to_string();
        }
    }
    format!("{}.bin", crate::tierpolicy::slab_locator_stem(slab_id))
}

pub(crate) fn read_slab_bytes(vault: &Vault, locators: &[String]) -> Result<Vec<u8>> {
    for uri in locators {
        if let Ok(name) = limnifs_core::locator::local_sidecar_name(uri) {
            let path = vault.dir().join(name);
            if path.is_file() {
                return Ok(std::fs::read(path)?);
            }
        }
    }
    vault
        .registry()
        .fetch_locators(locators)
        .map(|(bytes, _)| bytes)
        .map_err(|error| locate_to_vault(&error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_locator_roundtrip_and_flat_name_guard() {
        let uri = provider_locator("prov-a", "slab-0.bin").expect("locator");
        assert_eq!(uri, "provider:prov-a/slab-0.bin");
        assert_eq!(parse_provider_locator(&uri), Some(("prov-a", "slab-0.bin")));
        assert!(parse_provider_locator("file:slab-0.bin").is_none());
        assert!(parse_provider_locator("provider:prov-a/../escape").is_none());
        assert!(provider_locator("bad/id", "slab.bin").is_err());
        assert!(provider_locator("ok", "../slab.bin").is_err());
    }

    #[test]
    fn router_fetches_cheapest_transport_and_falls_back_on_failure() {
        let book = PriceBook::default_2026();
        let mut router = ProviderRouter::new(book.clone());
        let b2 = Arc::new(crate::cost::MemoryProvider::new("b2"));
        let r2 = Arc::new(crate::cost::MemoryProvider::new("r2"));
        b2.write("slab-0.bin", b"lake-bytes").expect("write b2");
        r2.write("slab-0.bin", b"lake-bytes").expect("write r2");
        router.register_custom(b2.clone(), 5, None);
        router.register_custom(r2.clone(), 20, None);
        let locators = vec![
            provider_locator("b2", "slab-0.bin").expect("b2 locator"),
            provider_locator("r2", "slab-0.bin").expect("r2 locator"),
        ];
        // Stored bytes 0 → B2's free allowance is 0, so its $10/TB
        // egress is worse than R2's zero: R2 wins.
        let fetched = router
            .fetch(&locators, Some((0, 10)), None, false)
            .expect("fetch")
            .expect("route");
        assert_eq!(fetched.provider, "r2");
        assert_eq!(fetched.bytes, b"lake-bytes");
        let stats = router.stats();
        assert_eq!(stats["r2"].requests, 1);
        assert_eq!(stats["r2"].bytes_fetched, 10);
        assert_eq!(stats.get("b2").map_or(0, |s| s.requests), 0);
        assert_eq!(router.ledger().egressed_bytes.get("r2"), Some(&10));

        // Break R2: the router falls back to B2 and records the failure.
        router.delete_object("r2", "slab-0.bin").expect("delete r2");
        let fetched = router
            .fetch(&locators, None, None, false)
            .expect("fetch")
            .expect("route");
        assert_eq!(fetched.provider, "b2");
        assert_eq!(fetched.bytes, b"lake-bytes");
        let stats = router.stats();
        assert_eq!(stats["r2"].failures, 1, "failed replica counted");
        assert_eq!(stats["b2"].requests, 1, "fallback served the read");
        assert_eq!(stats["b2"].bytes_fetched, 10);
    }

    #[test]
    fn router_enforces_residency_policy_on_mock_providers() {
        use crate::residency::{
            self, ProviderResidency, ResidencyPolicy, RESIDENCY_POLICY_VERSION,
        };
        let dir = std::env::temp_dir().join(format!(
            "limnium-router-residency-{}-{}",
            std::process::id(),
            crate::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let book = PriceBook::default_2026();
        let mut router = ProviderRouter::new(book);
        let eu = Arc::new(crate::cost::MemoryProvider::new("b2"));
        let us = Arc::new(crate::cost::MemoryProvider::new("r2"));
        router.register_custom(eu.clone(), 0, None);
        router.register_custom(us.clone(), 0, None);
        let mut providers = BTreeMap::new();
        providers.insert(
            "b2".to_string(),
            ProviderResidency {
                region: "eu".to_string(),
                allowed_source_regions: vec![],
                allow_writes: true,
                allow_reads: true,
                max_egress_bytes_30d: None,
            },
        );
        let policy = ResidencyPolicy {
            version: RESIDENCY_POLICY_VERSION,
            home_region: "eu".to_string(),
            allowed_regions: vec![],
            enforce: true,
            air_gap: false,
            providers,
            sources: BTreeMap::new(),
        };
        router.set_residency_policy(&dir, policy);
        assert!(router.residency_policy().is_some());

        // Declared in-region mock provider: write + read allowed.
        router
            .write_object("b2", "slab-0.bin", b"lake")
            .expect("eu write allowed");
        assert_eq!(eu.len(), 1);
        let bytes = router.read_object("b2", "slab-0.bin").expect("eu read");
        assert_eq!(bytes, b"lake");
        let range = router
            .read_object_range("b2", "slab-0.bin", 1, 2)
            .expect("eu range");
        assert_eq!(range, b"ak");

        // Undeclared provider: write/read/delete refused, nothing stored.
        let denied = router
            .write_object("r2", "slab-1.bin", b"nope")
            .expect_err("us write refused");
        assert!(
            denied.to_string().contains("residency policy refused"),
            "{denied}"
        );
        assert_eq!(us.len(), 0, "refused write must not reach the provider");
        let read_denied = router
            .read_object("r2", "slab-1.bin")
            .expect_err("us read refused");
        assert!(read_denied.to_string().contains("residency policy refused"));
        let delete_denied = router
            .delete_object("r2", "slab-1.bin")
            .expect_err("us delete refused");
        assert!(delete_denied
            .to_string()
            .contains("residency policy refused"));

        // A routed fetch skips a residency-refused replica and uses an
        // allowed one (the refused attempt is recorded in the ledger).
        let locators = vec![
            provider_locator("r2", "slab-0.bin").expect("us locator"),
            provider_locator("b2", "slab-0.bin").expect("eu locator"),
        ];
        let fetched = router
            .fetch(&locators, None, None, false)
            .expect("fetch")
            .expect("route");
        assert_eq!(fetched.provider, "b2");
        assert_eq!(fetched.bytes, b"lake");

        // Every decision (allowed and refused) is in the hash-chained ledger.
        let ledger = residency::load_egress_ledger(&dir).expect("ledger");
        assert!(
            ledger.len() >= 6,
            "expected decisions in ledger, got {}",
            ledger.len()
        );
        assert!(ledger
            .iter()
            .any(|entry| !entry.allowed && entry.provider == "r2"));
        assert!(ledger
            .iter()
            .any(|entry| entry.allowed && entry.provider == "b2"));
        let verified = residency::verify_egress_ledger(&dir).expect("verify");
        assert!(verified.valid, "{verified:?}");

        // Air-gap mode refuses even the declared in-region provider.
        let mut airgap = router.residency_policy().expect("policy").clone();
        airgap.air_gap = true;
        router.set_residency_policy(&dir, airgap);
        let refused = router
            .read_object("b2", "slab-0.bin")
            .expect_err("air-gap refuses");
        assert!(refused.to_string().contains("air-gap"), "{refused}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn provider_config_roundtrip_and_validation() {
        let dir = std::env::temp_dir().join(format!("limnium-providercfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let mut config = ProviderConfig::load(&dir).expect("default");
        assert!(config.providers.is_empty(), "no file: empty config");
        config.providers.push(ProviderEndpoint {
            id: "prov-a".to_string(),
            transport: ProviderTransport::LocalDir {
                root: PathBuf::from("providers/a/slabs"),
            },
            latency_ms: 3,
            storage_class: None,
        });
        config.validate().expect("valid");
        config.save(&dir).expect("save");
        let back = ProviderConfig::load(&dir).expect("load");
        assert_eq!(back, config);
        let mut duplicate = config.clone();
        duplicate.providers.push(config.providers[0].clone());
        assert!(duplicate.validate().is_err(), "duplicate id refused");
        let mut bad = config.clone();
        bad.providers[0].transport = ProviderTransport::Http {
            base_url: "ftp://nope".to_string(),
            ca_file: None,
            client_cert: None,
            client_key: None,
        };
        assert!(bad.validate().is_err(), "bad scheme refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn provider_endpoint_validation_accepts_keychain_refs_without_resolving() {
        let mut sftp = crate::sftp::SftpTransport::new("127.0.0.1", "backup");
        sftp.password_ref = Some("keychain:limnium/provider-sftp-password".to_string());
        sftp.key_ref = Some("keychain:limnium/provider-sftp-key".to_string());
        sftp.key_passphrase_ref = Some("keychain:limnium/provider-sftp-passphrase".to_string());
        sftp.known_hosts_ref = Some("keychain:limnium/provider-known-hosts".to_string());
        let config = ProviderConfig {
            providers: vec![ProviderEndpoint {
                id: "nas".to_string(),
                transport: ProviderTransport::Sftp(sftp),
                latency_ms: 0,
                storage_class: None,
            }],
            ..ProviderConfig::default()
        };
        config
            .validate()
            .expect("keychain credential references validate without touching the keychain");
    }

    #[test]
    fn legacy_http_provider_json_defaults_tls_option_fields() {
        let legacy = r#"{
            "providers": [{
                "id": "r2",
                "transport": { "http": { "base_url": "https://example.test/slabs" } }
            }]
        }"#;
        let config: ProviderConfig = serde_json::from_str(legacy).expect("legacy provider json");
        assert_eq!(config.providers.len(), 1, "one legacy provider");
        match &config.providers[0].transport {
            ProviderTransport::Http {
                base_url,
                ca_file,
                client_cert,
                client_key,
            } => {
                assert_eq!(base_url, "https://example.test/slabs");
                assert!(ca_file.is_none(), "ca_file defaults to None");
                assert!(client_cert.is_none(), "client_cert defaults to None");
                assert!(client_key.is_none(), "client_key defaults to None");
            }
            other => panic!("expected http transport, got {other:?}"),
        }
        config
            .validate()
            .expect("legacy config without TLS options validates");
    }
}
