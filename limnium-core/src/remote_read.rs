//! Network-first (manifest-only) reads through Limnium's provider
//! transports (#271).
//!
//! The engine's 0.4.8/0.4.9 transport upgrades — the [`Locator`]
//! extension point with [`MultiLocator`] scheme routing and
//! [`RemoteErrorClass`] classification, per-slab ordered failover with
//! bounded retry, keep-alive/TLS session resumption, bounded readahead
//! prefetch, and the persistent bounded disk cache — live behind
//! `limnifs_core::read::open_manifest_only_store_with_locator` /
//! `open_manifest_only_store_with_locator_and_cache`.
//!
//! This module plugs Limnium into that path instead of duplicating it:
//!
//! - [`ProviderLocator`] implements the engine [`Locator`] trait over
//!   Limnium's configured providers (`provider:<id>/<name>` replica
//!   locators backed by the provider router's range-read transports:
//!   S3-compatible range GETs, `WebDAV`, HTTP range, and the other
//!   range-readable provider backends);
//! - [`provider_multi_locator`] registers it in a [`MultiLocator`]
//!   alongside the engine's keep-alive/TLS-resumption `HttpLocator`
//!   for `http://` / `https://` slab locators;
//! - [`RemoteReader`] synthesizes an engine manifest for a vault
//!   snapshot (its thin manifest plus a dense slab index carrying the
//!   vault index's locators), opens the manifest-only slab store with
//!   the configured [`RemoteReadConfig`] (cache directory and cap,
//!   prefetch frames, attempts per locator, per-fetch and lifetime
//!   byte budgets), and runs the delta sync over it.
//!
//! Every locator call is recorded as a [`RemoteLocatorAttempt`] with
//! its [`RemoteErrorClass`] (or `ok`), so operators can tell failover
//! (`unavailable` / `not_found` then success), budget refusal
//! (`budget_exhausted`) and unsupported schemes (`unsupported`) apart
//! in the `--json` report and the alert/log lines built from
//! [`RemoteReadReport`].
//!
//! The persistent disk cache lives under Limnium's cache policy: by
//! default `<vault>/hydration/remote`, an owner-only directory bounded
//! by the hydration cache capacity (64 MiB). A cache hit is served
//! from disk and never touches a provider transport.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use limnifs_core::error::CoreError;
use limnifs_core::fetch::{
    classify_locator_error, classify_remote_error, Locator, LocatorError, MultiLocator,
    RemoteErrorClass,
};
use limnifs_core::http_locator::HttpLocator;
use limnifs_core::paged_slab::FetchBudget;
use limnifs_core::read::{
    open_manifest_only_store_with_locator_and_cache, ReadConfig, RemoteLocatorEndpoints,
};
use limnifs_core::remote_cache::RemoteSlabCache;
use limnifs_core::slab_cache::CachedSlabStore;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    Credentials, ManifestCursor, S3Locator, DEFAULT_S3_ENDPOINT,
};
use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::notify::{AlertEvent, AlertKind};
use crate::provider_route::{self, ProviderRouter};
use crate::tier::RetrievalTier;
use crate::vault::{parse_manifest_at, Vault};

/// Default remote slab cache directory, relative to the vault
/// directory. Nested under the vault's owner-only hydration cache
/// directory so purges and permissions follow the same policy.
pub const DEFAULT_REMOTE_CACHE_DIR: &str = "hydration/remote";

/// Default persistent remote slab cache capacity (64 MiB, matching
/// [`crate::vault::DEFAULT_HYDRATION_CAPACITY_BYTES`]).
pub const DEFAULT_REMOTE_CACHE_MAX_BYTES: u64 = crate::vault::DEFAULT_HYDRATION_CAPACITY_BYTES;

/// Default readahead prefetch frames (`0`: disabled).
pub const DEFAULT_REMOTE_PREFETCH_FRAMES: usize = 0;

/// Default attempts per locator for a transient failure before
/// failover (engine default: one retry).
pub const DEFAULT_MAX_ATTEMPTS_PER_LOCATOR: usize =
    limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_ATTEMPTS_PER_LOCATOR;

/// Default per-fetch byte budget (64 MiB, the engine's slab ceiling).
pub const DEFAULT_MAX_FETCH_BYTES: usize = limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_FETCH_BYTES;

/// Default lifetime byte budget for one reader (1 GiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_TOTAL_BYTES;

/// Read-side controls for network-first remote reads (#271): the
/// persistent slab cache directory and cap, readahead prefetch, the
/// per-locator retry bound, and the per-fetch / lifetime byte budgets.
///
/// Stored in `vault.toml` under `[remote]` and overridden per
/// invocation by the `limnium sync` flags (`--cache-dir`,
/// `--cache-max-bytes`, `--remote-prefetch-frames`,
/// `--max-attempts-per-locator`, `--max-fetch-bytes`,
/// `--max-total-bytes`, and the non-secret S3 locator controls
/// `--s3-region`, `--s3-endpoint`, `--s3-credentials-file`,
/// `--s3-credentials-profile`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteReadConfig {
    /// Persistent remote slab cache directory. Relative paths resolve
    /// against the vault directory; `None` disables the disk cache
    /// (`cache_dir = ""` in `vault.toml`, `--no-cache` on the CLI).
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    /// Byte cap for the persistent remote slab cache (header +
    /// payload of cached entries). Default 64 MiB.
    #[serde(default = "default_cache_max_bytes")]
    pub cache_max_bytes: u64,
    /// Bounded readahead: frames (or drops) prefetched after each
    /// remote read, within the file's own slices and charged to the
    /// fetch budget. `0` disables prefetch.
    #[serde(default)]
    pub remote_prefetch_frames: usize,
    /// Attempts per locator for one range read before failover moves
    /// to the next mirror. `1` tries each locator once; a transient
    /// failure (`unavailable`) is retried up to this bound.
    #[serde(default = "default_max_attempts_per_locator")]
    pub max_attempts_per_locator: usize,
    /// Per-request byte ceiling for remote slab range reads.
    #[serde(default = "default_max_fetch_bytes")]
    pub max_fetch_bytes: usize,
    /// Lifetime byte budget for remote slab reads for one reader.
    #[serde(default = "default_max_total_bytes")]
    pub max_total_bytes: u64,
    /// Signing region for `s3://` remote locators (#281); overrides
    /// `AWS_REGION` / `AWS_DEFAULT_REGION`. Non-secret.
    #[serde(default)]
    pub s3_region: Option<String>,
    /// Endpoint URL for `s3://` remote locators (#281); overrides
    /// `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL` (default: the AWS
    /// `us-east-1` endpoint). Non-secret.
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    /// AWS-style INI credentials file for `s3://` remote locators
    /// (#281). Path only — secret values never live in `vault.toml`;
    /// falls back to `AWS_SHARED_CREDENTIALS_FILE` when unset.
    #[serde(default)]
    pub s3_credentials_file: Option<PathBuf>,
    /// Profile inside the S3 credentials file (default `default`, or
    /// `AWS_PROFILE`).
    #[serde(default)]
    pub s3_profile: Option<String>,
}

fn default_cache_max_bytes() -> u64 {
    DEFAULT_REMOTE_CACHE_MAX_BYTES
}

fn default_max_attempts_per_locator() -> usize {
    DEFAULT_MAX_ATTEMPTS_PER_LOCATOR
}

fn default_max_fetch_bytes() -> usize {
    DEFAULT_MAX_FETCH_BYTES
}

fn default_max_total_bytes() -> u64 {
    DEFAULT_MAX_TOTAL_BYTES
}

impl Default for RemoteReadConfig {
    fn default() -> Self {
        Self {
            cache_dir: Some(PathBuf::from(DEFAULT_REMOTE_CACHE_DIR)),
            cache_max_bytes: DEFAULT_REMOTE_CACHE_MAX_BYTES,
            remote_prefetch_frames: DEFAULT_REMOTE_PREFETCH_FRAMES,
            max_attempts_per_locator: DEFAULT_MAX_ATTEMPTS_PER_LOCATOR,
            max_fetch_bytes: DEFAULT_MAX_FETCH_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            s3_region: None,
            s3_endpoint: None,
            s3_credentials_file: None,
            s3_profile: None,
        }
    }
}

impl RemoteReadConfig {
    /// Validate ranges: at least one attempt per locator, and positive
    /// per-fetch / lifetime byte budgets.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] naming the offending field.
    pub fn validate(&self) -> Result<()> {
        if self.max_attempts_per_locator == 0 {
            return Err(VaultError::Corrupt(
                "remote read: max_attempts_per_locator must be >= 1".to_string(),
            ));
        }
        if self.max_fetch_bytes == 0 {
            return Err(VaultError::Corrupt(
                "remote read: max_fetch_bytes must be > 0".to_string(),
            ));
        }
        if self.max_total_bytes == 0 {
            return Err(VaultError::Corrupt(
                "remote read: max_total_bytes must be > 0".to_string(),
            ));
        }
        if let Some(endpoint) = self
            .s3_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|endpoint| !endpoint.is_empty())
        {
            validate_s3_endpoint(endpoint)?;
        }
        Ok(())
    }

    /// The persistent cache directory resolved against `vault_dir`
    /// (absolute paths are kept as configured).
    #[must_use]
    pub fn resolved_cache_dir(&self, vault_dir: &Path) -> Option<PathBuf> {
        self.cache_dir.as_ref().map(|dir| {
            if dir.is_absolute() {
                dir.clone()
            } else {
                vault_dir.join(dir)
            }
        })
    }

    /// The engine budget mirror of these controls.
    #[must_use]
    pub fn engine_budget(&self) -> limnifs_core::read::RemoteFetchBudget {
        let mut budget =
            limnifs_core::read::RemoteFetchBudget::new(self.max_fetch_bytes, self.max_total_bytes);
        budget.max_attempts_per_locator = self.max_attempts_per_locator.max(1);
        budget.remote_prefetch_frames = self.remote_prefetch_frames;
        budget.cache_max_bytes = self.cache_max_bytes;
        budget
    }
}

/// Reject an `s3_endpoint` that is not an `http(s)://` URL or that
/// embeds credentials (they would be echoed in reports and logs).
fn validate_s3_endpoint(endpoint: &str) -> Result<()> {
    let rest = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or_else(|| {
            VaultError::Corrupt(
                "remote read: s3_endpoint must be an http:// or https:// URL".to_string(),
            )
        })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(VaultError::Corrupt(
            "remote read: s3_endpoint is missing a host".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(VaultError::Corrupt(
            "remote read: s3_endpoint must not embed credentials; use AWS environment \
             variables or [remote] s3_credentials_file"
                .to_string(),
        ));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(VaultError::Corrupt(
            "remote read: s3_endpoint must not contain a query or fragment".to_string(),
        ));
    }
    Ok(())
}

/// One recorded locator attempt: the locator URI, its outcome class
/// (`ok` or a [`RemoteErrorClass`] name), transferred bytes, and the
/// error text on failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLocatorAttempt {
    /// The locator URI attempted (`provider:<id>/<name>`, `http://…`).
    pub locator: String,
    /// `ok`, or one of `unavailable`, `not_found`, `corrupt`,
    /// `budget_exhausted`, `unsupported`.
    pub class: String,
    /// True when the attempt succeeded.
    pub ok: bool,
    /// Bytes transferred by this attempt (`0` on failure).
    pub bytes: u64,
    /// Failure detail when `ok` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Serializable report of a network-first read's transport activity:
/// the effective controls, every locator attempt and class, whether
/// failover was used, bytes fetched over the wire, and the final
/// failure class when the read failed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteReadReport {
    /// Effective persistent cache directory (`None`: disk cache off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub cache_max_bytes: u64,
    #[serde(default)]
    pub remote_prefetch_frames: usize,
    #[serde(default)]
    pub max_attempts_per_locator: usize,
    #[serde(default)]
    pub max_fetch_bytes: usize,
    #[serde(default)]
    pub max_total_bytes: u64,
    /// Every locator attempt in order, with its [`RemoteErrorClass`].
    #[serde(default)]
    pub locator_attempts: Vec<RemoteLocatorAttempt>,
    /// Counts by class: failed attempt classes plus a final refusal
    /// (`budget_exhausted`, `unsupported`) that never reached a
    /// locator, plus `ok` successes.
    #[serde(default)]
    pub locator_classes: BTreeMap<String, u64>,
    /// True when a failed locator attempt was followed by a successful
    /// read of the same object through another locator.
    #[serde(default)]
    pub failover: bool,
    /// Bytes actually fetched over the wire (cache hits are free).
    #[serde(default)]
    pub bytes_fetched: u64,
    /// Final error class when the read failed (`None` on success).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_error_class: Option<String>,
    /// Effective S3 signing region for `s3://` locators (#281): the
    /// `s3_region` override, else `AWS_REGION` / `AWS_DEFAULT_REGION`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    /// Effective S3 endpoint for `s3://` locators (#281).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_endpoint: Option<String>,
    /// True when `s3://` locator requests are signed with AWS `SigV4`.
    #[serde(default)]
    pub s3_signed: bool,
}

#[derive(Default)]
struct Telemetry {
    attempts: Vec<RemoteLocatorAttempt>,
    classes: BTreeMap<String, u64>,
    failed_objects: BTreeSet<String>,
    failover: bool,
    bytes_fetched: u64,
    final_error_class: Option<String>,
    cache_dir: Option<String>,
    s3_region: Option<String>,
    s3_endpoint: Option<String>,
    s3_signed: bool,
}

/// Cap on recorded error text (characters) so a report or alert stays
/// bounded.
const MAX_ERROR_CHARS: usize = 240;

fn short_error(error: &str) -> String {
    let redacted = crate::diagnostics::redact_text(error);
    if redacted.chars().count() <= MAX_ERROR_CHARS {
        redacted
    } else {
        let mut out: String = redacted.chars().take(MAX_ERROR_CHARS).collect();
        out.push('…');
        out
    }
}

/// The object name a locator URI points at, used to detect failover
/// (a failed attempt on one mirror followed by a success on another
/// for the same object).
fn object_key(uri: &str) -> String {
    uri.rsplit('/').next().unwrap_or(uri).to_string()
}

/// A [`Locator`] wrapper that records every `fetch` / `fetch_range`
/// attempt (locator URI, class, bytes) into the shared telemetry.
struct RecordingLocator {
    inner: Arc<dyn Locator>,
    telemetry: Arc<Mutex<Telemetry>>,
}

impl RecordingLocator {
    fn record(&self, uri: &str, result: &std::result::Result<Vec<u8>, LocatorError>) {
        let mut telemetry = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(bytes) => {
                let bytes_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                let key = object_key(uri);
                if telemetry.failed_objects.contains(&key) {
                    telemetry.failover = true;
                }
                telemetry.bytes_fetched = telemetry.bytes_fetched.saturating_add(bytes_len);
                *telemetry.classes.entry("ok".to_string()).or_insert(0) += 1;
                telemetry.attempts.push(RemoteLocatorAttempt {
                    locator: uri.to_string(),
                    class: "ok".to_string(),
                    ok: true,
                    bytes: bytes_len,
                    error: None,
                });
            }
            Err(error) => {
                let class = classify_locator_error(error);
                telemetry.failed_objects.insert(object_key(uri));
                *telemetry
                    .classes
                    .entry(class.as_str().to_string())
                    .or_insert(0) += 1;
                telemetry.attempts.push(RemoteLocatorAttempt {
                    locator: uri.to_string(),
                    class: class.as_str().to_string(),
                    ok: false,
                    bytes: 0,
                    error: Some(short_error(&error.to_string())),
                });
            }
        }
    }
}

impl Locator for RecordingLocator {
    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        let result = self.inner.fetch(uri);
        self.record(uri, &result);
        result
    }

    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        let result = self.inner.fetch_range(uri, offset, length);
        self.record(uri, &result);
        result
    }

    fn scheme(&self) -> &'static str {
        self.inner.scheme()
    }

    fn supports_scheme(&self, scheme: &str) -> bool {
        self.inner.supports_scheme(scheme)
    }
}

/// Engine [`Locator`] adapter over Limnium's configured provider
/// transports (#271).
///
/// It serves `provider:<id>/<name>` replica locators by delegating
/// range reads to the single named provider backend through
/// [`ProviderRouter::read_object_range`], so S3-compatible range GETs,
/// `WebDAV`, HTTP-range and every other configured range-readable
/// provider share one fetch path and one usage/egress ledger. Failover
/// across mirrors, retries, budgets and the disk cache stay in the
/// engine reader above this adapter.
#[derive(Clone)]
pub struct ProviderLocator {
    router: ProviderRouter,
}

impl ProviderLocator {
    /// Wrap a provider router (clones share its live usage state).
    #[must_use]
    pub fn new(router: ProviderRouter) -> Self {
        Self { router }
    }

    fn parts(uri: &str) -> std::result::Result<(&str, &str), LocatorError> {
        let Some(scheme) = uri.split_once(':').map(|(scheme, _)| scheme) else {
            return Err(LocatorError::InvalidUri {
                reason: format!("locator URI {uri:?} has no scheme"),
            });
        };
        if scheme != provider_route::PROVIDER_LOCATOR_SCHEME {
            return Err(LocatorError::UnsupportedScheme {
                scheme: scheme.to_string(),
            });
        }
        provider_route::parse_provider_locator(uri).ok_or_else(|| LocatorError::InvalidUri {
            reason: format!("malformed provider locator {uri:?} (expected provider:<id>/<name>)"),
        })
    }

    fn map_locate_error(error: crate::locator::LocateError) -> LocatorError {
        match error {
            crate::locator::LocateError::Locator(error) => error,
            crate::locator::LocateError::Provider(reason) => {
                if reason.contains("is not configured") {
                    // A mirror whose provider id is not configured here:
                    // advance past it rather than stopping failover.
                    LocatorError::NotFound
                } else {
                    LocatorError::Io(io::Error::other(format!("provider route: {reason}")))
                }
            }
            other => LocatorError::Io(io::Error::other(other.to_string())),
        }
    }
}

impl Locator for ProviderLocator {
    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        let (provider, name) = Self::parts(uri)?;
        self.router
            .read_object(provider, name)
            .map_err(Self::map_locate_error)
    }

    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        let (provider, name) = Self::parts(uri)?;
        self.router
            .read_object_range(provider, name, offset, length)
            .map_err(Self::map_locate_error)
    }

    fn scheme(&self) -> &'static str {
        provider_route::PROVIDER_LOCATOR_SCHEME
    }

    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == provider_route::PROVIDER_LOCATOR_SCHEME
    }
}

/// Build the engine [`MultiLocator`] over Limnium's transports: the
/// [`ProviderLocator`] for `provider:` replica locators, the engine's
/// `HttpLocator` (HTTP/1.1 keep-alive, TLS session resumption) for
/// `http://` / `https://` locators, and the credential-aware engine
/// `S3Locator` for `s3://` locators using the default AWS environment
/// configuration (see [`remote_multi_locator`] for explicit
/// [`RemoteReadConfig`] overrides).
#[must_use]
pub fn provider_multi_locator(router: ProviderRouter) -> MultiLocator {
    let (s3, _) = build_s3_locator(&RemoteReadConfig::default());
    let mut multi = provider_base_locator(router);
    multi.register(s3);
    multi
}

fn provider_base_locator(router: ProviderRouter) -> MultiLocator {
    let mut multi = MultiLocator::new();
    multi.register(Box::new(ProviderLocator::new(router)));
    multi.register(Box::new(HttpLocator::new()));
    multi
}

/// Non-secret summary of the S3 signing setup chosen for a remote read
/// (#281).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct S3LocatorStatus {
    /// Effective signing region (`s3_region`, else `AWS_REGION` /
    /// `AWS_DEFAULT_REGION`).
    pub region: Option<String>,
    /// Effective endpoint (`s3_endpoint`, else `AWS_ENDPOINT_URL_S3` /
    /// `AWS_ENDPOINT_URL`, else the AWS `us-east-1` endpoint); `None`
    /// when the endpoint is invalid (and therefore not echoed).
    pub endpoint: Option<String>,
    /// True when `s3://` requests are signed with AWS `SigV4`.
    pub signed: bool,
}

/// Build the engine [`MultiLocator`] used by network-first remote
/// reads and manifest-only opens: [`ProviderLocator`] for
/// `provider:` replica locators, the engine's `HttpLocator` for
/// `http://` / `https://`, and a credential-aware engine `S3Locator`
/// for `s3://` locators (#281).
///
/// `s3://` reads are signed with AWS `SigV4` when standard AWS
/// environment credentials (`AWS_ACCESS_KEY_ID`,
/// `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`; region
/// `AWS_REGION` / `AWS_DEFAULT_REGION`; optional
/// `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL`) or a configured
/// credentials file (`s3_credentials_file` / `AWS_SHARED_CREDENTIALS_FILE`,
/// profile `s3_profile` / `AWS_PROFILE`) are available. Without
/// credentials the unsigned engine `S3Locator` serves public buckets
/// anonymously. `config` supplies the non-secret region / endpoint
/// overrides.
#[must_use]
pub fn remote_multi_locator(config: &RemoteReadConfig, router: ProviderRouter) -> MultiLocator {
    remote_locator_chain(config, router).0
}

fn remote_locator_chain(
    config: &RemoteReadConfig,
    router: ProviderRouter,
) -> (MultiLocator, S3LocatorStatus) {
    let (s3, status) = build_s3_locator(config);
    let mut multi = provider_base_locator(router);
    multi.register(s3);
    (multi, status)
}

fn config_text(value: Option<&String>) -> Option<&str> {
    value
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn env_text(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn s3_effective_region(config: &RemoteReadConfig) -> Option<String> {
    config_text(config.s3_region.as_ref())
        .map(str::to_owned)
        .or_else(|| env_text("AWS_REGION"))
        .or_else(|| env_text("AWS_DEFAULT_REGION"))
}

fn s3_effective_endpoint(config: &RemoteReadConfig) -> String {
    config_text(config.s3_endpoint.as_ref())
        .map(str::to_owned)
        .or_else(|| env_text("AWS_ENDPOINT_URL_S3"))
        .or_else(|| env_text("AWS_ENDPOINT_URL"))
        .unwrap_or_else(|| DEFAULT_S3_ENDPOINT.to_owned())
}

fn s3_credentials_file(config: &RemoteReadConfig) -> Option<PathBuf> {
    config
        .s3_credentials_file
        .clone()
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| env_text("AWS_SHARED_CREDENTIALS_FILE").map(PathBuf::from))
}

/// Build the `s3://` locator for `config`: engine `S3Locator` signing
/// from the standard AWS environment, a credentials file, or unsigned
/// for public buckets. Misconfiguration (partial credentials, missing
/// region) is returned as an erroring `s3` locator so non-`s3` reads
/// are unaffected and an `s3://` attempt fails with a clear message.
fn build_s3_locator(config: &RemoteReadConfig) -> (Box<dyn Locator>, S3LocatorStatus) {
    let region_override = config_text(config.s3_region.as_ref());
    let endpoint_override = config_text(config.s3_endpoint.as_ref());
    let region = s3_effective_region(config);
    let endpoint = s3_effective_endpoint(config);
    if let Err(error) = validate_s3_endpoint(&endpoint) {
        return (
            Box::new(MisconfiguredS3Locator {
                message: error.to_string(),
            }),
            S3LocatorStatus {
                region,
                endpoint: None,
                signed: false,
            },
        );
    }
    let status = |signed: bool| S3LocatorStatus {
        region: region.clone(),
        endpoint: Some(endpoint.clone()),
        signed,
    };

    match S3Locator::from_env_with_overrides(region_override, endpoint_override, HttpLocator::new())
    {
        Ok(Some(locator)) => (
            Box::new(S3LocatorAdapter {
                inner: locator,
                signed: true,
            }),
            status(true),
        ),
        Ok(None) => {
            if let Some(path) = s3_credentials_file(config) {
                return build_s3_locator_from_file(config, path, region, endpoint);
            }
            (
                Box::new(S3LocatorAdapter {
                    inner: S3Locator::with_endpoint(endpoint.clone()),
                    signed: false,
                }),
                status(false),
            )
        }
        Err(error) => (
            Box::new(MisconfiguredS3Locator {
                message: error.to_string(),
            }),
            status(false),
        ),
    }
}

fn build_s3_locator_from_file(
    config: &RemoteReadConfig,
    path: PathBuf,
    region: Option<String>,
    endpoint: String,
) -> (Box<dyn Locator>, S3LocatorStatus) {
    let base_status = S3LocatorStatus {
        region: region.clone(),
        endpoint: Some(endpoint.clone()),
        signed: true,
    };
    let Some(region) = region else {
        return (
            Box::new(MisconfiguredS3Locator {
                message: format!(
                    "S3 signing configuration: region is required for credentials file {} \
                     (set AWS_REGION, AWS_DEFAULT_REGION, or [remote] s3_region)",
                    path.display()
                ),
            }),
            S3LocatorStatus {
                signed: false,
                ..base_status
            },
        );
    };
    let reference = crate::s3::S3CredentialRef {
        credentials_file: Some(path),
        profile: config_text(config.s3_profile.as_ref()).map(str::to_owned),
        ..crate::s3::S3CredentialRef::default()
    };
    match reference.resolve() {
        Ok(credentials) => {
            let mut engine_credentials =
                Credentials::new(credentials.access_key_id, credentials.secret_access_key);
            if let Some(token) = credentials.session_token {
                engine_credentials = engine_credentials.with_session_token(token);
            }
            let locator = S3Locator::with_credentials_and_locator(
                engine_credentials,
                region,
                endpoint,
                HttpLocator::new(),
            );
            (
                Box::new(S3LocatorAdapter {
                    inner: locator,
                    signed: true,
                }),
                base_status,
            )
        }
        Err(error) => (
            Box::new(MisconfiguredS3Locator {
                message: format!("S3 signing configuration: {error}"),
            }),
            S3LocatorStatus {
                signed: false,
                ..base_status
            },
        ),
    }
}

/// Engine `S3Locator` adapter that maps authentication failures to a
/// clear, secret-free message (missing credentials for an unsigned
/// public-path attempt, or a rejected `SigV4` signature). Fetching
/// itself is delegated unchanged to the engine locator.
struct S3LocatorAdapter {
    inner: S3Locator,
    signed: bool,
}

impl S3LocatorAdapter {
    fn map_error(&self, uri: &str, error: LocatorError) -> LocatorError {
        let LocatorError::Status { code, .. } = &error else {
            return error;
        };
        let hint = match (*code, self.signed) {
            (401 | 403, true) => {
                "S3 request signing was rejected: check AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY \
                 (and AWS_SESSION_TOKEN for temporary credentials), region, and endpoint; secrets \
                 are never logged"
            }
            (401 | 403, false) => {
                "S3 access denied and no AWS credentials are configured for s3:// remote reads: \
                 set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (plus AWS_REGION or \
                 AWS_DEFAULT_REGION), configure [remote] s3_credentials_file, or point \
                 --s3-endpoint / [remote] s3_endpoint at an anonymous S3-compatible endpoint"
            }
            (400, true) => {
                "S3 rejected the signed request: check the signing region (AWS_REGION / \
                 AWS_DEFAULT_REGION / [remote] s3_region) and endpoint ([remote] s3_endpoint / \
                 AWS_ENDPOINT_URL_S3)"
            }
            _ => return error,
        };
        LocatorError::Status {
            code: *code,
            body: format!("{hint} (s3 locator {uri})"),
        }
    }
}

impl Locator for S3LocatorAdapter {
    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        self.inner
            .fetch(uri)
            .map_err(|error| self.map_error(uri, error))
    }

    fn fetch_range(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        self.inner
            .fetch_range(uri, offset, length)
            .map_err(|error| self.map_error(uri, error))
    }

    fn scheme(&self) -> &'static str {
        "s3"
    }
}

/// An `s3` locator that reports an S3 signing configuration error only
/// when an `s3://` URI is actually requested.
struct MisconfiguredS3Locator {
    message: String,
}

impl MisconfiguredS3Locator {
    fn error_for(&self, uri: &str) -> LocatorError {
        LocatorError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} (s3 locator {uri})", self.message),
        ))
    }
}

impl Locator for MisconfiguredS3Locator {
    fn fetch(&self, uri: &str) -> std::result::Result<Vec<u8>, LocatorError> {
        Err(self.error_for(uri))
    }

    fn fetch_range(
        &self,
        uri: &str,
        _offset: u64,
        _length: u64,
    ) -> std::result::Result<Vec<u8>, LocatorError> {
        Err(self.error_for(uri))
    }

    fn scheme(&self) -> &'static str {
        "s3"
    }
}

/// Mutable tail of a manifest: the byte range of its (empty in a thin
/// vault manifest) slab index section.
fn slab_index_range(manifest: &[u8]) -> Result<std::ops::Range<usize>> {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor)?;
    parse_feature_flags_section(&mut cursor)?;
    parse_metadata_reference(&mut cursor)?;
    let start = cursor.position();
    parse_slab_index(&mut cursor)?;
    let end = cursor.position();
    Ok(start..end)
}

fn encode_slab_index(entries: &[(SlabId, Vec<String>)]) -> Result<Vec<u8>> {
    let count = u32::try_from(entries.len()).map_err(|_| {
        VaultError::Corrupt("remote read: slab index entry count exceeds u32".to_string())
    })?;
    let mut out = Vec::new();
    out.push(limnifs_core::slab_index::SLAB_INDEX_SECTION_VERSION);
    out.extend_from_slice(&count.to_le_bytes());
    for (ordinal, (slab_id, locators)) in entries.iter().enumerate() {
        if locators.is_empty() {
            return Err(VaultError::Corrupt(format!(
                "remote read: slab {} has no locators",
                crate::encode_slab_id(slab_id)
            )));
        }
        // Manifest-only opens require dense slab ordinals 0..n. The
        // synthetic ordinal is the slab's position in this snapshot's
        // ascending vault-index slab list, so repeated reads produce
        // the same synthetic ids (and the same disk-cache keys).
        let synthetic = SlabId::new(u64::try_from(ordinal).unwrap_or(u64::MAX), slab_id.hash);
        out.extend_from_slice(&synthetic.to_bytes());
        let locator_count = u32::try_from(locators.len()).map_err(|_| {
            VaultError::Corrupt(format!(
                "remote read: slab {} locator count exceeds u32",
                crate::encode_slab_id(slab_id)
            ))
        })?;
        out.extend_from_slice(&locator_count.to_le_bytes());
        for uri in locators {
            let bytes = uri.as_bytes();
            let len = u32::try_from(bytes.len()).map_err(|_| {
                VaultError::Corrupt(format!(
                    "remote read: locator URI for slab {} exceeds u32",
                    crate::encode_slab_id(slab_id)
                ))
            })?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }
    Ok(out)
}

fn local_sidecar_exists(vault_dir: &Path, uri: &str) -> bool {
    limnifs_core::locator::local_sidecar_name(uri).is_ok_and(|name| vault_dir.join(name).is_file())
}

fn is_remote_scheme(uri: &str) -> bool {
    let scheme = uri.split_once(':').map_or("", |(scheme, _)| scheme);
    provider_route::parse_provider_locator(uri).is_some()
        || matches!(scheme, "http" | "https" | "s3" | "ipfs")
}

/// Build the engine manifest for snapshot `seq`: the vault's thin
/// manifest with its (empty) slab index replaced by one entry per slab
/// the snapshot references, carrying that slab's vault-index locators.
///
/// The engine's manifest-only reader then resolves each slab exactly as
/// a standalone image: an existing local `file:` sidecar wins, otherwise
/// every supported remote locator is a failover candidate in manifest
/// order. Locators above the vault's retrieval-tier ceiling are dropped
/// when an allowed locator remains; when none remains the read fails
/// closed with [`VaultError::TierCeiling`].
///
/// # Errors
///
/// Returns [`VaultError`] when the snapshot manifest or slab index is
/// malformed, or when a slab has no usable locator under the ceiling.
pub fn snapshot_remote_manifest(vault: &mut Vault, seq: u64) -> Result<Vec<u8>> {
    let manifest = vault.manifest_bytes(seq)?;
    let slab_ids = vault.snapshot_slab_ids(seq)?;
    let records: BTreeMap<SlabId, Vec<String>> = vault
        .slab_locators()
        .into_iter()
        .map(|(slab_id, locators, _)| (slab_id, locators))
        .collect();
    let ceiling = vault.effective_max_retrieval_tier();
    let vault_dir = vault.dir().to_path_buf();
    let registry = vault.registry().clone();
    let mut entries: Vec<(SlabId, Vec<String>)> = Vec::with_capacity(slab_ids.len());
    for slab_id in slab_ids {
        let locators = records.get(&slab_id).cloned().unwrap_or_default();
        let mut allowed = Vec::with_capacity(locators.len());
        let mut blocked: Option<(String, RetrievalTier)> = None;
        for uri in locators {
            match (registry.tier_of(&uri), ceiling) {
                (Some(tier), Some(max)) if tier > max => {
                    blocked.get_or_insert((uri, tier));
                }
                _ => allowed.push(uri),
            }
        }
        let has_usable = allowed
            .iter()
            .any(|uri| local_sidecar_exists(&vault_dir, uri) || is_remote_scheme(uri));
        if let (false, Some((uri, required)), Some(max)) = (has_usable, blocked, ceiling) {
            return Err(VaultError::TierCeiling {
                uri,
                required,
                ceiling: max,
            });
        }
        entries.push((slab_id, allowed));
    }
    let section = encode_slab_index(&entries)?;
    let range = slab_index_range(&manifest)?;
    let mut out = Vec::with_capacity(manifest.len() - range.len() + section.len());
    out.extend_from_slice(&manifest[..range.start]);
    out.extend_from_slice(&section);
    out.extend_from_slice(&manifest[range.end..]);
    Ok(out)
}

fn snapshot_uses_remote_only_slabs(vault: &mut Vault, seq: u64) -> Result<bool> {
    let slab_ids = vault.snapshot_slab_ids(seq)?;
    let vault_dir = vault.dir().to_path_buf();
    let records: BTreeMap<SlabId, Vec<String>> = vault
        .slab_locators()
        .into_iter()
        .map(|(slab_id, locators, _)| (slab_id, locators))
        .collect();
    for slab_id in slab_ids {
        let locators = records.get(&slab_id).cloned().unwrap_or_default();
        if locators.is_empty() {
            continue;
        }
        let has_local = locators
            .iter()
            .any(|uri| local_sidecar_exists(&vault_dir, uri));
        if !has_local {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Create the cache directory and apply Limnium's owner-only cache
/// policy (0700 on Unix).
fn prepare_cache_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn classify_vault_remote_error(error: &VaultError) -> Option<RemoteErrorClass> {
    match error {
        VaultError::Core(core) => Some(classify_remote_error(core)),
        VaultError::Corrupt(reason) => {
            const MARKERS: [&str; 7] = [
                "budget",
                "[unavailable]",
                "[not_found]",
                "[unsupported]",
                "[corrupt]",
                "failover read",
                "no supported remote locator",
            ];
            if !MARKERS.iter().any(|marker| reason.contains(marker)) {
                return None;
            }
            Some(classify_remote_error(&CoreError::Corrupt {
                reason: reason.clone(),
            }))
        }
        _ => None,
    }
}

/// Executes network-first (manifest-only) reads for vault snapshots
/// through the engine's remote locator transport and holds the
/// telemetry behind [`RemoteReader::report`].
///
/// The report stays available after a failed read, so callers can
/// surface the locator attempts and [`RemoteErrorClass`] of a refused
/// or failed read in logs, alerts, and JSON output.
pub struct RemoteReader {
    config: RemoteReadConfig,
    telemetry: Arc<Mutex<Telemetry>>,
}

impl RemoteReader {
    /// Create a reader with the given read-side controls.
    #[must_use]
    pub fn new(config: RemoteReadConfig) -> Self {
        Self {
            config,
            telemetry: Arc::new(Mutex::new(Telemetry::default())),
        }
    }

    /// The configured read-side controls.
    #[must_use]
    pub const fn config(&self) -> &RemoteReadConfig {
        &self.config
    }

    /// The transport report so far (valid after both success and
    /// failure).
    #[must_use]
    pub fn report(&self) -> RemoteReadReport {
        let telemetry = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        RemoteReadReport {
            cache_dir: telemetry.cache_dir.clone(),
            cache_max_bytes: self.config.cache_max_bytes,
            remote_prefetch_frames: self.config.remote_prefetch_frames,
            max_attempts_per_locator: self.config.max_attempts_per_locator,
            max_fetch_bytes: self.config.max_fetch_bytes,
            max_total_bytes: self.config.max_total_bytes,
            locator_attempts: telemetry.attempts.clone(),
            locator_classes: telemetry.classes.clone(),
            failover: telemetry.failover,
            bytes_fetched: telemetry.bytes_fetched,
            final_error_class: telemetry.final_error_class.clone(),
            s3_region: telemetry.s3_region.clone(),
            s3_endpoint: telemetry.s3_endpoint.clone(),
            s3_signed: telemetry.s3_signed,
        }
    }

    fn record_final_error(&self, class: RemoteErrorClass) {
        let mut telemetry = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let name = class.as_str().to_string();
        if !telemetry
            .attempts
            .iter()
            .any(|attempt| !attempt.ok && attempt.class == name)
        {
            *telemetry.classes.entry(name.clone()).or_insert(0) += 1;
        }
        telemetry.final_error_class = Some(name);
    }

    fn recording_locator(&self, vault: &Vault) -> Arc<dyn Locator> {
        let (multi, s3) =
            remote_locator_chain(&self.config, vault.registry().provider_router().clone());
        {
            let mut telemetry = self
                .telemetry
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            telemetry.s3_region = s3.region;
            telemetry.s3_endpoint = s3.endpoint;
            telemetry.s3_signed = s3.signed;
        }
        Arc::new(RecordingLocator {
            inner: Arc::new(multi),
            telemetry: Arc::clone(&self.telemetry),
        })
    }

    /// Delta sync `--from` → `--to` onto `dest` (same contract as
    /// [`Vault::sync`], #19) with network-first reads through remote
    /// locators when the target snapshot's slabs are not present
    /// locally.
    ///
    /// Sealed (encrypted) vaults keep the sealed-aware local slab
    /// source, because the engine's manifest-only store does not open
    /// vault-sealed drops.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] for vault, manifest, transport, budget,
    /// or filesystem failures; [`RemoteReader::report`] still carries
    /// the attempts and final [`RemoteErrorClass`] afterwards.
    pub fn sync(
        &self,
        vault: &mut Vault,
        from: u64,
        to: u64,
        dest: &Path,
        delete: bool,
    ) -> Result<crate::pit::SyncReport> {
        vault.require_key_for_encrypted("sync")?;
        if vault.is_multi_host() {
            vault.refresh()?;
        }
        let from_manifest = vault.manifest_bytes(from)?;
        let (from_blob, from_root) = parse_manifest_at(&from_manifest, vault.dir())?;
        let from_paths = limnifs_core::query::path_map(&from_blob, from_root)?;
        let to_manifest = vault.manifest_bytes(to)?;
        let (to_blob, to_root) = parse_manifest_at(&to_manifest, vault.dir())?;
        let to_paths = limnifs_core::query::path_map(&to_blob, to_root)?;

        let remote_only = snapshot_uses_remote_only_slabs(vault, to)?;
        if !remote_only || vault.master_key().is_some() {
            let mut report = vault.with_slab_source(|source| {
                crate::pit::sync_tree(
                    &from_blob,
                    &from_paths,
                    &to_blob,
                    &to_paths,
                    from,
                    to,
                    dest,
                    delete,
                    source,
                )
            })?;
            report.remote = self.report();
            return Ok(report);
        }

        self.config.validate()?;
        let cache_dir = self.config.resolved_cache_dir(vault.dir());
        if let Some(dir) = &cache_dir {
            prepare_cache_dir(dir)?;
            let mut telemetry = self
                .telemetry
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            telemetry.cache_dir = Some(dir.to_string_lossy().to_string());
        }
        let manifest = snapshot_remote_manifest(vault, to)?;
        let locator = self.recording_locator(vault);
        let cache = match &cache_dir {
            Some(dir) => Some(Arc::new(
                RemoteSlabCache::new(dir, self.config.cache_max_bytes).map_err(|error| {
                    VaultError::Corrupt(format!(
                        "remote cache directory {}: {error}",
                        dir.display()
                    ))
                })?,
            )),
            None => None,
        };
        let budget = Arc::new(FetchBudget::new(
            self.config.max_fetch_bytes,
            self.config.max_total_bytes,
        ));
        let opened = open_manifest_only_store_with_locator_and_cache(
            &manifest,
            vault.dir(),
            ReadConfig::default(),
            budget,
            self.config.max_attempts_per_locator.max(1),
            self.config.remote_prefetch_frames,
            &RemoteLocatorEndpoints::default(),
            locator,
            cache,
        );
        let mut store: CachedSlabStore = match opened {
            Ok(store) => store,
            Err(error) => {
                self.record_final_error(classify_remote_error(&error));
                return Err(VaultError::Core(error));
            }
        };
        if let Some(section) = limnifs_core::verify::dictionary_section_from_manifest(&manifest)? {
            store.install_dictionaries(&section)?;
        }
        let result = crate::pit::sync_tree(
            &from_blob,
            &from_paths,
            &to_blob,
            &to_paths,
            from,
            to,
            dest,
            delete,
            &store,
        );
        match result {
            Ok(mut report) => {
                report.remote = self.report();
                Ok(report)
            }
            Err(error) => {
                if let Some(class) = classify_vault_remote_error(&error) {
                    self.record_final_error(class);
                }
                Err(error)
            }
        }
    }
}

/// Build the alert event for a remote read that failed, failed over,
/// or was refused by the budget, with the [`RemoteErrorClass`] in the
/// message and details so operators can tell failover, budget refusal
/// and unsupported schemes apart. `None` for a clean read.
#[must_use]
pub fn remote_read_alert(
    report: &RemoteReadReport,
    snapshot: u64,
    error: Option<&str>,
) -> Option<AlertEvent> {
    let failed: Vec<&RemoteLocatorAttempt> = report
        .locator_attempts
        .iter()
        .filter(|attempt| !attempt.ok)
        .collect();
    let final_class = report.final_error_class.as_deref();
    if final_class.is_none() && failed.is_empty() && !report.failover {
        return None;
    }
    let class = final_class
        .or_else(|| failed.first().map(|attempt| attempt.class.as_str()))
        .unwrap_or("unavailable");
    let message = match (final_class, error) {
        (Some(class), Some(detail)) => format!(
            "snapshot {snapshot}: remote read failed [{class}]: {}",
            short_error(detail)
        ),
        (Some(class), None) => format!("snapshot {snapshot}: remote read failed [{class}]"),
        (None, _) if report.failover => format!(
            "snapshot {snapshot}: remote read failed over [{class}] after {} failed locator attempt(s)",
            failed.len()
        ),
        (None, _) => format!(
            "snapshot {snapshot}: remote read had {} failed locator attempt(s)",
            failed.len()
        ),
    };
    let mut event = AlertEvent::new(AlertKind::RemoteReadFailure, message)
        .with_detail("snapshot", snapshot)
        .with_detail("class", class)
        .with_detail("failover", report.failover)
        .with_detail("attempts", report.locator_attempts.len())
        .with_detail("bytes_fetched", report.bytes_fetched);
    if let Some(class) = final_class {
        event = event.with_detail("error_class", class);
    }
    event = event.with_detail(
        "classes",
        serde_json::Value::Object(
            report
                .locator_classes
                .iter()
                .map(|(key, value)| (key.clone(), serde_json::Value::from(*value)))
                .collect(),
        ),
    );
    let failed_locators: Vec<serde_json::Value> = failed
        .iter()
        .map(|attempt| serde_json::Value::from(attempt.locator.clone()))
        .collect();
    event = event.with_detail("failed_locators", serde_json::Value::Array(failed_locators));
    Some(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::SlabProvider;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    #[derive(Default)]
    struct TestProvider {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        down: AtomicBool,
        calls: AtomicU64,
    }

    impl SlabProvider for Arc<TestProvider> {
        fn id(&self) -> &'static str {
            "test"
        }

        fn read(&self, locator: &str) -> io::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if self.down.load(Ordering::Acquire) {
                return Err(io::Error::other("down"));
            }
            self.objects
                .lock()
                .expect("objects")
                .get(locator)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing"))
        }

        fn write(&self, locator: &str, bytes: &[u8]) -> io::Result<()> {
            self.objects
                .lock()
                .expect("objects")
                .insert(locator.to_string(), bytes.to_vec());
            Ok(())
        }

        fn exists(&self, locator: &str) -> bool {
            self.objects.lock().expect("objects").contains_key(locator)
        }

        fn read_range(&self, locator: &str, offset: u64, length: u64) -> io::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if self.down.load(Ordering::Acquire) {
                return Err(io::Error::other("down"));
            }
            let bytes = self
                .objects
                .lock()
                .expect("objects")
                .get(locator)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing"))?;
            let total = bytes.len() as u64;
            if offset >= total || length == 0 {
                return Ok(Vec::new());
            }
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let end =
                usize::try_from(offset.saturating_add(length).min(total)).unwrap_or(bytes.len());
            Ok(bytes[start..end].to_vec())
        }

        fn length(&self, locator: &str) -> io::Result<Option<u64>> {
            Ok(self
                .objects
                .lock()
                .expect("objects")
                .get(locator)
                .map(|bytes| bytes.len() as u64))
        }
    }

    fn locator_with_provider() -> (ProviderLocator, Arc<TestProvider>) {
        let provider = Arc::new(TestProvider::default());
        provider
            .write("slab-0-test.bin", b"0123456789abcdef")
            .expect("write");
        let mut router = ProviderRouter::new(crate::cost::PriceBook::default_2026());
        router.register_custom(Arc::new(Arc::clone(&provider)), 0, None);
        (ProviderLocator::new(router), provider)
    }

    #[test]
    fn provider_locator_routes_ranges_and_out_of_range_contract() {
        let (locator, provider) = locator_with_provider();
        assert_eq!(locator.scheme(), "provider");
        assert!(locator.supports_scheme("provider"));
        assert!(!locator.supports_scheme("http"));

        let uri = "provider:test/slab-0-test.bin";
        assert_eq!(locator.fetch_range(uri, 4, 6).expect("range"), b"456789");
        assert_eq!(locator.fetch(uri).expect("full"), b"0123456789abcdef");
        assert_eq!(
            locator.fetch_range(uri, 100, 4).expect("past EOF is empty"),
            Vec::<u8>::new()
        );
        assert_eq!(
            locator.fetch_range(uri, 0, 0).expect("zero len"),
            Vec::<u8>::new()
        );
        assert_eq!(provider.calls.load(Ordering::Acquire), 4);
    }

    #[test]
    fn provider_locator_classifies_errors_for_failover() {
        let (locator, provider) = locator_with_provider();
        let uri = "provider:test/slab-0-test.bin";
        provider.down.store(true, Ordering::Release);
        let error = locator.fetch_range(uri, 0, 4).expect_err("down");
        assert_eq!(
            classify_locator_error(&error),
            RemoteErrorClass::Unavailable,
            "{error:?}"
        );

        provider.down.store(false, Ordering::Release);
        let error = locator
            .fetch_range("provider:test/missing.bin", 0, 4)
            .expect_err("missing object");
        assert_eq!(classify_locator_error(&error), RemoteErrorClass::NotFound);

        let error = locator
            .fetch_range("provider:unknown/slab-0-test.bin", 0, 4)
            .expect_err("unknown provider");
        assert_eq!(
            classify_locator_error(&error),
            RemoteErrorClass::NotFound,
            "an unconfigured mirror must not stop failover: {error:?}"
        );

        let error = locator
            .fetch_range("provider:test/bad/name", 0, 4)
            .expect_err("malformed");
        assert_eq!(
            classify_locator_error(&error),
            RemoteErrorClass::Unsupported
        );

        let error = locator
            .fetch_range("gs://bucket/slab.bin", 0, 4)
            .expect_err("unsupported scheme");
        assert_eq!(
            classify_locator_error(&error),
            RemoteErrorClass::Unsupported
        );
    }

    #[test]
    fn provider_multi_locator_routes_schemes() {
        let provider = Arc::new(TestProvider::default());
        provider.write("slab-0-test.bin", b"hello").expect("write");
        let mut router = ProviderRouter::new(crate::cost::PriceBook::default_2026());
        router.register_custom(Arc::new(provider), 0, None);
        let multi = provider_multi_locator(router);
        assert!(multi.supports_scheme("provider"));
        assert!(multi.supports_scheme("http"));
        assert!(multi.supports_scheme("https"));
        assert!(!multi.supports_scheme("gs"));
        assert_eq!(
            multi
                .fetch_range("provider:test/slab-0-test.bin", 1, 3)
                .expect("routed through provider locator"),
            b"ell"
        );
        let error = multi
            .fetch_range("gs://bucket/slab.bin", 0, 1)
            .expect_err("unsupported scheme");
        assert_eq!(
            classify_locator_error(&error),
            RemoteErrorClass::Unsupported
        );
    }

    #[test]
    fn remote_multi_locator_registers_s3_locator() {
        let multi = remote_multi_locator(
            &RemoteReadConfig::default(),
            ProviderRouter::new(crate::cost::PriceBook::default_2026()),
        );
        assert!(multi.supports_scheme("provider"));
        assert!(multi.supports_scheme("http"));
        assert!(multi.supports_scheme("https"));
        assert!(multi.supports_scheme("s3"));
        assert!(!multi.supports_scheme("gs"));
    }

    #[test]
    fn s3_locator_adapter_maps_auth_failures_without_echoing_server_body() {
        let unsigned = S3LocatorAdapter {
            inner: S3Locator::new(),
            signed: false,
        };
        let error = unsigned.map_error(
            "s3://bucket/key",
            LocatorError::Status {
                code: 403,
                body: "raw-server-body".to_string(),
            },
        );
        let text = error.to_string();
        assert!(text.contains("no AWS credentials"), "{text}");
        assert!(text.contains("AWS_ACCESS_KEY_ID"), "{text}");
        assert!(!text.contains("raw-server-body"), "{text}");

        let signed = S3LocatorAdapter {
            inner: S3Locator::new(),
            signed: true,
        };
        let error = signed.map_error(
            "s3://bucket/key",
            LocatorError::Status {
                code: 403,
                body: "raw-server-body".to_string(),
            },
        );
        let text = error.to_string();
        assert!(text.contains("signing was rejected"), "{text}");
        assert!(!text.contains("raw-server-body"), "{text}");

        assert!(matches!(
            unsigned.map_error("s3://bucket/key", LocatorError::NotFound),
            LocatorError::NotFound
        ));
    }

    #[test]
    fn remote_read_alert_carries_class_and_failover_details() {
        let report = RemoteReadReport {
            locator_attempts: vec![
                RemoteLocatorAttempt {
                    locator: "provider:primary/slab-0.bin".to_string(),
                    class: "unavailable".to_string(),
                    ok: false,
                    bytes: 0,
                    error: Some("HTTP 500".to_string()),
                },
                RemoteLocatorAttempt {
                    locator: "provider:mirror/slab-0.bin".to_string(),
                    class: "ok".to_string(),
                    ok: true,
                    bytes: 64,
                    error: None,
                },
            ],
            locator_classes: BTreeMap::from([
                ("unavailable".to_string(), 1),
                ("ok".to_string(), 1),
            ]),
            failover: true,
            bytes_fetched: 64,
            ..RemoteReadReport::default()
        };
        let event = remote_read_alert(&report, 2, None).expect("alert");
        assert_eq!(event.kind, AlertKind::RemoteReadFailure);
        assert!(event.message.contains("[unavailable]"), "{}", event.message);
        assert_eq!(event.details["class"], "unavailable");
        assert_eq!(event.details["failover"], true);
        assert_eq!(event.details["snapshot"], 2);

        let clean = RemoteReadReport::default();
        assert!(remote_read_alert(&clean, 2, None).is_none());

        let refused = RemoteReadReport {
            locator_classes: BTreeMap::from([("budget_exhausted".to_string(), 1)]),
            final_error_class: Some("budget_exhausted".to_string()),
            ..RemoteReadReport::default()
        };
        let event = remote_read_alert(&refused, 2, Some("lifetime budget")).expect("alert");
        assert_eq!(event.details["class"], "budget_exhausted");
        assert!(event.message.contains("[budget_exhausted]"));
    }

    #[test]
    fn config_defaults_validate_and_resolve() {
        let config = RemoteReadConfig::default();
        config.validate().expect("defaults valid");
        let vault = Path::new("/tmp/vault");
        assert_eq!(
            config.resolved_cache_dir(vault),
            Some(PathBuf::from("/tmp/vault/hydration/remote"))
        );
        assert_eq!(config.cache_max_bytes, DEFAULT_REMOTE_CACHE_MAX_BYTES);
        assert!(config.cache_max_bytes <= crate::vault::DEFAULT_HYDRATION_CAPACITY_BYTES);

        let absolute = RemoteReadConfig {
            cache_dir: Some(PathBuf::from("/var/cache/limnium")),
            ..RemoteReadConfig::default()
        };
        assert_eq!(
            absolute.resolved_cache_dir(vault),
            Some(PathBuf::from("/var/cache/limnium"))
        );
        let disabled = RemoteReadConfig {
            cache_dir: None,
            ..RemoteReadConfig::default()
        };
        assert_eq!(disabled.resolved_cache_dir(vault), None);

        let zero_attempts = RemoteReadConfig {
            max_attempts_per_locator: 0,
            ..RemoteReadConfig::default()
        };
        assert!(zero_attempts.validate().is_err());
        let zero_budget = RemoteReadConfig {
            max_total_bytes: 0,
            ..RemoteReadConfig::default()
        };
        assert!(zero_budget.validate().is_err());

        let bad_endpoint = RemoteReadConfig {
            s3_endpoint: Some("ftp://example".to_string()),
            ..RemoteReadConfig::default()
        };
        assert!(bad_endpoint.validate().is_err());
        let endpoint_with_credentials = RemoteReadConfig {
            s3_endpoint: Some("https://user:pass@example".to_string()),
            ..RemoteReadConfig::default()
        };
        let error = endpoint_with_credentials
            .validate()
            .expect_err("credentials in endpoint are refused");
        assert!(
            error.to_string().contains("must not embed credentials"),
            "{error}"
        );
        let endpoint_with_query = RemoteReadConfig {
            s3_endpoint: Some("https://example.invalid/?token=x".to_string()),
            ..RemoteReadConfig::default()
        };
        assert!(endpoint_with_query.validate().is_err());
        let valid_s3 = RemoteReadConfig {
            s3_region: Some("eu-west-1".to_string()),
            s3_endpoint: Some("http://127.0.0.1:9000".to_string()),
            s3_credentials_file: Some(PathBuf::from("/tmp/aws-credentials")),
            s3_profile: Some("backup".to_string()),
            ..RemoteReadConfig::default()
        };
        valid_s3.validate().expect("valid s3 controls");
    }
}
