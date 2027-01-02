//! `limnium serve` — repository server mode (#30): turns a directory
//! vault into an append-only HTTP/1.1 endpoint for remote agents and
//! ranged remote restores.
//!
//! ## Wire protocol (HTTP/1.1, std-only; optional in-process TLS)
//!
//! | Method | Path | Semantics |
//! |---|---|---|
//! | `GET` | `/slabs/<name>` | Full body (200) or `Range: bytes=a-b` (206/416) |
//! | `PUT` | `/slabs/<name>` | Append-only content-addressed upload: same bytes → 200, different bytes → 409 |
//! | `POST` | `/uploads` | Create a resumable upload session (kind/name/hash/length) |
//! | `GET` | `/uploads/<id>` | Session status and last acknowledged offset |
//! | `PATCH` | `/uploads/<id>` | Append bytes at an offset (idempotent; gaps/overwrites refused) |
//! | `POST` | `/uploads/<id>/complete` | Verify length + hash, atomically store, update index/stats/quota |
//! | `GET` | `/manifests/<name>` | Thin snapshot manifest bytes |
//! | `PUT` | `/manifests/<name>` | Append-only CAS: same bytes → 200, different bytes → 409 |
//! | `GET` | `/catalog` | Snapshot manifest catalog (name/seq/root/size) |
//! | `GET` | `/index` | Full drop → slab index |
//! | `GET`/`POST` | `/locate` | Small drop → slab lookups for ranged restore |
//! | `GET` | `/health` | Liveness probe (unauthenticated) |
//!
//! `DELETE` is refused with 405: the server is append-only. Slabs are
//! content-addressed (a slab's name carries its content hash), so a
//! client can only ever add new objects — pruning/deleting is a
//! server-owner maintenance action performed on the server's disk
//! with the maintenance credential (the server's own filesystem
//! access), never over the client protocol.
//!
//! Authentication is a per-client bearer token configured in
//! `<vault>/serve.json` (`hosts` map: `name → {token, quota_bytes}`).
//! Every authenticated request updates the host's persisted stats
//! (`<vault>/serve-stats.json`): stored bytes, request count,
//! bytes served, and last-seen time.
//!
//! The served vault is an ordinary Limnium vault directory: slabs are
//! flat files in the vault root, manifests live in `snapshots/`, and
//! the server keeps `catalog.json` + `vault.idx` in sync so the same
//! directory can be read by `limnium restore` locally or mirrored to
//! cloud storage (#21).
//!
//! TLS: plain HTTP is the default. Setting both `tls_cert` and `tls_key`
//! in `serve.json` (or passing `--tls-cert <pem> --tls-key <pem>` on the
//! CLI) wraps every accepted connection in `rustls` 0.23 with the
//! pure-Rust `RustCrypto` provider (`rustls-rustcrypto`), loading a PEM
//! certificate chain and a `PKCS#8`/`PKCS#1`/`SEC1` private key from those
//! files and advertising `ALPN` `http/1.1`. Setting `tls_client_ca`
//! (`--tls-client-ca <pem>`) additionally enables client-certificate
//! authentication (mTLS) through `rustls`'s `WebPkiClientVerifier`; a
//! valid certificate signed by one of the configured client CAs is then
//! required at the TLS handshake. The HTTP/1.1 request/response handling
//! is unchanged, and each connection keeps the same read/write timeouts
//! and body/header limits; bearer tokens remain required on every
//! protected route (mTLS is an additional gate, never a replacement).
//! Certificate/key/client-CA files are re-checked on each accepted
//! connection by size and mtime; a newer set is validated and swapped in
//! without restart, and an invalid update is logged as a warning while
//! the previous configuration stays active. A reverse proxy may still be
//! used instead (or in front): the server accepts only plain HTTP unless
//! TLS is configured.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use limnifs_core::query;
use limnifs_core::vault::{VaultIndex, VaultSlabRecord};
use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::http::read_chunked_body_limited;
use crate::ratelimit::{RateLimitConfig, RateLimiter, TransferDirection};
use crate::vault::{now_ms, parse_manifest_at, SnapshotEntry};
use crate::webdav::{DavResponse, WebDavBridge};

pub use crate::tls::TlsInfo;

/// Config file inside the vault directory.
pub const SERVE_CONFIG_FILE: &str = "serve.json";
/// Persisted per-host stats file inside the vault directory.
pub const STATS_FILE: &str = "serve-stats.json";
/// Persisted drop → slab index file inside the vault directory.
pub const INDEX_FILE: &str = "serve-index.json";
/// Hidden directory holding resumable upload session metadata and
/// partially received part files (`<vault>/.uploads/`).
pub const UPLOADS_DIR: &str = ".uploads";
/// Default bind address when neither `--bind` nor `serve.json` sets one.
pub const DEFAULT_BIND: &str = "127.0.0.1:7878";
/// Abandoned resumable upload sessions expire after this idle interval
/// (24 hours); expired sessions are cleaned up on startup and lazily.
pub const UPLOAD_SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum bytes accepted in one `PATCH /uploads/<id>` request.
pub const MAX_UPLOAD_CHUNK_BYTES: usize = 16 * 1024 * 1024;

const MAX_HEADER_LINE: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1 << 30;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------------
// Config + persisted stats
// ---------------------------------------------------------------------------

/// Server configuration (`<vault>/serve.json`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ServeConfig {
    /// Default bind address (`--bind` overrides it).
    #[serde(default)]
    pub bind: Option<String>,
    /// Per-client hosts keyed by host name.
    #[serde(default)]
    pub hosts: BTreeMap<String, HostConfig>,
    /// Enable the read-only `WebDAV` snapshot bridge at `/dav/` (#97).
    #[serde(default)]
    pub webdav: bool,
    /// Enable the read-only browser restore portal at `/ui` (#214).
    #[serde(default)]
    pub ui: bool,
    /// Enable the mobile companion PWA at `/companion` and its API (#305).
    #[serde(default)]
    pub companion: bool,
    /// Bandwidth limits and pause windows for served transfers (#97).
    #[serde(default)]
    pub limits: RateLimitConfig,
    /// PEM certificate chain file for in-process TLS (HTTPS). Must be
    /// set together with `tls_key`; absent means plain HTTP.
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key file (`PKCS#8`, `PKCS#1`, or `SEC1`) matching
    /// `tls_cert`. Keep the file owner-only (`0600`); paths are used as
    /// given (relative paths resolve against the process working
    /// directory).
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    /// PEM file holding one or more CA certificates trusted for client
    /// certificates (mTLS). When set, the TLS listener requests and
    /// verifies a client certificate and requires a valid certificate
    /// signed by one of these CAs. Requires `tls_cert`/`tls_key`.
    #[serde(default)]
    pub tls_client_ca: Option<PathBuf>,
    /// Explicitly require a client certificate. A configured
    /// `tls_client_ca` already implies this requirement; the flag is
    /// accepted for clarity and CLI parity and is rejected without a
    /// client CA.
    #[serde(default)]
    pub require_client_cert: bool,
    /// TLS key-exchange negotiation policy (#292): `compat` (default,
    /// classical groups), `hybrid-preferred` (offer `X25519MLKEM768`
    /// first with classical fallback), or `hybrid-required` (offer only
    /// `X25519MLKEM768`; fail closed against a classical-only peer).
    /// The `LIMNIUM_TLS_KX` environment variable overrides the default
    /// when this field is unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_kx: Option<String>,
    /// Scoped, optionally expiring share tokens keyed by label (#250).
    /// Secrets are stored only as SHA-256 hashes; legacy `hosts` remain
    /// unrestricted admin tokens.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tokens: BTreeMap<String, ServeToken>,
    /// X25519 recipient identity file used to derive the metadata key
    /// for a sealed-metadata vault (#253). Required when the vault has
    /// `metadata_sealed: true`: the server transparently decrypts
    /// sealed manifests on `GET /manifests` and seals stored manifests
    /// and `catalog.json` on disk. `--identity` overrides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<PathBuf>,
}

/// Capability scope for a scoped share token (#250).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenScope {
    /// Allow write routes (`PUT /slabs/<name>`, `PUT /manifests/<name>`).
    #[serde(default)]
    pub write: bool,
    /// Allow the mobile companion to approve/deny pending actions (#305).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub approve: bool,
    /// Allowed snapshot sequence numbers (empty = all snapshots).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshots: Vec<u64>,
    /// Snapshot-relative path prefix (empty = whole tree).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path_prefix: String,
}

impl TokenScope {
    /// Unrestricted read-write scope (legacy admin hosts).
    #[must_use]
    pub fn unrestricted() -> Self {
        Self {
            write: true,
            ..Self::default()
        }
    }

    /// Normalized path prefix without leading/trailing slashes.
    #[must_use]
    pub fn normalized_prefix(&self) -> String {
        self.path_prefix
            .replace('\\', "/")
            .trim_matches('/')
            .to_string()
    }

    /// Whether this scope restricts anything beyond what a token label shows.
    #[must_use]
    pub fn restricts_reads(&self) -> bool {
        !self.snapshots.is_empty() || !self.normalized_prefix().is_empty()
    }

    /// Whether a snapshot sequence number is inside this scope.
    #[must_use]
    pub fn allows_snapshot(&self, seq: u64) -> bool {
        self.snapshots.is_empty() || self.snapshots.contains(&seq)
    }

    /// Whether a snapshot-relative path is inside this scope.
    #[must_use]
    pub fn allows_path(&self, path: &str) -> bool {
        let prefix = self.normalized_prefix();
        if prefix.is_empty() {
            return true;
        }
        let path = path.replace('\\', "/");
        let path = path.trim_matches('/');
        if path.split('/').any(|part| part == "..") {
            return false;
        }
        path == prefix
            || path
                .strip_prefix(&prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// A scoped, optionally expiring bearer token record stored in
/// `serve.json`. Only the SHA-256 hash of the secret is persisted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServeToken {
    pub label: String,
    /// `sha256:<lowercase hex>` of the bearer secret.
    pub token_hash: String,
    #[serde(default)]
    pub scope: TokenScope,
    /// Unix milliseconds after which the token is refused (`None` = never).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(default)]
    pub created_ms: u64,
}

/// Public token metadata for `serve token list` (never the secret or hash).
#[derive(Clone, Debug, Serialize)]
pub struct TokenListing {
    pub label: String,
    pub write: bool,
    pub approve: bool,
    pub snapshots: Vec<u64>,
    pub path_prefix: String,
    pub expires_ms: Option<u64>,
    pub created_ms: u64,
    pub expired: bool,
}

/// Authenticated principal for one request.
#[derive(Clone, Debug)]
pub struct AuthPrincipal {
    /// Stats bucket key (`<host>` or `share:<label>`).
    pub host: String,
    /// Audit-log label (host name or share label; never the secret).
    pub label: String,
    /// True for scoped share tokens (legacy hosts are unrestricted).
    pub scoped: bool,
    pub scope: TokenScope,
}

impl AuthPrincipal {
    /// Whether write routes are permitted.
    #[must_use]
    pub fn can_write(&self) -> bool {
        !self.scoped || self.scope.write
    }

    /// Whether raw vault protocol reads (slabs/manifests/index/locate)
    /// are permitted; scoped tokens with snapshot or path restrictions
    /// use the scoped portal/WebDAV routes instead.
    #[must_use]
    pub fn can_read_raw(&self) -> bool {
        !self.scoped || !self.scope.restricts_reads()
    }
}

/// Outcome of bearer-token authentication.
#[derive(Clone, Debug)]
pub enum TokenAuthError {
    Unauthorized,
    Expired,
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hash_token_secret(secret: &str) -> String {
    format!("sha256:{}", sha256_hex(secret.as_bytes()))
}

/// One client host: bearer token plus optional byte quota.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostConfig {
    pub token: String,
    /// Maximum total stored bytes attributed to this host (`None` = unlimited).
    #[serde(default)]
    pub quota_bytes: Option<u64>,
}

impl ServeConfig {
    /// Load `<vault>/serve.json`, or defaults when absent.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        Self::load_file(&vault_dir.join(SERVE_CONFIG_FILE))
    }

    /// Load a specific config file, or defaults when absent.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load_file(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Persist to `<vault>/serve.json`.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        self.save_file(&vault_dir.join(SERVE_CONFIG_FILE))
    }

    /// Persist to a specific path (atomic temp + rename).
    ///
    /// `serve.json` holds client bearer tokens, so the file is written
    /// with owner-only permissions on Unix.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn save_file(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        atomic_write_private(path, text.as_bytes())?;
        Ok(())
    }

    /// Resolve a bearer token to its host name.
    ///
    /// Every configured token is compared in full (constant-time per
    /// comparison, no early exit between hosts) so response timing does
    /// not reveal a token prefix. Empty tokens never authenticate.
    #[must_use]
    pub fn host_for_token(&self, token: &str) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        let candidate = token.as_bytes();
        let mut matched: Option<&String> = None;
        for (name, host) in &self.hosts {
            let is_match = constant_time_eq(host.token.as_bytes(), candidate);
            if is_match && matched.is_none() {
                matched = Some(name);
            }
        }
        matched.cloned()
    }

    /// Quota for a host, when configured.
    #[must_use]
    pub fn quota_for(&self, host: &str) -> Option<u64> {
        self.hosts.get(host).and_then(|h| h.quota_bytes)
    }

    /// Authenticate a bearer token against legacy hosts and scoped
    /// share tokens. Legacy hosts stay unrestricted; share tokens are
    /// compared by SHA-256 hash in constant time and checked for expiry.
    ///
    /// # Errors
    ///
    /// Returns [`TokenAuthError::Expired`] for an expired share token
    /// and [`TokenAuthError::Unauthorized`] for an unknown/empty token.
    pub fn resolve_token(
        &self,
        token: &str,
        now: u64,
    ) -> std::result::Result<AuthPrincipal, TokenAuthError> {
        if token.is_empty() {
            return Err(TokenAuthError::Unauthorized);
        }
        let candidate = token.as_bytes();
        let mut matched_host: Option<&String> = None;
        for (name, host) in &self.hosts {
            if constant_time_eq(host.token.as_bytes(), candidate) && matched_host.is_none() {
                matched_host = Some(name);
            }
        }
        let candidate_hash = hash_token_secret(token);
        let hash_bytes = candidate_hash.as_bytes();
        let mut matched_share: Option<(&String, &ServeToken, bool)> = None;
        for (label, record) in &self.tokens {
            if constant_time_eq(record.token_hash.as_bytes(), hash_bytes) && matched_share.is_none()
            {
                let expired = record.expires_ms.is_some_and(|expiry| now >= expiry);
                matched_share = Some((label, record, expired));
            }
        }
        if let Some((label, record, expired)) = matched_share {
            if expired {
                return Err(TokenAuthError::Expired);
            }
            return Ok(AuthPrincipal {
                host: format!("share:{label}"),
                label: label.clone(),
                scoped: true,
                scope: record.scope.clone(),
            });
        }
        if let Some(name) = matched_host {
            return Ok(AuthPrincipal {
                host: name.clone(),
                label: name.clone(),
                scoped: false,
                scope: TokenScope::unrestricted(),
            });
        }
        Err(TokenAuthError::Unauthorized)
    }

    /// Create a scoped share token. Returns the bearer secret once;
    /// only its SHA-256 hash is stored in `serve.json`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid/duplicate label, an expiry in
    /// the past, a `..` path prefix, or CSRNG failure.
    pub fn add_token(
        &mut self,
        label: &str,
        mut scope: TokenScope,
        expires_ms: Option<u64>,
        now: u64,
    ) -> Result<String> {
        let label = label.trim();
        if label.is_empty()
            || label.len() > 64
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(VaultError::Corrupt(
                "token label must be 1-64 characters of [A-Za-z0-9._-]".to_string(),
            ));
        }
        if self.tokens.contains_key(label) || self.hosts.contains_key(label) {
            return Err(VaultError::Corrupt(format!(
                "token label `{label}` already exists"
            )));
        }
        if let Some(expiry) = expires_ms {
            if expiry <= now {
                return Err(VaultError::Corrupt(
                    "token expiry must be in the future".to_string(),
                ));
            }
        }
        scope.snapshots.sort_unstable();
        scope.snapshots.dedup();
        let prefix = scope.normalized_prefix();
        if prefix.split('/').any(|part| part == "..") {
            return Err(VaultError::Corrupt(
                "token path prefix must not contain `..`".to_string(),
            ));
        }
        scope.path_prefix = prefix;
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|e| VaultError::Corrupt(format!("csprng: {e}")))?;
        let mut secret = String::from("lms_");
        for byte in raw {
            let _ = write!(secret, "{byte:02x}");
        }
        let record = ServeToken {
            label: label.to_string(),
            token_hash: hash_token_secret(&secret),
            scope,
            expires_ms,
            created_ms: now,
        };
        self.tokens.insert(label.to_string(), record);
        Ok(secret)
    }

    /// Remove a scoped share token by label. Returns true when one was
    /// removed.
    pub fn revoke_token(&mut self, label: &str) -> bool {
        self.tokens.remove(label).is_some()
    }

    /// Public metadata for every scoped share token (never secrets or
    /// hashes), sorted by label.
    #[must_use]
    pub fn token_listing(&self, now: u64) -> Vec<TokenListing> {
        self.tokens
            .values()
            .map(|record| TokenListing {
                label: record.label.clone(),
                write: record.scope.write,
                approve: record.scope.approve,
                snapshots: record.scope.snapshots.clone(),
                path_prefix: record.scope.normalized_prefix(),
                expires_ms: record.expires_ms,
                created_ms: record.created_ms,
                expired: record.expires_ms.is_some_and(|expiry| now >= expiry),
            })
            .collect()
    }

    /// Whether in-process TLS is configured (`tls_cert`/`tls_key`).
    #[must_use]
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() || self.tls_key.is_some()
    }

    /// Whether client-certificate authentication (mTLS) is configured.
    #[must_use]
    pub fn mtls_enabled(&self) -> bool {
        self.tls_client_ca.is_some()
    }

    /// Whether the TLS handshake requires a valid client certificate.
    /// A configured `tls_client_ca` always requires one.
    #[must_use]
    pub fn client_cert_required(&self) -> bool {
        self.tls_client_ca.is_some()
    }
}

/// Per-host server statistics (persisted in `serve-stats.json`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HostStats {
    /// Bytes of new objects stored on behalf of this host.
    #[serde(default)]
    pub stored_bytes: u64,
    /// Authenticated requests served.
    #[serde(default)]
    pub requests: u64,
    /// Response body bytes served to this host.
    #[serde(default)]
    pub bytes_served: u64,
    /// Unix milliseconds of the most recent authenticated request.
    #[serde(default)]
    pub last_seen_ms: u64,
}

/// All hosts' stats.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ServeStats {
    #[serde(default)]
    pub hosts: BTreeMap<String, HostStats>,
}

// ---------------------------------------------------------------------------
// Shared wire types (catalog / locate)
// ---------------------------------------------------------------------------

/// One manifest in the served catalog.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub name: String,
    /// Snapshot sequence parsed from `NNNNNNNN-<root>.lim`, when conforming.
    #[serde(default)]
    pub seq: Option<u64>,
    /// Manifest root hex parsed from the name, when conforming.
    #[serde(default)]
    pub root: Option<String>,
    pub size: u64,
}

/// `GET /catalog` reply.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CatalogReply {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub manifests: Vec<CatalogEntry>,
}

/// `GET`/`POST /locate` request (`POST` body).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocateRequest {
    pub drops: Vec<String>,
}

/// `GET`/`POST /locate` reply: drop hex → slab file name.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LocateReply {
    #[serde(default)]
    pub drops: BTreeMap<String, String>,
    #[serde(default)]
    pub missing: Vec<String>,
}

// ---------------------------------------------------------------------------
// Resumable upload sessions (#249)
// ---------------------------------------------------------------------------

/// Object kind for a resumable upload session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadKind {
    /// A content-addressed slab stored in the vault root.
    #[serde(alias = "Slab", alias = "SLAB")]
    Slab,
    /// A thin snapshot manifest stored under `snapshots/`.
    #[serde(alias = "Manifest", alias = "MANIFEST")]
    Manifest,
}

/// `POST /uploads` request body.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadCreateRequest {
    #[serde(alias = "object_kind")]
    pub kind: UploadKind,
    pub name: String,
    /// Lowercase hex SHA-256 of the complete object (or, for slabs, the
    /// embedded slab-id hash).
    #[serde(alias = "sha256")]
    pub hash: String,
    /// Exact total object length in bytes.
    #[serde(alias = "size", alias = "total_length")]
    pub length: u64,
}

/// Session metadata returned by `POST /uploads` and `GET /uploads/<id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSessionInfo {
    pub id: String,
    pub kind: UploadKind,
    pub name: String,
    pub hash: String,
    pub length: u64,
    /// Next byte offset the server expects (`0` on create).
    pub next_offset: u64,
    /// True once the session has been completed and its bytes stored.
    #[serde(default)]
    pub completed: bool,
}

/// Progress reply from `PATCH /uploads/<id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadProgressReply {
    pub id: String,
    pub next_offset: u64,
    pub length: u64,
    #[serde(default)]
    pub completed: bool,
}

/// Persisted upload session record (`<vault>/.uploads/<id>.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct UploadSession {
    id: String,
    kind: UploadKind,
    name: String,
    hash: String,
    length: u64,
    #[serde(default)]
    next_offset: u64,
    #[serde(default)]
    completed: bool,
    /// Stats bucket key of the creating principal (`host` or `share:<label>`).
    #[serde(default)]
    host: String,
    #[serde(default)]
    created_ms: u64,
    #[serde(default)]
    updated_ms: u64,
}

impl UploadSession {
    fn info(&self) -> UploadSessionInfo {
        UploadSessionInfo {
            id: self.id.clone(),
            kind: self.kind,
            name: self.name.clone(),
            hash: self.hash.clone(),
            length: self.length,
            next_offset: self.next_offset,
            completed: self.completed,
        }
    }

    fn progress(&self) -> UploadProgressReply {
        UploadProgressReply {
            id: self.id.clone(),
            next_offset: self.next_offset,
            length: self.length,
            completed: self.completed,
        }
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// A running server handle. Drop (or [`Server::stop`]) shuts it down.
pub struct Server {
    addr: SocketAddr,
    tls: bool,
    ctx: Arc<ServerCtx>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Bind and start serving `vault_dir` on `bind` with `config`.
    ///
    /// When `config.tls_cert` and `config.tls_key` are both set, the
    /// listener speaks HTTPS (in-process TLS) and [`Server::url`]
    /// reports an `https://` URL; otherwise it is plain HTTP. When
    /// `config.tls_client_ca` is set, client-certificate verification
    /// (mTLS) is required at the TLS handshake.
    ///
    /// # Errors
    ///
    /// Propagates TLS certificate/key/client-CA load and validation
    /// errors, bind, vault setup, and persistence errors. TLS errors are
    /// returned before the socket is bound or the vault is touched.
    pub fn start(vault_dir: &Path, bind: &str, config: ServeConfig) -> Result<Self> {
        let tls_runtime = load_tls_runtime(&config)?;
        let tls = tls_runtime.is_some();
        let ctx = Arc::new(ServerCtx::load(vault_dir, config, tls_runtime)?);
        let listener = TcpListener::bind(bind)
            .map_err(|e| VaultError::Corrupt(format!("cannot bind {bind}: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| VaultError::Corrupt(format!("local_addr: {e}")))?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let ctx = Arc::clone(&ctx);
            let stop = Arc::clone(&stop);
            thread::spawn(move || accept_loop(&listener, &ctx, &stop))
        };
        Ok(Self {
            addr,
            tls,
            ctx,
            stop,
            thread: Some(thread),
        })
    }

    /// The bound socket address (useful with port 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Whether the listener uses in-process TLS (HTTPS).
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Current TLS configuration summary (protocols, cipher suites,
    /// certificate chain length, mTLS status, reload counters). Returns
    /// the disabled default for a plain-HTTP server.
    #[must_use]
    pub fn tls_info(&self) -> TlsInfo {
        self.ctx.tls_info()
    }

    /// The endpoint URL for clients (`https://` when TLS is enabled).
    #[must_use]
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}", self.addr)
    }

    /// Stop accepting and join the accept loop.
    pub fn stop(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        let wake = wake_addr(self.addr);
        let _ = TcpStream::connect(wake);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }

    /// Block until the server stops (used by `limnium serve`).
    pub fn wait(&mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn load_tls_runtime(config: &ServeConfig) -> Result<Option<Arc<TlsRuntime>>> {
    if config.require_client_cert && config.tls_client_ca.is_none() {
        return Err(VaultError::Corrupt(format!(
            "require_client_cert is enabled without tls_client_ca: set tls_client_ca in {SERVE_CONFIG_FILE} or pass --tls-client-ca <pem>"
        )));
    }
    match (&config.tls_cert, &config.tls_key) {
        (None, None) => {
            if let Some(ca) = &config.tls_client_ca {
                return Err(VaultError::Corrupt(format!(
                    "TLS client CA {} is configured without TLS: set tls_cert and tls_key in {SERVE_CONFIG_FILE} or pass --tls-cert/--tls-key",
                    ca.display()
                )));
            }
            Ok(None)
        }
        (Some(cert), Some(key)) => {
            let kx_policy = crate::tls_pq::TlsKxPolicy::resolve(config.tls_kx.as_deref())?;
            let source = TlsSource {
                cert_path: cert.clone(),
                key_path: key.clone(),
                client_ca_path: config.tls_client_ca.clone(),
                require_client_cert: config.client_cert_required(),
                kx_policy,
            };
            let stamp = source.stamp();
            let loaded = source.load()?;
            Ok(Some(Arc::new(TlsRuntime::new(source, loaded, stamp))))
        }
        (Some(cert), None) => Err(VaultError::Corrupt(format!(
            "TLS certificate {} is configured without a private key: set tls_key in {SERVE_CONFIG_FILE} or pass --tls-key <pem>",
            cert.display()
        ))),
        (None, Some(key)) => Err(VaultError::Corrupt(format!(
            "TLS private key {} is configured without a certificate: set tls_cert in {SERVE_CONFIG_FILE} or pass --tls-cert <pem>",
            key.display()
        ))),
    }
}

/// File paths that make up the TLS listener configuration.
struct TlsSource {
    cert_path: PathBuf,
    key_path: PathBuf,
    client_ca_path: Option<PathBuf>,
    require_client_cert: bool,
    kx_policy: crate::tls_pq::TlsKxPolicy,
}

impl TlsSource {
    fn load(&self) -> Result<crate::tls::LoadedServerTls> {
        crate::tls::load_server_config_with_policy(
            &self.cert_path,
            &self.key_path,
            self.client_ca_path.as_deref(),
            self.require_client_cert,
            self.kx_policy,
        )
    }

    fn stamp(&self) -> TlsSourceStamp {
        TlsSourceStamp {
            cert: file_stamp(&self.cert_path),
            key: file_stamp(&self.key_path),
            client_ca: self.client_ca_path.as_deref().and_then(file_stamp),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TlsSourceStamp {
    cert: Option<FileStamp>,
    key: Option<FileStamp>,
    client_ca: Option<FileStamp>,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = fs::metadata(path).ok()?;
    Some(FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

/// TLS listener state with live reload on certificate/key/client-CA
/// file changes (size or mtime). `current_config` is called on each
/// accepted connection; a changed stamp triggers a full re-load and
/// validation, swapping in the new `ServerConfig` only on success.
struct TlsRuntime {
    source: TlsSource,
    state: Mutex<TlsRuntimeState>,
}

struct TlsRuntimeState {
    config: Arc<rustls::ServerConfig>,
    info: TlsInfo,
    stamp: TlsSourceStamp,
    reloads: u64,
    reload_failures: u64,
    last_reload_error: Option<String>,
    negotiated_kx: std::collections::BTreeMap<String, u64>,
}

impl TlsRuntime {
    fn new(source: TlsSource, loaded: crate::tls::LoadedServerTls, stamp: TlsSourceStamp) -> Self {
        Self {
            source,
            state: Mutex::new(TlsRuntimeState {
                config: loaded.config,
                info: loaded.info,
                stamp,
                reloads: 0,
                reload_failures: 0,
                last_reload_error: None,
                negotiated_kx: std::collections::BTreeMap::new(),
            }),
        }
    }

    fn current_config(&self) -> Arc<rustls::ServerConfig> {
        let stamp = self.source.stamp();
        {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.stamp == stamp {
                return Arc::clone(&state.config);
            }
        }
        let loaded = self.source.load();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match loaded {
            Ok(loaded) => {
                state.config = loaded.config;
                state.info = loaded.info;
                state.stamp = stamp;
                state.reloads = state.reloads.saturating_add(1);
                state.last_reload_error = None;
            }
            Err(error) => {
                let message = error.to_string();
                eprintln!(
                    "warning: TLS certificate reload failed (keeping previous configuration): {message}"
                );
                state.stamp = stamp;
                state.reload_failures = state.reload_failures.saturating_add(1);
                state.last_reload_error = Some(message);
            }
        }
        Arc::clone(&state.config)
    }

    fn info(&self) -> TlsInfo {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut info = state.info.clone();
        info.reloads = state.reloads;
        info.reload_failures = state.reload_failures;
        info.last_reload_error.clone_from(&state.last_reload_error);
        info.negotiated_kx.clone_from(&state.negotiated_kx);
        info
    }

    /// Record the key-exchange group negotiated on one accepted TLS
    /// connection (per-connection negotiation reporting, #292).
    fn record_negotiated(&self, group: &str) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let counter = state.negotiated_kx.entry(group.to_string()).or_insert(0);
        *counter = counter.saturating_add(1);
    }
}

fn wake_addr(addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        let ip = if addr.is_ipv6() {
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        } else {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        };
        SocketAddr::new(ip, addr.port())
    } else {
        addr
    }
}

fn accept_loop(listener: &TcpListener, ctx: &Arc<ServerCtx>, stop: &AtomicBool) {
    for stream in listener.incoming() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match stream {
            Ok(stream) => {
                let ctx = Arc::clone(ctx);
                if let Some(tls_runtime) = ctx.tls.clone() {
                    let tls_config = tls_runtime.current_config();
                    thread::spawn(move || {
                        let _ = handle_tls_connection(stream, tls_config, &ctx);
                    });
                } else {
                    thread::spawn(move || {
                        let _ = handle_plain_connection(stream, &ctx);
                    });
                }
            }
            Err(_) => break,
        }
    }
}

struct ServerCtx {
    vault_dir: PathBuf,
    manifests_dir: PathBuf,
    config: ServeConfig,
    state: Mutex<State>,
    limiter: Arc<RateLimiter>,
    webdav: Option<WebDavBridge>,
    /// TLS listener runtime when in-process HTTPS is enabled.
    tls: Option<Arc<TlsRuntime>>,
    /// Metadata key derived from the configured identity (#253) for
    /// sealed-metadata vaults.
    metadata_key: Option<crate::sealmeta::MetadataKey>,
    /// Whether the vault's key state has sealed metadata enabled.
    metadata_sealed: bool,
}

struct State {
    stats: ServeStats,
    index: IndexState,
    catalog: LocalCatalog,
    uploads: BTreeMap<String, UploadSession>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SlabInfo {
    ordinal: u64,
    hash: String,
    #[serde(default)]
    drops: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct IndexState {
    vault_id: [u8; 32],
    slabs: BTreeMap<String, SlabInfo>,
    drops: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct IndexFile {
    version: u32,
    vault_id: String,
    #[serde(default)]
    slabs: BTreeMap<String, SlabInfo>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LocalCatalog {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    snapshots: Vec<SnapshotEntry>,
}

impl ServerCtx {
    fn load(vault_dir: &Path, config: ServeConfig, tls: Option<Arc<TlsRuntime>>) -> Result<Self> {
        fs::create_dir_all(vault_dir)?;
        let manifests_dir = vault_dir.join("snapshots");
        fs::create_dir_all(&manifests_dir)?;
        let stats_path = vault_dir.join(STATS_FILE);
        let mut stats: ServeStats = if stats_path.exists() {
            serde_json::from_slice(&fs::read(&stats_path)?)?
        } else {
            ServeStats::default()
        };
        for name in config.hosts.keys() {
            stats.hosts.entry(name.clone()).or_default();
        }
        let index = load_index(vault_dir);
        let metadata_sealed = crate::vaultkeys::vault_metadata_sealed(vault_dir)?;
        let metadata_key = if crate::snapshot_fs::vault_has_encryption_keys(vault_dir) {
            let store = crate::vaultkeys::VaultKeyStore::new(vault_dir);
            if store.custody_state()?.is_some() {
                Some(store.derive_metadata_key_with_custody()?)
            } else if let Some(path) = config.identity.as_deref() {
                let identity = crate::vaultkeys::RecipientIdentity::load(path)?;
                Some(store.derive_metadata_key(&identity)?)
            } else {
                None
            }
        } else {
            None
        };
        if metadata_sealed && metadata_key.is_none() {
            return Err(VaultError::Corrupt(format!(
                "vault metadata is sealed: configure an identity file in serve.json (`identity`) or pass --identity to serve ({})",
                vault_dir.display()
            )));
        }
        let catalog = load_local_catalog(&manifests_dir, metadata_key.as_ref(), metadata_sealed)?;
        let uploads_dir = vault_dir.join(UPLOADS_DIR);
        fs::create_dir_all(&uploads_dir)?;
        let uploads = load_upload_sessions(&uploads_dir, now_ms());
        let limiter = Arc::new(RateLimiter::from_config(&config.limits)?);
        let webdav = config.webdav.then(|| {
            metadata_key.map_or_else(
                || WebDavBridge::new(vault_dir.to_path_buf()),
                |key| WebDavBridge::with_metadata_key(vault_dir.to_path_buf(), key),
            )
        });
        let ctx = Self {
            vault_dir: vault_dir.to_path_buf(),
            manifests_dir,
            config,
            state: Mutex::new(State {
                stats,
                index,
                catalog,
                uploads,
            }),
            limiter,
            webdav,
            tls,
            metadata_key,
            metadata_sealed,
        };
        {
            let guard = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
            persist_stats(vault_dir, &guard.stats)?;
            persist_index_files(vault_dir, &guard.index)?;
            persist_local_catalog(
                vault_dir,
                &guard.catalog,
                ctx.metadata_key.as_ref(),
                ctx.metadata_sealed,
            )?;
        }
        Ok(ctx)
    }

    fn tls_info(&self) -> TlsInfo {
        self.tls
            .as_ref()
            .map_or_else(TlsInfo::default, |tls| tls.info())
    }

    fn record_tls_negotiated(&self, group: &str) {
        if let Some(tls) = &self.tls {
            tls.record_negotiated(group);
        }
    }

    fn client_cert_required(&self) -> bool {
        self.config.client_cert_required()
    }
}

// ---------------------------------------------------------------------------
// Persistence helpers
// ---------------------------------------------------------------------------

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic(path, bytes, false)
}

/// Like [`atomic_write`], with owner-only (`0600`) permissions on Unix
/// for files that carry secrets (`serve.json` bearer tokens).
fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic(path, bytes, true)
}

fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    let tmp = unique_temp_path(path);
    {
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn unique_temp_path(path: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let name = path
        .file_name()
        .map_or_else(|| "tmp".to_string(), |n| n.to_string_lossy().to_string());
    path.with_file_name(format!(".{name}.tmp-{}-{nanos}-{n}", std::process::id()))
}

fn persist_stats(vault_dir: &Path, stats: &ServeStats) -> Result<()> {
    let json = serde_json::to_vec_pretty(stats)?;
    atomic_write(&vault_dir.join(STATS_FILE), &json)
}

fn persist_local_catalog(
    vault_dir: &Path,
    catalog: &LocalCatalog,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
    metadata_sealed: bool,
) -> Result<()> {
    let json = serde_json::to_vec_pretty(catalog)?;
    let bytes = crate::sealmeta::encode_catalog_for_write(metadata_key, &json, metadata_sealed)?;
    atomic_write(&vault_dir.join("catalog.json"), &bytes)
}

fn persist_index_files(vault_dir: &Path, index: &IndexState) -> Result<()> {
    let file = IndexFile {
        version: 1,
        vault_id: hex_lower(&index.vault_id),
        slabs: index.slabs.clone(),
    };
    let json = serde_json::to_vec_pretty(&file)?;
    atomic_write(&vault_dir.join(INDEX_FILE), &json)?;
    let mut vi = VaultIndex::with_id(index.vault_id);
    for (name, info) in &index.slabs {
        let Some(hash) = decode_hex32(&info.hash) else {
            continue;
        };
        let drops: Vec<[u8; 32]> = info.drops.iter().filter_map(|d| decode_hex32(d)).collect();
        vi.register_slab(
            SlabId::new(info.ordinal, hash),
            VaultSlabRecord {
                locators: vec![format!("file:{name}")],
                storage_class: None,
            },
            &drops,
        );
    }
    atomic_write(&vault_dir.join("vault.idx"), &vi.serialize())
}

// ---------------------------------------------------------------------------
// Resumable upload session persistence
// ---------------------------------------------------------------------------

fn upload_meta_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

fn upload_part_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.part"))
}

fn is_upload_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_upload_hash(text: &str) -> Option<String> {
    let raw = text.trim();
    let raw = raw.strip_prefix("sha256:").unwrap_or(raw);
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

fn persist_upload_session(dir: &Path, session: &UploadSession) -> Result<()> {
    let json = serde_json::to_vec_pretty(session)?;
    atomic_write(&upload_meta_path(dir, &session.id), &json)
}

fn remove_upload_session_files(dir: &Path, id: &str) {
    let _ = fs::remove_file(upload_meta_path(dir, id));
    let _ = fs::remove_file(upload_part_path(dir, id));
}

fn load_upload_sessions(dir: &Path, now: u64) -> BTreeMap<String, UploadSession> {
    let mut sessions = BTreeMap::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return sessions;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_suffix(".json") else {
            continue;
        };
        if !is_upload_id(id) {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            continue;
        };
        let Ok(mut session) = serde_json::from_slice::<UploadSession>(&bytes) else {
            remove_upload_session_files(dir, id);
            continue;
        };
        if session.id != id || now.saturating_sub(session.updated_ms) > UPLOAD_SESSION_TTL_MS {
            remove_upload_session_files(dir, id);
            continue;
        }
        if !session.completed {
            let part = upload_part_path(dir, id);
            let part_len = fs::metadata(&part).map_or(0, |m| m.len());
            if part_len > session.length || (part_len == 0 && session.next_offset > 0) {
                remove_upload_session_files(dir, id);
                continue;
            }
            if session.next_offset != part_len {
                session.next_offset = part_len;
                let _ = persist_upload_session(dir, &session);
            }
        }
        sessions.insert(id.to_string(), session);
    }
    // Drop orphan part files whose metadata is gone or expired.
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(id) = name.strip_suffix(".part") {
                if !sessions.contains_key(id) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    sessions
}

fn expire_upload_sessions(state: &mut State, dir: &Path, now: u64) {
    let expired: Vec<String> = state
        .uploads
        .iter()
        .filter(|(_, session)| now.saturating_sub(session.updated_ms) > UPLOAD_SESSION_TTL_MS)
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired {
        state.uploads.remove(&id);
        remove_upload_session_files(dir, &id);
    }
}

fn load_index(vault_dir: &Path) -> IndexState {
    let path = vault_dir.join(INDEX_FILE);
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(file) = serde_json::from_str::<IndexFile>(&text) {
            if let Some(vault_id) = decode_hex32(&file.vault_id) {
                let mut state = IndexState {
                    vault_id,
                    slabs: file.slabs,
                    drops: BTreeMap::new(),
                };
                rebuild_drops(&mut state);
                return state;
            }
        }
    }
    let mut state = IndexState {
        vault_id: derive_vault_id(vault_dir),
        ..IndexState::default()
    };
    scan_slabs(vault_dir, &mut state);
    rebuild_drops(&mut state);
    state
}

fn rebuild_drops(state: &mut IndexState) {
    state.drops.clear();
    for (name, info) in &state.slabs {
        for drop in &info.drops {
            state
                .drops
                .entry(drop.clone())
                .or_insert_with(|| name.clone());
        }
    }
}

/// Rebuild the slab index from slab files already present in the vault
/// root (used when `serve-index.json` is absent).
fn scan_slabs(vault_dir: &Path, state: &mut IndexState) {
    let Ok(entries) = fs::read_dir(vault_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.')
            || !Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
            || is_reserved_name(&name)
        {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            continue;
        };
        if let Some(info) = parse_slab_index_info(&bytes) {
            state.slabs.insert(
                name,
                SlabInfo {
                    ordinal: info.ordinal,
                    hash: info.hash,
                    drops: info.drops,
                },
            );
        }
    }
}

fn derive_vault_id(vault_dir: &Path) -> [u8; 32] {
    let mut state: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in vault_dir.to_string_lossy().as_bytes() {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = [0u8; 32];
    for lane in 0..4 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out[lane * 8..lane * 8 + 8].copy_from_slice(&z.to_le_bytes());
    }
    out
}

fn load_local_catalog(
    manifests_dir: &Path,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
    metadata_sealed: bool,
) -> Result<LocalCatalog> {
    let vault_dir = manifests_dir.parent().unwrap_or_else(|| Path::new("."));
    let path = vault_dir.join("catalog.json");
    let mut catalog: LocalCatalog = if path.exists() {
        let raw = fs::read(&path)?;
        let plaintext = crate::sealmeta::open_catalog(metadata_key, &raw, metadata_sealed)?;
        serde_json::from_slice(&plaintext).unwrap_or_default()
    } else {
        LocalCatalog::default()
    };
    catalog.version = 1;
    catalog
        .snapshots
        .retain(|entry| manifests_dir.join(&entry.manifest).is_file());
    let known: BTreeSet<String> = catalog
        .snapshots
        .iter()
        .map(|e| e.manifest.clone())
        .collect();
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(manifests_dir) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with('.') && !known.contains(&name) {
                names.push(name);
            }
        }
    }
    names.sort();
    for name in names {
        let path = manifests_dir.join(&name);
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        let bytes = if crate::sealmeta::is_sealed_manifest(&raw) || metadata_sealed {
            crate::sealmeta::open_manifest(metadata_key, &raw, metadata_sealed, &name)?
        } else {
            raw
        };
        let created_ms = file_mtime_ms(&path).unwrap_or_else(now_ms);
        if let Some(entry) = local_catalog_entry(&name, &bytes, created_ms, vault_dir) {
            catalog.snapshots.push(entry);
        }
    }
    catalog
        .snapshots
        .sort_by(|a, b| (a.seq, &a.manifest).cmp(&(b.seq, &b.manifest)));
    Ok(catalog)
}

fn file_mtime_ms(path: &Path) -> Option<u64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    let elapsed = modified.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(elapsed.as_millis()).ok()
}

fn local_catalog_entry(
    name: &str,
    manifest: &[u8],
    created_ms: u64,
    vault_dir: &Path,
) -> Option<SnapshotEntry> {
    let stem = name.strip_suffix(".lim")?;
    let (seq_text, root) = stem.split_once('-')?;
    let seq = seq_text.parse::<u64>().ok()?;
    if root.is_empty() {
        return None;
    }
    let mut logical_bytes = 0;
    let mut regular_files = 0;
    if let Ok((blob, root_inode)) = parse_manifest_at(manifest, vault_dir) {
        if let Ok(summary) = query::size_summary(&blob, root_inode) {
            logical_bytes = summary.logical_bytes;
            regular_files = summary.regular_files;
        }
    }
    Some(SnapshotEntry {
        seq,
        root: root.to_string(),
        created_ms,
        tag: "remote".to_string(),
        source: String::new(),
        manifest: name.to_string(),
        new_slabs: 0,
        new_drops: 0,
        logical_bytes,
        regular_files,
        duration_ms: 0,
        signature: None,
        excluded_files: 0,
        excluded_bytes: 0,
        snapshot_session: None,
        device: None,
        recovered: false,
    })
}

// ---------------------------------------------------------------------------
// Connection handling
// ---------------------------------------------------------------------------

struct ParsedRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn new(status: u16, reason: &'static str, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body,
        }
    }

    fn text(status: u16, reason: &'static str, body: impl Into<String>) -> Self {
        Self::new(
            status,
            reason,
            "text/plain; charset=utf-8",
            body.into().into_bytes(),
        )
    }

    fn json<T: Serialize>(status: u16, reason: &'static str, value: &T) -> Self {
        let body = match serde_json::to_vec(value) {
            Ok(bytes) => bytes,
            Err(_) => b"{}".to_vec(),
        };
        Self::new(status, reason, "application/json", body)
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

fn handle_plain_connection(stream: TcpStream, ctx: &Arc<ServerCtx>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
    handle_http_stream(stream, ctx)
}

/// TLS connection handler: set the same socket timeouts as plain mode,
/// perform the TLS handshake, run the unchanged HTTP/1.1 handling over
/// the decrypted stream, then send `close_notify` so the peer sees a
/// clean TLS shutdown.
fn handle_tls_connection(
    stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
    ctx: &Arc<ServerCtx>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
    let conn = rustls::ServerConnection::new(config)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    // Complete the handshake explicitly so plain HTTP sent to the TLS
    // port (or an unsupported ALPN offer) fails here; the socket
    // timeouts bound the handshake exactly like a request.
    tls.conn.complete_io(&mut tls.sock)?;
    if let Ok(group) = crate::tls_pq::negotiated_group_name(&tls.conn) {
        ctx.record_tls_negotiated(&group);
    }
    // Defense in depth for the mTLS gate: rustls's client verifier
    // already rejects anonymous clients when client authentication is
    // mandatory, so this only fires if that policy were ever bypassed.
    if ctx.client_cert_required() && tls.conn.peer_certificates().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "TLS client certificate required",
        ));
    }
    let outcome = handle_http_stream(&mut tls, ctx);
    tls.conn.send_close_notify();
    while tls.conn.wants_write() {
        if tls.conn.write_tls(&mut tls.sock).is_err() {
            break;
        }
    }
    let _ = tls.sock.flush();
    outcome
}

/// HTTP/1.1 connection handling shared by plain and TLS listeners.
fn handle_http_stream<S: Read + Write>(stream: S, ctx: &Arc<ServerCtx>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let req = match read_request(&mut reader, &ctx.limiter) {
        Ok(req) => req,
        Err(e) => {
            let resp = Response::text(400, "Bad Request", format!("malformed request: {e}"));
            let mut writer = reader.into_inner();
            let _ = write_response(&mut writer, &resp, &ctx.limiter);
            return Ok(());
        }
    };
    let resp = process(&req, ctx);
    let mut writer = reader.into_inner();
    write_response(&mut writer, &resp, &ctx.limiter)
}

fn read_request<S: Read + Write>(
    reader: &mut BufReader<S>,
    limiter: &RateLimiter,
) -> std::io::Result<ParsedRequest> {
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty connection",
        ));
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || target.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "request truncated mid-headers",
            ));
        }
        if line.len() > MAX_HEADER_LINE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "header line too long",
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.to_ascii_lowercase().contains("100-continue"))
    {
        let writer = reader.get_mut();
        writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        writer.flush()?;
    }

    let body_limit = if method == "PATCH" && raw_path.starts_with("/uploads/") {
        MAX_UPLOAD_CHUNK_BYTES
    } else {
        MAX_BODY_BYTES
    };
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let body = read_chunked_body_limited(reader, body_limit)?;
        limiter.throttle(TransferDirection::Upload, body.len() as u64);
        body
    } else if let Some(len_text) = headers.get("content-length") {
        let len = len_text.parse::<usize>().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid content-length")
        })?;
        if len > body_limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
        let mut body = vec![0u8; len];
        let mut filled = 0;
        let step_cap = limiter.io_chunk_bytes();
        while filled < len {
            let step = (len - filled).min(step_cap);
            limiter.throttle(TransferDirection::Upload, step as u64);
            reader.read_exact(&mut body[filled..filled + step])?;
            filled += step;
        }
        body
    } else {
        Vec::new()
    };

    Ok(ParsedRequest {
        method,
        path: raw_path.to_string(),
        query: parse_query(raw_query),
        headers,
        body,
    })
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write_response<W: Write>(
    stream: &mut W,
    resp: &Response,
    limiter: &RateLimiter,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    let mut has_length = false;
    for (name, value) in &resp.headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_length = true;
        }
        let _ = write!(head, "{name}: {value}\r\n");
    }
    if !has_length {
        let _ = write!(head, "Content-Length: {}\r\n", resp.body.len());
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    for chunk in resp.body.chunks(limiter.io_chunk_bytes()) {
        limiter.throttle(TransferDirection::Download, chunk.len() as u64);
        stream.write_all(chunk)?;
    }
    stream.flush()
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn process(req: &ParsedRequest, ctx: &Arc<ServerCtx>) -> Response {
    // Browser portal static assets and the locale catalog are public
    // (they carry no vault data); the portal API needs normal host auth.
    if matches!(
        req.path.as_str(),
        "/ui" | "/ui/" | "/ui/app.js" | "/ui/app.css" | "/ui/api/i18n"
    ) {
        if !ctx.config.ui {
            return Response::text(404, "Not Found", "no such endpoint");
        }
        if req.method != "GET" {
            return Response::text(405, "Method Not Allowed", "the browser portal is read-only")
                .header("Allow", "GET");
        }
        return ui_to_response(crate::serve_ui::public_asset(&req.path, &req.query));
    }
    if req.path == "/companion"
        || (req.path.starts_with("/companion/") && !req.path.starts_with("/companion/api"))
    {
        if !ctx.config.companion {
            return Response::text(404, "Not Found", "no such endpoint");
        }
        if req.method != "GET" {
            return Response::text(405, "Method Not Allowed", "companion assets are GET-only")
                .header("Allow", "GET");
        }
        return match crate::companion::public_asset(&req.path) {
            Some(asset) => companion_to_response(asset),
            None => Response::text(404, "Not Found", "no such endpoint"),
        };
    }
    if req.method == "GET" && req.path == "/health" {
        return Response::json(
            200,
            "OK",
            &serde_json::json!({"ok": true, "service": "limnium-serve"}),
        );
    }
    let is_dav = req.path == "/dav" || req.path.starts_with("/dav/");
    let live_config = live_config(ctx);
    let auth = if is_dav
        && live_config.webdav
        && live_config.hosts.is_empty()
        && live_config.tokens.is_empty()
    {
        // Anonymous read-only WebDAV mode (the CLI enforces a loopback
        // bind for it; write routes are never reachable anonymously).
        AuthPrincipal {
            host: "anonymous".to_string(),
            label: "anonymous".to_string(),
            scoped: false,
            scope: TokenScope::unrestricted(),
        }
    } else {
        match authenticate(req, &live_config, now_ms()) {
            Ok(auth) => auth,
            Err(TokenAuthError::Expired) => {
                return Response::text(403, "Forbidden", "token expired");
            }
            Err(TokenAuthError::Unauthorized) => {
                return Response::text(401, "Unauthorized", "authentication required")
                    .header("WWW-Authenticate", "Bearer realm=\"limnium\"")
                    .header("WWW-Authenticate", "Basic realm=\"limnium\"");
            }
        }
    };
    if req.path == "/companion/api" || req.path.starts_with("/companion/api/") {
        let resp = if ctx.config.companion {
            let can_approve = !auth.scoped || auth.scope.approve;
            let scope = auth.scoped.then_some(&auth.scope);
            companion_to_response(crate::companion::handle_api(
                &req.method,
                &req.path,
                &req.query,
                &auth.label,
                &ctx.vault_dir,
                scope,
                can_approve,
                now_ms(),
                &req.body,
            ))
        } else {
            Response::text(404, "Not Found", "no such endpoint")
        };
        record_request(ctx, &auth.host, &resp);
        return resp;
    }
    if req.path == "/ui/api" || req.path.starts_with("/ui/api/") {
        let resp = if !ctx.config.ui {
            Response::text(404, "Not Found", "no such endpoint")
        } else if req.method != "GET" {
            Response::text(405, "Method Not Allowed", "the browser portal is read-only")
                .header("Allow", "GET")
        } else {
            let scope = auth.scoped.then_some(&auth.scope);
            ui_to_response(crate::serve_ui::handle_api(
                &req.path,
                &req.query,
                &auth.label,
                &ctx.vault_dir,
                scope,
                ctx.metadata_key.as_ref(),
            ))
        };
        record_request(ctx, &auth.host, &resp);
        return resp;
    }
    if is_dav {
        let resp = match &ctx.webdav {
            Some(bridge) => {
                let scope = auth.scoped.then_some(&auth.scope);
                let dav =
                    bridge.handle_scoped(&req.method, &req.path, &req.headers, &req.body, scope);
                dav_to_response(dav)
            }
            None => Response::text(404, "Not Found", "no such endpoint"),
        };
        record_request(ctx, &auth.host, &resp);
        return resp;
    }
    let resp = route(req, ctx, &auth);
    record_request(ctx, &auth.host, &resp);
    resp
}

fn ui_to_response(ui: crate::serve_ui::UiResponse) -> Response {
    let mut headers = vec![("Content-Type".to_string(), ui.content_type)];
    headers.extend(ui.extra_headers);
    Response {
        status: ui.status,
        reason: ui.reason,
        headers,
        body: ui.body,
    }
}

fn companion_to_response(companion: crate::companion::CompanionResponse) -> Response {
    let mut headers = vec![("Content-Type".to_string(), companion.content_type)];
    headers.extend(companion.extra_headers);
    Response {
        status: companion.status,
        reason: companion.reason,
        headers,
        body: companion.body,
    }
}

fn dav_to_response(dav: DavResponse) -> Response {
    Response {
        status: dav.status,
        reason: dav.reason,
        headers: dav.headers,
        body: dav.body,
    }
}

/// The effective auth config for one request: the startup config with
/// `tokens` refreshed from `<vault>/serve.json` when that file exists,
/// so `serve token add|revoke` takes effect without a restart (#250).
fn live_config(ctx: &ServerCtx) -> ServeConfig {
    let path = ctx.vault_dir.join(SERVE_CONFIG_FILE);
    if path.exists() {
        if let Ok(disk) = ServeConfig::load_file(&path) {
            let mut merged = ctx.config.clone();
            merged.tokens = disk.tokens;
            return merged;
        }
    }
    ctx.config.clone()
}

fn authenticate(
    req: &ParsedRequest,
    config: &ServeConfig,
    now: u64,
) -> std::result::Result<AuthPrincipal, TokenAuthError> {
    let header = req
        .headers
        .get("authorization")
        .ok_or(TokenAuthError::Unauthorized)?;
    let (scheme, value) = header
        .trim()
        .split_once(' ')
        .ok_or(TokenAuthError::Unauthorized)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return config.resolve_token(value.trim(), now);
    }
    if scheme.eq_ignore_ascii_case("basic") {
        // WebDAV clients (Finder, curl --user) send Basic auth: the
        // password is a configured host token, the user name is free.
        let decoded = decode_base64(value.trim()).ok_or(TokenAuthError::Unauthorized)?;
        let text = String::from_utf8(decoded).map_err(|_| TokenAuthError::Unauthorized)?;
        let (_, password) = text.split_once(':').ok_or(TokenAuthError::Unauthorized)?;
        return config.resolve_token(password, now);
    }
    Err(TokenAuthError::Unauthorized)
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let a = value(chunk[0])?;
        let b = value(chunk[1])?;
        let c = if chunk[2] == b'=' {
            None
        } else {
            Some(value(chunk[2])?)
        };
        let d = if chunk[3] == b'=' {
            None
        } else {
            Some(value(chunk[3])?)
        };
        out.push((a << 2) | (b >> 4));
        match (c, d) {
            (Some(c), Some(d)) => {
                out.push(((b & 0x0F) << 4) | (c >> 2));
                out.push(((c & 0x03) << 6) | d);
            }
            (Some(c), None) => out.push(((b & 0x0F) << 4) | (c >> 2)),
            (None, None) => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Length-checked constant-time byte comparison for bearer tokens: no
/// early return on the first mismatching byte.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b) {
        diff |= left ^ right;
    }
    diff == 0
}

fn record_request(ctx: &ServerCtx, host: &str, resp: &Response) {
    let mut state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    let entry = state.stats.hosts.entry(host.to_string()).or_default();
    entry.requests = entry.requests.saturating_add(1);
    entry.last_seen_ms = now_ms();
    entry.bytes_served = entry.bytes_served.saturating_add(resp.body.len() as u64);
    let _ = persist_stats(&ctx.vault_dir, &state.stats);
}

fn route(req: &ParsedRequest, ctx: &Arc<ServerCtx>, auth: &AuthPrincipal) -> Response {
    if req.method == "DELETE" {
        return Response::text(
            405,
            "Method Not Allowed",
            "append-only vault: DELETE is not permitted",
        )
        .header("Allow", "GET, PUT");
    }
    let trimmed = req.path.trim_start_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };
    match (req.method.as_str(), parts.as_slice()) {
        ("GET", ["catalog"]) => catalog_response(ctx, auth),
        ("GET", ["index"]) | ("GET" | "POST", ["locate"]) => {
            if !auth.can_read_raw() {
                return Response::text(
                    403,
                    "Forbidden",
                    "scoped token may not access raw vault protocol routes",
                );
            }
            if parts[0] == "index" {
                index_response(ctx)
            } else if req.method == "GET" {
                let drops: Vec<String> = req
                    .query
                    .iter()
                    .filter(|(k, _)| k == "drop")
                    .map(|(_, v)| v.clone())
                    .collect();
                locate_response(ctx, &drops)
            } else {
                match parse_locate_request(&req.body) {
                    Ok(drops) => locate_response(ctx, &drops),
                    Err(e) => {
                        Response::text(400, "Bad Request", format!("invalid locate request: {e}"))
                    }
                }
            }
        }
        ("GET", ["slabs", name]) => {
            if !auth.can_read_raw() {
                return Response::text(403, "Forbidden", "scoped token may not fetch raw slabs");
            }
            if !is_safe_name(name) || is_reserved_name(name) {
                return Response::text(404, "Not Found", "not found");
            }
            serve_static_file(&ctx.vault_dir.join(name), &req.headers)
        }
        ("GET", ["manifests", name]) => {
            if !auth.can_read_raw() {
                return Response::text(
                    403,
                    "Forbidden",
                    "scoped token may not fetch raw manifests",
                );
            }
            if !is_safe_name(name) {
                return Response::text(404, "Not Found", "not found");
            }
            serve_manifest(ctx, name, &req.headers)
        }
        ("PUT", ["slabs", name]) => {
            if !auth.can_write() {
                return Response::text(403, "Forbidden", "token is read-only");
            }
            put_object(ctx, &auth.host, ObjectKind::Slab, name, &req.body)
        }
        ("PUT", ["manifests", name]) => {
            if !auth.can_write() {
                return Response::text(403, "Forbidden", "token is read-only");
            }
            put_object(ctx, &auth.host, ObjectKind::Manifest, name, &req.body)
        }
        ("POST", ["uploads"]) => create_upload_session(ctx, auth, &req.body),
        ("GET", ["uploads", id]) => upload_status(ctx, auth, id),
        ("PATCH", ["uploads", id]) => patch_upload(ctx, auth, id, req),
        ("POST", ["uploads", id, "complete"] | ["uploads", id]) => complete_upload(ctx, auth, id),
        (_, ["uploads", ..]) => Response::text(405, "Method Not Allowed", "method not allowed")
            .header("Allow", "GET, POST, PATCH"),
        (_, ["slabs" | "manifests", ..]) => {
            Response::text(405, "Method Not Allowed", "method not allowed")
                .header("Allow", "GET, PUT")
        }
        _ => Response::text(404, "Not Found", "no such endpoint"),
    }
}

fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn is_reserved_name(name: &str) -> bool {
    matches!(
        name,
        "vault.idx"
            | "vault.wal"
            | "vault.lock"
            | "limnium.lock"
            | "catalog.lock"
            | "vault.sock"
            | "catalog.json"
            | "journal.log"
    ) || name == SERVE_CONFIG_FILE
        || name == STATS_FILE
        || name == INDEX_FILE
        || name.starts_with("serve.")
        || name.starts_with("vault.")
}

fn catalog_response(ctx: &ServerCtx, auth: &AuthPrincipal) -> Response {
    match read_catalog_entries(&ctx.manifests_dir) {
        Ok(mut manifests) => {
            if auth.scoped && !auth.scope.snapshots.is_empty() {
                manifests
                    .retain(|entry| entry.seq.is_some_and(|seq| auth.scope.allows_snapshot(seq)));
            }
            Response::json(
                200,
                "OK",
                &CatalogReply {
                    version: 1,
                    manifests,
                },
            )
        }
        Err(e) => Response::text(500, "Internal Server Error", format!("catalog: {e}")),
    }
}

fn read_catalog_entries(manifests_dir: &Path) -> std::io::Result<Vec<CatalogEntry>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(manifests_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let size = entry.metadata()?.len();
        let (seq, root) = parse_manifest_name(&name);
        entries.push(CatalogEntry {
            name,
            seq,
            root,
            size,
        });
    }
    entries.sort_by(|a, b| (a.seq.unwrap_or(0), &a.name).cmp(&(b.seq.unwrap_or(0), &b.name)));
    Ok(entries)
}

fn parse_manifest_name(name: &str) -> (Option<u64>, Option<String>) {
    let Some(stem) = name.strip_suffix(".lim") else {
        return (None, None);
    };
    let Some((seq_text, root)) = stem.split_once('-') else {
        return (None, None);
    };
    let seq = seq_text.parse::<u64>().ok();
    let root = if !root.is_empty() && root.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(root.to_string())
    } else {
        None
    };
    (seq, root)
}

fn index_response(ctx: &ServerCtx) -> Response {
    let state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    let slabs: Vec<&String> = state.index.slabs.keys().collect();
    Response::json(
        200,
        "OK",
        &serde_json::json!({
            "version": 1,
            "drops": state.index.drops,
            "slabs": slabs,
        }),
    )
}

fn parse_locate_request(body: &[u8]) -> std::result::Result<Vec<String>, String> {
    if let Ok(list) = serde_json::from_slice::<Vec<String>>(body) {
        return Ok(list);
    }
    serde_json::from_slice::<LocateRequest>(body)
        .map(|r| r.drops)
        .map_err(|e| e.to_string())
}

fn locate_response(ctx: &ServerCtx, drops: &[String]) -> Response {
    let state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    let mut reply = LocateReply::default();
    for drop in drops {
        let key = drop.trim().to_ascii_lowercase();
        if let Some(slab) = state.index.drops.get(&key) {
            reply.drops.insert(key, slab.clone());
        } else {
            reply.missing.push(key);
        }
    }
    Response::json(200, "OK", &reply)
}

// ---------------------------------------------------------------------------
// Static file serving with Range
// ---------------------------------------------------------------------------

enum RangeParse {
    Ignore,
    Unsatisfiable,
    Range(u64, u64),
}

fn parse_range_header(header: &str, total: u64) -> RangeParse {
    let Some(specs) = header.trim().strip_prefix("bytes=") else {
        return RangeParse::Ignore;
    };
    let spec = specs.split(',').next().unwrap_or("").trim();
    let Some((start_text, end_text)) = spec.split_once('-') else {
        return RangeParse::Unsatisfiable;
    };
    if total == 0 {
        return RangeParse::Unsatisfiable;
    }
    let start_text = start_text.trim();
    let end_text = end_text.trim();
    if start_text.is_empty() {
        let Ok(suffix) = end_text.parse::<u64>() else {
            return RangeParse::Unsatisfiable;
        };
        if suffix == 0 {
            return RangeParse::Unsatisfiable;
        }
        return RangeParse::Range(total.saturating_sub(suffix), total - 1);
    }
    let Ok(start) = start_text.parse::<u64>() else {
        return RangeParse::Unsatisfiable;
    };
    if start >= total {
        return RangeParse::Unsatisfiable;
    }
    let end = if end_text.is_empty() {
        total - 1
    } else {
        let Ok(end_raw) = end_text.parse::<u64>() else {
            return RangeParse::Unsatisfiable;
        };
        if end_raw < start {
            return RangeParse::Unsatisfiable;
        }
        end_raw.min(total - 1)
    };
    RangeParse::Range(start, end)
}

fn serve_static_file(path: &Path, headers: &BTreeMap<String, String>) -> Response {
    let Ok(meta) = fs::metadata(path) else {
        return Response::text(404, "Not Found", "not found");
    };
    if !meta.is_file() {
        return Response::text(404, "Not Found", "not found");
    }
    let total = meta.len();
    if let Some(range_header) = headers.get("range") {
        match parse_range_header(range_header, total) {
            RangeParse::Range(start, end) => {
                return read_range_response(path, start, end, total);
            }
            RangeParse::Unsatisfiable => {
                return Response::text(416, "Range Not Satisfiable", "range not satisfiable")
                    .header("Content-Range", format!("bytes */{total}"));
            }
            RangeParse::Ignore => {}
        }
    }
    let body = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => return Response::text(500, "Internal Server Error", format!("read: {e}")),
    };
    Response::new(200, "OK", "application/octet-stream", body).header("Accept-Ranges", "bytes")
}

/// Serve a manifest, transparently unwrapping a sealed envelope (#253)
/// so authenticated remote restores always receive plaintext manifest
/// bytes (the server holds the metadata key from `serve.json` or
/// `--identity`).
fn serve_manifest(ctx: &ServerCtx, name: &str, headers: &BTreeMap<String, String>) -> Response {
    let path = ctx.manifests_dir.join(name);
    let Ok(raw) = fs::read(&path) else {
        return Response::text(404, "Not Found", "not found");
    };
    let plaintext = match crate::sealmeta::open_manifest(
        ctx.metadata_key.as_ref(),
        &raw,
        ctx.metadata_sealed,
        name,
    ) {
        Ok(bytes) => bytes,
        Err(e) => return Response::text(500, "Internal Server Error", format!("manifest: {e}")),
    };
    serve_bytes(&plaintext, headers)
}

fn serve_bytes(bytes: &[u8], headers: &BTreeMap<String, String>) -> Response {
    let total = bytes.len() as u64;
    if let Some(range_header) = headers.get("range") {
        match parse_range_header(range_header, total) {
            RangeParse::Range(start, end) => {
                let slice = &bytes[start as usize..=end as usize];
                return Response::new(
                    206,
                    "Partial Content",
                    "application/octet-stream",
                    slice.to_vec(),
                )
                .header("Accept-Ranges", "bytes")
                .header("Content-Range", format!("bytes {start}-{end}/{total}"));
            }
            RangeParse::Unsatisfiable => {
                return Response::text(416, "Range Not Satisfiable", "range not satisfiable")
                    .header("Content-Range", format!("bytes */{total}"));
            }
            RangeParse::Ignore => {}
        }
    }
    Response::new(200, "OK", "application/octet-stream", bytes.to_vec())
        .header("Accept-Ranges", "bytes")
}

fn read_range_response(path: &Path, start: u64, end: u64, total: u64) -> Response {
    let len = end - start + 1;
    let Ok(len_us) = usize::try_from(len) else {
        return Response::text(416, "Range Not Satisfiable", "range too large");
    };
    let Ok(mut file) = File::open(path) else {
        return Response::text(500, "Internal Server Error", "open failed");
    };
    if let Err(e) = file.seek(SeekFrom::Start(start)) {
        return Response::text(500, "Internal Server Error", format!("seek: {e}"));
    }
    let mut buf = vec![0u8; len_us];
    if let Err(e) = file.read_exact(&mut buf) {
        return Response::text(500, "Internal Server Error", format!("read: {e}"));
    }
    Response::new(206, "Partial Content", "application/octet-stream", buf)
        .header("Accept-Ranges", "bytes")
        .header("Content-Range", format!("bytes {start}-{end}/{total}"))
}

// ---------------------------------------------------------------------------
// Append-only PUT
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum ObjectKind {
    Slab,
    Manifest,
}

impl UploadKind {
    fn object_kind(self) -> ObjectKind {
        match self {
            Self::Slab => ObjectKind::Slab,
            Self::Manifest => ObjectKind::Manifest,
        }
    }
}

struct ParsedSlabInfo {
    ordinal: u64,
    hash: String,
    drops: Vec<String>,
}

fn parse_slab_index_info(body: &[u8]) -> Option<ParsedSlabInfo> {
    let view = limnifs_core::parse_slab(body).ok()?;
    let slab_id = view.header().slab_id;
    let drops = view
        .drop_records()
        .iter()
        .map(|record| hex_lower(record.drop_id.as_bytes()))
        .collect();
    Some(ParsedSlabInfo {
        ordinal: slab_id.ordinal,
        hash: hex_lower(&slab_id.hash),
        drops,
    })
}

#[allow(clippy::too_many_lines)]
fn put_object(ctx: &ServerCtx, host: &str, kind: ObjectKind, name: &str, body: &[u8]) -> Response {
    if !is_safe_name(name) {
        return Response::text(400, "Bad Request", format!("invalid object name: {name}"));
    }
    if matches!(kind, ObjectKind::Slab) && is_reserved_name(name) {
        return Response::text(400, "Bad Request", format!("reserved object name: {name}"));
    }
    let dir = match kind {
        ObjectKind::Slab => &ctx.vault_dir,
        ObjectKind::Manifest => &ctx.manifests_dir,
    };
    let final_path = dir.join(name);
    // Sealed-metadata vaults (#253) store manifests and the catalog as
    // AEAD envelopes; remote clients still speak plaintext manifests on
    // the wire. A client may also push an already-sealed envelope that
    // opens under this vault's metadata key.
    let (plaintext_body, stored_body) = match kind {
        ObjectKind::Manifest => {
            let incoming_sealed = crate::sealmeta::is_sealed_manifest(body);
            if ctx.metadata_sealed {
                let Some(key) = ctx.metadata_key.as_ref() else {
                    return Response::text(
                        500,
                        "Internal Server Error",
                        "sealed vault has no metadata key".to_string(),
                    );
                };
                if incoming_sealed {
                    match crate::sealmeta::open_manifest(Some(key), body, true, name) {
                        Ok(plain) => (plain, body.to_vec()),
                        Err(e) => {
                            return Response::text(
                                400,
                                "Bad Request",
                                format!("sealed manifest rejected: {e}"),
                            );
                        }
                    }
                } else {
                    match crate::sealmeta::seal_manifest(key, body) {
                        Ok(stored) => (body.to_vec(), stored),
                        Err(e) => {
                            return Response::text(
                                500,
                                "Internal Server Error",
                                format!("seal manifest: {e}"),
                            );
                        }
                    }
                }
            } else if incoming_sealed {
                return Response::text(
                    400,
                    "Bad Request",
                    "sealed manifest envelope requires a sealed-metadata vault".to_string(),
                );
            } else {
                (body.to_vec(), body.to_vec())
            }
        }
        ObjectKind::Slab => (body.to_vec(), body.to_vec()),
    };
    let tmp = unique_temp_path(&final_path);
    if let Err(e) = write_temp(&tmp, &stored_body) {
        let _ = fs::remove_file(&tmp);
        return Response::text(500, "Internal Server Error", format!("stage {name}: {e}"));
    }
    let parsed_slab = match kind {
        ObjectKind::Slab => parse_slab_index_info(body),
        ObjectKind::Manifest => None,
    };
    let catalog_entry = match kind {
        ObjectKind::Manifest => {
            local_catalog_entry(name, &plaintext_body, now_ms(), &ctx.vault_dir)
        }
        ObjectKind::Slab => None,
    };

    let mut state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    if final_path.exists() {
        let _ = fs::remove_file(&tmp);
        if matches!(kind, ObjectKind::Manifest) {
            let existing_plain =
                match fs::read(&final_path)
                    .map_err(|e| e.to_string())
                    .and_then(|raw| {
                        crate::sealmeta::open_manifest(
                            ctx.metadata_key.as_ref(),
                            &raw,
                            ctx.metadata_sealed,
                            name,
                        )
                        .map_err(|e| e.to_string())
                    }) {
                    Ok(plain) => plain,
                    Err(e) => {
                        return Response::text(
                            500,
                            "Internal Server Error",
                            format!("read existing {name}: {e}"),
                        );
                    }
                };
            return if existing_plain == plaintext_body {
                Response::json(
                    200,
                    "OK",
                    &serde_json::json!({"stored": name, "created": false}),
                )
            } else {
                Response::text(
                    409,
                    "Conflict",
                    format!("append-only: {name} already exists with different bytes"),
                )
            };
        }
        return existing_object_response(&final_path, name, &stored_body);
    }
    if let Some(resp) = quota_response(ctx, &state, host, stored_body.len(), &tmp) {
        return resp;
    }
    if let Err(e) = fs::rename(&tmp, &final_path) {
        let _ = fs::remove_file(&tmp);
        return Response::text(500, "Internal Server Error", format!("store {name}: {e}"));
    }
    {
        let entry = state.stats.hosts.entry(host.to_string()).or_default();
        entry.stored_bytes = entry.stored_bytes.saturating_add(stored_body.len() as u64);
    }
    let payload = serde_json::json!({"stored": name, "bytes": stored_body.len(), "created": true});
    match kind {
        ObjectKind::Slab => {
            if let Err(e) = apply_slab_index(ctx, &mut state, name, parsed_slab) {
                return Response::text(500, "Internal Server Error", format!("index: {e}"));
            }
            Response::json(201, "Created", &payload)
        }
        ObjectKind::Manifest => {
            if let Some(entry) = catalog_entry {
                if !state
                    .catalog
                    .snapshots
                    .iter()
                    .any(|e| e.manifest == entry.manifest)
                {
                    state.catalog.snapshots.push(entry);
                    state
                        .catalog
                        .snapshots
                        .sort_by(|a, b| (a.seq, &a.manifest).cmp(&(b.seq, &b.manifest)));
                    if let Err(e) = persist_local_catalog(
                        &ctx.vault_dir,
                        &state.catalog,
                        ctx.metadata_key.as_ref(),
                        ctx.metadata_sealed,
                    ) {
                        return Response::text(
                            500,
                            "Internal Server Error",
                            format!("catalog: {e}"),
                        );
                    }
                }
            }
            Response::json(201, "Created", &payload)
        }
    }
}

fn write_temp(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(body)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Resumable upload sessions (#249)
// ---------------------------------------------------------------------------

fn uploads_dir(ctx: &ServerCtx) -> PathBuf {
    ctx.vault_dir.join(UPLOADS_DIR)
}

fn generate_upload_id() -> Option<String> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).ok()?;
    Some(hex_lower(&raw))
}

fn create_upload_session(ctx: &ServerCtx, auth: &AuthPrincipal, body: &[u8]) -> Response {
    if !auth.can_write() {
        return Response::text(403, "Forbidden", "token is read-only");
    }
    let request: UploadCreateRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(error) => {
            return Response::text(
                400,
                "Bad Request",
                format!("invalid upload session request: {error}"),
            );
        }
    };
    if !is_safe_name(&request.name) {
        return Response::text(
            400,
            "Bad Request",
            format!("invalid object name: {}", request.name),
        );
    }
    if request.kind == UploadKind::Slab && is_reserved_name(&request.name) {
        return Response::text(
            400,
            "Bad Request",
            format!("reserved object name: {}", request.name),
        );
    }
    let Some(hash) = normalize_upload_hash(&request.hash) else {
        return Response::text(
            400,
            "Bad Request",
            "invalid upload hash: want 64 hex digits (sha256)",
        );
    };
    let Some(id) = generate_upload_id() else {
        return Response::text(500, "Internal Server Error", "csprng failed");
    };
    let now = now_ms();
    let session = UploadSession {
        id: id.clone(),
        kind: request.kind,
        name: request.name,
        hash,
        length: request.length,
        next_offset: 0,
        completed: false,
        host: auth.host.clone(),
        created_ms: now,
        updated_ms: now,
    };
    let dir = uploads_dir(ctx);
    if let Err(error) = fs::create_dir_all(&dir) {
        return Response::text(500, "Internal Server Error", format!("upload dir: {error}"));
    }
    let part = upload_part_path(&dir, &id);
    if let Err(error) = OpenOptions::new().write(true).create_new(true).open(&part) {
        return Response::text(
            500,
            "Internal Server Error",
            format!("stage upload: {error}"),
        );
    }
    if let Err(error) = persist_upload_session(&dir, &session) {
        let _ = fs::remove_file(&part);
        return Response::text(
            500,
            "Internal Server Error",
            format!("upload session: {error}"),
        );
    }
    let mut state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    expire_upload_sessions(&mut state, &dir, now);
    let info = session.info();
    state.uploads.insert(id, session);
    Response::json(201, "Created", &info)
}

fn upload_status(ctx: &ServerCtx, auth: &AuthPrincipal, id: &str) -> Response {
    if !auth.can_write() {
        return Response::text(403, "Forbidden", "token is read-only");
    }
    if !is_upload_id(id) {
        return Response::text(404, "Not Found", "no such upload session");
    }
    let dir = uploads_dir(ctx);
    let now = now_ms();
    let mut state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    expire_upload_sessions(&mut state, &dir, now);
    match state.uploads.get(id).filter(|s| s.host == auth.host) {
        Some(session) => Response::json(200, "OK", &session.info()),
        None => Response::text(404, "Not Found", "no such upload session"),
    }
}

fn parse_upload_offset(
    req: &ParsedRequest,
    body_len: usize,
    expected_len: u64,
) -> std::result::Result<u64, String> {
    if let Some(range) = req.headers.get("content-range") {
        let spec = range.trim();
        let spec = spec
            .strip_prefix("bytes ")
            .or_else(|| spec.strip_prefix("bytes="))
            .ok_or_else(|| "invalid Content-Range (want bytes start-end/total)".to_string())?;
        let (span, total) = spec
            .split_once('/')
            .ok_or_else(|| "invalid Content-Range (want bytes start-end/total)".to_string())?;
        let (start_text, end_text) = span
            .split_once('-')
            .ok_or_else(|| "invalid Content-Range (want bytes start-end/total)".to_string())?;
        let start = start_text
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid Content-Range start".to_string())?;
        let end = end_text
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid Content-Range end".to_string())?;
        let expected_end = if body_len == 0 {
            start
        } else {
            start.saturating_add((body_len - 1) as u64)
        };
        if end != expected_end {
            return Err("Content-Range end does not match body length".to_string());
        }
        if total.trim() != "*" {
            let total_len = total
                .trim()
                .parse::<u64>()
                .map_err(|_| "invalid Content-Range total".to_string())?;
            if total_len != expected_len {
                return Err(format!(
                    "Content-Range total {total_len} does not match session length {expected_len}"
                ));
            }
        }
        return Ok(start);
    }
    for name in ["upload-offset", "x-upload-offset"] {
        if let Some(value) = req.headers.get(name) {
            return value
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid {name} header"));
        }
    }
    if let Some((_, value)) = req.query.iter().find(|(key, _)| key == "offset") {
        return value
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid offset query".to_string());
    }
    Err("missing upload offset (send Content-Range or Upload-Offset)".to_string())
}

fn verify_upload_overlap(
    path: &Path,
    body: &[u8],
    offset: u64,
    len: u64,
) -> std::result::Result<(), Response> {
    let mut file = File::open(path).map_err(|error| {
        Response::text(
            500,
            "Internal Server Error",
            format!("open upload: {error}"),
        )
    })?;
    file.seek(SeekFrom::Start(offset)).map_err(|error| {
        Response::text(
            500,
            "Internal Server Error",
            format!("seek upload: {error}"),
        )
    })?;
    let len_us = usize::try_from(len).map_err(|_| {
        Response::text(
            500,
            "Internal Server Error",
            "overlap too large".to_string(),
        )
    })?;
    let mut existing = vec![0u8; len_us];
    file.read_exact(&mut existing).map_err(|error| {
        Response::text(
            500,
            "Internal Server Error",
            format!("read upload: {error}"),
        )
    })?;
    let Some(body_bytes) = body.get(..len_us) else {
        return Err(Response::text(
            500,
            "Internal Server Error",
            "overlap exceeds body".to_string(),
        ));
    };
    if existing.as_slice() != body_bytes {
        return Err(Response::text(
            409,
            "Conflict",
            format!("upload overwrite mismatch at offset {offset}"),
        ));
    }
    Ok(())
}

fn append_upload_part(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn patch_upload(ctx: &ServerCtx, auth: &AuthPrincipal, id: &str, req: &ParsedRequest) -> Response {
    if !auth.can_write() {
        return Response::text(403, "Forbidden", "token is read-only");
    }
    if !is_upload_id(id) {
        return Response::text(404, "Not Found", "no such upload session");
    }
    if req.body.len() > MAX_UPLOAD_CHUNK_BYTES {
        return Response::text(
            413,
            "Payload Too Large",
            format!("upload chunk exceeds {MAX_UPLOAD_CHUNK_BYTES} bytes"),
        );
    }
    let dir = uploads_dir(ctx);
    let now = now_ms();
    let mut state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    expire_upload_sessions(&mut state, &dir, now);
    let Some(session) = state.uploads.get_mut(id) else {
        return Response::text(404, "Not Found", "no such upload session");
    };
    if session.host != auth.host {
        return Response::text(404, "Not Found", "no such upload session");
    }
    let session_len = session.length;
    let offset = match parse_upload_offset(req, req.body.len(), session_len) {
        Ok(offset) => offset,
        Err(message) => return Response::text(400, "Bad Request", message),
    };
    let body_len = req.body.len() as u64;
    let Some(end) = offset.checked_add(body_len) else {
        return Response::text(400, "Bad Request", "upload offset overflow");
    };
    if end > session_len {
        return Response::text(
            400,
            "Bad Request",
            format!("chunk exceeds declared upload length {session_len}"),
        );
    }
    if session.completed {
        if body_len == 0 && offset == session_len {
            return Response::json(200, "OK", &session.progress());
        }
        return Response::text(409, "Conflict", "upload session already completed");
    }
    let part_path = upload_part_path(&dir, id);
    let actual_len = fs::metadata(&part_path).map_or(0, |meta| meta.len());
    if actual_len != session.next_offset {
        session.next_offset = actual_len.min(session_len);
    }
    let next = session.next_offset;
    if offset > next {
        return Response::text(
            409,
            "Conflict",
            format!("upload offset gap: expected {next}, got {offset}"),
        )
        .header("Upload-Offset", next.to_string());
    }
    let overlap_end = end.min(next);
    if offset < overlap_end {
        if let Err(response) =
            verify_upload_overlap(&part_path, &req.body, offset, overlap_end - offset)
        {
            return response;
        }
    }
    if end > next {
        let body_start = usize::try_from(next - offset).unwrap_or(usize::MAX);
        let Some(tail) = req.body.get(body_start..) else {
            return Response::text(500, "Internal Server Error", "upload slice out of range");
        };
        if let Err(error) = append_upload_part(&part_path, tail) {
            return Response::text(
                500,
                "Internal Server Error",
                format!("append upload: {error}"),
            );
        }
        session.next_offset = end;
        session.updated_ms = now;
        if let Err(error) = persist_upload_session(&dir, session) {
            return Response::text(
                500,
                "Internal Server Error",
                format!("upload session: {error}"),
            );
        }
    }
    Response::json(200, "OK", &session.progress())
}

fn upload_hash_matches(
    session: &UploadSession,
    body: &[u8],
    parsed_slab: Option<&ParsedSlabInfo>,
) -> bool {
    if sha256_hex(body).eq_ignore_ascii_case(&session.hash) {
        return true;
    }
    parsed_slab.is_some_and(|info| info.hash.eq_ignore_ascii_case(&session.hash))
}

fn mark_upload_completed(ctx: &ServerCtx, state: &mut State, session: &UploadSession) {
    let mut done = session.clone();
    done.completed = true;
    done.next_offset = done.length;
    done.updated_ms = now_ms();
    let _ = persist_upload_session(&uploads_dir(ctx), &done);
    state.uploads.insert(done.id.clone(), done);
}

fn complete_upload(ctx: &ServerCtx, auth: &AuthPrincipal, id: &str) -> Response {
    if !auth.can_write() {
        return Response::text(403, "Forbidden", "token is read-only");
    }
    if !is_upload_id(id) {
        return Response::text(404, "Not Found", "no such upload session");
    }
    let dir = uploads_dir(ctx);
    let now = now_ms();
    let mut state = ctx.state.lock().unwrap_or_else(PoisonError::into_inner);
    expire_upload_sessions(&mut state, &dir, now);
    let Some(session) = state
        .uploads
        .get(id)
        .filter(|session| session.host == auth.host)
        .cloned()
    else {
        return Response::text(404, "Not Found", "no such upload session");
    };
    if session.completed {
        let name = session.name.as_str();
        return Response::json(
            200,
            "OK",
            &serde_json::json!({"stored": name, "bytes": session.length, "created": false}),
        );
    }
    let part_path = upload_part_path(&dir, id);
    let file_len = fs::metadata(&part_path).map_or(0, |meta| meta.len());
    if file_len != session.length || session.next_offset != session.length {
        return Response::text(
            409,
            "Conflict",
            format!(
                "upload incomplete: received {file_len} of {} bytes",
                session.length
            ),
        );
    }
    let Ok(body) = fs::read(&part_path) else {
        return Response::text(500, "Internal Server Error", "read upload part failed");
    };
    if body.len() as u64 != session.length {
        return Response::text(409, "Conflict", "upload length mismatch");
    }
    let parsed_slab = if session.kind == UploadKind::Slab {
        parse_slab_index_info(&body)
    } else {
        None
    };
    if !upload_hash_matches(&session, &body, parsed_slab.as_ref()) {
        return Response::text(400, "Bad Request", "upload content hash mismatch");
    }
    finalize_upload(
        ctx,
        auth,
        &mut state,
        &session,
        &body,
        parsed_slab,
        &part_path,
    )
}

fn register_catalog_entry(
    ctx: &ServerCtx,
    state: &mut State,
    entry: Option<SnapshotEntry>,
) -> Result<()> {
    let Some(entry) = entry else {
        return Ok(());
    };
    if state
        .catalog
        .snapshots
        .iter()
        .any(|existing| existing.manifest == entry.manifest)
    {
        return Ok(());
    }
    state.catalog.snapshots.push(entry);
    state
        .catalog
        .snapshots
        .sort_by(|a, b| (a.seq, &a.manifest).cmp(&(b.seq, &b.manifest)));
    persist_local_catalog(
        &ctx.vault_dir,
        &state.catalog,
        ctx.metadata_key.as_ref(),
        ctx.metadata_sealed,
    )
}

fn finalize_upload(
    ctx: &ServerCtx,
    auth: &AuthPrincipal,
    state: &mut State,
    session: &UploadSession,
    body: &[u8],
    parsed_slab: Option<ParsedSlabInfo>,
    part_path: &Path,
) -> Response {
    let kind = session.kind.object_kind();
    let name = session.name.as_str();
    let dir = match kind {
        ObjectKind::Slab => &ctx.vault_dir,
        ObjectKind::Manifest => &ctx.manifests_dir,
    };
    let final_path = dir.join(name);
    if final_path.exists() {
        let existing = match fs::read(&final_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Response::text(
                    500,
                    "Internal Server Error",
                    format!("read existing {name}: {error}"),
                );
            }
        };
        if existing == body {
            let _ = fs::remove_file(part_path);
            mark_upload_completed(ctx, state, session);
            return Response::json(
                200,
                "OK",
                &serde_json::json!({"stored": name, "bytes": session.length, "created": false}),
            );
        }
        return Response::text(
            409,
            "Conflict",
            format!("append-only: {name} already exists with different bytes"),
        );
    }
    if let Some(quota) = ctx.config.quota_for(&auth.host) {
        let used = state
            .stats
            .hosts
            .get(&auth.host)
            .map_or(0, |stats| stats.stored_bytes);
        if used.saturating_add(session.length) > quota {
            state.uploads.remove(&session.id);
            remove_upload_session_files(&uploads_dir(ctx), &session.id);
            return Response::text(
                403,
                "Forbidden",
                format!(
                    "quota exceeded for host {}: {used} + {} > {quota}",
                    auth.host, session.length
                ),
            );
        }
    }
    if let Err(error) = fs::rename(part_path, &final_path) {
        return Response::text(
            500,
            "Internal Server Error",
            format!("store {name}: {error}"),
        );
    }
    {
        let entry = state.stats.hosts.entry(auth.host.clone()).or_default();
        entry.stored_bytes = entry.stored_bytes.saturating_add(session.length);
    }
    let payload = serde_json::json!({"stored": name, "bytes": session.length, "created": true});
    match kind {
        ObjectKind::Slab => {
            if let Err(error) = apply_slab_index(ctx, state, name, parsed_slab) {
                return Response::text(500, "Internal Server Error", format!("index: {error}"));
            }
            mark_upload_completed(ctx, state, session);
            Response::json(201, "Created", &payload)
        }
        ObjectKind::Manifest => {
            let entry = local_catalog_entry(name, body, now_ms(), &ctx.vault_dir);
            if let Err(error) = register_catalog_entry(ctx, state, entry) {
                return Response::text(500, "Internal Server Error", format!("catalog: {error}"));
            }
            mark_upload_completed(ctx, state, session);
            Response::json(201, "Created", &payload)
        }
    }
}

fn existing_object_response(path: &Path, name: &str, body: &[u8]) -> Response {
    let existing = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            return Response::text(
                500,
                "Internal Server Error",
                format!("read existing {name}: {e}"),
            );
        }
    };
    if existing == body {
        Response::json(
            200,
            "OK",
            &serde_json::json!({"stored": name, "created": false}),
        )
    } else {
        Response::text(
            409,
            "Conflict",
            format!("append-only: {name} already exists with different bytes"),
        )
    }
}

fn quota_response(
    ctx: &ServerCtx,
    state: &State,
    host: &str,
    incoming: usize,
    tmp: &Path,
) -> Option<Response> {
    let quota = ctx.config.quota_for(host)?;
    let used = state.stats.hosts.get(host).map_or(0, |s| s.stored_bytes);
    if used.saturating_add(incoming as u64) <= quota {
        return None;
    }
    let _ = fs::remove_file(tmp);
    Some(Response::text(
        403,
        "Forbidden",
        format!("quota exceeded for host {host}: {used} + {incoming} > {quota}"),
    ))
}

fn apply_slab_index(
    ctx: &ServerCtx,
    state: &mut State,
    name: &str,
    info: Option<ParsedSlabInfo>,
) -> Result<()> {
    let Some(info) = info else {
        return Ok(());
    };
    for drop in &info.drops {
        state
            .index
            .drops
            .entry(drop.clone())
            .or_insert_with(|| name.to_string());
    }
    state.index.slabs.insert(
        name.to_string(),
        SlabInfo {
            ordinal: info.ordinal,
            hash: info.hash,
            drops: info.drops,
        },
    );
    persist_index_files(&ctx.vault_dir, &state.index)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Parse a CLI `--token name=token[:quota_bytes]` spec into
/// `(name, HostConfig)`. Also used by tests/tools.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for malformed specs.
pub fn parse_token_spec(spec: &str) -> Result<(String, HostConfig)> {
    let Some((name, rest)) = spec.split_once('=') else {
        return Err(VaultError::Corrupt(format!(
            "invalid --token spec (want name=token[:quota_bytes]): {spec}"
        )));
    };
    let (token, quota) = match rest.split_once(':') {
        Some((t, q)) => {
            let quota = q
                .parse::<u64>()
                .map_err(|_| VaultError::Corrupt(format!("invalid quota in --token: {q}")))?;
            (t, Some(quota))
        }
        None => (rest, None),
    };
    if name.is_empty() || token.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "invalid --token spec (empty name or token): {spec}"
        )));
    }
    Ok((
        name.to_string(),
        HostConfig {
            token: token.to_string(),
            quota_bytes: quota,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_names_reject_traversal() {
        assert!(is_safe_name("slab-0-deadbeef.bin"));
        assert!(is_safe_name("00000001-abc.lim"));
        assert!(!is_safe_name(""));
        assert!(!is_safe_name("../evil"));
        assert!(!is_safe_name("a/b"));
        assert!(!is_safe_name(".hidden"));
        assert!(!is_safe_name("bad name"));
    }

    #[test]
    fn reserved_names_block_config_files() {
        assert!(is_reserved_name("serve.json"));
        assert!(is_reserved_name("vault.idx"));
        assert!(is_reserved_name("catalog.json"));
        assert!(!is_reserved_name("slab-0-abc.bin"));
    }

    #[test]
    fn range_parsing_cases() {
        match parse_range_header("bytes=0-9", 20) {
            RangeParse::Range(0, 9) => {}
            _ => panic!("expected 0-9"),
        }
        match parse_range_header("bytes=5-", 20) {
            RangeParse::Range(5, 19) => {}
            _ => panic!("expected 5-19"),
        }
        match parse_range_header("bytes=-5", 20) {
            RangeParse::Range(15, 19) => {}
            _ => panic!("expected 15-19"),
        }
        match parse_range_header("bytes=5-100", 20) {
            RangeParse::Range(5, 19) => {}
            _ => panic!("expected clamp 5-19"),
        }
        match parse_range_header("bytes=20-", 20) {
            RangeParse::Unsatisfiable => {}
            _ => panic!("expected unsatisfiable"),
        }
        match parse_range_header("bytes=9-2", 20) {
            RangeParse::Unsatisfiable => {}
            _ => panic!("expected unsatisfiable"),
        }
    }

    #[test]
    fn token_spec_parses_quota() {
        let (name, host) = parse_token_spec("laptop=abc123:5000").unwrap();
        assert_eq!(name, "laptop");
        assert_eq!(host.token, "abc123");
        assert_eq!(host.quota_bytes, Some(5000));
        let (name, host) = parse_token_spec("work=tok").unwrap();
        assert_eq!(name, "work");
        assert_eq!(host.quota_bytes, None);
        assert!(parse_token_spec("broken").is_err());
    }

    #[test]
    fn manifest_name_parsing() {
        let (seq, root) = parse_manifest_name("00000001-deadbeef.lim");
        assert_eq!(seq, Some(1));
        assert_eq!(root.as_deref(), Some("deadbeef"));
        assert_eq!(parse_manifest_name("arbitrary.lim"), (None, None));
    }

    fn request_with_auth(header: Option<&str>) -> ParsedRequest {
        let mut headers = BTreeMap::new();
        if let Some(value) = header {
            headers.insert("authorization".to_string(), value.to_string());
        }
        ParsedRequest {
            method: "GET".to_string(),
            path: "/catalog".to_string(),
            query: Vec::new(),
            headers,
            body: Vec::new(),
        }
    }

    fn auth_config() -> ServeConfig {
        let mut config = ServeConfig::default();
        config.hosts.insert(
            "laptop".to_string(),
            HostConfig {
                token: "tok-laptop".to_string(),
                quota_bytes: None,
            },
        );
        config.hosts.insert(
            "empty".to_string(),
            HostConfig {
                token: String::new(),
                quota_bytes: None,
            },
        );
        config
    }

    #[test]
    fn bearer_auth_accepts_only_exact_bearer_tokens() {
        let config = auth_config();
        assert_eq!(
            authenticate(&request_with_auth(Some("Bearer tok-laptop")), &config, 0)
                .expect("auth")
                .host,
            "laptop"
        );
        assert_eq!(
            authenticate(
                &request_with_auth(Some("bEaReR   tok-laptop  ")),
                &config,
                0
            )
            .expect("auth")
            .host,
            "laptop",
            "scheme is case-insensitive and surrounding whitespace is trimmed"
        );
        // Rejections: missing header, other schemes, empty/missing
        // tokens, near-miss tokens, and non-Bearer forms.
        for header in [
            None,
            Some(""),
            Some("Bearer"),
            Some("Bearer "),
            Some("Basic tok-laptop"),
            Some("Bearer tok-laptop-extra"),
            Some("Bearer TOK-LAPTOP"),
            Some("Bearer tok-lap"),
            Some("Bearer  "),
            Some("tok-laptop"),
        ] {
            assert!(
                authenticate(&request_with_auth(header), &config, 0).is_err(),
                "header {header:?} must not authenticate"
            );
        }
        // A configured empty token never authenticates either.
        assert!(config.host_for_token("").is_none());
        // Host resolution is exact and never prefix-based.
        assert_eq!(
            config.host_for_token("tok-laptop").as_deref(),
            Some("laptop")
        );
        assert!(config.host_for_token("tok-").is_none());
        assert!(config.host_for_token("tok-laptop ").is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn scoped_tokens_hash_secrets_expire_revoke_and_enforce_scope() {
        let mut config = auth_config();
        let secret = config
            .add_token(
                "reader",
                TokenScope {
                    write: false,
                    snapshots: vec![2, 1, 1],
                    path_prefix: "/docs/".to_string(),
                    ..TokenScope::default()
                },
                None,
                1_000,
            )
            .expect("add token");
        assert!(secret.starts_with("lms_"), "{secret}");
        let record = config.tokens.get("reader").expect("record");
        assert_eq!(record.scope.snapshots, vec![1, 2]);
        assert_eq!(record.scope.path_prefix, "docs");
        assert!(record.token_hash.starts_with("sha256:"));
        assert!(!record.token_hash.contains(&secret));
        assert!(!serde_json::to_string(&config)
            .expect("json")
            .contains(&secret));

        let auth = config.resolve_token(&secret, 2_000).expect("resolve");
        assert!(auth.scoped);
        assert_eq!(auth.label, "reader");
        assert_eq!(auth.host, "share:reader");
        assert!(!auth.can_write());
        assert!(!auth.can_read_raw());
        assert!(auth.scope.allows_snapshot(1));
        assert!(auth.scope.allows_snapshot(2));
        assert!(!auth.scope.allows_snapshot(3));
        assert!(auth.scope.allows_path("docs/notes.txt"));
        assert!(auth.scope.allows_path("docs"));
        assert!(auth.scope.allows_path("/docs/sub/file"));
        assert!(!auth.scope.allows_path("docs2/notes.txt"));
        assert!(!auth.scope.allows_path("secret.txt"));
        assert!(!auth.scope.allows_path("../docs/notes.txt"));

        // Legacy host tokens remain unrestricted.
        let legacy = config.resolve_token("tok-laptop", 2_000).expect("legacy");
        assert!(!legacy.scoped);
        assert_eq!(legacy.host, "laptop");
        assert!(legacy.can_write());
        assert!(legacy.can_read_raw());

        // Expiry is enforced at the exact millisecond.
        let expiring = config
            .add_token(
                "temp",
                TokenScope {
                    write: true,
                    ..TokenScope::default()
                },
                Some(5_000),
                1_000,
            )
            .expect("add expiring");
        assert!(config.resolve_token(&expiring, 4_999).is_ok());
        assert!(matches!(
            config.resolve_token(&expiring, 5_000),
            Err(TokenAuthError::Expired)
        ));
        assert!(config
            .resolve_token(
                "lms_0000000000000000000000000000000000000000000000000000000000000000",
                2_000
            )
            .is_err());

        // Listing never exposes secrets or hashes.
        let listing = config.token_listing(5_000);
        assert_eq!(listing.len(), 2);
        let listing_json = serde_json::to_string(&listing).expect("listing json");
        assert!(!listing_json.contains(&secret));
        assert!(!listing_json.contains(&expiring));
        assert!(!listing_json.contains("sha256:"));
        let temp = listing
            .iter()
            .find(|token| token.label == "temp")
            .expect("temp listed");
        assert!(temp.expired);
        assert!(temp.write);
        assert_eq!(temp.snapshots, Vec::<u64>::new());

        // Revocation removes the record immediately.
        assert!(config.revoke_token("reader"));
        assert!(!config.revoke_token("reader"));
        assert!(matches!(
            config.resolve_token(&secret, 2_000),
            Err(TokenAuthError::Unauthorized)
        ));

        // Invalid labels, duplicate labels, past expiries, and `..`
        // prefixes are rejected.
        assert!(config
            .add_token("bad label", TokenScope::default(), None, 1_000)
            .is_err());
        assert!(config
            .add_token("temp", TokenScope::default(), None, 1_000)
            .is_err());
        assert!(config
            .add_token("past", TokenScope::default(), Some(1_000), 1_000)
            .is_err());
        assert!(config
            .add_token(
                "dots",
                TokenScope {
                    path_prefix: "docs/../secret".to_string(),
                    ..TokenScope::default()
                },
                None,
                1_000
            )
            .is_err());
    }

    #[test]
    fn constant_time_eq_matches_only_identical_bytes() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"tok", b"tok"));
        assert!(!constant_time_eq(b"tok", b"toK"));
        assert!(!constant_time_eq(b"tok", b"tok "));
        assert!(!constant_time_eq(b"", b"t"));
    }

    #[cfg(unix)]
    #[test]
    fn serve_config_save_uses_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("limnium-serve-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let path = dir.join(SERVE_CONFIG_FILE);
        let config = auth_config();
        config.save_file(&path).expect("save config");
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "serve.json carries bearer tokens and must be owner-only: {mode:o}"
        );
        let loaded = ServeConfig::load_file(&path).expect("load config");
        assert_eq!(
            loaded.host_for_token("tok-laptop").as_deref(),
            Some("laptop")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_config_tls_fields_are_optional_and_roundtrip() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("limnium-serve-tls-cfg-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        assert!(!ServeConfig::default().tls_enabled(), "plain HTTP default");
        assert!(
            !ServeConfig::default().mtls_enabled(),
            "mTLS off by default"
        );
        assert!(
            !ServeConfig::default().client_cert_required(),
            "client certificates not required by default"
        );

        let config = ServeConfig {
            tls_cert: Some(PathBuf::from("/etc/limnium/server.pem")),
            tls_key: Some(PathBuf::from("/etc/limnium/server-key.pem")),
            tls_client_ca: Some(PathBuf::from("/etc/limnium/client-ca.pem")),
            require_client_cert: true,
            ..ServeConfig::default()
        };
        assert!(config.tls_enabled(), "TLS configured");
        assert!(config.mtls_enabled(), "mTLS configured");
        assert!(config.client_cert_required(), "client cert required");
        config.save(&dir).expect("save config");
        let loaded = ServeConfig::load(&dir).expect("load config");
        assert_eq!(loaded.tls_cert, config.tls_cert);
        assert_eq!(loaded.tls_key, config.tls_key);
        assert_eq!(loaded.tls_client_ca, config.tls_client_ca);
        assert!(loaded.require_client_cert, "require_client_cert roundtrips");
        assert!(loaded.tls_enabled());
        assert!(loaded.mtls_enabled());

        // Existing serve.json files without TLS fields still load as
        // plain HTTP.
        fs::write(dir.join(SERVE_CONFIG_FILE), r#"{"hosts":{}}"#).expect("legacy config");
        let legacy = ServeConfig::load(&dir).expect("load legacy config");
        assert!(legacy.tls_cert.is_none(), "tls_cert defaults to None");
        assert!(legacy.tls_key.is_none(), "tls_key defaults to None");
        assert!(
            legacy.tls_client_ca.is_none(),
            "tls_client_ca defaults to None"
        );
        assert!(
            !legacy.require_client_cert,
            "require_client_cert defaults to false"
        );
        assert!(!legacy.tls_enabled(), "legacy config is plain HTTP");
        assert!(!legacy.mtls_enabled(), "legacy config has mTLS off");
        let _ = fs::remove_dir_all(&dir);
    }
}
