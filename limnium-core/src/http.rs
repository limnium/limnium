//! Minimal HTTP/1.1 client for the serve/agent/remote-restore path
//! (#30) and the S3/WebDAV provider transports (#89, #105) — blocking,
//! `Connection: close`, bearer auth and byte-range GETs.
//!
//! Both `http://` and `https://` endpoints are supported. HTTPS wraps
//! the TCP stream with rustls 0.23 and the pure-Rust `RustCrypto`
//! provider (`rustls-rustcrypto`), verifying the server certificate
//! against the OS native trust store (`rustls-native-certs`) with the endpoint
//! host as the TLS server name (SNI). There is no insecure-skip-verify
//! switch. [`ClientTlsOptions`] adds optional private/enterprise CA trust
//! anchors (`ca_file`) and a client certificate/key for mTLS endpoints
//! (validated before use). [`HttpClient::new_with_tls`] builds a client
//! with those options consistently; [`HttpClient::with_client_auth`] and
//! [`HttpClient::with_ca_file`] configure one option at a time.

use std::fmt::{self, Write as _};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::ratelimit::{RateLimiter, TransferDirection};

const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HEADER_LINE: usize = 64 * 1024;

/// A parsed `http://host[:port][/base]` or `https://host[:port][/base]`
/// endpoint. The default port is 80 for `http` and 443 for `https`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    https: bool,
    /// Value sent in the `Host` header.
    host_header: String,
    /// Host to connect to (IPv6 literals keep their brackets).
    connect_host: String,
    port: u16,
    /// Optional path prefix (no trailing slash, empty when none).
    base_path: String,
    /// TLS server name (SNI) derived from the host for `https://`.
    server_name: Option<ServerName<'static>>,
}

impl Endpoint {
    /// Parse an `http://` or `https://` endpoint URL.
    ///
    /// For `https://` the host must be a valid TLS server name
    /// (DNS name or IP address); malformed names are rejected here.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for malformed URLs, other
    /// schemes, or invalid TLS server names.
    pub fn parse(url: &str) -> Result<Self> {
        let trimmed = url.trim().trim_end_matches('/');
        let (https, rest) = if let Some(rest) = trimmed.strip_prefix("http://") {
            (false, rest)
        } else if let Some(rest) = trimmed.strip_prefix("https://") {
            (true, rest)
        } else {
            return Err(VaultError::Corrupt(format!(
                "not an http:// or https:// URL: {url}"
            )));
        };
        let (authority, base_path) = match rest.find('/') {
            Some(pos) => (&rest[..pos], rest[pos..].to_string()),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(VaultError::Corrupt(format!("URL has no host: {url}")));
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = parse_authority(authority, default_port)?;
        let host_header = if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let server_name = if https {
            let sni = host
                .strip_prefix('[')
                .and_then(|inner| inner.strip_suffix(']'))
                .unwrap_or(host.as_str());
            Some(ServerName::try_from(sni.to_string()).map_err(|error| {
                VaultError::Corrupt(format!("invalid TLS server name `{sni}` in {url}: {error}"))
            })?)
        } else {
            None
        };
        Ok(Self {
            https,
            host_header,
            connect_host: host,
            port,
            base_path,
            server_name,
        })
    }

    /// Join an endpoint-relative path (starting with `/`) with the
    /// endpoint's base path.
    #[must_use]
    pub fn path(&self, path: &str) -> String {
        if self.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{}", self.base_path, path)
        }
    }

    /// Value sent in the `Host` header (signed by S3 `SigV4`).
    #[must_use]
    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    /// Whether the endpoint URL carried a path prefix.
    #[must_use]
    pub fn has_base_path(&self) -> bool {
        !self.base_path.is_empty()
    }

    /// The endpoint's path prefix (empty when none, no trailing slash).
    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Whether this endpoint uses TLS (`https://`).
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.https
    }

    /// TCP port to connect to (80 for `http`, 443 for `https`).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Host to connect to (IPv6 literals keep their brackets).
    #[must_use]
    pub fn connect_host(&self) -> &str {
        &self.connect_host
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    // Bracketed IPv6 literal: [::1]:8080 or [::1].
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(VaultError::Corrupt(format!(
                "malformed IPv6 authority: {authority}"
            )));
        };
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| VaultError::Corrupt(format!("invalid port: {p}")))?,
            None => default_port,
        };
        return Ok((format!("[{host}]"), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(VaultError::Corrupt(format!("empty host in {authority}")));
            }
            let port = port
                .parse::<u16>()
                .map_err(|_| VaultError::Corrupt(format!("invalid port: {port}")))?;
            Ok((host.to_string(), port))
        }
        None => Ok((authority.to_string(), default_port)),
    }
}

/// One HTTP response (status, lowercased headers, body).
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Case-insensitive header lookup.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Body as lossy UTF-8 text.
    #[must_use]
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Map a non-success status to a readable [`VaultError`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] naming `context`, the status,
    /// and the response body.
    pub fn error_for_status(&self, context: &str) -> Result<()> {
        if (200..300).contains(&self.status) {
            return Ok(());
        }
        let body = self.body_text();
        let snippet: String = body.chars().take(240).collect();
        Err(VaultError::Corrupt(format!(
            "{context}: HTTP {} ({snippet})",
            self.status
        )))
    }
}

/// Client-side TLS options for `https://` endpoints.
///
/// * `ca_file` — optional PEM file with one or more CA certificates
///   trusted in addition to the OS native trust store (private or
///   enterprise CA).
/// * `client_cert` / `client_key` — optional PEM client certificate
///   chain (leaf first) and matching private key presented for mTLS;
///   both must be set together.
///
/// Paths are validated before use (readable, well-formed PEM, matching
/// key/certificate). Error messages name files and reasons only — never
/// key material. There is no insecure-skip-verify mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTlsOptions {
    /// PEM CA certificate(s) added to the client trust store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// PEM client certificate chain (leaf first) for mTLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    /// PEM private key matching `client_cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
    /// TLS key-exchange negotiation policy (#292): `compat` (default),
    /// `hybrid-preferred` (offer `X25519MLKEM768` first with classical
    /// fallback), or `hybrid-required` (require `X25519MLKEM768`,
    /// refuse downgrade). When unset, the `LIMNIUM_TLS_KX` environment
    /// variable applies, else `compat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx_policy: Option<crate::tls_pq::TlsKxPolicy>,
}

impl ClientTlsOptions {
    /// Whether no TLS option is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ca_file.is_none()
            && self.client_cert.is_none()
            && self.client_key.is_none()
            && self.kx_policy.is_none()
    }

    /// Require the client certificate and private key to be set together.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when only one of the pair is set.
    pub fn validate_pairing(&self) -> Result<()> {
        match (&self.client_cert, &self.client_key) {
            (Some(cert), None) => Err(VaultError::Corrupt(format!(
                "TLS client certificate and private key must be set together: \
                 no client private key for {}",
                cert.display()
            ))),
            (None, Some(key)) => Err(VaultError::Corrupt(format!(
                "TLS client certificate and private key must be set together: \
                 no client certificate for {}",
                key.display()
            ))),
            _ => Ok(()),
        }
    }

    /// Validate pairing and read/parse every configured file (CA trust
    /// anchors, client certificate chain, and key/certificate match).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] naming the offending file and
    /// reason (never key material).
    pub fn validate(&self) -> Result<()> {
        self.validate_pairing()?;
        if let Some(ca) = &self.ca_file {
            crate::tls::load_ca_certificates(ca, "TLS CA")?;
        }
        if let (Some(cert), Some(key)) = (&self.client_cert, &self.client_key) {
            crate::tls::load_client_auth(cert, key)?;
        }
        Ok(())
    }
}

/// Extra trust anchors installed for the test suite (doc-hidden, see
/// [`install_test_root_certificate`]).
static EXTRA_TLS_ROOTS: Mutex<Vec<CertificateDer<'static>>> = Mutex::new(Vec::new());

/// Cached client config built from the OS native roots plus any installed
/// extra anchors. Cleared whenever an extra anchor is installed.
static TLS_CONFIG_CACHE: Mutex<Option<Arc<ClientConfig>>> = Mutex::new(None);

fn build_root_store_with_ca(
    extra: &[CertificateDer<'static>],
    ca_file: Option<&Path>,
) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _invalid) = roots.add_parsable_certificates(native.certs);
    let mut custom_added = 0usize;
    if let Some(path) = ca_file {
        let certs = crate::tls::load_ca_certificates(path, "TLS CA")?;
        custom_added = certs.len();
        for cert in certs {
            roots.add(cert).map_err(|error| {
                VaultError::Corrupt(format!(
                    "invalid TLS CA certificate in {}: {error}",
                    path.display()
                ))
            })?;
        }
    }
    if added == 0 && extra.is_empty() && custom_added == 0 {
        return Err(VaultError::Corrupt(format!(
            "no usable native TLS root certificates found ({} load error(s)); \
             install/update the OS trust store or pass a custom CA PEM file",
            native.errors.len()
        )));
    }
    for cert in extra {
        roots.add(cert.clone()).map_err(|error| {
            VaultError::Corrupt(format!("invalid extra TLS root certificate: {error}"))
        })?;
    }
    Ok(roots)
}

fn build_tls_config(extra: &[CertificateDer<'static>]) -> Result<Arc<ClientConfig>> {
    build_tls_config_with(extra, &ClientTlsOptions::default())
}

fn build_tls_config_with(
    extra: &[CertificateDer<'static>],
    options: &ClientTlsOptions,
) -> Result<Arc<ClientConfig>> {
    options.validate_pairing()?;
    let client_auth = match (&options.client_cert, &options.client_key) {
        (Some(cert), Some(key)) => Some(crate::tls::load_client_auth(cert, key)?),
        _ => None,
    };
    let roots = build_root_store_with_ca(extra, options.ca_file.as_deref())?;
    let policy = effective_kx_policy(options)?;
    let provider = crate::tls_pq::provider_for_policy(policy);
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| VaultError::Corrupt(format!("TLS client config: {error}")))?
        .with_root_certificates(roots);
    let config = match client_auth {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key).map_err(|error| {
            VaultError::Corrupt(format!(
                "invalid TLS client certificate/key ({} / {}): {error}",
                options
                    .client_cert
                    .as_ref()
                    .map_or_else(|| "<none>".to_string(), |path| path.display().to_string()),
                options
                    .client_key
                    .as_ref()
                    .map_or_else(|| "<none>".to_string(), |path| path.display().to_string())
            ))
        })?,
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

fn effective_kx_policy(options: &ClientTlsOptions) -> Result<crate::tls_pq::TlsKxPolicy> {
    match options.kx_policy {
        Some(policy) => Ok(policy),
        None => crate::tls_pq::TlsKxPolicy::resolve(None),
    }
}

fn tls_for_endpoint(
    endpoint: &Endpoint,
    options: &ClientTlsOptions,
) -> Result<Option<Arc<ClientConfig>>> {
    if !endpoint.is_https() {
        if let Some(cert) = &options.client_cert {
            return Err(VaultError::Corrupt(format!(
                "TLS client certificate {} requires an https:// endpoint (got {})",
                cert.display(),
                endpoint.host_header
            )));
        }
        if let Some(key) = &options.client_key {
            return Err(VaultError::Corrupt(format!(
                "TLS client private key {} requires an https:// endpoint (got {})",
                key.display(),
                endpoint.host_header
            )));
        }
        if let Some(ca) = &options.ca_file {
            return Err(VaultError::Corrupt(format!(
                "TLS CA file {} requires an https:// endpoint (got {})",
                ca.display(),
                endpoint.host_header
            )));
        }
        return Ok(None);
    }
    if options.is_empty() {
        return Ok(Some(default_tls_config()?));
    }
    let extra = EXTRA_TLS_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Ok(Some(build_tls_config_with(&extra, options)?))
}

fn default_tls_config() -> Result<Arc<ClientConfig>> {
    let mut cache = TLS_CONFIG_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(config) = cache.as_ref() {
        return Ok(Arc::clone(config));
    }
    let extra = EXTRA_TLS_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let config = build_tls_config(&extra)?;
    *cache = Some(Arc::clone(&config));
    Ok(config)
}

/// Test-only trust extension: add a DER-encoded CA certificate to the
/// process-wide TLS root store in addition to the OS native roots. Verification stays on — this only adds a trust anchor.
///
/// Hidden from the documented API: the integration test suite uses it
/// so the local TLS mock server (self-signed test CA) is trusted.
/// There is no insecure-skip-verify mode and production callers never
/// call this.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the certificate is not a valid
/// trust anchor.
#[doc(hidden)]
pub fn install_test_root_certificate(cert_der: &[u8]) -> Result<()> {
    {
        let mut extra = EXTRA_TLS_ROOTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cert = CertificateDer::from(cert_der.to_vec());
        if !extra.contains(&cert) {
            extra.push(cert);
        }
    }
    let extra = EXTRA_TLS_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let config = build_tls_config(&extra)?;
    let mut cache = TLS_CONFIG_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *cache = Some(config);
    Ok(())
}

/// Build a rustls client configuration for a non-HTTP transport (the
/// database backup clients, #302) with the same trust store, optional CA
/// file, and optional mTLS client certificate as the HTTP client —
/// including any test-only anchors installed with
/// [`install_test_root_certificate`]. Server verification is always on;
/// there is no insecure-skip-verify mode.
pub(crate) fn client_tls_config(options: &ClientTlsOptions) -> Result<Arc<ClientConfig>> {
    let extra = EXTRA_TLS_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    build_tls_config_with(&extra, options)
}

/// Derive a TLS server name (SNI + certificate name verification) from a
/// host string; IPv6 literals keep their brackets in URLs but not here.
pub(crate) fn tls_server_name(host: &str) -> Result<ServerName<'static>> {
    let sni = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    ServerName::try_from(sni.to_string())
        .map_err(|error| VaultError::Corrupt(format!("invalid TLS server name `{sni}`: {error}")))
}

/// One connected transport: plain TCP or a rustls TLS session.
enum HttpStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// Blocking HTTP/1.1 client bound to one endpoint plus optional bearer
/// token. Counts response body bytes and requests issued.
#[derive(Clone)]
pub struct HttpClient {
    endpoint: Endpoint,
    token: Option<String>,
    bytes_in: Arc<AtomicU64>,
    requests: Arc<AtomicU64>,
    limiter: Option<Arc<RateLimiter>>,
    timeout: Duration,
    /// TLS client config for `https://` endpoints (None for `http://`).
    tls: Option<Arc<ClientConfig>>,
    /// Client TLS options last applied to this client.
    tls_options: ClientTlsOptions,
    /// Key-exchange group negotiated on the most recent TLS connection
    /// (negotiation reporting; `None` before the first handshake).
    last_negotiated_kx: Arc<std::sync::Mutex<Option<String>>>,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("bytes_in", &self.bytes_in.load(Ordering::Relaxed))
            .field("requests", &self.requests.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl HttpClient {
    /// Create a client for `url` (`http://` or `https://` host with
    /// optional `:port` and `/base` path).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when the URL is malformed or
    /// uses an unsupported scheme, or when the TLS client config cannot
    /// be built.
    pub fn new(url: &str, token: Option<String>) -> Result<Self> {
        Self::new_with_tls(url, token, &ClientTlsOptions::default())
    }

    /// Create a client for `url` with optional client TLS options
    /// (custom CA trust anchors and/or an mTLS client certificate/key).
    ///
    /// This is the single helper used by `agent`, remote restore, serve
    /// target pairing, and HTTP provider endpoints so TLS options are
    /// applied consistently. Options that are configured require an
    /// `https://` endpoint and are validated before the client is
    /// returned.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when the URL is malformed or
    /// uses an unsupported scheme, when TLS options are supplied for an
    /// `http://` endpoint, when client cert/key are not set together, or
    /// when any configured CA/certificate/key file is unreadable,
    /// malformed, or mismatched.
    pub fn new_with_tls(url: &str, token: Option<String>, tls: &ClientTlsOptions) -> Result<Self> {
        let endpoint = Endpoint::parse(url)?;
        let tls_config = tls_for_endpoint(&endpoint, tls)?;
        Ok(Self {
            endpoint,
            token,
            bytes_in: Arc::new(AtomicU64::new(0)),
            requests: Arc::new(AtomicU64::new(0)),
            limiter: None,
            timeout: HTTP_TIMEOUT,
            tls: tls_config,
            tls_options: tls.clone(),
            last_negotiated_kx: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Replace the client TLS options (custom CA trust anchors and/or an
    /// mTLS client certificate/key). An empty option set keeps the
    /// default OS-trust-store configuration.
    ///
    /// # Errors
    ///
    /// Same as [`HttpClient::new_with_tls`].
    pub fn with_tls_options(mut self, tls: &ClientTlsOptions) -> Result<Self> {
        self.tls = tls_for_endpoint(&self.endpoint, tls)?;
        self.tls_options = tls.clone();
        Ok(self)
    }

    /// Key-exchange group negotiated on the most recent TLS connection
    /// (`"X25519MLKEM768"`, `"X25519"`, ...); `None` before the first
    /// TLS handshake or for plain HTTP clients.
    #[must_use]
    pub fn negotiated_kx(&self) -> Option<String> {
        self.last_negotiated_kx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Override the connect/read/write timeout (default 60 s).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Present a client certificate to an `https://` endpoint (mTLS).
    ///
    /// `cert_path` is a PEM certificate chain (leaf first) and
    /// `key_path` is exactly one PEM private key (`PKCS#8`, `PKCS#1`, or
    /// `SEC1`) matching the leaf certificate. Both files are validated
    /// before the client is used (including the key/certificate match);
    /// errors name files and reasons only and never include key
    /// material. Server verification stays on — the client certificate
    /// is additive, never a replacement for trust-store verification.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when the endpoint is not
    /// `https://`, or when the certificate/key files are unreadable,
    /// malformed, encrypted, or mismatched.
    pub fn with_client_auth(mut self, cert_path: &Path, key_path: &Path) -> Result<Self> {
        let mut tls = self.tls_options.clone();
        tls.client_cert = Some(cert_path.to_path_buf());
        tls.client_key = Some(key_path.to_path_buf());
        self.tls = tls_for_endpoint(&self.endpoint, &tls)?;
        self.tls_options = tls;
        Ok(self)
    }

    /// Trust extra CA certificate(s) from a PEM file in addition to the
    /// OS native trust store (private/enterprise CA for `https://`
    /// endpoints).
    ///
    /// The file may hold one or more PEM `CERTIFICATE` blocks; it is
    /// validated before use (readable, well-formed PEM, valid trust
    /// anchor). Error messages name the file and reason only. Server
    /// verification stays on — this only adds a trust anchor.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when the endpoint is not
    /// `https://`, or when the CA file is unreadable, empty, or
    /// malformed.
    pub fn with_ca_file(mut self, ca_path: &Path) -> Result<Self> {
        let mut tls = self.tls_options.clone();
        tls.ca_file = Some(ca_path.to_path_buf());
        self.tls = tls_for_endpoint(&self.endpoint, &tls)?;
        self.tls_options = tls;
        Ok(self)
    }

    fn connect(&self) -> Result<HttpStream> {
        let endpoint = &self.endpoint;
        let target = format!("{}:{}", endpoint.connect_host, endpoint.port);
        let addr = target
            .to_socket_addrs()
            .map_err(|e| VaultError::Corrupt(format!("resolve {target}: {e}")))?
            .next()
            .ok_or_else(|| VaultError::Corrupt(format!("cannot resolve {target}")))?;
        let mut tcp = TcpStream::connect_timeout(&addr, self.timeout)?;
        tcp.set_read_timeout(Some(self.timeout))?;
        tcp.set_write_timeout(Some(self.timeout))?;
        if !endpoint.is_https() {
            return Ok(HttpStream::Plain(tcp));
        }
        let config = self.tls.as_ref().ok_or_else(|| {
            VaultError::Corrupt(format!(
                "missing TLS client config for {}",
                endpoint.host_header
            ))
        })?;
        let server_name = endpoint.server_name.clone().ok_or_else(|| {
            VaultError::Corrupt(format!(
                "missing TLS server name for {}",
                endpoint.host_header
            ))
        })?;
        let mut conn = ClientConnection::new(Arc::clone(config), server_name).map_err(|error| {
            VaultError::Corrupt(format!("TLS client for {}: {error}", endpoint.host_header))
        })?;
        conn.complete_io(&mut tcp).map_err(|error| {
            VaultError::Io(io::Error::new(
                error.kind(),
                format!("TLS handshake with {}: {error}", endpoint.host_header),
            ))
        })?;
        let policy = effective_kx_policy(&self.tls_options)?;
        let negotiated =
            crate::tls_pq::enforce_negotiated_policy(&conn, policy).map_err(|error| {
                VaultError::Corrupt(format!("TLS with {}: {error}", endpoint.host_header))
            })?;
        *self
            .last_negotiated_kx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(negotiated);
        Ok(HttpStream::Tls(Box::new(rustls::StreamOwned::new(
            conn, tcp,
        ))))
    }

    /// Attach shared upload/download rate limits and pause windows
    /// (#97); request bodies and response bodies are throttled in
    /// streaming chunks against the same limiter.
    #[must_use]
    pub fn with_limiter(mut self, limiter: Arc<RateLimiter>) -> Self {
        self.limiter = Some(limiter);
        self
    }

    /// Total response body bytes received so far.
    #[must_use]
    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    /// Total HTTP requests issued so far.
    #[must_use]
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// Simple GET.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn get(&self, path: &str) -> Result<HttpResponse> {
        self.request("GET", path, &[], None)
    }

    /// Ranged GET: `Range: bytes=start-end` (inclusive).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn get_range(&self, path: &str, start: u64, end_inclusive: u64) -> Result<HttpResponse> {
        let headers = vec![(
            "Range".to_string(),
            format!("bytes={start}-{end_inclusive}"),
        )];
        self.request("GET", path, &headers, None)
    }

    /// PUT with a body.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn put(
        &self,
        path: &str,
        body: &[u8],
        headers: &[(String, String)],
    ) -> Result<HttpResponse> {
        self.request("PUT", path, headers, Some(body))
    }

    /// PATCH with a body (used for resumable upload chunks, #249).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn patch(
        &self,
        path: &str,
        body: &[u8],
        headers: &[(String, String)],
    ) -> Result<HttpResponse> {
        self.request("PATCH", path, headers, Some(body))
    }

    /// POST a JSON body.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn post_json(&self, path: &str, body: &[u8]) -> Result<HttpResponse> {
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        self.request("POST", path, &headers, Some(body))
    }

    /// Generic request with explicit method, headers, and optional body
    /// (used by the S3 transport for signed DELETE/HEAD/POST calls).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        self.request_raw(method, path, headers, body)
    }

    /// Send an arbitrary HTTP method (`PROPFIND`, `OPTIONS`, …) with
    /// optional headers and body. Used by the `WebDAV` integration tests
    /// and read-only clients.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn request_raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        self.request(method, path, headers, body)
    }

    /// POST a JSON body to the endpoint's own path (the base path
    /// carried by the URL, or `/`). Webhook delivery uses this because
    /// the full destination path is part of the configured URL (#91).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on connection, protocol, or I/O failure.
    pub fn post_json_endpoint(&self, body: &[u8]) -> Result<HttpResponse> {
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        self.request("POST", "", &headers, Some(body))
    }

    /// POST a JSON body and consume a `text/event-stream` (SSE)
    /// response incrementally. Sends `Accept: text/event-stream`, reads
    /// the response headers, then decodes the body (chunked transfer
    /// encoding, `Content-Length`, or EOF) delivering each complete SSE
    /// event's joined `data:` payload to `on_event` as bytes arrive — the
    /// stream is never buffered whole first. CRLF and LF line endings,
    /// multi-line `data:` fields (joined with `\n`), and comments/other
    /// fields (ignored) are handled. `data: [DONE]` terminates the
    /// stream and is not delivered.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for a non-2xx status (status plus
    /// a bounded, token-redacted body snippet), malformed chunked
    /// framing, or an over-long SSE line; [`VaultError::Io`] for
    /// connection, read, timeout, or truncated-body failures. The
    /// existing non-streaming methods are unchanged.
    #[allow(clippy::too_many_lines)]
    pub fn post_json_sse(
        &self,
        path: &str,
        body: &[u8],
        on_event: &mut dyn FnMut(&str),
    ) -> Result<()> {
        let mut stream = self.connect()?;
        let mut target_path = self.endpoint.path(path);
        if target_path.is_empty() {
            target_path.push('/');
        }
        let mut head = format!(
            "POST {target_path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: limnium/{}\r\n\
             Connection: close\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n",
            self.endpoint.host_header,
            env!("CARGO_PKG_VERSION"),
            body.len()
        );
        if let Some(token) = &self.token {
            let _ = write!(head, "Authorization: Bearer {token}\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())?;
        if let Some(limiter) = &self.limiter {
            for chunk in body.chunks(limiter.io_chunk_bytes()) {
                limiter.throttle(TransferDirection::Upload, chunk.len() as u64);
                stream.write_all(chunk)?;
            }
        } else {
            stream.write_all(body)?;
        }
        stream.flush()?;

        self.requests.fetch_add(1, Ordering::Relaxed);
        let mut reader = BufReader::new(stream);
        let (status, headers) = read_status_and_headers(&mut reader)?;
        if !(200..300).contains(&status) {
            let body_bytes = read_bounded_error_body(&mut reader, &headers)?;
            let text = String::from_utf8_lossy(&body_bytes).into_owned();
            let text = match &self.token {
                Some(token) if !token.is_empty() => text.replace(token, "<redacted>"),
                _ => text,
            };
            let snippet: String = text
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(240)
                .collect();
            return Err(VaultError::Corrupt(format!(
                "HTTP {status}: {}",
                snippet.trim()
            )));
        }
        let chunked = headers
            .iter()
            .find(|(k, _)| k == "transfer-encoding")
            .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("chunked"));
        let content_length = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse::<u64>().ok());
        let mut decoder = SseDecoder::new();
        let mut bytes_in = 0u64;
        if chunked {
            loop {
                if decoder.is_done() {
                    break;
                }
                let mut line = String::new();
                if reader.read_line(&mut line)? == 0 {
                    return Err(VaultError::Corrupt(
                        "chunked SSE body truncated mid-size".to_string(),
                    ));
                }
                let size_text = line.trim().split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                    VaultError::Corrupt(format!("invalid chunk size: {size_text:?}"))
                })?;
                if size == 0 {
                    loop {
                        let mut tail = String::new();
                        let n = reader.read_line(&mut tail)?;
                        if n == 0 || tail.trim().is_empty() {
                            break;
                        }
                    }
                    break;
                }
                let mut remaining = size;
                let mut buf = [0u8; 8192];
                while remaining > 0 {
                    let step = remaining.min(buf.len());
                    if let Some(limiter) = &self.limiter {
                        limiter.throttle(TransferDirection::Download, step as u64);
                    }
                    reader.read_exact(&mut buf[..step])?;
                    remaining -= step;
                    bytes_in += step as u64;
                    decoder.feed(&buf[..step], on_event)?;
                    if decoder.is_done() {
                        break;
                    }
                }
                if decoder.is_done() {
                    break;
                }
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf)?;
            }
        } else if let Some(mut remaining) = content_length {
            let mut buf = [0u8; 8192];
            while remaining > 0 && !decoder.is_done() {
                let step = remaining.min(buf.len() as u64) as usize;
                if let Some(limiter) = &self.limiter {
                    limiter.throttle(TransferDirection::Download, step as u64);
                }
                reader.read_exact(&mut buf[..step])?;
                remaining -= step as u64;
                bytes_in += step as u64;
                decoder.feed(&buf[..step], on_event)?;
            }
        } else {
            let mut buf = [0u8; 8192];
            loop {
                if decoder.is_done() {
                    break;
                }
                let read = reader.read(&mut buf)?;
                if read == 0 {
                    break;
                }
                if let Some(limiter) = &self.limiter {
                    limiter.throttle(TransferDirection::Download, read as u64);
                }
                bytes_in += read as u64;
                decoder.feed(&buf[..read], on_event)?;
            }
        }
        if !decoder.is_done() {
            decoder.finish(on_event)?;
        }
        self.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        Ok(())
    }

    /// Value sent in the `Host` header for this endpoint.
    #[must_use]
    pub fn host_header(&self) -> &str {
        self.endpoint.host_header()
    }

    /// Whether the endpoint URL carried a path prefix.
    #[must_use]
    pub fn has_base_path(&self) -> bool {
        self.endpoint.has_base_path()
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let mut stream = self.connect()?;

        let mut target_path = self.endpoint.path(path);
        if target_path.is_empty() {
            target_path.push('/');
        }
        let mut head = format!(
            "{method} {target_path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: limnium/{}\r\n\
             Connection: close\r\nAccept: */*\r\n",
            self.endpoint.host_header,
            env!("CARGO_PKG_VERSION"),
        );
        if let Some(token) = &self.token {
            let _ = write!(head, "Authorization: Bearer {token}\r\n");
        }
        if let Some(body) = body {
            let _ = write!(head, "Content-Length: {}\r\n", body.len());
        }
        for (name, value) in headers {
            let _ = write!(head, "{name}: {value}\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())?;
        if let Some(body) = body {
            if let Some(limiter) = &self.limiter {
                for chunk in body.chunks(limiter.io_chunk_bytes()) {
                    limiter.throttle(TransferDirection::Upload, chunk.len() as u64);
                    stream.write_all(chunk)?;
                }
            } else {
                stream.write_all(body)?;
            }
        }
        stream.flush()?;

        self.requests.fetch_add(1, Ordering::Relaxed);
        let mut reader = BufReader::new(stream);
        let response = read_response(
            &mut reader,
            self.limiter.as_deref(),
            method.eq_ignore_ascii_case("HEAD"),
        )?;
        self.bytes_in
            .fetch_add(response.body.len() as u64, Ordering::Relaxed);
        Ok(response)
    }
}

pub(crate) fn read_status_and_headers(
    reader: &mut impl BufRead,
) -> Result<(u16, Vec<(String, String)>)> {
    let mut status_line = String::new();
    if reader.read_line(&mut status_line)? == 0 {
        return Err(VaultError::Corrupt(
            "server closed the connection without a response".to_string(),
        ));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| VaultError::Corrupt(format!("malformed status line: {status_line:?}")))?;

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(VaultError::Corrupt(
                "response truncated mid-headers".to_string(),
            ));
        }
        if line.len() > MAX_HEADER_LINE {
            return Err(VaultError::Corrupt(
                "response header line too long".to_string(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Ok((status, headers))
}

/// Read at most a bounded prefix of an error response body for a
/// diagnostic snippet (same framing rules as a normal response).
fn read_bounded_error_body(
    reader: &mut impl BufRead,
    headers: &[(String, String)],
) -> Result<Vec<u8>> {
    const MAX_ERROR_BODY: usize = 4096;
    let header = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let chunked =
        header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        let mut out = Vec::new();
        while out.len() < MAX_ERROR_BODY {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let size_text = line.trim().split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(size_text, 16) else {
                break;
            };
            if size == 0 {
                break;
            }
            let take = size.min(MAX_ERROR_BODY - out.len());
            let mut chunk = vec![0u8; take];
            if reader.read_exact(&mut chunk).is_err() {
                break;
            }
            out.extend_from_slice(&chunk);
            if take < size {
                break;
            }
            let mut crlf = [0u8; 2];
            if reader.read_exact(&mut crlf).is_err() {
                break;
            }
        }
        Ok(out)
    } else if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        let take = len.min(MAX_ERROR_BODY);
        let mut buf = vec![0u8; take];
        let mut filled = 0usize;
        while filled < take {
            let read = reader.read(&mut buf[filled..])?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        buf.truncate(filled);
        Ok(buf)
    } else {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        while out.len() < MAX_ERROR_BODY {
            let want = (MAX_ERROR_BODY - out.len()).min(buf.len());
            let read = reader.read(&mut buf[..want])?;
            if read == 0 {
                break;
            }
            out.extend_from_slice(&buf[..read]);
        }
        Ok(out)
    }
}

const MAX_SSE_LINE: usize = 1024 * 1024;

/// Incremental SSE line/event decoder. Bytes are fed as they are read;
/// complete `data:` events are dispatched immediately, never buffered
/// as a whole body.
struct SseDecoder {
    line: Vec<u8>,
    data: Vec<String>,
    done: bool,
}

impl SseDecoder {
    fn new() -> Self {
        Self {
            line: Vec::new(),
            data: Vec::new(),
            done: false,
        }
    }

    fn is_done(&self) -> bool {
        self.done
    }

    fn feed(&mut self, bytes: &[u8], on_event: &mut dyn FnMut(&str)) -> Result<()> {
        for &byte in bytes {
            if self.done {
                break;
            }
            if byte == b'\n' {
                let line = std::mem::take(&mut self.line);
                self.process_line(line, on_event)?;
            } else {
                if self.line.len() >= MAX_SSE_LINE {
                    return Err(VaultError::Corrupt(format!(
                        "SSE line exceeds {MAX_SSE_LINE} bytes"
                    )));
                }
                self.line.push(byte);
            }
        }
        Ok(())
    }

    /// Flush a trailing line without a newline and any pending event at
    /// a clean EOF.
    fn finish(&mut self, on_event: &mut dyn FnMut(&str)) -> Result<()> {
        if self.done {
            return Ok(());
        }
        if !self.line.is_empty() {
            let line = std::mem::take(&mut self.line);
            self.process_line(line, on_event)?;
        }
        if !self.done && !self.data.is_empty() {
            let payload = self.data.join("\n");
            self.data.clear();
            if payload.trim() == "[DONE]" {
                self.done = true;
            } else {
                on_event(&payload);
            }
        }
        Ok(())
    }

    fn process_line(&mut self, mut raw: Vec<u8>, on_event: &mut dyn FnMut(&str)) -> Result<()> {
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
        let line = String::from_utf8_lossy(&raw).into_owned();
        if line.is_empty() {
            if !self.data.is_empty() {
                let payload = self.data.join("\n");
                self.data.clear();
                if payload.trim() == "[DONE]" {
                    self.done = true;
                } else {
                    on_event(&payload);
                }
            }
            return Ok(());
        }
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.find(':') {
            Some(pos) => (&line[..pos], &line[pos + 1..]),
            None => (line.as_str(), ""),
        };
        if field == "data" {
            let value = value.strip_prefix(' ').unwrap_or(value);
            if self.data.len() >= 1024 {
                return Err(VaultError::Corrupt(
                    "SSE event has too many data lines".to_string(),
                ));
            }
            self.data.push(value.to_string());
        }
        Ok(())
    }
}

fn read_response(
    reader: &mut impl BufRead,
    limiter: Option<&RateLimiter>,
    head_only: bool,
) -> Result<HttpResponse> {
    let (status, headers) = read_status_and_headers(reader)?;

    let header = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let chunked =
        header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if head_only {
        // HEAD responses carry Content-Length but never a body.
        Vec::new()
    } else if chunked {
        if let Some(limiter) = limiter {
            read_chunked_body_with(
                reader,
                &mut |size| {
                    limiter.throttle(TransferDirection::Download, size as u64);
                },
                None,
            )?
        } else {
            read_chunked_body(reader)?
        }
    } else if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        if let Some(limiter) = limiter {
            let mut buf = vec![0u8; len];
            let mut filled = 0;
            let step_cap = limiter.io_chunk_bytes();
            while filled < len {
                let step = (len - filled).min(step_cap);
                limiter.throttle(TransferDirection::Download, step as u64);
                reader.read_exact(&mut buf[filled..filled + step])?;
                filled += step;
            }
            buf
        } else {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            buf
        }
    } else if let Some(limiter) = limiter {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let read = reader.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            limiter.throttle(TransferDirection::Download, read as u64);
            buf.extend_from_slice(&chunk[..read]);
        }
        buf
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;
        buf
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Read a chunked HTTP body from a buffered reader (shared by the
/// client and the server's chunked PUT support).
///
/// # Errors
///
/// Propagates I/O errors and rejects malformed chunk sizes.
pub(crate) fn read_chunked_body<R: BufRead>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    read_chunked_body_with(reader, &mut |_| {}, None)
}

/// Like [`read_chunked_body`], refusing bodies larger than `limit`
/// before allocating the oversized chunk.
pub(crate) fn read_chunked_body_limited<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    read_chunked_body_with(reader, &mut |_| {}, Some(limit))
}

fn read_chunked_body_with<R: BufRead>(
    reader: &mut R,
    on_chunk: &mut dyn FnMut(usize),
    limit: Option<usize>,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "chunked body truncated mid-size",
            ));
        }
        let size_text = line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid chunk size: {size_text:?}"),
            )
        })?;
        if size == 0 {
            // Trailing headers (read until the terminating empty line).
            loop {
                let mut tail = String::new();
                let n = reader.read_line(&mut tail)?;
                if n == 0 || tail.trim().is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        if let Some(limit) = limit {
            if out.len().saturating_add(size) > limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request body too large",
                ));
            }
        }
        let mut chunk = vec![0u8; size];
        on_chunk(size);
        reader.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parse_host_and_port() {
        let ep = Endpoint::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(ep.connect_host, "127.0.0.1");
        assert_eq!(ep.port, 8080);
        assert_eq!(ep.host_header, "127.0.0.1:8080");
        assert_eq!(ep.path("/slabs/x"), "/slabs/x");
    }

    #[test]
    fn endpoint_parse_default_port_and_base_path() {
        let ep = Endpoint::parse("http://example.com/base/").unwrap();
        assert_eq!(ep.port, 80);
        assert_eq!(ep.host_header, "example.com");
        assert_eq!(ep.path("/catalog"), "/base/catalog");
    }

    #[test]
    fn endpoint_parse_https_default_port_and_base_path() {
        let ep = Endpoint::parse("https://example.com/base/").unwrap();
        assert!(ep.is_https(), "https scheme");
        assert_eq!(ep.port(), 443);
        assert_eq!(ep.connect_host(), "example.com");
        assert_eq!(ep.host_header(), "example.com");
        assert_eq!(ep.path("/catalog"), "/base/catalog");
        assert_eq!(
            ep.server_name,
            Some(ServerName::try_from("example.com".to_string()).unwrap())
        );
    }

    #[test]
    fn endpoint_parse_https_explicit_port_and_ipv6() {
        let ep = Endpoint::parse("https://example.com:8443/slabs").unwrap();
        assert!(ep.is_https(), "https scheme");
        assert_eq!(ep.port(), 8443);
        assert_eq!(ep.host_header(), "example.com:8443");

        let ipv6 = Endpoint::parse("https://[::1]:9443/x").unwrap();
        assert_eq!(ipv6.port(), 9443);
        assert_eq!(ipv6.connect_host(), "[::1]");
        assert_eq!(ipv6.host_header(), "[::1]:9443");
        assert_eq!(
            ipv6.server_name,
            Some(ServerName::try_from("::1".to_string()).unwrap())
        );
    }

    #[test]
    fn endpoint_rejects_invalid_tls_server_name() {
        let err = Endpoint::parse("https://-bad.example").unwrap_err();
        assert!(err.to_string().contains("TLS server name"), "{err}");
    }

    #[test]
    fn endpoint_parse_http_has_no_tls_server_name() {
        let ep = Endpoint::parse("http://example.com").unwrap();
        assert!(!ep.is_https(), "plain http");
        assert!(ep.server_name.is_none(), "no TLS server name for http");
        assert_eq!(ep.port(), 80);
    }

    #[test]
    fn endpoint_rejects_other_schemes() {
        assert!(Endpoint::parse("file:///tmp/x").is_err());
        assert!(Endpoint::parse("ftp://example.com").is_err());
    }

    #[test]
    fn client_auth_requires_https_and_validates_files() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-http-client-auth-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cert = dir.join("client.pem");
        let key = dir.join("client-key.pem");
        let other_key = dir.join("client-2-key.pem");
        std::fs::write(&cert, include_str!("../tests/fixtures/tls/client.pem"))
            .expect("client cert");
        std::fs::write(&key, include_str!("../tests/fixtures/tls/client-key.pem"))
            .expect("client key");
        std::fs::write(
            &other_key,
            include_str!("../tests/fixtures/tls/client-2-key.pem"),
        )
        .expect("other key");

        let plain = HttpClient::new("http://localhost:8080", None).expect("plain client");
        let error = plain
            .with_client_auth(&cert, &key)
            .expect_err("http:// endpoint rejects client auth")
            .to_string();
        assert!(
            error.contains("requires an https:// endpoint"),
            "client auth on plain HTTP error: {error}"
        );

        // Trust the static test CA so building the https client config
        // succeeds even on hosts with an empty native trust store.
        install_test_root_certificate(include_bytes!("../tests/fixtures/tls/ca.der"))
            .expect("install test root");
        let https = HttpClient::new("https://localhost:1", None).expect("https client");
        let configured = https
            .with_client_auth(&cert, &key)
            .expect("valid client certificate/key accepted");
        assert!(
            configured.tls.is_some(),
            "client TLS config installed for HTTPS"
        );

        let error = HttpClient::new("https://localhost:1", None)
            .expect("https client")
            .with_client_auth(&cert, &other_key)
            .expect_err("mismatched client key rejected")
            .to_string();
        assert!(
            error.contains("TLS client private key")
                && error.contains("does not match the certificate"),
            "client key mismatch error: {error}"
        );

        let missing = dir.join("missing-key.pem");
        let error = HttpClient::new("https://localhost:1", None)
            .expect("https client")
            .with_client_auth(&cert, &missing)
            .expect_err("missing client key rejected")
            .to_string();
        assert!(
            error.contains("cannot read TLS client private key file"),
            "missing client key error: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pem_block(label: &str, der: &[u8]) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
            out.push('\n');
        }
        out.push_str("-----END ");
        out.push_str(label);
        out.push_str("-----\n");
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn client_tls_options_validate_pairing_files_and_custom_ca() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-http-tls-options-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        install_test_root_certificate(include_bytes!("../tests/fixtures/tls/ca.der"))
            .expect("install test root");
        let cert = dir.join("client.pem");
        let key = dir.join("client-key.pem");
        let other_key = dir.join("client-2-key.pem");
        let ca = dir.join("ca.pem");
        std::fs::write(&cert, include_str!("../tests/fixtures/tls/client.pem"))
            .expect("client cert");
        std::fs::write(&key, include_str!("../tests/fixtures/tls/client-key.pem"))
            .expect("client key");
        std::fs::write(
            &other_key,
            include_str!("../tests/fixtures/tls/client-2-key.pem"),
        )
        .expect("other key");
        std::fs::write(
            &ca,
            pem_block(
                "CERTIFICATE",
                include_bytes!("../tests/fixtures/tls/ca.der"),
            ),
        )
        .expect("ca pem");

        let valid = ClientTlsOptions {
            ca_file: Some(ca.clone()),
            client_cert: Some(cert.clone()),
            client_key: Some(key.clone()),
            kx_policy: None,
        };
        valid.validate().expect("valid TLS options");
        assert!(!valid.is_empty(), "configured options are non-empty");

        let only_cert = ClientTlsOptions {
            client_cert: Some(cert.clone()),
            ..ClientTlsOptions::default()
        };
        let error = only_cert
            .validate()
            .expect_err("certificate without key rejected")
            .to_string();
        assert!(
            error.contains("must be set together"),
            "pairing error: {error}"
        );
        let only_key = ClientTlsOptions {
            client_key: Some(key.clone()),
            ..ClientTlsOptions::default()
        };
        let error = only_key
            .validate()
            .expect_err("key without certificate rejected")
            .to_string();
        assert!(
            error.contains("must be set together"),
            "pairing error: {error}"
        );

        let missing_ca = ClientTlsOptions {
            ca_file: Some(dir.join("missing-ca.pem")),
            ..ClientTlsOptions::default()
        };
        let error = missing_ca
            .validate()
            .expect_err("missing CA file rejected")
            .to_string();
        assert!(
            error.contains("cannot read TLS CA file") && error.contains("missing-ca.pem"),
            "missing CA error: {error}"
        );
        let bad_ca = dir.join("bad-ca.pem");
        std::fs::write(&bad_ca, "not pem\n").expect("bad ca");
        let error = ClientTlsOptions {
            ca_file: Some(bad_ca),
            ..ClientTlsOptions::default()
        }
        .validate()
        .expect_err("non-PEM CA rejected")
        .to_string();
        assert!(
            error.contains("no CERTIFICATE PEM block found"),
            "bad CA PEM error: {error}"
        );
        let invalid_ca = dir.join("invalid-ca.pem");
        std::fs::write(&invalid_ca, pem_block("CERTIFICATE", b"not-a-certificate"))
            .expect("invalid ca");
        let error = ClientTlsOptions {
            ca_file: Some(invalid_ca),
            ..ClientTlsOptions::default()
        }
        .validate()
        .expect_err("invalid CA DER rejected")
        .to_string();
        assert!(
            error.contains("invalid TLS CA certificate"),
            "invalid CA DER error: {error}"
        );
        let mismatch = ClientTlsOptions {
            client_cert: Some(cert.clone()),
            client_key: Some(other_key),
            ..ClientTlsOptions::default()
        };
        let error = mismatch
            .validate()
            .expect_err("mismatched key rejected")
            .to_string();
        assert!(
            error.contains("does not match the certificate"),
            "mismatched key error: {error}"
        );

        let plain = HttpClient::new_with_tls("http://localhost:8080", None, &valid)
            .expect_err("http:// endpoint rejects TLS options")
            .to_string();
        assert!(
            plain.contains("requires an https:// endpoint"),
            "plain HTTP error: {plain}"
        );
        let plain_ca = HttpClient::new_with_tls(
            "http://localhost:8080",
            None,
            &ClientTlsOptions {
                ca_file: Some(ca.clone()),
                ..ClientTlsOptions::default()
            },
        )
        .expect_err("http:// endpoint rejects CA option")
        .to_string();
        assert!(
            plain_ca.contains("requires an https:// endpoint"),
            "plain HTTP CA error: {plain_ca}"
        );

        let client = HttpClient::new_with_tls("https://localhost:1", None, &valid)
            .expect("custom CA + client auth client");
        assert!(
            client.tls.is_some(),
            "client TLS config installed for custom CA + mTLS"
        );
        let error = HttpClient::new_with_tls("https://localhost:1", None, &only_cert)
            .expect_err("pairing enforced by client builder")
            .to_string();
        assert!(
            error.contains("must be set together"),
            "builder pairing error: {error}"
        );
        let error = HttpClient::new("https://localhost:1", None)
            .expect("default https client")
            .with_ca_file(&dir.join("missing-ca.pem"))
            .expect_err("missing CA via with_ca_file rejected")
            .to_string();
        assert!(
            error.contains("cannot read TLS CA file"),
            "with_ca_file error: {error}"
        );

        // `with_ca_file` and `with_client_auth` compose in either order.
        let ca_only = HttpClient::new_with_tls(
            "https://localhost:1",
            None,
            &ClientTlsOptions {
                ca_file: Some(ca.clone()),
                ..ClientTlsOptions::default()
            },
        )
        .expect("ca-only client")
        .with_client_auth(&cert, &key)
        .expect("client auth added to custom CA client");
        assert!(ca_only.tls.is_some(), "composed CA + client auth config");
        let client_only = HttpClient::new("https://localhost:1", None)
            .expect("default https client")
            .with_client_auth(&cert, &key)
            .expect("client auth")
            .with_ca_file(&ca)
            .expect("CA added to client-auth client");
        assert!(
            client_only.tls.is_some(),
            "composed client auth + CA config"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn spawn_raw_http(response: String) -> String {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind raw http");
        let addr = listener.local_addr().expect("raw http addr");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = trimmed.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/v1/chat/completions")
    }

    #[test]
    fn sse_chunked_stream_delivers_events_as_they_arrive() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind sse");
        let addr = listener.local_addr().expect("sse addr");
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let server_gate = Arc::clone(&gate);
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_head = String::new();
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).expect("read line") == 0 {
                    break;
                }
                request_head.push_str(&line);
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((name, value)) = trimmed.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                reader.read_exact(&mut body).expect("request body");
            }
            assert!(
                request_head.contains("Accept: text/event-stream"),
                "SSE request must advertise Accept: text/event-stream: {request_head}"
            );
            let write_chunk = |stream: &mut TcpStream, text: &str| {
                stream
                    .write_all(format!("{:x}\r\n{}\r\n", text.len(), text).as_bytes())
                    .expect("write chunk");
                stream.flush().expect("flush chunk");
            };
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                      Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .expect("head");
            stream.flush().expect("flush head");
            write_chunk(&mut stream, ": comment line ignored\r\n\r\n");
            write_chunk(&mut stream, "event: message\r\ndata: {\"n\":1}\r\n\r\n");
            // Block until the client's callback has seen the first event:
            // proves events are delivered incrementally, not buffered.
            let (lock, condvar) = &*server_gate;
            let mut signaled = lock.lock().expect("gate");
            while !*signaled {
                let (guard, _) = condvar
                    .wait_timeout(signaled, Duration::from_secs(5))
                    .expect("wait gate");
                signaled = guard;
            }
            write_chunk(&mut stream, "data: part1\ndata: part2\n\n");
            write_chunk(&mut stream, "data: [DONE]\n\ndata: never\n\n");
            stream.write_all(b"0\r\n\r\n").expect("final chunk");
            stream.flush().expect("flush final");
        });

        let client =
            HttpClient::new(&format!("http://{addr}/v1/chat/completions"), None).expect("client");
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let cb_events = Arc::clone(&events);
        let cb_gate = Arc::clone(&gate);
        let mut on_event = |event: &str| {
            let mut guard = cb_events.lock().expect("events");
            guard.push(event.to_string());
            if guard.len() == 1 {
                let (lock, condvar) = &*cb_gate;
                *lock.lock().expect("gate") = true;
                condvar.notify_all();
            }
        };
        client
            .post_json_sse("", b"{\"stream\":true}", &mut on_event)
            .expect("chunked sse");
        handle.join().expect("server thread");
        let events = events.lock().expect("events").clone();
        assert_eq!(
            events,
            vec!["{\"n\":1}".to_string(), "part1\npart2".to_string()],
            "[DONE] and trailing events are not delivered"
        );
        assert!(
            *gate.0.lock().expect("gate"),
            "first event was delivered before the stream finished"
        );
        assert_eq!(client.requests(), 1);
        assert!(client.bytes_in() > 0);
    }

    #[test]
    fn sse_content_length_lf_path_delivers_raw_payloads_without_parsing() {
        // Malformed JSON is forwarded verbatim; the caller layer handles it.
        let body = "data: not json\n\ndata: {\"ok\":true}\n\ndata: [DONE]\n\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let url = spawn_raw_http(response);
        let client = HttpClient::new(&url, None).expect("client");
        let mut events = Vec::new();
        client
            .post_json_sse("", b"{}", &mut |event| events.push(event.to_string()))
            .expect("sse");
        assert_eq!(
            events,
            vec!["not json".to_string(), "{\"ok\":true}".to_string()]
        );
    }

    #[test]
    fn sse_non_success_status_reports_bounded_redacted_snippet() {
        let secret = "sk-sse-secret-token-abcdef";
        let body = format!("invalid api key {secret}: {}", "x".repeat(5000));
        let response = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let url = spawn_raw_http(response);
        let client = HttpClient::new(&url, Some(secret.to_string())).expect("client");
        let mut events = Vec::new();
        let err = client
            .post_json_sse("", b"{}", &mut |event| events.push(event.to_string()))
            .expect_err("non-2xx is an error");
        let text = err.to_string();
        assert!(text.contains("HTTP 401"), "{text}");
        assert!(!text.contains(secret), "secret leaked: {text}");
        assert!(text.contains("<redacted>"), "redaction marker: {text}");
        assert!(text.len() < 600, "snippet is bounded: {} chars", text.len());
        assert!(events.is_empty(), "no events delivered on error");
    }

    #[test]
    fn sse_premature_eof_propagates_io_error() {
        // Chunked framing promises 0x100 bytes but the server closes after 5.
        let response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n100\r\ndata: x\n".to_string();
        let url = spawn_raw_http(response);
        let client = HttpClient::new(&url, None).expect("client");
        let err = client
            .post_json_sse("", b"{}", &mut |_| {})
            .expect_err("truncated chunked body errors");
        assert!(
            err.to_string().to_lowercase().contains("eof")
                || err
                    .to_string()
                    .to_lowercase()
                    .contains("failed to fill whole buffer"),
            "unexpected error: {err}"
        );

        // Content-Length says 100 bytes but only 5 arrive.
        let response =
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\ndata:".to_string();
        let url = spawn_raw_http(response);
        let client = HttpClient::new(&url, None).expect("client");
        let err = client
            .post_json_sse("", b"{}", &mut |_| {})
            .expect_err("truncated content-length body errors");
        assert!(
            err.to_string().to_lowercase().contains("eof")
                || err
                    .to_string()
                    .to_lowercase()
                    .contains("failed to fill whole buffer"),
            "unexpected error: {err}"
        );
    }
}
