//! Database connection transport (#302): blocking TCP plus pure-Rust
//! rustls TLS (the same trust store / custom CA / mTLS client
//! certificate support as the HTTP client), with no openssl, no C
//! libraries and no client binaries.
//!
//! TLS modes:
//!
//! * `disable` — plaintext only.
//! * `prefer` — use TLS when the protocol can negotiate it (PostgreSQL
//!   `SSLRequest`, MySQL `CLIENT_SSL`, TDS `ENCRYPT_ON`); fall back to
//!   plaintext only when the server explicitly declines. For protocols
//!   with connection-level TLS (`MongoDB`, `Redis`) this behaves like
//!   `require`.
//! * `require` / `verify-full` / `verify-ca` — TLS is mandatory and the
//!   server certificate chain and host name are verified against the OS
//!   trust store plus optional `--tls-ca`. There is no insecure
//!   skip-verify mode; `verify-ca` is accepted as an alias of `require`
//!   (full host-name verification, which is strictly stronger).

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use serde::{Deserialize, Serialize};

use crate::credentials::{self, KeychainBackend, SecretString};
use crate::error::{Result, VaultError};
use crate::http::ClientTlsOptions;

use super::DbSource;

/// TLS mode for a database source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbTlsMode {
    /// Plaintext only.
    #[default]
    Disable,
    /// Negotiate TLS when the protocol supports it; fall back to
    /// plaintext when the server explicitly declines.
    Prefer,
    /// TLS required; certificate chain and host name verified.
    Require,
    /// Accepted as a strictly-verified alias of `require`.
    VerifyCa,
    /// TLS required; certificate chain and host name verified.
    VerifyFull,
}

impl DbTlsMode {
    /// Parse a mode name (`disable`, `prefer`, `require`, `verify-ca`,
    /// `verify-full`, with `off`/`on` aliases).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "disable" | "disabled" | "off" | "none" => Some(Self::Disable),
            "prefer" | "preferred" => Some(Self::Prefer),
            "require" | "required" | "on" => Some(Self::Require),
            "verify-ca" | "verify_ca" => Some(Self::VerifyCa),
            "verify-full" | "verify_full" => Some(Self::VerifyFull),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }

    /// TLS is mandatory for this mode.
    #[must_use]
    pub fn required(self) -> bool {
        !matches!(self, Self::Disable | Self::Prefer)
    }

    /// TLS may be used for this mode (`prefer` and above).
    #[must_use]
    pub fn enabled(self) -> bool {
        !matches!(self, Self::Disable)
    }
}

/// TLS options for a database source. Same trust/certificate material as
/// [`ClientTlsOptions`] plus an optional certificate host name override
/// for connections made by IP address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbTlsConfig {
    #[serde(default)]
    pub mode: DbTlsMode,
    /// PEM CA certificate(s) added to the OS trust store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// PEM client certificate chain (leaf first) for mTLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    /// PEM private key matching `client_cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
    /// Certificate host name override (defaults to the source host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

impl DbTlsConfig {
    /// Convert to the shared HTTP/TLS option set (validates pairing and
    /// files).
    pub(crate) fn client_options(&self) -> Result<ClientTlsOptions> {
        let options = ClientTlsOptions {
            ca_file: self.ca_file.clone(),
            client_cert: self.client_cert.clone(),
            client_key: self.client_key.clone(),
            kx_policy: None,
        };
        options.validate()?;
        Ok(options)
    }

    /// The server name used for SNI and certificate verification.
    pub(crate) fn server_name_for(&self, host: &str) -> Result<ServerName<'static>> {
        crate::http::tls_server_name(self.server_name.as_deref().unwrap_or(host))
    }

    /// Validate the configuration (pairing + readable files) without
    /// opening a connection.
    pub fn validate(&self) -> Result<()> {
        if !self.mode.enabled()
            && (self.ca_file.is_some() || self.client_cert.is_some() || self.client_key.is_some())
        {
            return Err(VaultError::InvalidInput(
                "TLS CA/client certificate options require tls.mode prefer/require/verify-ca/verify-full"
                    .to_string(),
            ));
        }
        if self.mode.enabled() {
            let _ = self.client_options()?;
        }
        Ok(())
    }
}

/// A blocking database transport: plain TCP or a rustls TLS session.
pub enum DbStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<ClientConnection, TcpStream>>),
}

impl fmt::Debug for DbStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("DbStream::Plain"),
            Self::Tls(_) => f.write_str("DbStream::Tls"),
        }
    }
}

impl Read for DbStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for DbStream {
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

/// Resolve a host/port to a connected TCP stream with the configured
/// timeout (`duration` is applied to connect, read and write).
pub(crate) fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let target = format!("{host}:{port}");
    let addr = target
        .to_socket_addrs()
        .map_err(|error| VaultError::Corrupt(format!("resolve {target}: {error}")))?
        .next()
        .ok_or_else(|| VaultError::Corrupt(format!("cannot resolve {target}")))?;
    let tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    tcp.set_nodelay(true).ok();
    Ok(tcp)
}

/// Build the rustls client config for a database source.
pub(crate) fn tls_config(tls: &DbTlsConfig) -> Result<std::sync::Arc<ClientConfig>> {
    let options = tls.client_options()?;
    crate::http::client_tls_config(&options)
}

/// Upgrade a connected TCP stream to TLS.
pub(crate) fn start_tls(tcp: TcpStream, tls: &DbTlsConfig, host: &str) -> Result<DbStream> {
    let config = tls_config(tls)?;
    let server_name = tls.server_name_for(host)?;
    upgrade_tcp(tcp, config, server_name, host)
}

/// Upgrade a TCP stream with an explicit client config and server name
/// (used by the TDS prelogin-encapsulated TLS handshake too).
pub(crate) fn upgrade_tcp(
    mut tcp: TcpStream,
    config: std::sync::Arc<ClientConfig>,
    server_name: ServerName<'static>,
    host: &str,
) -> Result<DbStream> {
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|error| VaultError::Corrupt(format!("TLS client for {host}: {error}")))?;
    conn.complete_io(&mut tcp).map_err(|error| {
        VaultError::Io(io::Error::new(
            error.kind(),
            format!("TLS handshake with {host}: {error}"),
        ))
    })?;
    Ok(DbStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
}

/// Connect and optionally wrap in TLS (used by `MongoDB` and `Redis`,
/// which have connection-level TLS without in-band negotiation).
pub(crate) fn connect_stream(
    host: &str,
    port: u16,
    timeout: Duration,
    tls: &DbTlsConfig,
) -> Result<DbStream> {
    let tcp = connect_tcp(host, port, timeout)?;
    if !tls.mode.enabled() {
        return Ok(DbStream::Plain(tcp));
    }
    start_tls(tcp, tls, host)
}

/// Resolve the configured password reference (`env:`, `file:`, or
/// `keychain:`) through `backend`. Returns `None` when the source has no
/// password reference.
pub(crate) fn resolve_password(
    source: &DbSource,
    backend: &dyn KeychainBackend,
) -> Result<Option<SecretString>> {
    let Some(reference) = source.password_ref.as_deref() else {
        return Ok(None);
    };
    credentials::resolve_reference_with(
        reference,
        backend,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
    .map(Some)
    .map_err(|error| VaultError::Corrupt(format!("db source `{}`: {error}", source.id)))
}

/// The effective credential bundle for one connection (never logged).
pub(crate) struct DbCredentials {
    pub username: String,
    pub password: Option<SecretString>,
}

impl fmt::Debug for DbCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbCredentials")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Resolve the username/password for a source.
pub(crate) fn resolve_credentials(
    source: &DbSource,
    backend: &dyn KeychainBackend,
) -> Result<DbCredentials> {
    Ok(DbCredentials {
        username: source.username.clone().unwrap_or_default(),
        password: resolve_password(source, backend)?,
    })
}

/// Apply the timeout to a stream (after TLS wrap, the underlying TCP
/// keeps the socket timeouts set at connect time).
pub(crate) fn timeout_for(source: &DbSource) -> Duration {
    Duration::from_secs(source.timeout_secs.max(1))
}
