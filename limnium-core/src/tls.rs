//! Pure-Rust TLS server support for `limnium serve` (in-process HTTPS).
//!
//! Builds a `rustls` 0.23 `ServerConfig` with the pure-Rust `RustCrypto`
//! provider (`rustls-rustcrypto`) from a PEM certificate chain and a
//! PEM private key (`PKCS#8` `PRIVATE KEY`, `PKCS#1` `RSA PRIVATE KEY`,
//! or `SEC1` `EC PRIVATE KEY`). PEM/base64 decoding is pure Rust on top
//! of the existing `base64` dependency — no C crypto, no
//! `rustls-pemfile` dependency.
//!
//! Optional client-certificate authentication (mTLS) uses rustls's
//! [`WebPkiClientVerifier`] with a trust-anchor store built from a PEM
//! file of CA certificates. The `RustCrypto` provider's signature
//! verification algorithms cover ECDSA P-256/P-384, Ed25519, and RSA
//! PKCS#1 v1.5 / PSS (SHA-256/384/512), which is what both server and
//! client certificate chain verification and the handshake
//! `CertificateVerify` signature need; there is no P-521 support.
//!
//! Startup validation covers unreadable files, empty/malformed PEM
//! blocks, encrypted keys (rejected with an actionable error),
//! certificate/key mismatch (via `rustls`'s `keys_match` plus an
//! in-memory handshake self-check), and invalid client CA files. Error
//! messages name files and reasons only — private-key material is never
//! formatted or logged.

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ConfigBuilder, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    WantsVerifier,
};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// The only application protocol advertised via `ALPN`: this is an
/// HTTP/1.1 server.
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Summary of the active TLS configuration, safe to print/log (never
/// includes key material or certificate contents).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfo {
    /// Whether in-process TLS is enabled.
    pub enabled: bool,
    /// Whether client-certificate (mTLS) authentication is configured.
    #[serde(default)]
    pub mtls: bool,
    /// Whether the server requires a valid client certificate.
    #[serde(default)]
    pub require_client_cert: bool,
    /// Number of certificates in the served PEM chain (leaf first).
    #[serde(default)]
    pub cert_chain_len: usize,
    /// Number of client CA certificates loaded into the mTLS trust store.
    #[serde(default)]
    pub client_ca_count: usize,
    /// TLS protocol versions enabled for the server.
    #[serde(default)]
    pub protocols: Vec<String>,
    /// Cipher suites offered by the server, in preference order.
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    /// ALPN protocols advertised by the server.
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Key-exchange negotiation policy (`compat`, `hybrid-preferred`,
    /// `hybrid-required`); #292.
    #[serde(default)]
    pub kx_policy: String,
    /// Key-exchange groups offered by the TLS provider, in preference
    /// order (e.g. `X25519MLKEM768`, `X25519`).
    #[serde(default)]
    pub kx_groups: Vec<String>,
    /// Negotiated key-exchange group counts observed on accepted TLS
    /// connections, keyed by group name (deterministic sorted map).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub negotiated_kx: std::collections::BTreeMap<String, u64>,
    /// Successful live certificate reloads since startup.
    #[serde(default)]
    pub reloads: u64,
    /// Failed live certificate reload attempts since startup.
    #[serde(default)]
    pub reload_failures: u64,
    /// Most recent reload failure message (the previous configuration
    /// stays active).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reload_error: Option<String>,
}

/// Result of loading and validating the TLS server materials.
#[derive(Debug)]
pub(crate) struct LoadedServerTls {
    pub config: Arc<ServerConfig>,
    pub info: TlsInfo,
}

/// One decoded PEM block (`label` + DER payload).
struct PemBlock {
    label: String,
    der: Vec<u8>,
}

/// Build the `rustls` server configuration from PEM files.
///
/// The certificate file may hold a chain (end-entity certificate first,
/// intermediates after); the key file must hold exactly one private key
/// block in `PKCS#8`, `PKCS#1` RSA, or `SEC1` EC encoding. The key must
/// match the end-entity certificate. When `client_ca_path` is set, the
/// PEM file holds one or more CA certificates used as trust anchors for
/// client certificates (mTLS); `require_client_cert` controls whether
/// anonymous TLS clients are refused. The returned config uses the
/// pure-Rust `RustCrypto` provider and advertises only `http/1.1` via
/// `ALPN`.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for unreadable, malformed, encrypted,
/// or mismatched certificate/key files, or an invalid client CA file.
#[cfg(test)]
pub(crate) fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
    require_client_cert: bool,
) -> Result<LoadedServerTls> {
    load_server_config_with_policy(
        cert_path,
        key_path,
        client_ca_path,
        require_client_cert,
        crate::tls_pq::TlsKxPolicy::Compat,
    )
}

/// Build the `rustls` server configuration for `kx_policy` (#292).
///
/// # Errors
///
/// Same as [`load_server_config`].
pub(crate) fn load_server_config_with_policy(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
    require_client_cert: bool,
    kx_policy: crate::tls_pq::TlsKxPolicy,
) -> Result<LoadedServerTls> {
    let cert_pem = read_pem_file(cert_path, "TLS certificate")?;
    let key_pem = read_pem_file(key_path, "TLS private key")?;
    let cert_chain = parse_cert_chain_pem(&cert_pem, cert_path)?;
    let key = parse_private_key_pem(&key_pem, key_path)?;
    let cert_chain_len = cert_chain.len();

    let provider = Arc::new(crate::tls_pq::provider_for_policy(kx_policy));
    let (client_verifier, client_ca_count) = match client_ca_path {
        Some(path) => {
            let (verifier, count) =
                load_client_verifier(path, Arc::clone(&provider), require_client_cert)?;
            (Some(verifier), count)
        }
        None => (None, 0),
    };

    // `rustls-rustcrypto`'s `SigningKey` implementations do not expose
    // `public_key()`, so `CertifiedKey::from_der` treats consistency as
    // unknown. Verify the pair explicitly with an in-memory handshake
    // that still checks the `CertificateVerify` signature against the
    // leaf certificate's public key (the trust/name check is bypassed
    // only for this self-check; no network socket is involved). The
    // self-check always uses a no-client-auth config so a required
    // client certificate does not mask a key mismatch.
    let check_builder = server_builder(Arc::clone(&provider))?;
    let check_config = check_builder
        .with_no_client_auth()
        .with_single_cert(cert_chain.clone(), key.clone_key())
        .map_err(|error| map_cert_key_error(error, cert_path, key_path, "TLS"))?;
    if let Err(error) = verify_certificate_key_pair(Arc::new(check_config), kx_policy) {
        return Err(map_self_check_error(&error, cert_path, key_path, "TLS"));
    }

    let verifier = client_verifier.unwrap_or_else(WebPkiClientVerifier::no_client_auth);
    let final_builder = server_builder(Arc::clone(&provider))?;
    let mut config = final_builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)
        .map_err(|error| map_cert_key_error(error, cert_path, key_path, "TLS"))?;
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];

    let (protocols, cipher_suites) = provider_diagnostics(&provider);
    let info = TlsInfo {
        enabled: true,
        mtls: client_ca_path.is_some(),
        require_client_cert: client_ca_path.is_some() && require_client_cert,
        cert_chain_len,
        client_ca_count,
        protocols,
        cipher_suites,
        alpn: vec![String::from_utf8_lossy(ALPN_HTTP11).into_owned()],
        kx_policy: kx_policy.as_str().to_string(),
        kx_groups: crate::tls_pq::kx_group_names(&provider),
        ..TlsInfo::default()
    };
    Ok(LoadedServerTls {
        config: Arc::new(config),
        info,
    })
}

/// Read and validate a PEM file of CA certificates used as additional
/// trust anchors for client HTTPS (private/enterprise CA).
///
/// The file may hold one or more PEM `CERTIFICATE` blocks. Every block
/// must parse as a valid trust anchor; errors name the file and reason
/// only.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for unreadable, empty, malformed, or
/// invalid CA files.
pub(crate) fn load_ca_certificates(
    path: &Path,
    what: &str,
) -> Result<Vec<CertificateDer<'static>>> {
    let pem = read_pem_file(path, what)?;
    let certs = parse_cert_chain_pem(&pem, path)?;
    let mut roots = RootCertStore::empty();
    for cert in &certs {
        roots.add(cert.clone()).map_err(|error| {
            VaultError::Corrupt(format!(
                "invalid {what} certificate in {}: {error}",
                path.display()
            ))
        })?;
    }
    Ok(certs)
}

/// Parse and validate a PEM client-certificate chain and private key
/// for client-side mTLS (`HttpClient::with_client_auth`).
///
/// Returns the certificate chain (leaf first) and the matching private
/// key in DER form after the same PEM and key/certificate match checks
/// used for the server identity.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for unreadable, malformed, encrypted,
/// or mismatched files.
pub(crate) fn load_client_auth(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_pem = read_pem_file(cert_path, "TLS client certificate")?;
    let key_pem = read_pem_file(key_path, "TLS client private key")?;
    let cert_chain = parse_cert_chain_pem(&cert_pem, cert_path)?;
    let key = parse_private_key_pem(&key_pem, key_path)?;
    let provider = Arc::new(rustls_rustcrypto::provider());
    let builder = server_builder(Arc::clone(&provider))?;
    let check_config = builder
        .with_no_client_auth()
        .with_single_cert(cert_chain.clone(), key.clone_key())
        .map_err(|error| map_cert_key_error(error, cert_path, key_path, "TLS client"))?;
    if let Err(error) =
        verify_certificate_key_pair(Arc::new(check_config), crate::tls_pq::TlsKxPolicy::Compat)
    {
        return Err(map_self_check_error(
            &error,
            cert_path,
            key_path,
            "TLS client",
        ));
    }
    Ok((cert_chain, key))
}

fn server_builder(
    provider: Arc<CryptoProvider>,
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>> {
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| VaultError::Corrupt(format!("TLS server config: {error}")))
}

/// Build the client-certificate verifier from PEM CA certificates.
fn load_client_verifier(
    path: &Path,
    provider: Arc<CryptoProvider>,
    require_client_cert: bool,
) -> Result<(Arc<dyn ClientCertVerifier>, usize)> {
    let pem = read_pem_file(path, "TLS client CA")?;
    let certs = parse_cert_chain_pem(&pem, path)?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|error| {
            VaultError::Corrupt(format!(
                "invalid TLS client CA certificate in {}: {error}",
                path.display()
            ))
        })?;
    }
    let count = roots.len();
    let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    if !require_client_cert {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|error| {
        VaultError::Corrupt(format!(
            "invalid TLS client CA file {}: {error}",
            path.display()
        ))
    })?;
    Ok((verifier, count))
}

fn map_cert_key_error(
    error: rustls::Error,
    cert_path: &Path,
    key_path: &Path,
    label: &str,
) -> VaultError {
    match error {
        rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
            VaultError::Corrupt(format!(
                "{label} private key {} does not match the certificate in {}",
                key_path.display(),
                cert_path.display()
            ))
        }
        other => VaultError::Corrupt(format!(
            "invalid {label} certificate/key ({} / {}): {other}",
            cert_path.display(),
            key_path.display()
        )),
    }
}

fn map_self_check_error(
    error: &SelfCheckError,
    cert_path: &Path,
    key_path: &Path,
    label: &str,
) -> VaultError {
    let key_mismatch = matches!(
        error,
        SelfCheckError::Peer(
            rustls::Error::InvalidCertificate(_) | rustls::Error::InconsistentKeys(_)
        )
    );
    if key_mismatch {
        VaultError::Corrupt(format!(
            "{label} private key {} does not match the certificate in {}",
            key_path.display(),
            cert_path.display()
        ))
    } else {
        VaultError::Corrupt(format!(
            "invalid {label} certificate/key ({} / {}): {error}",
            cert_path.display(),
            key_path.display()
        ))
    }
}

/// Protocol versions and cipher suite names offered by the provider,
/// in deterministic provider order.
fn provider_diagnostics(provider: &CryptoProvider) -> (Vec<String>, Vec<String>) {
    let mut protocols: Vec<String> = Vec::new();
    let mut suites: Vec<String> = Vec::with_capacity(provider.cipher_suites.len());
    for suite in &provider.cipher_suites {
        let suite_name = suite
            .suite()
            .as_str()
            .map_or_else(|| format!("{:?}", suite.suite()), str::to_string);
        suites.push(suite_name);
        let version = suite.version().version;
        let protocol_name = version
            .as_str()
            .map_or_else(|| format!("{version:?}"), |name| name.replace('_', "."));
        if !protocols.contains(&protocol_name) {
            protocols.push(protocol_name);
        }
    }
    (protocols, suites)
}

/// Client-side verifier for the startup self-check: accepts the
/// presented chain (trust and name checks are irrelevant for matching a
/// local key to its certificate) but keeps real `CertificateVerify`
/// signature verification against the leaf certificate's public key.
#[derive(Debug)]
struct SignatureOnlyVerifier {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for SignatureOnlyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

enum SelfCheckError {
    Transport(String),
    Peer(rustls::Error),
}

impl std::fmt::Display for SelfCheckError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(message) => formatter.write_str(message),
            Self::Peer(error) => write!(formatter, "{error}"),
        }
    }
}

fn verify_certificate_key_pair(
    config: Arc<ServerConfig>,
    kx_policy: crate::tls_pq::TlsKxPolicy,
) -> std::result::Result<(), SelfCheckError> {
    let provider = crate::tls_pq::provider_for_policy(kx_policy);
    let verifier = SignatureOnlyVerifier {
        algorithms: provider.signature_verification_algorithms,
    };
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| {
            SelfCheckError::Transport(format!("TLS self-check client config: {error}"))
        })?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let server = rustls::ServerConnection::new(config).map_err(SelfCheckError::Peer)?;
    let server_name = ServerName::try_from("localhost")
        .map_err(|error| SelfCheckError::Transport(format!("TLS self-check name: {error}")))?;
    let client = rustls::ClientConnection::new(Arc::new(client_config), server_name)
        .map_err(|error| SelfCheckError::Transport(format!("TLS self-check client: {error}")))?;
    let mut server = rustls::Connection::Server(server);
    let mut client = rustls::Connection::Client(client);
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        pump_tls(&mut client, &mut server)?;
        pump_tls(&mut server, &mut client)?;
    }
    Err(SelfCheckError::Transport(
        "TLS self-check handshake did not complete".to_string(),
    ))
}

fn pump_tls(
    from: &mut rustls::Connection,
    to: &mut rustls::Connection,
) -> std::result::Result<(), SelfCheckError> {
    let mut flight = Vec::new();
    while from.wants_write() {
        let written = from
            .write_tls(&mut flight)
            .map_err(|error| SelfCheckError::Transport(format!("TLS self-check write: {error}")))?;
        if written == 0 {
            break;
        }
    }
    if flight.is_empty() {
        return Ok(());
    }
    let mut cursor = Cursor::new(flight);
    while usize::try_from(cursor.position()).unwrap_or(usize::MAX) < cursor.get_ref().len() {
        let read = to
            .read_tls(&mut cursor)
            .map_err(|error| SelfCheckError::Transport(format!("TLS self-check read: {error}")))?;
        if read == 0 {
            break;
        }
    }
    to.process_new_packets()
        .map(|_| ())
        .map_err(SelfCheckError::Peer)
}

fn read_pem_file(path: &Path, what: &str) -> Result<String> {
    fs::read_to_string(path).map_err(|error| {
        VaultError::Corrupt(format!(
            "cannot read {what} file {}: {error}",
            path.display()
        ))
    })
}

fn parse_cert_chain_pem(text: &str, source: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let mut chain = Vec::new();
    for block in parse_pem_blocks(text, source)? {
        if matches!(
            block.label.as_str(),
            "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE"
        ) {
            chain.push(CertificateDer::from(block.der));
        }
    }
    if chain.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "{}: no CERTIFICATE PEM block found",
            source.display()
        )));
    }
    Ok(chain)
}

fn parse_private_key_pem(text: &str, source: &Path) -> Result<PrivateKeyDer<'static>> {
    let mut key: Option<PrivateKeyDer<'static>> = None;
    for block in parse_pem_blocks(text, source)? {
        let parsed = match block.label.as_str() {
            "PRIVATE KEY" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(block.der)),
            "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(block.der)),
            "EC PRIVATE KEY" => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(block.der)),
            "ENCRYPTED PRIVATE KEY" => {
                return Err(VaultError::Corrupt(format!(
                    "{}: encrypted private keys are not supported (decrypt the key first)",
                    source.display()
                )));
            }
            "OPENSSH PRIVATE KEY" => {
                return Err(VaultError::Corrupt(format!(
                    "{}: OpenSSH private keys are not supported; convert the key to PKCS#8 PEM",
                    source.display()
                )));
            }
            _ => continue,
        };
        if key.is_some() {
            return Err(VaultError::Corrupt(format!(
                "{}: multiple private key PEM blocks found; expected exactly one",
                source.display()
            )));
        }
        key = Some(parsed);
    }
    key.ok_or_else(|| {
        VaultError::Corrupt(format!(
            "{}: no private key PEM block found (expected PRIVATE KEY, RSA PRIVATE KEY, or EC PRIVATE KEY)",
            source.display()
        ))
    })
}

fn parse_pem_blocks(text: &str, source: &Path) -> Result<Vec<PemBlock>> {
    let mut blocks = Vec::new();
    let mut current: Option<(String, String)> = None;
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if current.is_some() {
                return Err(pem_line_error(source, index + 1, "nested PEM BEGIN"));
            }
            let Some(label) = rest.strip_suffix("-----") else {
                return Err(pem_line_error(
                    source,
                    index + 1,
                    "malformed PEM BEGIN line",
                ));
            };
            let label = label.trim();
            if label.is_empty() {
                return Err(pem_line_error(
                    source,
                    index + 1,
                    "PEM block has an empty label",
                ));
            }
            current = Some((label.to_string(), String::new()));
        } else if let Some(rest) = line.strip_prefix("-----END ") {
            let Some(label) = rest.strip_suffix("-----") else {
                return Err(pem_line_error(source, index + 1, "malformed PEM END line"));
            };
            let label = label.trim();
            let Some((open_label, body)) = current.take() else {
                return Err(pem_line_error(
                    source,
                    index + 1,
                    "unexpected PEM END without BEGIN",
                ));
            };
            if open_label != label {
                return Err(pem_line_error(
                    source,
                    index + 1,
                    &format!("PEM END {label} does not match BEGIN {open_label}"),
                ));
            }
            let der = decode_pem_body(&body, &open_label, source)?;
            blocks.push(PemBlock {
                label: open_label,
                der,
            });
        } else if let Some((_, body)) = current.as_mut() {
            if line.is_empty() {
                continue;
            }
            if line.contains(':') {
                return Err(VaultError::Corrupt(format!(
                    "{}: encrypted or header-bearing PEM blocks are not supported (decrypt the private key first)",
                    source.display()
                )));
            }
            body.push_str(line);
        }
    }
    if let Some((label, _)) = current {
        return Err(VaultError::Corrupt(format!(
            "{}: unterminated PEM block {label}",
            source.display()
        )));
    }
    Ok(blocks)
}

fn pem_line_error(source: &Path, line: usize, message: &str) -> VaultError {
    VaultError::Corrupt(format!("{}:{line}: {message}", source.display()))
}

fn decode_pem_body(body: &str, label: &str, source: &Path) -> Result<Vec<u8>> {
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| {
            VaultError::Corrupt(format!(
                "{}: invalid base64 in PEM block {label}",
                source.display()
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const CA_DER: &[u8] = include_bytes!("../tests/fixtures/tls/ca.der");
    const LEAF_DER: &[u8] = include_bytes!("../tests/fixtures/tls/leaf.der");
    const LEAF_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/tls/leaf-key.der");

    fn pem_block(label: &str, der: &[u8]) -> String {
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

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-tls-unit-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn server_config_loads_pem_fixture_with_http11_alpn() {
        let dir = temp_dir("config");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        fs::write(&cert_path, pem_block("CERTIFICATE", LEAF_DER)).expect("cert");
        fs::write(&key_path, pem_block("PRIVATE KEY", LEAF_KEY_DER)).expect("key");
        let loaded = load_server_config(&cert_path, &key_path, None, false).expect("server config");
        assert_eq!(
            loaded.config.alpn_protocols,
            vec![b"http/1.1".to_vec()],
            "only HTTP/1.1 is advertised via ALPN"
        );
        assert!(!loaded.info.mtls, "mTLS is off without a client CA");
        assert_eq!(loaded.info.cert_chain_len, 1, "one leaf certificate");
        assert!(
            loaded.info.protocols.iter().any(|p| p == "TLSv1.3"),
            "TLS 1.3 offered: {:?}",
            loaded.info.protocols
        );
        assert!(
            loaded.info.cipher_suites.iter().any(|s| s.contains("AES")),
            "cipher suites reported: {:?}",
            loaded.info.cipher_suites
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_config_loads_sec1_and_pkcs1_key_fixtures() {
        let dir = temp_dir("sec1-pkcs1");
        let cert_path = dir.join("leaf-cert.pem");
        fs::write(&cert_path, pem_block("CERTIFICATE", LEAF_DER)).expect("leaf cert");
        // SEC1 (`EC PRIVATE KEY`) encoding of the same leaf key.
        let sec1_key_path = dir.join("sec1-key.pem");
        fs::write(
            &sec1_key_path,
            include_str!("../tests/fixtures/tls/leaf-key-sec1.pem"),
        )
        .expect("sec1 key");
        load_server_config(&cert_path, &sec1_key_path, None, false).expect("SEC1 key loads");

        // PKCS#1 (`RSA PRIVATE KEY`) with its matching RSA test cert.
        let rsa_cert_path = dir.join("rsa-cert.pem");
        let rsa_key_path = dir.join("rsa-key.pem");
        fs::write(
            &rsa_cert_path,
            include_str!("../tests/fixtures/tls/rsa-cert.pem"),
        )
        .expect("rsa cert");
        fs::write(
            &rsa_key_path,
            include_str!("../tests/fixtures/tls/rsa-key-pkcs1.pem"),
        )
        .expect("rsa pkcs1 key");
        load_server_config(&rsa_cert_path, &rsa_key_path, None, false).expect("PKCS#1 key loads");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_config_rejects_a_key_that_does_not_match_the_certificate() {
        let dir = temp_dir("mismatch");
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("leaf-key.pem");
        // CA certificate (EC P-256) paired with the leaf's different
        // EC P-256 private key: the provider can load the key, so the
        // explicit key/certificate match check must reject it.
        fs::write(&cert_path, pem_block("CERTIFICATE", CA_DER)).expect("cert");
        fs::write(&key_path, pem_block("PRIVATE KEY", LEAF_KEY_DER)).expect("key");
        let error = load_server_config(&cert_path, &key_path, None, false)
            .expect_err("mismatched key/cert rejected")
            .to_string();
        assert!(
            error.contains("does not match the certificate"),
            "expected a clear key/cert mismatch error, got: {error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pem_parser_accepts_chains_and_all_key_encodings() {
        let source = Path::new("test.pem");
        let chain = format!(
            "{}{}",
            pem_block("CERTIFICATE", b"leaf-der"),
            pem_block("CERTIFICATE", b"intermediate-der")
        );
        let certs = parse_cert_chain_pem(&chain, source).expect("chain");
        assert_eq!(certs.len(), 2, "both chain certificates parsed");
        assert_eq!(certs[0].as_ref(), b"leaf-der");
        assert_eq!(certs[1].as_ref(), b"intermediate-der");

        for (label, expect_pkcs8, expect_pkcs1, expect_sec1) in [
            ("PRIVATE KEY", true, false, false),
            ("RSA PRIVATE KEY", false, true, false),
            ("EC PRIVATE KEY", false, false, true),
        ] {
            let pem = pem_block(label, b"key-der");
            let key = parse_private_key_pem(&pem, source).expect("key variant");
            assert_eq!(
                matches!(key, PrivateKeyDer::Pkcs8(_)),
                expect_pkcs8,
                "label {label}"
            );
            assert_eq!(
                matches!(key, PrivateKeyDer::Pkcs1(_)),
                expect_pkcs1,
                "label {label}"
            );
            assert_eq!(
                matches!(key, PrivateKeyDer::Sec1(_)),
                expect_sec1,
                "label {label}"
            );
        }
    }

    #[test]
    fn pem_parser_rejects_encrypted_malformed_and_missing_blocks() {
        let source = Path::new("test.pem");
        let encrypted = format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(b"secret")
        );
        let error = parse_private_key_pem(&encrypted, source)
            .expect_err("encrypted key rejected")
            .to_string();
        assert!(
            error.contains("encrypted private keys are not supported"),
            "{error}"
        );

        let legacy_encrypted = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let error = parse_private_key_pem(legacy_encrypted, source)
            .expect_err("header-bearing key rejected")
            .to_string();
        assert!(error.contains("encrypted or header-bearing"), "{error}");

        let mismatch = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(
            parse_cert_chain_pem(mismatch, source).is_err(),
            "mismatched END"
        );

        let bad_base64 = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let error = parse_cert_chain_pem(bad_base64, source)
            .expect_err("bad base64 rejected")
            .to_string();
        assert!(error.contains("invalid base64"), "{error}");

        let unterminated = "-----BEGIN CERTIFICATE-----\nAAAA\n";
        let error = parse_cert_chain_pem(unterminated, source)
            .expect_err("unterminated rejected")
            .to_string();
        assert!(error.contains("unterminated PEM block"), "{error}");

        let error = parse_cert_chain_pem("not pem\n", source)
            .expect_err("no certs")
            .to_string();
        assert!(error.contains("no CERTIFICATE PEM block found"), "{error}");

        let error = parse_private_key_pem("not pem\n", source)
            .expect_err("no key")
            .to_string();
        assert!(error.contains("no private key PEM block found"), "{error}");

        let two_keys = format!(
            "{}{}",
            pem_block("PRIVATE KEY", b"one"),
            pem_block("PRIVATE KEY", b"two")
        );
        let error = parse_private_key_pem(&two_keys, source)
            .expect_err("multiple keys rejected")
            .to_string();
        assert!(error.contains("multiple private key PEM blocks"), "{error}");

        let openssh = pem_block("OPENSSH PRIVATE KEY", b"key");
        let error = parse_private_key_pem(&openssh, source)
            .expect_err("openssh key rejected")
            .to_string();
        assert!(error.contains("OpenSSH private keys"), "{error}");
    }

    #[test]
    fn provider_verifies_client_auth_signature_algorithms() {
        let provider = rustls_rustcrypto::provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        for required in [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ] {
            assert!(
                schemes.contains(&required),
                "RustCrypto provider must verify client CertificateVerify signatures with {required:?}: {schemes:?}"
            );
        }
    }

    #[test]
    fn server_config_validates_client_ca_and_reports_mtls() {
        let dir = temp_dir("mtls");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let client_ca_path = dir.join("client-ca.pem");
        fs::write(&cert_path, pem_block("CERTIFICATE", LEAF_DER)).expect("cert");
        fs::write(&key_path, pem_block("PRIVATE KEY", LEAF_KEY_DER)).expect("key");
        fs::write(
            &client_ca_path,
            include_str!("../tests/fixtures/tls/client-ca.pem"),
        )
        .expect("client ca");

        let loaded = load_server_config(&cert_path, &key_path, Some(&client_ca_path), true)
            .expect("mTLS server config");
        assert!(loaded.info.mtls, "mTLS reported when client CA is set");
        assert!(
            loaded.info.require_client_cert,
            "client certificate requirement reported"
        );
        assert_eq!(
            loaded.info.client_ca_count, 1,
            "one client CA certificate loaded"
        );
        assert_eq!(loaded.info.cert_chain_len, 1, "one leaf certificate");

        let missing = dir.join("missing-client-ca.pem");
        let error = load_server_config(&cert_path, &key_path, Some(&missing), true)
            .expect_err("missing client CA rejected")
            .to_string();
        assert!(
            error.contains("cannot read TLS client CA file") && error.contains("missing-client-ca"),
            "missing client CA error: {error}"
        );

        let not_pem = dir.join("not-pem-ca.pem");
        fs::write(&not_pem, "not a pem file\n").expect("not pem");
        let error = load_server_config(&cert_path, &key_path, Some(&not_pem), true)
            .expect_err("empty client CA PEM rejected")
            .to_string();
        assert!(
            error.contains("no CERTIFICATE PEM block found"),
            "empty client CA error: {error}"
        );

        let bad_der = dir.join("bad-der-ca.pem");
        fs::write(&bad_der, pem_block("CERTIFICATE", b"not-a-certificate")).expect("bad der");
        let error = load_server_config(&cert_path, &key_path, Some(&bad_der), true)
            .expect_err("invalid client CA DER rejected")
            .to_string();
        assert!(
            error.contains("invalid TLS client CA certificate"),
            "invalid client CA error: {error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_auth_loader_accepts_fixture_and_rejects_mismatch() {
        let dir = temp_dir("client-auth");
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client-key.pem");
        fs::write(&cert_path, include_str!("../tests/fixtures/tls/client.pem"))
            .expect("client cert");
        fs::write(
            &key_path,
            include_str!("../tests/fixtures/tls/client-key.pem"),
        )
        .expect("client key");
        let (chain, key) = load_client_auth(&cert_path, &key_path).expect("client auth files");
        assert_eq!(chain.len(), 1, "client certificate chain parsed");
        assert!(
            matches!(key, PrivateKeyDer::Pkcs8(_)),
            "client key is PKCS#8"
        );

        let other_key_path = dir.join("client-2-key.pem");
        fs::write(
            &other_key_path,
            include_str!("../tests/fixtures/tls/client-2-key.pem"),
        )
        .expect("other key");
        let error = load_client_auth(&cert_path, &other_key_path)
            .expect_err("mismatched client key rejected")
            .to_string();
        assert!(
            error.contains("TLS client private key")
                && error.contains("does not match the certificate"),
            "client key mismatch error: {error}"
        );

        let error = load_client_auth(&cert_path, &dir.join("missing-key.pem"))
            .expect_err("missing client key rejected")
            .to_string();
        assert!(
            error.contains("cannot read TLS client private key file"),
            "missing client key error: {error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
