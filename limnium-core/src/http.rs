//! Minimal HTTP/1.1 client for the serve/agent/remote-restore path
//! (#30) — std only, blocking, `Connection: close`, bearer auth and
//! byte-range GETs.
//!
//! No TLS in-process: HTTPS is terminated by a reverse proxy
//! (ACME/Let's Encrypt, Tailscale, or the platform's web server) in
//! front of `limnium serve`; clients talk `http://` to the proxy or
//! over the private network.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::error::{Result, VaultError};
use crate::ratelimit::{RateLimiter, TransferDirection};

const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HEADER_LINE: usize = 64 * 1024;

/// A parsed `http://host[:port][/base]` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Value sent in the `Host` header.
    host_header: String,
    /// Host to connect to.
    connect_host: String,
    port: u16,
    /// Optional path prefix (no trailing slash, empty when none).
    base_path: String,
}

impl Endpoint {
    /// Parse an `http://` endpoint URL. `https://` is refused with a
    /// clear message: terminate TLS in a reverse proxy in front of
    /// `limnium serve` and use `http://` to reach it.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for malformed URLs or `https`.
    pub fn parse(url: &str) -> Result<Self> {
        let trimmed = url.trim().trim_end_matches('/');
        if trimmed.starts_with("https://") {
            return Err(VaultError::Corrupt(
                "https is not supported in-process: terminate TLS with a reverse proxy \
                 (ACME/Let's Encrypt, Tailscale, or the platform web server) in front of \
                 `limnium serve` and connect over http://"
                    .to_string(),
            ));
        }
        let rest = trimmed
            .strip_prefix("http://")
            .ok_or_else(|| VaultError::Corrupt(format!("not an http:// URL: {url}")))?;
        let (authority, base_path) = match rest.find('/') {
            Some(pos) => (&rest[..pos], rest[pos..].to_string()),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(VaultError::Corrupt(format!("http URL has no host: {url}")));
        }
        let (host, port) = parse_authority(authority)?;
        let host_header = if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            host_header,
            connect_host: host,
            port,
            base_path,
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
}

fn parse_authority(authority: &str) -> Result<(String, u16)> {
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
            None => 80,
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
        None => Ok((authority.to_string(), 80)),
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

/// Blocking HTTP/1.1 client bound to one endpoint plus optional bearer
/// token. Counts response body bytes and requests issued.
#[derive(Clone, Debug)]
pub struct HttpClient {
    endpoint: Endpoint,
    token: Option<String>,
    bytes_in: Arc<AtomicU64>,
    requests: Arc<AtomicU64>,
    limiter: Option<Arc<RateLimiter>>,
    timeout: Duration,
}

impl HttpClient {
    /// Create a client for `url` (`http://host:port[/base]`).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when the URL is malformed or
    /// uses an unsupported scheme.
    pub fn new(url: &str, token: Option<String>) -> Result<Self> {
        Ok(Self {
            endpoint: Endpoint::parse(url)?,
            token,
            bytes_in: Arc::new(AtomicU64::new(0)),
            requests: Arc::new(AtomicU64::new(0)),
            limiter: None,
            timeout: HTTP_TIMEOUT,
        })
    }

    /// Override the connect/read/write timeout (default 60 s).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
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
        let target = format!("{}:{}", self.endpoint.connect_host, self.endpoint.port);
        let addr = target
            .to_socket_addrs()
            .map_err(|e| VaultError::Corrupt(format!("resolve {target}: {e}")))?
            .next()
            .ok_or_else(|| VaultError::Corrupt(format!("cannot resolve {target}")))?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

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

fn read_response(
    reader: &mut impl BufRead,
    limiter: Option<&RateLimiter>,
    head_only: bool,
) -> Result<HttpResponse> {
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
            read_chunked_body_with(reader, &mut |size| {
                limiter.throttle(TransferDirection::Download, size as u64);
            })?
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
    read_chunked_body_with(reader, &mut |_| {})
}

fn read_chunked_body_with<R: BufRead>(
    reader: &mut R,
    on_chunk: &mut dyn FnMut(usize),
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
    fn endpoint_rejects_https() {
        let err = Endpoint::parse("https://example.com").unwrap_err();
        assert!(err.to_string().contains("reverse proxy"), "{err}");
    }

    #[test]
    fn endpoint_rejects_other_schemes() {
        assert!(Endpoint::parse("file:///tmp/x").is_err());
    }
}
