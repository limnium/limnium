//! Shared HTTP plumbing for `SaaS` backup sources (#219): bounded retry
//! with `Retry-After` and quota/rate-limit backoff over the existing
//! OAuth token manager (Google Workspace, Microsoft 365) and over Basic
//! auth (Nextcloud app passwords). Error messages name status codes and
//! provider error fields only — never tokens, secrets, or auth headers.

use std::cell::Cell;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::credentials::{CredentialRef, KeychainBackend};
use crate::http::{Endpoint, HttpClient, HttpResponse};
use crate::oauth::{self, AuthorizedHttp, OAuthRefreshConfig, TokenManager};

use super::{SourceEndpoint, SourceError};

/// Bounded retry policy shared by source HTTP clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RetryPolicy {
    pub max_attempts: u32,
    pub retry_delay_ms: u64,
    pub max_retry_after_ms: u64,
}

impl RetryPolicy {
    pub fn new(endpoint: &SourceEndpoint) -> Self {
        Self {
            max_attempts: endpoint.max_attempts.max(1),
            retry_delay_ms: endpoint.retry_delay_ms,
            max_retry_after_ms: endpoint.max_retry_after_ms,
        }
    }

    /// Delay before the next attempt: `Retry-After` (clamped by
    /// `max_retry_after_ms`) when the server sent one, otherwise
    /// exponential backoff from `retry_delay_ms`.
    pub fn delay_ms(&self, attempt: u32, retry_after_ms: Option<u64>) -> u64 {
        match retry_after_ms {
            Some(ms) => ms.min(self.max_retry_after_ms),
            None => self.retry_delay_ms.saturating_mul(1u64 << attempt.min(10)),
        }
    }
}

/// Parse a numeric `Retry-After` header (seconds) into milliseconds.
pub(crate) fn parse_retry_after_ms(response: &HttpResponse) -> Option<u64> {
    response
        .header("retry-after")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|seconds| seconds.saturating_mul(1000))
}

const QUOTA_MARKERS: &[&str] = &[
    "ratelimitexceeded",
    "userratelimitexceeded",
    "quotaexceeded",
    "dailylimitexceeded",
    "storagequotaexceeded",
    "toomanyrequests",
    "activitylimitreached",
    "applicationthrottled",
    "mailboxconcurrency",
    "rate limit",
    "quota",
];

/// True for HTTP 429 and quota/rate-limit 403 responses (Google
/// `rateLimitExceeded` / `userRateLimitExceeded` / `quotaExceeded`,
/// Microsoft Graph `TooManyRequests` / `ActivityLimitReached` /
/// `MailboxConcurrency`, or a plain "rate limit"/"quota" marker).
pub(crate) fn is_rate_limited(response: &HttpResponse) -> bool {
    if response.status == 429 {
        return true;
    }
    if response.status != 403 {
        return false;
    }
    let body = response.body_text().to_ascii_lowercase();
    QUOTA_MARKERS.iter().any(|marker| body.contains(marker))
}

fn truncate(text: &str, max: usize) -> String {
    let mut out: String = text.trim().chars().take(max).collect();
    if text.trim().chars().count() > max {
        out.push('…');
    }
    out
}

fn json_error_message(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let error = value.get("error");
    let message = error
        .and_then(|error| {
            error
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    error
                        .get("errors")
                        .and_then(Value::as_array)
                        .and_then(|errors| errors.first())
                        .and_then(|first| {
                            first
                                .get("reason")
                                .and_then(Value::as_str)
                                .or_else(|| first.get("message").and_then(Value::as_str))
                        })
                        .map(str::to_string)
                })
                .or_else(|| {
                    error
                        .get("code")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .or_else(|| error.as_str().map(str::to_string))
        })
        .or_else(|| {
            value
                .get("error_description")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            value
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    message.map(|text| truncate(&text, 200))
}

/// Map a non-2xx response to a [`SourceError`] with a bounded, secret-free
/// message.
pub(crate) fn response_error(context: &str, response: &HttpResponse) -> SourceError {
    let body_message =
        json_error_message(&response.body).unwrap_or_else(|| truncate(&response.body_text(), 200));
    match response.status {
        404 => SourceError::NotFound(format!("{context}: HTTP 404")),
        429 => SourceError::RateLimited {
            code: 429,
            message: format!("{context}: {body_message}"),
        },
        403 if is_rate_limited(response) => {
            SourceError::Quota(format!("{context}: HTTP 403: {body_message}"))
        }
        code => SourceError::Status {
            code,
            message: format!("{context}: {body_message}"),
        },
    }
}

fn sleep_ms(ms: u64) {
    if ms > 0 {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Join a base URL and a path (`/` handling on both sides).
pub(crate) fn join_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// Resolve a possibly relative `Location`/pagination URL against `base`.
pub(crate) fn resolve_url(base: &str, reference: &str) -> String {
    if reference.starts_with("http://") || reference.starts_with("https://") {
        return reference.to_string();
    }
    if reference.starts_with('/') {
        let origin = base.split_once("://").map_or_else(
            || base.to_string(),
            |(scheme, rest)| {
                let authority = rest.split('/').next().unwrap_or(rest);
                format!("{scheme}://{authority}")
            },
        );
        return format!("{origin}{reference}");
    }
    join_url(base, reference)
}

/// Bearer-token HTTP client for Google Workspace and Microsoft Graph
/// sources. Token refresh/rotatation/`401` handling comes from the
/// shared [`AuthorizedHttp`]; this layer owns status/rate-limit retry
/// so `Retry-After` and quota responses back off uniformly.
pub(crate) struct OAuthHttp {
    http: AuthorizedHttp,
    policy: RetryPolicy,
    retries: Cell<u64>,
}

impl OAuthHttp {
    pub fn new(
        endpoint: &SourceEndpoint,
        backend: Arc<dyn KeychainBackend>,
        default_token_url: &str,
    ) -> Result<Self, SourceError> {
        let config = OAuthRefreshConfig {
            token_ref: endpoint.token_ref.clone(),
            token_url: endpoint
                .token_url
                .clone()
                .unwrap_or_else(|| default_token_url.to_string()),
            client_id: endpoint.client_id.clone(),
            client_secret_ref: endpoint.client_secret_ref.clone(),
            max_attempts: endpoint.max_attempts.max(1),
            retry_delay_ms: endpoint.retry_delay_ms,
            timeout_secs: endpoint.timeout_secs,
        };
        let tokens = TokenManager::new_with_backend(config, backend)?;
        // `AuthorizedHttp` still refreshes on 401; we disable its
        // internal retry loop so this client owns one retry policy.
        let http = AuthorizedHttp::new(tokens, 1, endpoint.retry_delay_ms, endpoint.timeout_secs)?;
        Ok(Self {
            http,
            policy: RetryPolicy::new(endpoint),
            retries: Cell::new(0),
        })
    }

    /// Count of rate-limit / retryable-status retries consumed so far.
    pub fn retries(&self) -> u64 {
        self.retries.get()
    }

    fn bump_retries(&self) {
        self.retries.set(self.retries.get().saturating_add(1));
    }

    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, SourceError> {
        let attempts = self.policy.max_attempts;
        let mut attempt = 0u32;
        loop {
            match self.http.request(method, url, headers, body) {
                Ok(response) => {
                    let retryable =
                        oauth::is_retryable_status(response.status) || is_rate_limited(&response);
                    if retryable && attempt + 1 < attempts {
                        let delay = self
                            .policy
                            .delay_ms(attempt, parse_retry_after_ms(&response));
                        sleep_ms(delay);
                        self.bump_retries();
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) if error.is_retryable() && attempt + 1 < attempts => {
                    sleep_ms(self.policy.delay_ms(attempt, None));
                    self.bump_retries();
                    attempt += 1;
                }
                Err(error) => return Err(SourceError::from(error)),
            }
        }
    }

    /// GET an unauthenticated URL (pre-authenticated download redirects)
    /// with the same retry policy.
    pub fn get_plain(&self, url: &str) -> Result<HttpResponse, SourceError> {
        let attempts = self.policy.max_attempts;
        let mut attempt = 0u32;
        loop {
            match self.http.get_plain(url, &[]) {
                Ok(response) => {
                    let retryable =
                        oauth::is_retryable_status(response.status) || is_rate_limited(&response);
                    if retryable && attempt + 1 < attempts {
                        let delay = self
                            .policy
                            .delay_ms(attempt, parse_retry_after_ms(&response));
                        sleep_ms(delay);
                        self.bump_retries();
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) if error.is_retryable() && attempt + 1 < attempts => {
                    sleep_ms(self.policy.delay_ms(attempt, None));
                    self.bump_retries();
                    attempt += 1;
                }
                Err(error) => return Err(SourceError::from(error)),
            }
        }
    }

    /// GET a JSON document; non-2xx responses become [`SourceError`]s.
    pub fn get_json(&self, context: &str, url: &str) -> Result<Value, SourceError> {
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let response = self.request("GET", url, &headers, None)?;
        if !(200..300).contains(&response.status) {
            return Err(response_error(context, &response));
        }
        serde_json::from_slice(&response.body)
            .map_err(|error| SourceError::Protocol(format!("{context}: JSON: {error}")))
    }

    /// POST a JSON body and parse the JSON response.
    pub fn post_json(&self, context: &str, url: &str, body: &Value) -> Result<Value, SourceError> {
        let payload = serde_json::to_vec(body)
            .map_err(|error| SourceError::Protocol(format!("{context}: encode: {error}")))?;
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let response = self.request("POST", url, &headers, Some(&payload))?;
        if !(200..300).contains(&response.status) {
            return Err(response_error(context, &response));
        }
        serde_json::from_slice(&response.body)
            .map_err(|error| SourceError::Protocol(format!("{context}: JSON: {error}")))
    }

    /// Issue a request with an arbitrary method/headers/body and return
    /// raw bytes; non-2xx responses become [`SourceError`]s.
    pub fn request_bytes(
        &self,
        context: &str,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, SourceError> {
        let response = self.request(method, url, headers, body)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(context, &response))
        }
    }

    /// GET raw bytes; non-2xx responses become [`SourceError`]s.
    pub fn get_bytes(&self, context: &str, url: &str) -> Result<Vec<u8>, SourceError> {
        let response = self.request("GET", url, &[], None)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(context, &response))
        }
    }

    /// Download bytes, following at most one pre-authenticated redirect
    /// (`301`/`302`/`303`/`307`/`308`), as Graph content endpoints do.
    pub fn get_bytes_following_redirect(
        &self,
        context: &str,
        url: &str,
        base: &str,
    ) -> Result<Vec<u8>, SourceError> {
        let response = self.request("GET", url, &[], None)?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response.header("location").ok_or_else(|| {
                SourceError::Protocol(format!("{context}: redirect without Location"))
            })?;
            let target = resolve_url(base, location);
            let followed = self.get_plain(&target)?;
            if (200..300).contains(&followed.status) {
                return Ok(followed.body);
            }
            return Err(response_error(context, &followed));
        }
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(context, &response))
        }
    }
}

/// Resolve a keychain-only API credential reference
/// (`keychain:SERVICE/ACCOUNT`); inline/env/file references are refused
/// so static API tokens never live in configuration files.
pub(crate) fn resolve_keychain_secret(
    label: &str,
    reference: &str,
    backend: &dyn KeychainBackend,
) -> Result<String, SourceError> {
    let parsed = CredentialRef::parse(reference)
        .map_err(|error| SourceError::Config(format!("{label}: {error}")))?;
    let Some((service, account)) = parsed.keychain_parts() else {
        return Err(SourceError::Config(format!(
            "{label} must be a keychain:SERVICE/ACCOUNT reference"
        )));
    };
    match backend.get(service, account) {
        Ok(Some(secret)) => Ok(secret.expose().trim().to_string()),
        Ok(None) => Err(SourceError::Credentials(format!(
            "{label} `keychain:{service}/{account}` is not set in the OS keychain"
        ))),
        Err(error) => Err(SourceError::Credentials(format!("{label}: {error}"))),
    }
}

/// Static bearer-token HTTP client for keychain-authenticated sources
/// (GitHub, GitLab). `Debug` redacts the token; error messages never
/// include auth headers.
pub(crate) struct TokenHttp {
    token: String,
    policy: RetryPolicy,
    timeout_secs: u64,
    retries: Cell<u64>,
}

impl fmt::Debug for TokenHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenHttp")
            .field("token", &"<redacted>")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl TokenHttp {
    pub fn from_keychain(
        endpoint: &SourceEndpoint,
        reference: &str,
        backend: &dyn KeychainBackend,
    ) -> Result<Self, SourceError> {
        let token = resolve_keychain_secret("credential_ref", reference, backend)?;
        if token.is_empty() {
            return Err(SourceError::Credentials(
                "credential_ref resolved to an empty token".to_string(),
            ));
        }
        Ok(Self {
            token,
            policy: RetryPolicy::new(endpoint),
            timeout_secs: endpoint.timeout_secs.max(1),
            retries: Cell::new(0),
        })
    }

    pub fn retries(&self) -> u64 {
        self.retries.get()
    }

    fn bump_retries(&self) {
        self.retries.set(self.retries.get().saturating_add(1));
    }

    fn send_once(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, SourceError> {
        let client = HttpClient::new(url, Some(self.token.clone()))
            .map_err(|error| SourceError::Config(error.to_string()))?
            .with_timeout(Duration::from_secs(self.timeout_secs));
        client
            .send(method, "", headers, body)
            .map_err(|error| match error {
                crate::error::VaultError::Io(io) => SourceError::Transport(io),
                other => SourceError::Transport(io::Error::other(other.to_string())),
            })
    }

    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, SourceError> {
        let attempts = self.policy.max_attempts;
        let mut attempt = 0u32;
        loop {
            match self.send_once(method, url, headers, body) {
                Ok(response) => {
                    let retryable =
                        oauth::is_retryable_status(response.status) || is_rate_limited(&response);
                    if retryable && attempt + 1 < attempts {
                        let delay = self
                            .policy
                            .delay_ms(attempt, parse_retry_after_ms(&response));
                        sleep_ms(delay);
                        self.bump_retries();
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) if is_retryable_io(&error) && attempt + 1 < attempts => {
                    sleep_ms(self.policy.delay_ms(attempt, None));
                    self.bump_retries();
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub fn get_json(&self, context: &str, url: &str) -> Result<Value, SourceError> {
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let response = self.request("GET", url, &headers, None)?;
        if !(200..300).contains(&response.status) {
            return Err(response_error(context, &response));
        }
        serde_json::from_slice(&response.body)
            .map_err(|error| SourceError::Protocol(format!("{context}: JSON: {error}")))
    }

    pub fn get_bytes(&self, context: &str, url: &str) -> Result<Vec<u8>, SourceError> {
        let response = self.request("GET", url, &[], None)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(context, &response))
        }
    }

    pub fn request_bytes(
        &self,
        context: &str,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, SourceError> {
        let response = self.request(method, url, headers, body)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(context, &response))
        }
    }

    pub fn get_bytes_following_redirect(
        &self,
        context: &str,
        url: &str,
        base: &str,
    ) -> Result<Vec<u8>, SourceError> {
        let response = self.request("GET", url, &[], None)?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response.header("location").ok_or_else(|| {
                SourceError::Protocol(format!("{context}: redirect without Location"))
            })?;
            let target = resolve_url(base, location);
            let client = HttpClient::new(&target, None)
                .map_err(|error| SourceError::Config(error.to_string()))?
                .with_timeout(Duration::from_secs(self.timeout_secs));
            let mut attempt = 0u32;
            loop {
                let outcome = client
                    .send("GET", "", &[], None)
                    .map_err(|error| match error {
                        crate::error::VaultError::Io(io) => SourceError::Transport(io),
                        other => SourceError::Transport(io::Error::other(other.to_string())),
                    });
                match outcome {
                    Ok(followed) => {
                        let retryable = oauth::is_retryable_status(followed.status)
                            || is_rate_limited(&followed);
                        if retryable && attempt + 1 < self.policy.max_attempts {
                            sleep_ms(self.policy.delay_ms(attempt, None));
                            self.bump_retries();
                            attempt += 1;
                            continue;
                        }
                        if (200..300).contains(&followed.status) {
                            return Ok(followed.body);
                        }
                        return Err(response_error(context, &followed));
                    }
                    Err(error)
                        if is_retryable_io(&error) && attempt + 1 < self.policy.max_attempts =>
                    {
                        sleep_ms(self.policy.delay_ms(attempt, None));
                        self.bump_retries();
                        attempt += 1;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(context, &response))
        }
    }
}

/// Basic-auth `WebDAV` client for Nextcloud sources. `Debug` redacts the
/// authorization header.
pub(crate) struct BasicHttp {
    client: HttpClient,
    auth: String,
    policy: RetryPolicy,
    retries: Cell<u64>,
}

impl fmt::Debug for BasicHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicHttp")
            .field("auth", &"<redacted>")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl BasicHttp {
    pub fn new(
        endpoint_url: &str,
        username: &str,
        password: &str,
        policy: RetryPolicy,
    ) -> Result<Self, SourceError> {
        let client = HttpClient::new(endpoint_url, None)
            .map_err(|error| SourceError::Config(error.to_string()))?;
        Endpoint::parse(endpoint_url).map_err(|error| SourceError::Config(error.to_string()))?;
        let auth = format!(
            "Basic {}",
            base64_encode(format!("{username}:{password}").as_bytes())
        );
        Ok(Self {
            client,
            auth,
            policy,
            retries: Cell::new(0),
        })
    }

    pub fn retries(&self) -> u64 {
        self.retries.get()
    }

    fn bump_retries(&self) {
        self.retries.set(self.retries.get().saturating_add(1));
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, SourceError> {
        let attempts = self.policy.max_attempts;
        let mut attempt = 0u32;
        let mut wire = Vec::with_capacity(headers.len() + 1);
        wire.push(("Authorization".to_string(), self.auth.clone()));
        wire.extend_from_slice(headers);
        loop {
            let outcome =
                self.client
                    .send(method, path, &wire, body)
                    .map_err(|error| match error {
                        crate::error::VaultError::Io(io) => SourceError::Transport(io),
                        other => SourceError::Transport(io::Error::other(other.to_string())),
                    });
            match outcome {
                Ok(response) => {
                    let retryable =
                        oauth::is_retryable_status(response.status) || is_rate_limited(&response);
                    if retryable && attempt + 1 < attempts {
                        let delay = self
                            .policy
                            .delay_ms(attempt, parse_retry_after_ms(&response));
                        sleep_ms(delay);
                        self.bump_retries();
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) if is_retryable_io(&error) && attempt + 1 < attempts => {
                    sleep_ms(self.policy.delay_ms(attempt, None));
                    self.bump_retries();
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

fn is_retryable_io(error: &SourceError) -> bool {
    matches!(error, SourceError::Transport(io) if !matches!(io.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData))
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}
