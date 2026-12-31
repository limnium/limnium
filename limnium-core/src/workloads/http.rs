//! Bounded-retry bearer HTTP client for cloud / hypervisor / Kubernetes
//! workload APIs (#301). Credentials are OS-keychain references only
//! (`keychain:SERVICE/ACCOUNT`); resolved tokens are redacted in
//! `Debug` output and never appear in error messages or state files.

use std::cell::Cell;
use std::fmt;
use std::io;
use std::time::Duration;

use serde_json::Value;

use crate::credentials::{CredentialRef, KeychainBackend};
use crate::http::{HttpClient, HttpResponse};

use super::{WorkloadEndpoint, WorkloadError, WorkloadResult};

/// Retry/backoff policy shared by workload HTTP clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RetryPolicy {
    pub max_attempts: u32,
    pub retry_delay_ms: u64,
    pub max_retry_after_ms: u64,
}

impl RetryPolicy {
    pub fn new(endpoint: &WorkloadEndpoint) -> Self {
        Self {
            max_attempts: endpoint.max_attempts.max(1),
            retry_delay_ms: endpoint.retry_delay_ms,
            max_retry_after_ms: endpoint.max_retry_after_ms,
        }
    }

    pub fn delay_ms(&self, attempt: u32, retry_after_ms: Option<u64>) -> u64 {
        match retry_after_ms {
            Some(ms) => ms.min(self.max_retry_after_ms),
            None => self.retry_delay_ms.saturating_mul(1u64 << attempt.min(10)),
        }
    }
}

fn retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn parse_retry_after_ms(response: &HttpResponse) -> Option<u64> {
    response
        .header("retry-after")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|seconds| seconds.saturating_mul(1_000))
}

fn sleep_ms(ms: u64) {
    if ms > 0 {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

fn json_error_message(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let message = value
        .get("error")
        .and_then(|error| {
            error
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| error.get("code").and_then(Value::as_str))
                .or_else(|| error.as_str())
        })
        .or_else(|| value.get("message").and_then(Value::as_str))
        .map(str::to_string);
    message.map(|text| text.chars().take(200).collect())
}

fn response_error(context: &str, response: &HttpResponse) -> WorkloadError {
    let message = json_error_message(&response.body)
        .unwrap_or_else(|| response.body_text().chars().take(200).collect());
    match response.status {
        404 => WorkloadError::NotFound(format!("{context}: HTTP 404")),
        429 => WorkloadError::RateLimited {
            code: 429,
            message: format!("{context}: {message}"),
        },
        code => WorkloadError::Status {
            code,
            message: format!("{context}: {message}"),
        },
    }
}

fn resolve_token(reference: &str, backend: &dyn KeychainBackend) -> WorkloadResult<String> {
    let parsed = CredentialRef::parse(reference)
        .map_err(|error| WorkloadError::Config(format!("credential_ref: {error}")))?;
    let Some((service, account)) = parsed.keychain_parts() else {
        return Err(WorkloadError::Config(
            "credential_ref must be a keychain:SERVICE/ACCOUNT reference".to_string(),
        ));
    };
    match backend.get(service, account) {
        Ok(Some(secret)) => {
            let token = secret.expose().trim().to_string();
            if token.is_empty() {
                Err(WorkloadError::Credentials(format!(
                    "credential_ref `keychain:{service}/{account}` resolved to an empty token"
                )))
            } else {
                Ok(token)
            }
        }
        Ok(None) => Err(WorkloadError::Credentials(format!(
            "credential_ref `keychain:{service}/{account}` is not set in the OS keychain"
        ))),
        Err(error) => Err(WorkloadError::Credentials(format!(
            "credential_ref: {error}"
        ))),
    }
}

/// Bearer-token HTTP client with bounded retries, `Retry-After`, and
/// request/retry counters.
pub(crate) struct WorkloadHttp {
    token: Option<String>,
    policy: RetryPolicy,
    timeout_secs: u64,
    retries: Cell<u64>,
    requests: Cell<u64>,
}

impl fmt::Debug for WorkloadHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadHttp")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("policy", &self.policy)
            .field("requests", &self.requests.get())
            .field("retries", &self.retries.get())
            .finish_non_exhaustive()
    }
}

impl WorkloadHttp {
    pub fn new(endpoint: &WorkloadEndpoint, backend: &dyn KeychainBackend) -> WorkloadResult<Self> {
        let token = if endpoint.kind.requires_token() {
            if endpoint.credential_ref.trim().is_empty() {
                return Err(WorkloadError::Config(format!(
                    "{} requires credential_ref (keychain:SERVICE/ACCOUNT)",
                    endpoint.kind
                )));
            }
            Some(resolve_token(&endpoint.credential_ref, backend)?)
        } else {
            None
        };
        Ok(Self {
            token,
            policy: RetryPolicy::new(endpoint),
            timeout_secs: endpoint.timeout_secs.max(1),
            retries: Cell::new(0),
            requests: Cell::new(0),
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
    ) -> WorkloadResult<HttpResponse> {
        self.requests.set(self.requests.get().saturating_add(1));
        let client = HttpClient::new(url, self.token.clone())
            .map_err(|error| WorkloadError::Config(error.to_string()))?
            .with_timeout(Duration::from_secs(self.timeout_secs));
        client
            .send(method, "", headers, body)
            .map_err(|error| match error {
                crate::error::VaultError::Io(io) => WorkloadError::Transport(io),
                other => WorkloadError::Transport(io::Error::other(other.to_string())),
            })
    }

    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> WorkloadResult<HttpResponse> {
        let attempts = self.policy.max_attempts.max(1);
        let mut attempt = 0u32;
        loop {
            match self.send_once(method, url, headers, body) {
                Ok(response) => {
                    if retryable_status(response.status) && attempt + 1 < attempts {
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
                Err(error) if error.is_retryable_transport() && attempt + 1 < attempts => {
                    sleep_ms(self.policy.delay_ms(attempt, None));
                    self.bump_retries();
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub fn get_json(&self, context: &str, url: &str) -> WorkloadResult<Value> {
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let response = self.request("GET", url, &headers, None)?;
        if !(200..300).contains(&response.status) {
            return Err(response_error(context, &response));
        }
        serde_json::from_slice(&response.body)
            .map_err(|error| WorkloadError::Protocol(format!("{context}: JSON: {error}")))
    }

    pub fn post_json(&self, context: &str, url: &str, body: &Value) -> WorkloadResult<Value> {
        let payload = serde_json::to_vec(body)
            .map_err(|error| WorkloadError::Protocol(format!("{context}: encode: {error}")))?;
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let response = self.request("POST", url, &headers, Some(&payload))?;
        if !(200..300).contains(&response.status) {
            return Err(response_error(context, &response));
        }
        if response.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.body)
            .map_err(|error| WorkloadError::Protocol(format!("{context}: JSON: {error}")))
    }

    pub fn get_bytes(&self, context: &str, url: &str) -> WorkloadResult<Vec<u8>> {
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
    ) -> WorkloadResult<Vec<u8>> {
        let response = self.request(method, url, headers, body)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(context, &response))
        }
    }
}
