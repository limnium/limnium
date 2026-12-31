//! Governed agentic operations (#296): scoped MCP tokens, explicit
//! approvals, a hash-chained governance audit trail, local AI agent
//! inventory, pre-action checkpoints (Agent Guard), diff/anomaly
//! detection, and byte-exact rollback (Agent Rewind) with a vault-backed
//! undo checkpoint.
//!
//! Everything here is local, deterministic, and secret-safe:
//!
//! * Tokens are stored only as SHA-256 hashes (`<vault>/mcp-tokens.json`,
//!   0600); the bearer secret is printed once.
//! * Approvals bind principal + tool + canonical argument digest (+ the
//!   exact rewind plan id) and are single-use and time-bounded
//!   (`<vault>/mcp-approvals.json`, 0600).
//! * The audit trail (`<vault>/agent-audit.jsonl`) is a SHA-256 hash
//!   chain over canonical JSON records; [`verify_audit`] recomputes it.
//!   Records carry digests and counts, never argument values or file
//!   contents.
//! * Checkpoints copy workspace bytes into
//!   `<vault>/agents/checkpoints/<id>/` with a SHA-256 manifest; rewind
//!   first creates an undo checkpoint of the current workspace, restores
//!   the checkpoint byte-exactly (added files removed, deleted files
//!   recreated, modes restored), and verifies the tree digest.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::policy::{AgentPolicy, AgentRisk, Policy};
use crate::vaultkeys::atomic_write_private;

/// Directory holding governance state inside the vault.
pub const AGENTS_DIR: &str = "agents";
/// Scoped MCP token store (hashes + metadata only).
pub const TOKENS_FILE: &str = "mcp-tokens.json";
/// Pending/consumed MCP approval records.
pub const APPROVALS_FILE: &str = "mcp-approvals.json";
/// Hash-chained governance audit trail.
pub const AUDIT_FILE: &str = "agent-audit.jsonl";
/// Advisory lock file serializing audit appends.
pub const AUDIT_LOCK_FILE: &str = "agent-audit.lock";
/// Registered agent inventory snapshot.
pub const REGISTRY_FILE: &str = "registry.json";
/// Per-workspace latest checkpoint index.
pub const STATE_FILE: &str = "state.json";
/// Checkpoint directories under [`AGENTS_DIR`].
pub const CHECKPOINTS_DIR: &str = "checkpoints";
/// Bearer secret prefix for MCP tokens.
pub const TOKEN_PREFIX: &str = "lmt_";
/// Approval id prefix.
pub const APPROVAL_PREFIX: &str = "apr_";
/// Default approval lifetime (15 minutes).
pub const DEFAULT_APPROVAL_TTL_MS: u64 = 15 * 60 * 1000;
/// Genesis `prev_hash` for the first audit entry (64 zeroes).
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
/// Agent inventory schema version.
pub const AGENT_INVENTORY_SCHEMA: u32 = 1;
/// Checkpoint manifest version.
pub const CHECKPOINT_VERSION: u32 = 1;
/// Maximum bytes of one agent config file inspected during discovery (1 MiB).
pub const MAX_AGENT_CONFIG_BYTES: u64 = 1024 * 1024;
/// Extensions treated as ransomware-like in destructive-change detection.
const SUSPICIOUS_EXTENSIONS: [&str; 10] = [
    "locked",
    "encrypted",
    "crypt",
    "ransom",
    "ransomware",
    "enc",
    "dark",
    "basta",
    "zepto",
    "lockbit",
];

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    crate::vaultkeys::hex_encode(&digest)
}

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

/// Deterministic canonical JSON (object keys sorted, compact) used for
/// argument digests and audit record hashing.
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    use serde_json::Value;
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).unwrap_or_default(),
        Value::Array(items) => {
            let body: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", body.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let body: Vec<String> = keys
                .iter()
                .map(|key| {
                    let key_text = (*key).clone();
                    let value = map
                        .get(key_text.as_str())
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    format!(
                        "{}:{}",
                        serde_json::to_string(key_text.as_str()).unwrap_or_default(),
                        canonical_json(&value)
                    )
                })
                .collect();
            format!("{{{}}}", body.join(","))
        }
    }
}

/// SHA-256 digest of the canonical JSON of `value` (argument binding).
#[must_use]
pub fn args_digest(value: &serde_json::Value) -> String {
    sha256_hex(canonical_json(value).as_bytes())
}

// ---------------------------------------------------------------------------
// Scoped MCP tokens
// ---------------------------------------------------------------------------

/// Capability scope of one MCP token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpTokenScope {
    /// Read tools (`search`, `list`, `read_text`, `verify`, …).
    pub read: bool,
    /// Write-but-not-destructive tools (`checkpoint`).
    pub write: bool,
    /// Destructive tools (`restore`, `rollback`); implies `write`.
    pub destructive: bool,
    /// Tool allowlist (empty = every tool allowed by capability).
    pub tools: Vec<String>,
    /// Snapshot-relative path prefix restriction (empty = whole tree).
    pub path_prefix: String,
    /// Allowed snapshot sequence numbers (empty = all snapshots).
    pub snapshots: Vec<u64>,
    /// Allowed workspace roots for `checkpoint`/`rollback` (empty =
    /// any path outside the vault, subject to policy).
    pub workspaces: Vec<String>,
}

impl McpTokenScope {
    /// Read-only scope over the whole vault.
    #[must_use]
    pub fn read_only() -> Self {
        Self {
            read: true,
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

    /// Whether a snapshot sequence number is inside this scope.
    #[must_use]
    pub fn allows_snapshot(&self, seq: u64) -> bool {
        self.snapshots.is_empty() || self.snapshots.contains(&seq)
    }

    /// Whether a tool name is inside the explicit allowlist.
    #[must_use]
    pub fn allows_tool(&self, tool: &str) -> bool {
        self.tools.is_empty() || self.tools.iter().any(|allowed| allowed == tool)
    }

    /// Whether a workspace path is inside an allowed workspace root
    /// (empty `workspaces` allows any path).
    #[must_use]
    pub fn allows_workspace(&self, path: &Path) -> bool {
        if self.workspaces.is_empty() {
            return true;
        }
        let Ok(target) = fs::canonicalize(path) else {
            return false;
        };
        self.workspaces.iter().any(|root| {
            fs::canonicalize(root).is_ok_and(|root| target == root || target.starts_with(&root))
        })
    }

    /// Validate and normalize the scope (labels, `..` prefixes, sorted
    /// snapshots).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an unsafe or empty field.
    pub fn validate(&mut self) -> Result<()> {
        self.snapshots.sort_unstable();
        self.snapshots.dedup();
        let prefix = self.normalized_prefix();
        if prefix.split('/').any(|part| part == "..") {
            return Err(VaultError::Corrupt(
                "MCP token path prefix must not contain `..`".to_string(),
            ));
        }
        self.path_prefix = prefix;
        self.tools.sort();
        self.tools.dedup();
        self.workspaces.sort();
        self.workspaces.dedup();
        if self.destructive {
            self.write = true;
        }
        if self.write {
            self.read = true;
        }
        Ok(())
    }
}

/// One scoped MCP token record (hash only, never the secret).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTokenRecord {
    pub label: String,
    /// `sha256:<lowercase hex>` of the bearer secret.
    pub token_hash: String,
    #[serde(default)]
    pub scope: McpTokenScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(default)]
    pub created_ms: u64,
}

/// Public token metadata (never the secret, hash, or raw workspaces?
/// workspace paths are operational metadata like `path_prefix`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct McpTokenListing {
    pub label: String,
    pub read: bool,
    pub write: bool,
    pub destructive: bool,
    pub tools: Vec<String>,
    pub path_prefix: String,
    pub snapshots: Vec<u64>,
    pub workspaces: Vec<String>,
    pub expires_ms: Option<u64>,
    pub created_ms: u64,
    pub expired: bool,
}

/// Token store (`<vault>/mcp-tokens.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTokenStore {
    #[serde(default)]
    pub tokens: BTreeMap<String, McpTokenRecord>,
}

/// Token authentication failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenAuthError {
    Unauthorized,
    Expired,
}

impl std::fmt::Display for TokenAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenAuthError::Unauthorized => f.write_str("invalid MCP token"),
            TokenAuthError::Expired => f.write_str("MCP token has expired"),
        }
    }
}

/// Authenticated MCP principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpPrincipal {
    pub label: String,
    pub scoped: bool,
    pub scope: McpTokenScope,
    /// True when no credential authenticated (only possible when tokens
    /// are configured and none was supplied).
    pub anonymous: bool,
}

impl McpPrincipal {
    /// Local read-only principal used when no MCP tokens are configured
    /// (the `limnium mcp` default, matching the pre-governance server).
    #[must_use]
    pub fn local_read_only() -> Self {
        Self {
            label: "local".to_string(),
            scoped: true,
            scope: McpTokenScope::read_only(),
            anonymous: false,
        }
    }

    /// Anonymous principal: no capability at all.
    #[must_use]
    pub fn anonymous() -> Self {
        Self {
            label: "anonymous".to_string(),
            scoped: true,
            scope: McpTokenScope::default(),
            anonymous: true,
        }
    }

    /// Whether this principal may call read tools.
    #[must_use]
    pub fn can_read(&self) -> bool {
        !self.anonymous && self.scope.read
    }

    /// Whether this principal may call write (non-destructive) tools.
    #[must_use]
    pub fn can_write(&self) -> bool {
        !self.anonymous && self.scope.write
    }

    /// Whether this principal may call destructive tools.
    #[must_use]
    pub fn can_destroy(&self) -> bool {
        !self.anonymous && self.scope.destructive
    }
}

fn token_file(vault_dir: &Path) -> PathBuf {
    vault_dir.join(TOKENS_FILE)
}

fn hash_token_secret(secret: &str) -> String {
    format!("sha256:{}", sha256_hex(secret.as_bytes()))
}

fn valid_label(label: &str) -> bool {
    let label = label.trim();
    !label.is_empty()
        && label.len() <= 64
        && label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

impl McpTokenStore {
    /// Load `<vault>/mcp-tokens.json`, or an empty store when absent.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = token_file(vault_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)?;
        serde_json::from_str(&text).map_err(|error| {
            VaultError::Corrupt(format!("{}: invalid token store: {error}", path.display()))
        })
    }

    /// Persist the store with owner-only permissions (atomic).
    ///
    /// # Errors
    ///
    /// Propagates JSON and I/O errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        atomic_write_private(&token_file(vault_dir), format!("{text}\n").as_bytes())
    }

    /// Whether any scoped token is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Create a scoped token. Returns the bearer secret once; only its
    /// SHA-256 hash is stored.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an invalid/duplicate label,
    /// an expiry in the past, an unsafe scope, or CSRNG failure.
    pub fn add_token(
        &mut self,
        label: &str,
        mut scope: McpTokenScope,
        expires_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<String> {
        let label = label.trim();
        if !valid_label(label) {
            return Err(VaultError::Corrupt(
                "token label must be 1-64 characters of [A-Za-z0-9._-]".to_string(),
            ));
        }
        if self.tokens.contains_key(label) {
            return Err(VaultError::Corrupt(format!(
                "MCP token label `{label}` already exists"
            )));
        }
        if let Some(expiry) = expires_ms {
            if expiry <= now_ms {
                return Err(VaultError::Corrupt(
                    "token expiry must be in the future".to_string(),
                ));
            }
        }
        scope.validate()?;
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw)
            .map_err(|error| VaultError::Corrupt(format!("token CSPRNG: {error}")))?;
        let secret = format!("{TOKEN_PREFIX}{}", crate::vaultkeys::hex_encode(&raw));
        self.tokens.insert(
            label.to_string(),
            McpTokenRecord {
                label: label.to_string(),
                token_hash: hash_token_secret(&secret),
                scope,
                expires_ms,
                created_ms: now_ms,
            },
        );
        Ok(secret)
    }

    /// Revoke a token by label; returns whether one was removed.
    pub fn revoke_token(&mut self, label: &str) -> bool {
        self.tokens.remove(label.trim()).is_some()
    }

    /// Public metadata for every token (never secrets or hashes), sorted.
    #[must_use]
    pub fn listing(&self, now_ms: u64) -> Vec<McpTokenListing> {
        self.tokens
            .values()
            .map(|record| McpTokenListing {
                label: record.label.clone(),
                read: record.scope.read,
                write: record.scope.write,
                destructive: record.scope.destructive,
                tools: record.scope.tools.clone(),
                path_prefix: record.scope.normalized_prefix(),
                snapshots: record.scope.snapshots.clone(),
                workspaces: record.scope.workspaces.clone(),
                expires_ms: record.expires_ms,
                created_ms: record.created_ms,
                expired: record.expires_ms.is_some_and(|expiry| now_ms >= expiry),
            })
            .collect()
    }

    /// Authenticate a bearer secret in constant time (all records are
    /// compared in full, no early exit).
    ///
    /// # Errors
    ///
    /// Returns [`TokenAuthError::Expired`] for an expired token and
    /// [`TokenAuthError::Unauthorized`] for an unknown/empty secret.
    pub fn authorize(
        &self,
        token: &str,
        now_ms: u64,
    ) -> std::result::Result<McpPrincipal, TokenAuthError> {
        if token.is_empty() {
            return Err(TokenAuthError::Unauthorized);
        }
        let candidate = hash_token_secret(token);
        let candidate_bytes = candidate.as_bytes();
        let mut matched: Option<(&String, &McpTokenRecord, bool)> = None;
        for (label, record) in &self.tokens {
            if constant_time_eq(record.token_hash.as_bytes(), candidate_bytes) && matched.is_none()
            {
                let expired = record.expires_ms.is_some_and(|expiry| now_ms >= expiry);
                matched = Some((label, record, expired));
            }
        }
        let Some((_label, record, expired)) = matched else {
            return Err(TokenAuthError::Unauthorized);
        };
        if expired {
            return Err(TokenAuthError::Expired);
        }
        Ok(McpPrincipal {
            label: record.label.clone(),
            scoped: true,
            scope: record.scope.clone(),
            anonymous: false,
        })
    }

    /// Resolve the principal for a server request: a supplied token is
    /// authorized against the store; with no token and an empty store
    /// the local read-only principal is used; with no token and
    /// configured tokens the caller stays anonymous (denied).
    ///
    /// # Errors
    ///
    /// Returns the token error message for an invalid/expired supplied
    /// token.
    pub fn resolve(
        &self,
        token: Option<&str>,
        now_ms: u64,
    ) -> std::result::Result<McpPrincipal, String> {
        match token {
            Some(token) if !token.is_empty() => self
                .authorize(token, now_ms)
                .map_err(|error| error.to_string()),
            _ => {
                if self.tokens.is_empty() {
                    Ok(McpPrincipal::local_read_only())
                } else {
                    Ok(McpPrincipal::anonymous())
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

/// One approval/preview record binding a destructive tool call to exact
/// arguments (and, for rewind, the exact plan id).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub principal: String,
    pub tool: String,
    pub args_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    pub created_ms: u64,
    pub expires_ms: u64,
    #[serde(default)]
    pub used: bool,
}

/// Approval store (`<vault>/mcp-approvals.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalStore {
    #[serde(default)]
    pub approvals: BTreeMap<String, ApprovalRecord>,
}

/// Approval consumption failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    NotFound,
    Expired,
    Used,
    Mismatch(&'static str),
}

impl std::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApprovalError::NotFound => f.write_str("unknown approval id"),
            ApprovalError::Expired => f.write_str("approval expired; request a new dry run"),
            ApprovalError::Used => f.write_str("approval was already used; request a new dry run"),
            ApprovalError::Mismatch(what) => {
                write!(f, "approval does not match this request ({what})")
            }
        }
    }
}

fn approvals_file(vault_dir: &Path) -> PathBuf {
    vault_dir.join(APPROVALS_FILE)
}

impl ApprovalStore {
    /// Load `<vault>/mcp-approvals.json`, or an empty store when absent.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = approvals_file(vault_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)?;
        serde_json::from_str(&text).map_err(|error| {
            VaultError::Corrupt(format!(
                "{}: invalid approval store: {error}",
                path.display()
            ))
        })
    }

    /// Persist the store with owner-only permissions (atomic).
    ///
    /// # Errors
    ///
    /// Propagates JSON and I/O errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        atomic_write_private(&approvals_file(vault_dir), format!("{text}\n").as_bytes())
    }

    /// Create an approval bound to `(principal, tool, args_hash,
    /// plan_id)`. Expired entries older than a day are pruned.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] on CSRNG failure.
    pub fn create(
        &mut self,
        principal: &str,
        tool: &str,
        args_hash: &str,
        plan_id: Option<&str>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<ApprovalRecord> {
        let prune_before = now_ms.saturating_sub(86_400_000);
        self.approvals
            .retain(|_, record| record.expires_ms > prune_before || !record.used);
        let mut raw = [0u8; 16];
        getrandom::getrandom(&mut raw)
            .map_err(|error| VaultError::Corrupt(format!("approval CSPRNG: {error}")))?;
        let id = format!("{APPROVAL_PREFIX}{}", crate::vaultkeys::hex_encode(&raw));
        let record = ApprovalRecord {
            id: id.clone(),
            principal: principal.to_string(),
            tool: tool.to_string(),
            args_hash: args_hash.to_string(),
            plan_id: plan_id.map(str::to_string),
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(ttl_ms.max(1)),
            used: false,
        };
        self.approvals.insert(id, record.clone());
        Ok(record)
    }

    /// Consume an approval exactly once, verifying principal, tool,
    /// argument digest, expiry, and (when present) the plan id.
    ///
    /// # Errors
    ///
    /// Returns the specific [`ApprovalError`] on any mismatch.
    pub fn consume(
        &mut self,
        id: &str,
        principal: &str,
        tool: &str,
        args_hash: &str,
        plan_id: Option<&str>,
        now_ms: u64,
    ) -> std::result::Result<ApprovalRecord, ApprovalError> {
        let Some(record) = self.approvals.get(id) else {
            return Err(ApprovalError::NotFound);
        };
        if record.used {
            return Err(ApprovalError::Used);
        }
        if now_ms >= record.expires_ms {
            return Err(ApprovalError::Expired);
        }
        if record.principal != principal {
            return Err(ApprovalError::Mismatch("principal"));
        }
        if record.tool != tool {
            return Err(ApprovalError::Mismatch("tool"));
        }
        if record.args_hash != args_hash {
            return Err(ApprovalError::Mismatch("arguments"));
        }
        if let Some(expected) = record.plan_id.as_deref() {
            if Some(expected) != plan_id {
                return Err(ApprovalError::Mismatch("plan"));
            }
        }
        let Some(record) = self.approvals.get_mut(id) else {
            return Err(ApprovalError::NotFound);
        };
        record.used = true;
        Ok(record.clone())
    }

    /// Number of unused, unexpired approvals.
    #[must_use]
    pub fn pending(&self, now_ms: u64) -> usize {
        self.approvals
            .values()
            .filter(|record| !record.used && now_ms < record.expires_ms)
            .count()
    }
}

// ---------------------------------------------------------------------------
// Hash-chained governance audit
// ---------------------------------------------------------------------------

/// One governance audit record (hash-chained).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub principal: String,
    pub tool: String,
    pub action: String,
    pub args_digest: String,
    pub decision: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Serialize)]
struct AuditPayload<'a> {
    seq: u64,
    ts_ms: u64,
    principal: &'a str,
    tool: &'a str,
    action: &'a str,
    args_digest: &'a str,
    decision: &'a str,
    outcome: &'a str,
    detail: Option<&'a str>,
    prev_hash: &'a str,
}

fn audit_entry_hash(entry: &AuditEntry) -> String {
    let payload = AuditPayload {
        seq: entry.seq,
        ts_ms: entry.ts_ms,
        principal: &entry.principal,
        tool: &entry.tool,
        action: &entry.action,
        args_digest: &entry.args_digest,
        decision: &entry.decision,
        outcome: &entry.outcome,
        detail: entry.detail.as_deref(),
        prev_hash: &entry.prev_hash,
    };
    let canonical = serde_json::to_value(&payload)
        .map(|value| canonical_json(&value))
        .unwrap_or_default();
    sha256_hex(format!("{}\n{}", entry.prev_hash, canonical).as_bytes())
}

fn audit_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(AUDIT_FILE)
}

fn load_audit_entries(vault_dir: &Path) -> Result<Vec<AuditEntry>> {
    let path = audit_path(vault_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(line).map_err(|error| {
            VaultError::Corrupt(format!(
                "agent audit line {}: invalid JSON: {error}",
                index + 1
            ))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Append one entry to the hash-chained governance audit trail. The
/// append is serialized with an advisory file lock and fsynced.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the existing trail's tail is
/// unreadable or I/O fails.
#[allow(clippy::too_many_arguments)]
pub fn append_audit(
    vault_dir: &Path,
    principal: &str,
    tool: &str,
    action: &str,
    args_hash: &str,
    decision: &str,
    outcome: &str,
    detail: Option<&str>,
    ts_ms: u64,
) -> Result<AuditEntry> {
    fs::create_dir_all(vault_dir)?;
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(vault_dir.join(AUDIT_LOCK_FILE))?;
    FileExt::lock_exclusive(&lock_file)?;
    let result = append_audit_locked(
        vault_dir, principal, tool, action, args_hash, decision, outcome, detail, ts_ms,
    );
    let _ = FileExt::unlock(&lock_file);
    result
}

#[allow(clippy::too_many_arguments)]
fn append_audit_locked(
    vault_dir: &Path,
    principal: &str,
    tool: &str,
    action: &str,
    args_hash: &str,
    decision: &str,
    outcome: &str,
    detail: Option<&str>,
    ts_ms: u64,
) -> Result<AuditEntry> {
    let entries = load_audit_entries(vault_dir)?;
    let (seq, prev_hash) = match entries.last() {
        Some(last) => (last.seq + 1, last.hash.clone()),
        None => (1, AUDIT_GENESIS_HASH.to_string()),
    };
    let mut entry = AuditEntry {
        seq,
        ts_ms,
        principal: principal.to_string(),
        tool: tool.to_string(),
        action: action.to_string(),
        args_digest: args_hash.to_string(),
        decision: decision.to_string(),
        outcome: outcome.to_string(),
        detail: detail.map(str::to_string),
        prev_hash,
        hash: String::new(),
    };
    entry.hash = audit_entry_hash(&entry);
    let line = serde_json::to_string(&entry)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path(vault_dir))?;
    writeln!(file, "{line}")?;
    file.sync_data()?;
    Ok(entry)
}

/// Load audit entries in chronological order; `limit` keeps only the
/// newest N.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for a malformed line.
pub fn load_audit(vault_dir: &Path, limit: Option<usize>) -> Result<Vec<AuditEntry>> {
    let mut entries = load_audit_entries(vault_dir)?;
    if let Some(limit) = limit {
        if entries.len() > limit {
            entries = entries.split_off(entries.len() - limit);
        }
    }
    Ok(entries)
}

/// Result of verifying the governance audit hash chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerification {
    pub ok: bool,
    pub entries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Recompute the governance audit trail: sequence continuity, previous
/// hash linkage, and per-record hashes.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] only for a malformed line; hash
/// mismatches are reported in [`AuditVerification`].
pub fn verify_audit(vault_dir: &Path) -> Result<AuditVerification> {
    let entries = load_audit_entries(vault_dir)?;
    let mut prev = AUDIT_GENESIS_HASH.to_string();
    let mut head = None;
    for (index, entry) in entries.iter().enumerate() {
        let expected_seq = index as u64 + 1;
        if entry.seq != expected_seq {
            return Ok(AuditVerification {
                ok: false,
                entries: entries.len() as u64,
                head_hash: head,
                error: Some(format!(
                    "entry {} has sequence {} (expected {expected_seq})",
                    index + 1,
                    entry.seq
                )),
            });
        }
        if entry.prev_hash != prev {
            return Ok(AuditVerification {
                ok: false,
                entries: entries.len() as u64,
                head_hash: head,
                error: Some(format!(
                    "entry #{} prev_hash does not match the previous record",
                    entry.seq
                )),
            });
        }
        let recomputed = audit_entry_hash(entry);
        if recomputed != entry.hash {
            return Ok(AuditVerification {
                ok: false,
                entries: entries.len() as u64,
                head_hash: head,
                error: Some(format!(
                    "entry #{} hash mismatch (tampered record)",
                    entry.seq
                )),
            });
        }
        prev.clone_from(&entry.hash);
        head = Some(entry.hash.clone());
    }
    Ok(AuditVerification {
        ok: true,
        entries: entries.len() as u64,
        head_hash: head,
        error: None,
    })
}

/// Record a governance alert (blocked/unsafe agent action or destructive
/// change) in the vault alert center. Best-effort; never carries
/// argument values or file contents.
#[must_use]
pub fn record_governance_alert(
    vault_dir: &Path,
    kind: crate::notify::AlertKind,
    message: &str,
    details: &[(String, serde_json::Value)],
    ts_ms: u64,
) -> bool {
    let mut event = crate::notify::AlertEvent::new(kind, message);
    for (key, value) in details {
        event = event.with_detail(key, value.clone());
    }
    crate::notify::record_alert_event(vault_dir, &event, ts_ms).is_ok()
}

fn path_inside(path: &Path, root: &Path) -> bool {
    let normalize = |value: &Path| -> PathBuf {
        if let Ok(canonical) = fs::canonicalize(value) {
            return canonical;
        }
        let absolute = if value.is_absolute() {
            value.to_path_buf()
        } else {
            std::env::current_dir().unwrap_or_default().join(value)
        };
        let mut out = PathBuf::new();
        for component in absolute.components() {
            match component {
                Component::ParentDir => {
                    out.pop();
                }
                Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    };
    normalize(path).starts_with(normalize(root))
}

/// Normalize a workspace path: canonicalize the deepest existing
/// ancestor so missing paths resolve consistently.
fn normalize_workspace_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if let Ok(canonical) = fs::canonicalize(&absolute) {
        return Ok(canonical);
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = absolute.as_path();
    loop {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        let Some(parent) = cursor.parent() else {
            return Ok(absolute.clone());
        };
        if let Ok(canonical) = fs::canonicalize(parent) {
            let mut out = canonical;
            for part in tail.iter().rev() {
                out.push(part);
            }
            return Ok(out);
        }
        cursor = parent;
    }
}

/// Policy refusal helper for agent/MCP actions: vault internals,
/// `blocked_paths`, `allowed_workspaces`, `block_destructive`, and
/// legal holds on snapshot sources are always refused.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] for a refusal.
#[allow(clippy::too_many_lines)]
pub fn check_agent_action_policy(
    vault_dir: &Path,
    action: &str,
    paths: &[PathBuf],
    destructive: bool,
    now_ms: u64,
) -> Result<()> {
    let vault_root = fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf());
    let policy = Policy::load(vault_dir)?
        .map(|policy| policy.agents)
        .unwrap_or_default();
    let refuse = |message: String, alert: bool| -> Result<()> {
        if alert && policy.enabled && policy.alert_on_destructive {
            let _ = record_governance_alert(
                vault_dir,
                crate::notify::AlertKind::AgentBlocked,
                &format!("agent action `{action}` blocked by policy: {message}"),
                &[
                    ("action".to_string(), serde_json::Value::from(action)),
                    (
                        "reason".to_string(),
                        serde_json::Value::from(message.clone()),
                    ),
                ],
                now_ms,
            );
        }
        Err(VaultError::PolicyRefused(message))
    };
    // Legal holds on snapshots: never mutate anything inside a held
    // snapshot's source tree.
    let holds = crate::anomaly::list_holds(vault_dir).unwrap_or_default();
    let mut held_sources: Vec<(u64, String)> = Vec::new();
    if !holds.is_empty() {
        if let Ok(head) = crate::catalog_anchor::read_catalog_head(vault_dir) {
            for snapshot in &head.snapshots {
                if holds.contains(&snapshot.seq) {
                    held_sources.push((snapshot.seq, snapshot.source.clone()));
                }
            }
        }
    }
    for path in paths {
        let absolute = normalize_workspace_path(path)?;
        if path_inside(&absolute, &vault_root) || absolute == vault_root {
            return refuse(
                format!(
                    "refusing to modify the vault directory {} (WORM/legal-hold protection)",
                    vault_root.display()
                ),
                true,
            );
        }
        if let Some((seq, _)) = held_sources.iter().find(|(_, source)| {
            let source_path = normalize_workspace_path(Path::new(source)).unwrap_or_default();
            !source_path.as_os_str().is_empty()
                && (absolute == source_path || path_inside(&absolute, &source_path))
        }) {
            return refuse(
                format!(
                    "refusing to modify {}: it is under a legal hold on snapshot #{seq}",
                    absolute.display()
                ),
                true,
            );
        }
        if policy.enabled {
            let rendered = absolute.to_string_lossy().replace('\\', "/");
            if policy.blocked_paths.iter().any(|pattern| {
                crate::retention::path_matches(pattern, &rendered)
                    || crate::retention::path_matches(pattern, &path.to_string_lossy())
            }) {
                return refuse(
                    format!(
                        "path {} is blocked by policy agents.blocked_paths",
                        absolute.display()
                    ),
                    true,
                );
            }
            if !policy.allowed_workspaces.is_empty()
                && !policy.allowed_workspaces.iter().any(|root| {
                    normalize_workspace_path(Path::new(root))
                        .is_ok_and(|root| absolute == root || path_inside(&absolute, &root))
                })
            {
                return refuse(
                    format!(
                        "path {} is outside policy agents.allowed_workspaces",
                        absolute.display()
                    ),
                    true,
                );
            }
        }
    }
    if destructive && policy.enabled && policy.block_destructive {
        return refuse(
            "destructive agent actions are blocked by policy agents.block_destructive".to_string(),
            true,
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Agent inventory
// ---------------------------------------------------------------------------

/// One file discovered as an AI agent configuration/prompt/permission
/// file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPermission {
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub shell: bool,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub tools: Vec<String>,
}

/// One discovered (or registered) agent configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEntry {
    pub name: String,
    /// `claude_desktop`, `cursor`, `vscode`, `claude_settings`, `prompt`,
    /// `cursor_rules`, `mcp_config`, `openai_compatible`, `codex`, …
    pub kind: String,
    pub config_path: String,
    #[serde(default)]
    pub workspace_paths: Vec<String>,
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub permission: AgentPermission,
    pub risk: AgentRisk,
    #[serde(default)]
    pub risk_reasons: Vec<String>,
    #[serde(default)]
    pub data_access: Vec<String>,
    /// Environment variable names only (never values).
    #[serde(default)]
    pub secret_refs: Vec<String>,
    #[serde(default)]
    pub policy_allowed: bool,
}

/// Result of agent discovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInventoryReport {
    pub schema: u32,
    pub roots: Vec<String>,
    pub agents: Vec<AgentEntry>,
    pub files_scanned: u64,
    pub skipped: u64,
    pub risk_counts: BTreeMap<String, u64>,
}

/// Persisted agent registry (`<vault>/agents/registry.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRegistry {
    pub schema: u32,
    pub registered_ms: u64,
    pub roots: Vec<String>,
    pub agents: Vec<AgentEntry>,
    pub risk_counts: BTreeMap<String, u64>,
}

fn registry_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(AGENTS_DIR).join(REGISTRY_FILE)
}

/// Load the registered agent inventory, if any.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn load_registry(vault_dir: &Path) -> Result<Option<AgentRegistry>> {
    let path = registry_path(vault_dir);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    let registry: AgentRegistry = serde_json::from_str(&text).map_err(|error| {
        VaultError::Corrupt(format!(
            "{}: invalid agent registry: {error}",
            path.display()
        ))
    })?;
    Ok(Some(registry))
}

/// Persist an agent inventory snapshot as the registry (atomic, 0600).
///
/// # Errors
///
/// Propagates JSON/I/O errors.
pub fn register_inventory(
    vault_dir: &Path,
    report: &AgentInventoryReport,
    now_ms: u64,
) -> Result<AgentRegistry> {
    let registry = AgentRegistry {
        schema: report.schema,
        registered_ms: now_ms,
        roots: report.roots.clone(),
        agents: report.agents.clone(),
        risk_counts: report.risk_counts.clone(),
    };
    let path = registry_path(vault_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(&registry)?;
    atomic_write_private(&path, format!("{text}\n").as_bytes())?;
    Ok(registry)
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !value.is_empty() && !list.iter().any(|item| item == &value) {
        list.push(value);
    }
}

fn secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "KEY",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "PRIVATE",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn tool_capabilities(tool: &str, permission: &mut AgentPermission) {
    let lower = tool.to_ascii_lowercase();
    push_unique(&mut permission.tools, tool.trim().to_string());
    if ["bash", "shell", "terminal", "exec", "command", "run"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        permission.shell = true;
    }
    if [
        "write", "edit", "create", "delete", "remove", "rm", "patch", "move",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        permission.write = true;
    }
    if ["fetch", "web", "network", "http", "browser", "search"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        permission.network = true;
    }
}

fn path_like(text: &str) -> bool {
    let text = text.trim();
    text.starts_with('/')
        || text.starts_with("~/")
        || text.starts_with("./")
        || text.starts_with("../")
        || (text.len() >= 3
            && text.as_bytes()[1] == b':'
            && matches!(text.as_bytes()[2], b'\\' | b'/'))
}

fn normalize_agent_path(text: &str, config_dir: &Path) -> String {
    let cleaned = text.trim().trim_matches('"');
    let expanded = if let Some(rest) = cleaned.strip_prefix("~/") {
        std::env::var_os("HOME").map_or_else(
            || PathBuf::from(cleaned),
            |home| PathBuf::from(home).join(rest),
        )
    } else if cleaned.starts_with("./") || cleaned.starts_with("../") {
        config_dir.join(cleaned)
    } else {
        PathBuf::from(cleaned)
    };
    let normalized = normalize_workspace_path(&expanded).unwrap_or(expanded);
    normalized.to_string_lossy().replace('\\', "/")
}

fn collect_path_strings(value: &serde_json::Value, config_dir: &Path, entry: &mut AgentEntry) {
    match value {
        serde_json::Value::String(text) => {
            if path_like(text) {
                push_unique(
                    &mut entry.workspace_paths,
                    normalize_agent_path(text, config_dir),
                );
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_path_strings(item, config_dir, entry);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values() {
                collect_path_strings(val, config_dir, entry);
            }
        }
        _ => {}
    }
}

fn extract_server(
    value: &serde_json::Value,
    name: &str,
    config_dir: &Path,
    entry: &mut AgentEntry,
) {
    let serde_json::Value::Object(map) = value else {
        return;
    };
    if map.contains_key("command") {
        entry.permission.shell = true;
        push_unique(
            &mut entry.risk_reasons,
            format!("MCP server `{name}` runs a local command"),
        );
    }
    if let Some(serde_json::Value::Array(items)) = map.get("args") {
        let mut expect_path = false;
        for item in items {
            let Some(text) = item.as_str() else {
                continue;
            };
            if expect_path || path_like(text) {
                push_unique(
                    &mut entry.workspace_paths,
                    normalize_agent_path(text, config_dir),
                );
                expect_path = false;
            } else if matches!(
                text,
                "--root" | "--workspace" | "--path" | "--dir" | "--cwd" | "--directory"
            ) {
                expect_path = true;
            }
            if let Some(rest) = text
                .strip_prefix("--workspace=")
                .or_else(|| text.strip_prefix("--root="))
                .or_else(|| text.strip_prefix("--path="))
            {
                push_unique(
                    &mut entry.workspace_paths,
                    normalize_agent_path(rest, config_dir),
                );
            }
        }
    }
    if let Some(serde_json::Value::Object(env)) = map.get("env") {
        for key in env.keys() {
            if secret_env_name(key) {
                push_unique(&mut entry.secret_refs, key.clone());
            }
        }
    }
    if map.get("autoApprove").and_then(serde_json::Value::as_bool) == Some(true) {
        entry.permission.write = true;
        push_unique(
            &mut entry.risk_reasons,
            format!("MCP server `{name}` enables auto-approval"),
        );
    }
}

#[allow(clippy::too_many_lines)]
fn extract_json_config(value: &serde_json::Value, config_dir: &Path, entry: &mut AgentEntry) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map {
                let lower = key.to_ascii_lowercase();
                match lower.as_str() {
                    "mcpservers" | "servers" => {
                        if let serde_json::Value::Object(servers) = val {
                            for (server_name, server_value) in servers {
                                push_unique(&mut entry.mcp_servers, server_name.clone());
                                extract_server(server_value, server_name, config_dir, entry);
                            }
                        }
                    }
                    "env" | "environment" => {
                        if let serde_json::Value::Object(env) = val {
                            for env_key in env.keys() {
                                if secret_env_name(env_key) {
                                    push_unique(&mut entry.secret_refs, env_key.clone());
                                }
                            }
                        }
                    }
                    "write" | "allowwrite" | "writefile" | "allow_write" => {
                        if val.as_bool() == Some(true) {
                            entry.permission.write = true;
                        }
                    }
                    "shell" | "allowshell" | "runcommand" | "execute" | "allow_shell" => {
                        if val.as_bool() == Some(true) {
                            entry.permission.shell = true;
                        }
                    }
                    "network" | "allownetwork" | "webfetch" | "allow_network" => {
                        if val.as_bool() == Some(true) {
                            entry.permission.network = true;
                        }
                    }
                    "workspace" | "workspacefolder" | "workspacepath" | "cwd" | "root"
                    | "directory" | "paths" | "workspaceroots" | "folders" => {
                        collect_path_strings(val, config_dir, entry);
                    }
                    "allowedtools" | "tools" | "allow" | "ask" | "deny" | "autoapprove" => {
                        if let serde_json::Value::Array(items) = val {
                            for item in items {
                                if let Some(tool) = item.as_str() {
                                    tool_capabilities(tool, &mut entry.permission);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                extract_json_config(val, config_dir, entry);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                extract_json_config(item, config_dir, entry);
            }
        }
        _ => {}
    }
}

fn text_capabilities(text: &str, entry: &mut AgentEntry) {
    let lower = text.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|needle| lower.contains(needle));
    if has(&[
        "bash",
        "shell",
        "terminal",
        "execute command",
        "run command",
        "subprocess",
    ]) {
        entry.permission.shell = true;
        push_unique(
            &mut entry.risk_reasons,
            "prompt/tool file grants shell capability".to_string(),
        );
    }
    if has(&[
        "write file",
        "edit file",
        "modify files",
        "delete file",
        "rm -rf",
        "overwrite",
    ]) {
        entry.permission.write = true;
        push_unique(
            &mut entry.risk_reasons,
            "prompt/tool file grants write capability".to_string(),
        );
    }
    if has(&[
        "curl ",
        "wget ",
        "http://",
        "https://",
        "network access",
        "fetch url",
    ]) {
        entry.permission.network = true;
        push_unique(
            &mut entry.risk_reasons,
            "prompt/tool file grants network capability".to_string(),
        );
    }
}

fn kind_for_agent_file(root: &Path, path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let rel = path
        .strip_prefix(root)
        .ok()
        .map(|rel| {
            rel.to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    match name.as_str() {
        "claude_desktop_config.json" => Some("claude_desktop"),
        "mcp.json" | ".mcp.json" => {
            if rel.contains(".cursor/") {
                Some("cursor")
            } else if rel.contains(".vscode/") {
                Some("vscode")
            } else {
                Some("mcp_config")
            }
        }
        ".cursorrules" => Some("cursor_rules"),
        "claude.md" | "agents.md" => Some("prompt"),
        "settings.json" => {
            if rel.starts_with(".claude/") {
                Some("claude_settings")
            } else if rel.contains(".vscode/") || rel.contains("code/user/") {
                Some("vscode")
            } else {
                None
            }
        }
        "config.json" => {
            if rel.contains(".continue/") || rel.contains(".openai/") {
                Some("openai_compatible")
            } else {
                None
            }
        }
        "config.toml" => {
            if rel.contains(".codex/") {
                Some("codex")
            } else {
                None
            }
        }
        "opencode.json" => Some("openai_compatible"),
        ".aider.conf.yml" => Some("aider"),
        _ if Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("mdc"))
            && rel.contains(".cursor/rules/") =>
        {
            Some("cursor_rules")
        }
        _ => None,
    }
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | "vendor"
            | "worktrees"
            | ".limnium"
            | "classification"
            | "checkpoints"
    )
}

fn walk_agent_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut u64,
    found: &mut Vec<(PathBuf, &'static str)>,
) {
    if depth > 6 || *visited > 20_000 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<fs::DirEntry> = entries.filter_map(std::result::Result::ok).collect();
    children.sort_by_key(fs::DirEntry::file_name);
    for child in children {
        let path = child.path();
        let Ok(file_type) = child.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = child.file_name().to_string_lossy().to_string();
            if should_skip_dir(&name) {
                continue;
            }
            walk_agent_files(root, &path, depth + 1, visited, found);
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        *visited += 1;
        if let Some(kind) = kind_for_agent_file(root, &path) {
            found.push((path, kind));
        }
    }
}

fn finalize_risk(entry: &mut AgentEntry, policy: &AgentPolicy) {
    let mut risk = AgentRisk::Low;
    let raise = |risk: &mut AgentRisk, level: AgentRisk| {
        if level.rank() > risk.rank() {
            *risk = level;
        }
    };
    if !entry.mcp_servers.is_empty() {
        raise(&mut risk, AgentRisk::Medium);
        push_unique(
            &mut entry.risk_reasons,
            format!("{} MCP server(s) configured", entry.mcp_servers.len()),
        );
    }
    if !entry.permission.tools.is_empty() {
        raise(&mut risk, AgentRisk::Medium);
        push_unique(
            &mut entry.risk_reasons,
            format!(
                "{} tool permission(s) declared",
                entry.permission.tools.len()
            ),
        );
    }
    if entry.permission.write {
        raise(&mut risk, AgentRisk::Medium);
        push_unique(&mut entry.risk_reasons, "can write files".to_string());
    }
    if entry.permission.network {
        raise(&mut risk, AgentRisk::Medium);
        push_unique(
            &mut entry.risk_reasons,
            "can access the network".to_string(),
        );
    }
    if !entry.secret_refs.is_empty() {
        raise(&mut risk, AgentRisk::Medium);
        push_unique(
            &mut entry.risk_reasons,
            format!(
                "references {} secret environment variable(s)",
                entry.secret_refs.len()
            ),
        );
    }
    if entry.permission.shell {
        raise(&mut risk, AgentRisk::High);
        push_unique(
            &mut entry.risk_reasons,
            "can execute shell commands".to_string(),
        );
    }
    if entry.permission.write && entry.permission.network {
        raise(&mut risk, AgentRisk::High);
        push_unique(
            &mut entry.risk_reasons,
            "write access combined with network access".to_string(),
        );
    }
    entry.risk = risk;
    let allowed = !(policy.enabled && risk.rank() > policy.max_risk.rank());
    entry.policy_allowed = allowed;
    if !allowed {
        push_unique(
            &mut entry.risk_reasons,
            format!(
                "exceeds policy agents.max_risk ({})",
                policy.max_risk.as_str()
            ),
        );
    }
}

/// Discover local AI agent configs/prompt/tool/permission files under
/// `roots` and classify their risk and data access. Never records
/// environment-variable values, API keys, or token secrets.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn discover_agents(
    roots: &[PathBuf],
    workspaces: &[PathBuf],
    policy: &AgentPolicy,
) -> AgentInventoryReport {
    let effective_roots: Vec<PathBuf> = if roots.is_empty() {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .into_iter()
            .collect()
    } else {
        roots.to_vec()
    };
    let mut files_scanned = 0u64;
    let mut skipped = 0u64;
    let mut agents: Vec<AgentEntry> = Vec::new();
    for root in &effective_roots {
        let mut visited = 0u64;
        let mut found: Vec<(PathBuf, &'static str)> = Vec::new();
        walk_agent_files(root, root, 0, &mut visited, &mut found);
        files_scanned += visited;
        for (path, kind) in found {
            let Ok(meta) = fs::metadata(&path) else {
                skipped += 1;
                continue;
            };
            let mut entry = AgentEntry {
                name: format!(
                    "{kind}:{}",
                    path.strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/")
                ),
                kind: kind.to_string(),
                config_path: path.to_string_lossy().to_string(),
                workspace_paths: Vec::new(),
                mcp_servers: Vec::new(),
                permission: AgentPermission::default(),
                risk: AgentRisk::Low,
                risk_reasons: Vec::new(),
                data_access: Vec::new(),
                secret_refs: Vec::new(),
                policy_allowed: true,
            };
            if meta.len() > MAX_AGENT_CONFIG_BYTES {
                skipped += 1;
                push_unique(
                    &mut entry.risk_reasons,
                    "config file exceeds 1MiB and was not inspected".to_string(),
                );
                entry.risk = AgentRisk::Medium;
                entry.policy_allowed =
                    !(policy.enabled && policy.max_risk.rank() < AgentRisk::Medium.rank());
                agents.push(entry);
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                skipped += 1;
                push_unique(
                    &mut entry.risk_reasons,
                    "config file is not UTF-8 and was not inspected".to_string(),
                );
                entry.risk = AgentRisk::Medium;
                entry.policy_allowed =
                    !(policy.enabled && policy.max_risk.rank() < AgentRisk::Medium.rank());
                agents.push(entry);
                continue;
            };
            let config_dir = path.parent().unwrap_or(root);
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                    extract_json_config(&value, config_dir, &mut entry);
                } else {
                    skipped += 1;
                    push_unique(
                        &mut entry.risk_reasons,
                        "config JSON could not be parsed".to_string(),
                    );
                    entry.risk = AgentRisk::Medium;
                }
            } else {
                text_capabilities(&text, &mut entry);
                if kind == "codex" {
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if let Some(rest) = trimmed.strip_prefix("[mcp_servers.") {
                            if let Some(name) = rest.strip_suffix(']') {
                                push_unique(
                                    &mut entry.mcp_servers,
                                    name.trim_matches('"').to_string(),
                                );
                            }
                        }
                        if trimmed.to_ascii_lowercase().starts_with("command")
                            && trimmed.contains('=')
                        {
                            entry.permission.shell = true;
                        }
                    }
                }
            }
            entry.workspace_paths.sort();
            entry.workspace_paths.dedup();
            entry.permission.tools.sort();
            entry.permission.tools.dedup();
            entry.secret_refs.sort();
            entry.secret_refs.dedup();
            entry.mcp_servers.sort();
            entry.mcp_servers.dedup();
            let mut access = entry.workspace_paths.clone();
            for workspace in workspaces {
                push_unique(
                    &mut access,
                    normalize_workspace_path(workspace)
                        .unwrap_or_else(|_| workspace.clone())
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
            if access.is_empty() {
                access.push(
                    normalize_workspace_path(config_dir)
                        .unwrap_or_else(|_| config_dir.to_path_buf())
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
            entry.data_access = access;
            if entry.risk == AgentRisk::Low && entry.risk_reasons.is_empty() {
                finalize_risk(&mut entry, policy);
            } else {
                let preset = entry.risk;
                finalize_risk(&mut entry, policy);
                if preset.rank() > entry.risk.rank() {
                    entry.risk = preset;
                }
            }
            agents.push(entry);
        }
    }
    agents.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.config_path.cmp(&b.config_path))
    });
    let mut risk_counts: BTreeMap<String, u64> = BTreeMap::new();
    for agent in &agents {
        *risk_counts
            .entry(agent.risk.as_str().to_string())
            .or_insert(0) += 1;
    }
    AgentInventoryReport {
        schema: AGENT_INVENTORY_SCHEMA,
        roots: effective_roots
            .iter()
            .map(|root| root.to_string_lossy().to_string())
            .collect(),
        agents,
        files_scanned,
        skipped,
        risk_counts,
    }
}

// ---------------------------------------------------------------------------
// Checkpoints (Agent Guard) and rewind (Agent Rewind)
// ---------------------------------------------------------------------------

/// Why a checkpoint was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointKind {
    /// Explicit `limnium agent guard` checkpoint.
    Guard,
    /// Automatic pre-write checkpoint (MCP write/restore tool).
    Auto,
    /// Vault-backed undo checkpoint created before a rollback.
    Undo,
    /// Watch-mode checkpoint created on detected changes.
    Watch,
}

impl CheckpointKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CheckpointKind::Guard => "guard",
            CheckpointKind::Auto => "auto",
            CheckpointKind::Undo => "undo",
            CheckpointKind::Watch => "watch",
        }
    }
}

/// Kind of filesystem entry recorded in a checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Dir,
    Symlink,
}

impl FileKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            FileKind::File => "file",
            FileKind::Dir => "dir",
            FileKind::Symlink => "symlink",
        }
    }
}

/// One file/dir/symlink entry in a checkpoint manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointFile {
    pub path: String,
    pub kind: FileKind,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub size: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default)]
    pub mode: u32,
    #[serde(default)]
    pub mtime_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// One workspace recorded in a checkpoint manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEntry {
    pub root: String,
    #[serde(default)]
    pub files: Vec<CheckpointFile>,
}

/// Persisted checkpoint manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointManifest {
    pub version: u32,
    pub id: String,
    pub kind: CheckpointKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub created_ms: u64,
    pub workspaces: Vec<WorkspaceEntry>,
    pub total_files: u64,
    pub total_bytes: u64,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default)]
    pub policy_notes: Vec<String>,
}

/// Compact checkpoint summary for listings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSummary {
    pub id: String,
    pub kind: CheckpointKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub created_ms: u64,
    pub workspaces: Vec<String>,
    pub total_files: u64,
    pub total_bytes: u64,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

impl From<&CheckpointManifest> for CheckpointSummary {
    fn from(manifest: &CheckpointManifest) -> Self {
        Self {
            id: manifest.id.clone(),
            kind: manifest.kind,
            agent: manifest.agent.clone(),
            label: manifest.label.clone(),
            created_ms: manifest.created_ms,
            workspaces: manifest
                .workspaces
                .iter()
                .map(|workspace| workspace.root.clone())
                .collect(),
            total_files: manifest.total_files,
            total_bytes: manifest.total_bytes,
            digest: manifest.digest.clone(),
            parent: manifest.parent.clone(),
        }
    }
}

/// Live filesystem entry observed during checkpoint/diff scans.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LiveEntry {
    path: String,
    kind: FileKind,
    size: u64,
    sha256: String,
    mode: u32,
    mtime_ms: u64,
    target: Option<String>,
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    meta.mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(meta: &fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

fn mtime_ms_of(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_millis() as u64)
}

fn set_mtime(path: &Path, mtime_ms: u64) -> Result<()> {
    let modified = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(mtime_ms);
    let times = fs::FileTimes::new().set_modified(modified);
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_times(times)?;
    Ok(())
}

fn create_symlink(target: &str, link: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        if Path::new(target).is_dir() {
            std::os::windows::fs::symlink_dir(target, link)?;
        } else {
            std::os::windows::fs::symlink_file(target, link)?;
        }
        Ok(())
    }
}

fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        hasher.update(&buffer[..read]);
    }
    Ok((total, crate::vaultkeys::hex_encode(&hasher.finalize())))
}

fn copy_file_and_hash(source: &Path, target: &Path) -> Result<(u64, String)> {
    let mut input = File::open(source)?;
    let mut output = File::create(target)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        hasher.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
    output.sync_all()?;
    Ok((total, crate::vaultkeys::hex_encode(&hasher.finalize())))
}

fn walk_live(root: &Path, relative: &str, out: &mut Vec<LiveEntry>) -> Result<()> {
    let dir = if relative.is_empty() {
        root.to_path_buf()
    } else {
        root.join(relative)
    };
    let mut children: Vec<fs::DirEntry> = fs::read_dir(&dir)?
        .filter_map(std::result::Result::ok)
        .collect();
    children.sort_by_key(fs::DirEntry::file_name);
    for child in children {
        let name = child.file_name().to_string_lossy().to_string();
        let rel = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        let meta = fs::symlink_metadata(child.path())?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let target = fs::read_link(child.path())?.to_string_lossy().to_string();
            out.push(LiveEntry {
                path: rel,
                kind: FileKind::Symlink,
                size: 0,
                sha256: sha256_hex(target.as_bytes()),
                mode: 0,
                mtime_ms: mtime_ms_of(&meta),
                target: Some(target),
            });
        } else if file_type.is_dir() {
            out.push(LiveEntry {
                path: rel.clone(),
                kind: FileKind::Dir,
                size: 0,
                sha256: String::new(),
                mode: mode_of(&meta),
                mtime_ms: mtime_ms_of(&meta),
                target: None,
            });
            walk_live(root, &rel, out)?;
        } else if file_type.is_file() {
            let (size, sha256) = hash_file(&child.path())?;
            out.push(LiveEntry {
                path: rel,
                kind: FileKind::File,
                size,
                sha256,
                mode: mode_of(&meta),
                mtime_ms: mtime_ms_of(&meta),
                target: None,
            });
        }
    }
    Ok(())
}

fn scan_live(root: &Path) -> Result<Vec<LiveEntry>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    walk_live(root, "", &mut entries)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

/// Deterministic digest over the ordered workspace manifests.
#[must_use]
pub fn tree_digest(workspaces: &[WorkspaceEntry]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"limnium/agent-checkpoint-tree/v1\n");
    for workspace in workspaces {
        hasher.update(b"workspace\0");
        hasher.update(workspace.root.as_bytes());
        hasher.update(b"\n");
        let mut files = workspace.files.clone();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        for file in files {
            let line = format!(
                "{}\t{}\t{:o}\t{}\t{}\t{}\n",
                file.path,
                file.kind.as_str(),
                file.mode,
                file.sha256,
                file.size,
                file.target.as_deref().unwrap_or(""),
            );
            hasher.update(line.as_bytes());
        }
    }
    crate::vaultkeys::hex_encode(&hasher.finalize())
}

fn workspace_entry_from_live(root: &Path, entries: &[LiveEntry]) -> WorkspaceEntry {
    WorkspaceEntry {
        root: root.to_string_lossy().replace('\\', "/"),
        files: entries
            .iter()
            .map(|entry| CheckpointFile {
                path: entry.path.clone(),
                kind: entry.kind,
                size: entry.size,
                sha256: entry.sha256.clone(),
                mode: entry.mode,
                mtime_ms: entry.mtime_ms,
                target: entry.target.clone(),
            })
            .collect(),
    }
}

fn checkpoints_dir(vault_dir: &Path) -> PathBuf {
    vault_dir.join(AGENTS_DIR).join(CHECKPOINTS_DIR)
}

fn checkpoint_dir(vault_dir: &Path, id: &str) -> PathBuf {
    checkpoints_dir(vault_dir).join(id)
}

fn validate_checkpoint_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 80
        || !id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        || id.contains("..")
    {
        return Err(VaultError::InvalidInput(format!(
            "invalid checkpoint id `{id}`"
        )));
    }
    Ok(())
}

/// Load one checkpoint manifest.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an invalid id and
/// [`VaultError::Corrupt`] when the manifest is missing/malformed.
pub fn load_checkpoint(vault_dir: &Path, id: &str) -> Result<CheckpointManifest> {
    validate_checkpoint_id(id)?;
    let path = checkpoint_dir(vault_dir, id).join("manifest.json");
    if !path.exists() {
        return Err(VaultError::Corrupt(format!(
            "checkpoint `{id}` does not exist"
        )));
    }
    let text = fs::read_to_string(&path)?;
    let manifest: CheckpointManifest = serde_json::from_str(&text)
        .map_err(|error| VaultError::Corrupt(format!("checkpoint `{id}` manifest: {error}")))?;
    if manifest.version != CHECKPOINT_VERSION {
        return Err(VaultError::Corrupt(format!(
            "checkpoint `{id}`: unsupported manifest version {}",
            manifest.version
        )));
    }
    Ok(manifest)
}

/// List all checkpoints, oldest first.
///
/// # Errors
///
/// Propagates manifest read errors for malformed checkpoints.
pub fn list_checkpoints(vault_dir: &Path) -> Result<Vec<CheckpointSummary>> {
    let dir = checkpoints_dir(vault_dir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut summaries = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if let Ok(manifest) = load_checkpoint(vault_dir, &name) {
            summaries.push(CheckpointSummary::from(&manifest));
        }
    }
    summaries.sort_by(|a, b| {
        a.created_ms
            .cmp(&b.created_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(summaries)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct AgentState {
    #[serde(default)]
    latest_by_workspace: BTreeMap<String, String>,
}

fn state_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(AGENTS_DIR).join(STATE_FILE)
}

fn load_state(vault_dir: &Path) -> AgentState {
    fs::read_to_string(state_path(vault_dir))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save_state(vault_dir: &Path, state: &AgentState) -> Result<()> {
    let path = state_path(vault_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(state)?;
    atomic_write_private(&path, format!("{text}\n").as_bytes())
}

/// Latest checkpoint id per workspace root (from `agents/state.json`).
#[must_use]
pub fn latest_checkpoints(vault_dir: &Path) -> BTreeMap<String, String> {
    load_state(vault_dir).latest_by_workspace
}

/// Create a pre-action checkpoint (Agent Guard) of one or more workspace
/// directories. Bytes are copied under
/// `<vault>/agents/checkpoints/<id>/data/`, the manifest records
/// SHA-256/mode/mtime, and the action is appended to the governance
/// audit trail.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an empty/missing/unsafe
/// workspace, [`VaultError::PolicyRefused`] when policy blocks the
/// workspace, and I/O errors.
#[allow(clippy::too_many_arguments)]
pub fn create_checkpoint(
    vault_dir: &Path,
    workspaces: &[PathBuf],
    agent: Option<&str>,
    kind: CheckpointKind,
    label: Option<&str>,
    parent: Option<&str>,
    now_ms: u64,
) -> Result<CheckpointManifest> {
    if workspaces.is_empty() {
        return Err(VaultError::InvalidInput(
            "a checkpoint needs at least one --workspace directory".to_string(),
        ));
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    for workspace in workspaces {
        let normalized = normalize_workspace_path(workspace)?;
        if !normalized.is_dir() {
            if kind == CheckpointKind::Guard {
                return Err(VaultError::InvalidInput(format!(
                    "workspace {} is not a directory",
                    workspace.display()
                )));
            }
            if normalized.exists() {
                return Err(VaultError::InvalidInput(format!(
                    "workspace {} is not a directory",
                    workspace.display()
                )));
            }
        }
        if !roots.contains(&normalized) {
            roots.push(normalized);
        }
    }
    roots.sort();
    check_agent_action_policy(vault_dir, kind.as_str(), &roots, false, now_ms)?;

    // Build the manifest and stage the data copy in a temp directory.
    let mut workspace_entries: Vec<WorkspaceEntry> = Vec::new();
    for root in &roots {
        let live = scan_live(root)?;
        workspace_entries.push(workspace_entry_from_live(root, &live));
    }
    let digest = tree_digest(&workspace_entries);
    let base_id = format!(
        "chk_{}",
        &sha256_hex(format!("{digest}|{now_ms}|{}", kind.as_str()).as_bytes())[..16]
    );
    let mut id = base_id.clone();
    let mut suffix = 2u32;
    while checkpoint_dir(vault_dir, &id).exists() {
        id = format!("{base_id}-{suffix}");
        suffix += 1;
    }
    let final_dir = checkpoint_dir(vault_dir, &id);
    let tmp_dir = checkpoint_dir(vault_dir, &format!(".tmp-{id}-{}", std::process::id()));
    let result = stage_checkpoint(
        vault_dir,
        &roots,
        &workspace_entries,
        &id,
        kind,
        agent,
        label,
        parent,
        now_ms,
        &digest,
        &tmp_dir,
    );
    let manifest = match result {
        Ok(manifest) => {
            fs::create_dir_all(checkpoints_dir(vault_dir))?;
            fs::rename(&tmp_dir, &final_dir)?;
            manifest
        }
        Err(error) => {
            // Only files this call created live under the temp dir.
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(error);
        }
    };
    let mut state = load_state(vault_dir);
    for workspace in &manifest.workspaces {
        state
            .latest_by_workspace
            .insert(workspace.root.clone(), manifest.id.clone());
    }
    save_state(vault_dir, &state)?;
    let _ = append_audit(
        vault_dir,
        agent.unwrap_or("local"),
        "agent",
        &format!("agent.{}", kind.as_str()),
        &sha256_hex(digest.as_bytes()),
        "allowed",
        "ok",
        Some(&format!(
            "checkpoint {} files={} bytes={} workspaces={}",
            manifest.id,
            manifest.total_files,
            manifest.total_bytes,
            manifest.workspaces.len()
        )),
        now_ms,
    )?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn stage_checkpoint(
    _vault_dir: &Path,
    roots: &[PathBuf],
    workspace_entries: &[WorkspaceEntry],
    id: &str,
    kind: CheckpointKind,
    agent: Option<&str>,
    label: Option<&str>,
    parent: Option<&str>,
    now_ms: u64,
    digest: &str,
    tmp_dir: &Path,
) -> Result<CheckpointManifest> {
    let data_root = tmp_dir.join("data");
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    for (index, workspace) in workspace_entries.iter().enumerate() {
        let workspace_data = data_root.join(format!("ws-{index}"));
        fs::create_dir_all(&workspace_data)?;
        let root = &roots[index];
        for file in &workspace.files {
            match file.kind {
                FileKind::File => {
                    let source = root.join(&file.path);
                    let target = workspace_data.join(&file.path);
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let (size, hash) = copy_file_and_hash(&source, &target)?;
                    if size != file.size || hash != file.sha256 {
                        return Err(VaultError::Corrupt(format!(
                            "file {} changed while checkpointing",
                            source.display()
                        )));
                    }
                    set_mode(&target, file.mode)?;
                    set_mtime(&target, file.mtime_ms)?;
                    total_files += 1;
                    total_bytes += file.size;
                }
                // Directories and symlink targets are recorded in the
                // manifest; empty directories are recreated during
                // rewind.
                FileKind::Dir | FileKind::Symlink => {}
            }
        }
    }
    let manifest = CheckpointManifest {
        version: CHECKPOINT_VERSION,
        id: id.to_string(),
        kind,
        agent: agent.map(str::to_string),
        label: label.map(str::to_string),
        created_ms: now_ms,
        workspaces: workspace_entries.to_vec(),
        total_files,
        total_bytes,
        digest: digest.to_string(),
        parent: parent.map(str::to_string),
        policy_notes: Vec::new(),
    };
    let manifest_text = serde_json::to_string_pretty(&manifest)?;
    fs::write(tmp_dir.join("manifest.json"), format!("{manifest_text}\n"))?;
    Ok(manifest)
}

/// Per-workspace diff between a checkpoint and the live workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub root: String,
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub deleted: Vec<String>,
    #[serde(default)]
    pub modified: Vec<String>,
    pub unchanged: u64,
    pub added_bytes: u64,
    pub deleted_bytes: u64,
    pub modified_bytes: u64,
    /// Digest of the live workspace right now (binds the plan id).
    #[serde(default)]
    pub current_digest: String,
    #[serde(default)]
    pub reasons: Vec<String>,
}

/// Deterministic rewind/impact plan for one checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindPlan {
    pub checkpoint_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub checkpoint_created_ms: u64,
    pub checked_at_ms: u64,
    pub workspaces: Vec<WorkspaceDiff>,
    pub total_added: u64,
    pub total_deleted: u64,
    pub total_modified: u64,
    pub bytes_added: u64,
    pub bytes_deleted: u64,
    pub bytes_modified: u64,
    pub destructive: bool,
    pub severity: String,
    #[serde(default)]
    pub destructive_reasons: Vec<String>,
    pub plan_id: String,
    pub requires_confirmation: bool,
    pub undo_checkpoint_required: bool,
}

fn suspicious_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| SUSPICIOUS_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn has_extension(path: &str, ext: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, found)| found.eq_ignore_ascii_case(ext))
}

fn sensitive_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with(".ssh/")
        || lower.contains("/.ssh/")
        || lower.starts_with(".aws/")
        || lower.contains("/.aws/")
        || lower.starts_with(".gnupg/")
        || lower.contains("/.gnupg/")
        || has_extension(&lower, "env")
        || lower.contains("/.env")
        || has_extension(&lower, "pem")
        || has_extension(&lower, "key")
        || lower.contains("credential")
        || lower.contains("secret")
        || lower.contains("id_rsa")
        || lower.contains("id_ed25519")
}

fn plan_id_for(
    checkpoint_id: &str,
    manifest: &CheckpointManifest,
    workspaces: &[WorkspaceDiff],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"limnium/rewind-plan/v1\n");
    hasher.update(checkpoint_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(manifest.digest.as_bytes());
    hasher.update(b"\n");
    for workspace in workspaces {
        hasher.update(workspace.root.as_bytes());
        hasher.update(b"\0");
        hasher.update(workspace.current_digest.as_bytes());
        hasher.update(b"\0");
        for (tag, list) in [
            ("added", &workspace.added),
            ("deleted", &workspace.deleted),
            ("modified", &workspace.modified),
        ] {
            for path in list {
                hasher.update(tag.as_bytes());
                hasher.update(b":");
                hasher.update(path.as_bytes());
                hasher.update(b"\n");
            }
        }
    }
    crate::vaultkeys::hex_encode(&hasher.finalize())
}

/// Compare a checkpoint against the live workspace(s): added, deleted,
/// and modified entries, byte impact, and destructive-change heuristics.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for a missing/invalid checkpoint and
/// I/O errors from scanning the workspace.
#[allow(clippy::too_many_lines)]
pub fn diff_checkpoint(vault_dir: &Path, checkpoint_id: &str, now_ms: u64) -> Result<RewindPlan> {
    let manifest = load_checkpoint(vault_dir, checkpoint_id)?;
    let mut workspaces = Vec::with_capacity(manifest.workspaces.len());
    let mut total_added = 0u64;
    let mut total_deleted = 0u64;
    let mut total_modified = 0u64;
    let mut bytes_added = 0u64;
    let mut bytes_deleted = 0u64;
    let mut bytes_modified = 0u64;
    let mut destructive_reasons: Vec<String> = Vec::new();
    for workspace in &manifest.workspaces {
        let root = PathBuf::from(&workspace.root);
        let manifest_map: BTreeMap<&str, &CheckpointFile> = workspace
            .files
            .iter()
            .map(|file| (file.path.as_str(), file))
            .collect();
        let live = scan_live(&root)?;
        let live_map: BTreeMap<&str, &LiveEntry> = live
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect();
        let mut added = Vec::new();
        let mut deleted = Vec::new();
        let mut modified = Vec::new();
        let mut unchanged = 0u64;
        let mut added_bytes = 0u64;
        let mut deleted_bytes = 0u64;
        let mut modified_bytes = 0u64;
        for (path, entry) in &live_map {
            match manifest_map.get(path) {
                None => {
                    added.push((*path).to_string());
                    added_bytes += entry.size;
                }
                Some(expected) => {
                    let changed = expected.kind != entry.kind
                        || expected.mode != entry.mode
                        || expected.sha256 != entry.sha256
                        || expected.target != entry.target;
                    if changed {
                        modified.push((*path).to_string());
                        modified_bytes += entry.size.max(expected.size);
                    } else {
                        unchanged += 1;
                    }
                }
            }
        }
        for (path, expected) in &manifest_map {
            if !live_map.contains_key(path) {
                deleted.push((*path).to_string());
                deleted_bytes += expected.size;
            }
        }
        added.sort();
        deleted.sort();
        modified.sort();
        let current = workspace_entry_from_live(&root, &live);
        let current_digest = tree_digest(std::slice::from_ref(&current));
        let mut reasons = Vec::new();
        let manifest_file_count = workspace
            .files
            .iter()
            .filter(|file| file.kind == FileKind::File)
            .count() as u64;
        let deleted_files = deleted
            .iter()
            .filter(|path| {
                manifest_map
                    .get(path.as_str())
                    .is_some_and(|file| file.kind == FileKind::File)
            })
            .count() as u64;
        let modified_files = modified
            .iter()
            .filter(|path| {
                live_map
                    .get(path.as_str())
                    .is_some_and(|entry| entry.kind == FileKind::File)
            })
            .count() as u64;
        if deleted_files >= 3
            || (deleted_files >= 1 && deleted_files * 2 >= manifest_file_count.max(1))
        {
            reasons.push(format!(
                "mass deletion: {deleted_files} of {manifest_file_count} file(s) deleted"
            ));
        }
        if modified_files >= 2 && modified_files * 2 >= manifest_file_count.max(1) {
            reasons.push(format!(
                "mass modification: {modified_files} of {manifest_file_count} file(s) modified"
            ));
        }
        if let Some(path) = added.iter().find(|path| suspicious_path(path)) {
            reasons.push(format!(
                "suspicious encrypted/ransomware-style extension added: {path}"
            ));
        }
        if let Some(path) = deleted
            .iter()
            .chain(modified.iter())
            .find(|path| sensitive_path(path))
        {
            reasons.push(format!(
                "sensitive credential path modified/deleted: {path}"
            ));
        }
        let workspace_destructive = !reasons.is_empty();
        if workspace_destructive {
            for reason in &reasons {
                destructive_reasons.push(format!("{}: {reason}", workspace.root));
            }
        }
        total_added += added.len() as u64;
        total_deleted += deleted.len() as u64;
        total_modified += modified.len() as u64;
        bytes_added += added_bytes;
        bytes_deleted += deleted_bytes;
        bytes_modified += modified_bytes;
        workspaces.push(WorkspaceDiff {
            root: workspace.root.clone(),
            added,
            deleted,
            modified,
            unchanged,
            added_bytes,
            deleted_bytes,
            modified_bytes,
            current_digest,
            reasons,
        });
    }
    destructive_reasons.truncate(20);
    let destructive = !destructive_reasons.is_empty();
    let changed = total_added + total_deleted + total_modified > 0;
    let severity = if destructive {
        "high".to_string()
    } else if changed {
        "medium".to_string()
    } else {
        "low".to_string()
    };
    let plan_id = plan_id_for(checkpoint_id, &manifest, &workspaces);
    Ok(RewindPlan {
        checkpoint_id: checkpoint_id.to_string(),
        agent: manifest.agent.clone(),
        checkpoint_created_ms: manifest.created_ms,
        checked_at_ms: now_ms,
        workspaces,
        total_added,
        total_deleted,
        total_modified,
        bytes_added,
        bytes_deleted,
        bytes_modified,
        destructive,
        severity,
        destructive_reasons,
        plan_id,
        requires_confirmation: true,
        undo_checkpoint_required: true,
    })
}

/// Result of an executed rewind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindReport {
    pub executed: bool,
    pub checkpoint_id: String,
    pub plan_id: String,
    /// Undo checkpoint holding the pre-rollback workspace state; rewind
    /// it to undo this rollback.
    pub undo_checkpoint_id: String,
    pub verified: bool,
    pub restored_files: u64,
    pub removed_files: u64,
    pub restored_bytes: u64,
    pub workspaces: Vec<String>,
    pub destructive_before: bool,
    pub checked_at_ms: u64,
}

/// Outcome of a rewind request: a dry-run plan or an executed report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewindOutcome {
    DryRun(Box<RewindPlan>),
    Executed(Box<RewindReport>),
}

fn is_restorable_path(workspace: &CheckpointFile, plan: &WorkspaceDiff) -> bool {
    plan.deleted.iter().any(|path| path == &workspace.path)
        || plan.modified.iter().any(|path| path == &workspace.path)
}

fn restore_file_bytes(data_root: &Path, target: &Path, file: &CheckpointFile) -> Result<()> {
    let source = data_root.join(&file.path);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.limnium-rewind-{}.tmp",
        target.file_name().map_or_else(
            || "file".to_string(),
            |name| name.to_string_lossy().to_string()
        ),
        std::process::id()
    );
    let tmp = target.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp);
    let mut input = File::open(&source)?;
    let mut output = File::create(&tmp)?;
    std::io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    drop(output);
    set_mode(&tmp, file.mode)?;
    set_mtime(&tmp, file.mtime_ms)?;
    fs::rename(&tmp, target)?;
    Ok(())
}

/// Execute or preview an Agent Rewind: restore workspace(s) to a
/// checkpoint byte-exactly. Without a matching `confirm` (the exact
/// `plan_id` from [`diff_checkpoint`]) nothing is modified and the plan
/// is returned. On execution an undo checkpoint of the current state is
/// created first, then added entries are removed, deleted/modified
/// entries are restored from the checkpoint bytes, and the resulting
/// tree digest is verified against the checkpoint manifest.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] when policy/legal holds block
/// the destructive rewind, [`VaultError::InvalidInput`] for a missing
/// or stale confirmation, and I/O errors.
#[allow(clippy::too_many_lines)]
pub fn rewind(
    vault_dir: &Path,
    checkpoint_id: &str,
    confirm: Option<&str>,
    now_ms: u64,
) -> Result<RewindOutcome> {
    let manifest = load_checkpoint(vault_dir, checkpoint_id)?;
    let plan = diff_checkpoint(vault_dir, checkpoint_id, now_ms)?;
    let Some(confirm) = confirm else {
        return Ok(RewindOutcome::DryRun(Box::new(plan)));
    };
    if confirm != plan.plan_id {
        return Err(VaultError::InvalidInput(format!(
            "confirmation `{confirm}` does not match the current plan `{}`; re-run the dry run",
            plan.plan_id
        )));
    }
    let workspace_paths: Vec<PathBuf> = manifest
        .workspaces
        .iter()
        .map(|workspace| PathBuf::from(&workspace.root))
        .collect();
    check_agent_action_policy(vault_dir, "rewind", &workspace_paths, true, now_ms)?;

    // Vault-backed undo of the rollback: capture the pre-rollback state.
    let undo = create_checkpoint(
        vault_dir,
        &workspace_paths,
        Some("limnium-undo"),
        CheckpointKind::Undo,
        Some("pre-rollback"),
        Some(checkpoint_id),
        now_ms,
    )?;
    let checkpoint_root = checkpoint_dir(vault_dir, checkpoint_id);
    let mut restored_files = 0u64;
    let mut removed_files = 0u64;
    let mut restored_bytes = 0u64;
    for (index, workspace) in manifest.workspaces.iter().enumerate() {
        let root = PathBuf::from(&workspace.root);
        let data_root = checkpoint_root.join("data").join(format!("ws-{index}"));
        let workspace_plan = &plan.workspaces[index];
        // 1. Remove entries the agent added (deepest first).
        let mut added: Vec<String> = workspace_plan.added.clone();
        added.sort_by(|a, b| {
            b.matches('/')
                .count()
                .cmp(&a.matches('/').count())
                .then_with(|| b.cmp(a))
        });
        for rel in &added {
            let target = root.join(rel);
            let Ok(meta) = fs::symlink_metadata(&target) else {
                continue;
            };
            if meta.file_type().is_dir() {
                fs::remove_dir(&target)?;
            } else {
                fs::remove_file(&target)?;
                removed_files += 1;
            }
        }
        // 2. Restore deleted and modified entries from the checkpoint.
        let mut restorable: Vec<&CheckpointFile> = workspace
            .files
            .iter()
            .filter(|file| is_restorable_path(file, workspace_plan))
            .collect();
        restorable.sort_by(|a, b| a.path.cmp(&b.path));
        for file in &restorable {
            let target = root.join(&file.path);
            match file.kind {
                FileKind::Dir => {
                    if let Ok(meta) = fs::symlink_metadata(&target) {
                        if !meta.file_type().is_dir() {
                            fs::remove_file(&target)?;
                        }
                    }
                    fs::create_dir_all(&target)?;
                }
                FileKind::Symlink => {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if fs::symlink_metadata(&target).is_ok() {
                        if fs::symlink_metadata(&target)?.file_type().is_dir() {
                            fs::remove_dir_all(&target)?;
                        } else {
                            fs::remove_file(&target)?;
                        }
                    }
                    create_symlink(file.target.as_deref().unwrap_or(""), &target)?;
                    restored_files += 1;
                }
                FileKind::File => {
                    if let Ok(meta) = fs::symlink_metadata(&target) {
                        if meta.file_type().is_dir() {
                            fs::remove_dir_all(&target)?;
                        }
                    }
                    restore_file_bytes(&data_root, &target, file)?;
                    restored_files += 1;
                    restored_bytes += file.size;
                }
            }
        }
        // 3. Restore directory modes (deepest first so parent modes are
        //    applied after children exist).
        let mut dirs: Vec<&CheckpointFile> = workspace
            .files
            .iter()
            .filter(|file| file.kind == FileKind::Dir)
            .collect();
        dirs.sort_by(|a, b| {
            b.path
                .matches('/')
                .count()
                .cmp(&a.path.matches('/').count())
        });
        for dir in dirs {
            let target = root.join(&dir.path);
            if target.is_dir() {
                set_mode(&target, dir.mode)?;
            }
        }
    }
    // Verify byte-exact tree digest.
    let mut live_workspaces = Vec::new();
    for workspace in &manifest.workspaces {
        let root = PathBuf::from(&workspace.root);
        let live = scan_live(&root)?;
        live_workspaces.push(workspace_entry_from_live(&root, &live));
    }
    let verified = tree_digest(&live_workspaces) == manifest.digest;
    let _ = append_audit(
        vault_dir,
        "local",
        "agent",
        "agent.rewind",
        &sha256_hex(plan.plan_id.as_bytes()),
        "executed",
        if verified { "ok" } else { "verify_failed" },
        Some(&format!(
            "checkpoint {} undo {} restored {} removed {} verified={}",
            checkpoint_id, undo.id, restored_files, removed_files, verified
        )),
        now_ms,
    )?;
    Ok(RewindOutcome::Executed(Box::new(RewindReport {
        executed: true,
        checkpoint_id: checkpoint_id.to_string(),
        plan_id: plan.plan_id.clone(),
        undo_checkpoint_id: undo.id.clone(),
        verified,
        restored_files,
        removed_files,
        restored_bytes,
        workspaces: manifest
            .workspaces
            .iter()
            .map(|workspace| workspace.root.clone())
            .collect(),
        destructive_before: plan.destructive,
        checked_at_ms: now_ms,
    })))
}

/// Digest of the live workspace tree(s) right now, using the same
/// manifest digest format as checkpoints (for watch-mode change
/// detection).
///
/// # Errors
///
/// Propagates I/O errors from scanning the workspaces.
pub fn live_tree_digest(workspaces: &[PathBuf]) -> Result<String> {
    let mut entries = Vec::new();
    for workspace in workspaces {
        let root = normalize_workspace_path(workspace)?;
        let live = scan_live(&root)?;
        entries.push(workspace_entry_from_live(&root, &live));
    }
    Ok(tree_digest(&entries))
}

/// Record a destructive-change alert when a diff/watch detected one and
/// the policy enables agent alerting. Returns whether an alert was
/// written.
#[must_use]
pub fn alert_destructive_change(vault_dir: &Path, plan: &RewindPlan, now_ms: u64) -> bool {
    if !plan.destructive {
        return false;
    }
    let policy = Policy::load(vault_dir)
        .ok()
        .flatten()
        .map(|policy| policy.agents)
        .unwrap_or_default();
    if !policy.enabled || !policy.alert_on_destructive {
        return false;
    }
    let mut details: Vec<(String, serde_json::Value)> = vec![
        (
            "checkpoint".to_string(),
            serde_json::Value::from(plan.checkpoint_id.clone()),
        ),
        (
            "severity".to_string(),
            serde_json::Value::from(plan.severity.clone()),
        ),
        (
            "deleted".to_string(),
            serde_json::Value::from(plan.total_deleted),
        ),
        (
            "modified".to_string(),
            serde_json::Value::from(plan.total_modified),
        ),
        (
            "added".to_string(),
            serde_json::Value::from(plan.total_added),
        ),
    ];
    if let Some(reason) = plan.destructive_reasons.first() {
        details.push((
            "reason".to_string(),
            serde_json::Value::from(reason.clone()),
        ));
    }
    record_governance_alert(
        vault_dir,
        crate::notify::AlertKind::AgentAnomaly,
        &format!(
            "destructive agent change detected against checkpoint {}: {} added, {} deleted, {} modified",
            plan.checkpoint_id, plan.total_added, plan.total_deleted, plan.total_modified
        ),
        &details,
        now_ms,
    )
}
