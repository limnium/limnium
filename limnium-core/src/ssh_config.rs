//! Minimal pure-Rust OpenSSH client-config (`ssh_config(5)`) parser.
//!
//! Supports the common subset needed by the SFTP provider:
//!
//! - `Host` blocks with `*` / `?` wildcards, comma/whitespace pattern
//!   lists, and `!` negation;
//! - `Match` blocks with the supported criteria `all`, `host`,
//!   `originalhost`, and `user` (each taking comma/whitespace pattern
//!   lists with `*` / `?` wildcards and `!` negation; multiple criteria
//!   are combined with AND and criterion-level `!` negation is
//!   supported).
//!   `exec`, `canonical`, `final`, `localuser`, `localnetwork`, and
//!   `tag` are rejected with an explicit unsupported-criterion error;
//! - `HostName`, `Port`, `User`, `IdentityFile` (accumulated),
//!   `ProxyJump`, and `ProxyCommand` (parsed only so callers can fail
//!   closed with a clear "not supported" error);
//! - `Include` when loading from a file (relative paths resolve against
//!   the including file's directory, `~/` against the home directory,
//!   and a trailing `*`/`?` glob in the file name is expanded in sorted
//!   order; missing includes are skipped like OpenSSH);
//! - OpenSSH's deterministic first-match semantics: for each scalar
//!   parameter the first matching value in file order wins, while
//!   `IdentityFile` accumulates every matched value in order.
//!
//! `Match` criteria are evaluated while walking the blocks in file
//! order against the resolution context: `originalhost` is the lookup
//! alias, `host` is the effective hostname (updated as `HostName`
//! directives take effect), and `user` is the supplied target user
//! (see [`SshResolveContext`]) or the first `User` value matched so
//! far. Unknown keywords are ignored, as OpenSSH does for client
//! configs. `ProxyCommand` is deliberately unsupported (no subprocesses
//! in product paths) and is surfaced to callers for an explicit error.
//! Parsed values never include credentials and nothing here logs.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::ssh::glob_match;

/// Maximum number of `Include` nesting levels.
pub const MAX_INCLUDE_DEPTH: usize = 16;
/// Maximum number of `ProxyJump` hops in one chain.
pub const MAX_PROXY_JUMP_HOPS: usize = 16;
const MAX_CONFIG_LINES: usize = 100_000;
const MAX_CONFIG_BLOCKS: usize = 16_384;

/// SSH client-config parse or resolution error. Messages name the source
/// file and line when available and never echo directive values that
/// could hold secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshConfigError {
    message: String,
}

impl SshConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SshConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SSH config: {}", self.message)
    }
}

impl std::error::Error for SshConfigError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostPattern {
    Positive(String),
    Negative(String),
}

fn pattern_list_matches(patterns: &[HostPattern], text: &str) -> bool {
    let mut positive = false;
    for pattern in patterns {
        match pattern {
            HostPattern::Negative(pattern) => {
                if glob_match(pattern, text) {
                    return false;
                }
            }
            HostPattern::Positive(pattern) => {
                if glob_match(pattern, text) {
                    positive = true;
                }
            }
        }
    }
    positive
}

/// One `Match` block criterion. Criteria on a line combine with AND.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MatchCriterion {
    All,
    Host {
        negated: bool,
        patterns: Vec<HostPattern>,
    },
    OriginalHost {
        negated: bool,
        patterns: Vec<HostPattern>,
    },
    User {
        negated: bool,
        patterns: Vec<HostPattern>,
    },
}

impl MatchCriterion {
    fn matches(&self, context: &MatchContext<'_>) -> bool {
        match self {
            Self::All => true,
            Self::Host { negated, patterns } => {
                pattern_list_matches(patterns, context.hostname) != *negated
            }
            Self::OriginalHost { negated, patterns } => {
                pattern_list_matches(patterns, context.original_host) != *negated
            }
            Self::User { negated, patterns } => {
                let matched = context
                    .user
                    .is_some_and(|user| pattern_list_matches(patterns, user));
                matched != *negated
            }
        }
    }
}

#[derive(Clone, Debug)]
enum BlockSelector {
    Host(Vec<HostPattern>),
    Match(Vec<MatchCriterion>),
}

impl Default for BlockSelector {
    fn default() -> Self {
        Self::Host(vec![HostPattern::Positive("*".to_string())])
    }
}

struct MatchContext<'a> {
    original_host: &'a str,
    hostname: &'a str,
    user: Option<&'a str>,
}

#[derive(Clone, Debug, Default)]
struct ConfigBlock {
    selector: BlockSelector,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_files: Vec<String>,
    certificate_file: Option<String>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
}

impl ConfigBlock {
    fn matches(&self, context: &MatchContext<'_>) -> bool {
        match &self.selector {
            BlockSelector::Host(patterns) => pattern_list_matches(patterns, context.original_host),
            BlockSelector::Match(criteria) => {
                criteria.iter().all(|criterion| criterion.matches(context))
            }
        }
    }

    fn has_directives(&self) -> bool {
        self.hostname.is_some()
            || self.port.is_some()
            || self.user.is_some()
            || !self.identity_files.is_empty()
            || self.certificate_file.is_some()
            || self.proxy_jump.is_some()
            || self.proxy_command.is_some()
    }
}

/// One parsed `ProxyJump` hop: `[user@]host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyJumpHop {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

/// Resolved settings for one host alias.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSshHost {
    /// The alias that was looked up.
    pub alias: String,
    /// `HostName` if configured, otherwise the alias itself.
    pub hostname: String,
    /// `Port` (default 22).
    pub port: u16,
    /// `User`, if configured.
    pub user: Option<String>,
    /// All matched `IdentityFile` values, in file order.
    pub identity_files: Vec<String>,
    /// First matched `CertificateFile` path, if configured.
    pub certificate_file: Option<String>,
    /// Raw matched `ProxyJump` value, if any.
    pub proxy_jump: Option<String>,
    /// Raw matched `ProxyCommand` value, if any (unsupported; callers
    /// must fail closed when no `ProxyJump` overrides it).
    pub proxy_command: Option<String>,
}

impl ResolvedSshHost {
    /// Parse the matched `ProxyJump` value into hops, expanding `%h`,
    /// `%p`, `%r`, and `%%` against this resolved host.
    pub fn proxy_jump_hops(&self) -> Result<Vec<ProxyJumpHop>, SshConfigError> {
        let Some(value) = &self.proxy_jump else {
            return Ok(Vec::new());
        };
        parse_proxy_jump_for(value, &self.alias, self.port, self.user.as_deref())
    }

    /// Effective jump chain, applying OpenSSH's precedence: a non-`none`
    /// `ProxyJump` wins; otherwise a `ProxyCommand` is refused because
    /// Limnium never spawns subprocesses.
    pub fn effective_proxy_jump(&self) -> Result<Vec<ProxyJumpHop>, SshConfigError> {
        let has_jump = self.proxy_jump.as_deref().is_some_and(|value| {
            !value.trim().is_empty() && !value.trim().eq_ignore_ascii_case("none")
        });
        if !has_jump && self.proxy_command.is_some() {
            return Err(SshConfigError::new(
                "ProxyCommand is not supported (Limnium does not spawn subprocesses); \
                 use ProxyJump instead",
            ));
        }
        self.proxy_jump_hops()
    }
}

/// Parsed `ssh_config` file.
#[derive(Clone, Debug, Default)]
pub struct SshConfig {
    blocks: Vec<ConfigBlock>,
}

#[derive(Clone, Debug)]
struct SourceLine {
    source: String,
    number: usize,
    text: String,
}

/// Context for evaluating `Match` criteria and token expansion during
/// [`SshConfig::resolve_with_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshResolveContext {
    /// Target username supplied out of band (for example
    /// `--sftp-username` or `ssh -l`). When set, `Match user` evaluates
    /// against it instead of any `User` directive and `%r` expands to
    /// it. When `None`, `Match user` evaluates against the first
    /// matching `User` value encountered before the `Match` block (if
    /// any); with neither, a positive `Match user` criterion does not
    /// match.
    pub user: Option<String>,
}

impl SshResolveContext {
    /// Context with an explicit target username.
    #[must_use]
    pub fn with_user(user: impl Into<String>) -> Self {
        Self {
            user: Some(user.into()),
        }
    }
}

impl SshConfig {
    /// Parse config text. `Include` directives are rejected here because
    /// there is no file context to resolve them against; use
    /// [`Self::load`] (or [`load_config_ref`]) for file-backed configs.
    /// Number of `Host` blocks in the parsed file (fuzzing surface, #200).
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn parse(text: &str) -> Result<Self, SshConfigError> {
        let lines: Vec<SourceLine> = text
            .lines()
            .enumerate()
            .map(|(index, line)| SourceLine {
                source: "<config>".to_string(),
                number: index + 1,
                text: line.to_string(),
            })
            .collect();
        Self::from_lines(&lines)
    }

    /// Load a config file, expanding `Include` directives inline (depth
    /// bounded; relative paths resolve against the including file's
    /// directory; missing files are skipped).
    pub fn load(path: &Path) -> Result<Self, SshConfigError> {
        let mut lines = Vec::new();
        load_lines(path, 0, &mut lines)?;
        Self::from_lines(&lines)
    }

    /// Resolve `alias` with first-match-wins scalar semantics and
    /// accumulated `IdentityFile` values, using the default resolution
    /// context (no out-of-band target user).
    pub fn resolve(&self, alias: &str) -> Result<ResolvedSshHost, SshConfigError> {
        self.resolve_with_context(alias, &SshResolveContext::default())
    }

    /// Resolve `alias` with OpenSSH first-match-wins scalar semantics
    /// and accumulated `IdentityFile` values. `Match` blocks are
    /// evaluated in file order against `context` and the state
    /// accumulated so far (effective hostname and user).
    #[allow(clippy::too_many_lines)]
    pub fn resolve_with_context(
        &self,
        alias: &str,
        context: &SshResolveContext,
    ) -> Result<ResolvedSshHost, SshConfigError> {
        if alias.is_empty()
            || alias
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '\0'))
        {
            return Err(SshConfigError::new(format!("invalid host alias `{alias}`")));
        }
        let mut hostname: Option<String> = None;
        let mut hostname_context = alias.to_string();
        let mut port: Option<u16> = None;
        let mut user: Option<String> = None;
        let mut identity_files: Vec<String> = Vec::new();
        let mut certificate_file: Option<String> = None;
        let mut proxy_jump: Option<String> = None;
        let mut proxy_command: Option<String> = None;
        for block in &self.blocks {
            let effective_user = context.user.as_deref().or(user.as_deref());
            let match_context = MatchContext {
                original_host: alias,
                hostname: &hostname_context,
                user: effective_user,
            };
            if !block.matches(&match_context) {
                continue;
            }
            if hostname.is_none() {
                if let Some(value) = &block.hostname {
                    hostname = Some(value.clone());
                    let token_user = context
                        .user
                        .as_deref()
                        .or(user.as_deref())
                        .or(block.user.as_deref());
                    hostname_context = expand_tokens(
                        value,
                        alias,
                        port.or(block.port).unwrap_or(22),
                        token_user,
                        true,
                    );
                }
            }
            if port.is_none() {
                port = block.port;
            }
            if user.is_none() {
                user.clone_from(&block.user);
            }
            for identity in &block.identity_files {
                if !identity_files.contains(identity) {
                    identity_files.push(identity.clone());
                }
            }
            if certificate_file.is_none() {
                certificate_file.clone_from(&block.certificate_file);
            }
            if proxy_jump.is_none() {
                proxy_jump.clone_from(&block.proxy_jump);
            }
            if proxy_command.is_none() {
                proxy_command.clone_from(&block.proxy_command);
            }
        }
        let port = port.unwrap_or(22);
        let hostname = hostname.unwrap_or_else(|| alias.to_string());
        let token_user = context.user.as_deref().or(user.as_deref());
        let hostname = expand_tokens(&hostname, alias, port, token_user, true);
        let identity_files = identity_files
            .into_iter()
            .map(|path| expand_tokens(&path, alias, port, token_user, true))
            .collect();
        let certificate_file =
            certificate_file.map(|path| expand_tokens(&path, alias, port, token_user, true));
        let proxy_jump =
            proxy_jump.map(|value| expand_tokens(&value, alias, port, token_user, false));
        let proxy_command =
            proxy_command.map(|value| expand_tokens(&value, alias, port, token_user, false));
        Ok(ResolvedSshHost {
            alias: alias.to_string(),
            hostname,
            port,
            user,
            identity_files,
            certificate_file,
            proxy_jump,
            proxy_command,
        })
    }

    /// Resolve `alias` and reject an active `ProxyCommand`.
    pub fn resolve_effective(&self, alias: &str) -> Result<ResolvedSshHost, SshConfigError> {
        self.resolve_effective_with_context(alias, &SshResolveContext::default())
    }

    /// Resolve `alias` with an explicit context and reject an active
    /// `ProxyCommand`.
    pub fn resolve_effective_with_context(
        &self,
        alias: &str,
        context: &SshResolveContext,
    ) -> Result<ResolvedSshHost, SshConfigError> {
        let resolved = self.resolve_with_context(alias, context)?;
        let _ = resolved.effective_proxy_jump()?;
        Ok(resolved)
    }

    #[allow(clippy::too_many_lines)]
    fn from_lines(lines: &[SourceLine]) -> Result<Self, SshConfigError> {
        let mut blocks: Vec<ConfigBlock> = Vec::new();
        let mut current = ConfigBlock::default();
        for line in lines {
            let tokens = tokenize(&line.text).map_err(|message| {
                SshConfigError::new(format!("{}:{}: {message}", line.source, line.number))
            })?;
            if tokens.is_empty() {
                continue;
            }
            let (keyword, args) = split_keyword(tokens).map_err(|message| {
                SshConfigError::new(format!("{}:{}: {message}", line.source, line.number))
            })?;
            let keyword_lower = keyword.to_ascii_lowercase();
            let location = format!("{}:{}", line.source, line.number);
            match keyword_lower.as_str() {
                "host" => {
                    if args.is_empty() {
                        return Err(SshConfigError::new(format!(
                            "{location}: Host requires at least one pattern"
                        )));
                    }
                    if current.has_directives() {
                        blocks.push(std::mem::take(&mut current));
                    }
                    let patterns = parse_host_patterns(&args)
                        .map_err(|message| SshConfigError::new(format!("{location}: {message}")))?;
                    current = ConfigBlock {
                        selector: BlockSelector::Host(patterns),
                        ..ConfigBlock::default()
                    };
                }
                "hostname" => {
                    let value = single_value(&args, "HostName", &location)?;
                    validate_host_name(&value).map_err(|error| {
                        SshConfigError::new(format!("{location}: {}", error.message()))
                    })?;
                    if current.hostname.is_none() {
                        current.hostname = Some(value);
                    }
                }
                "port" => {
                    let value = single_value(&args, "Port", &location)?;
                    let parsed = parse_port(&value).map_err(|error| {
                        SshConfigError::new(format!("{location}: {}", error.message()))
                    })?;
                    if current.port.is_none() {
                        current.port = Some(parsed);
                    }
                }
                "user" => {
                    let value = single_value(&args, "User", &location)?;
                    validate_user(&value).map_err(|error| {
                        SshConfigError::new(format!("{location}: {}", error.message()))
                    })?;
                    if current.user.is_none() {
                        current.user = Some(value);
                    }
                }
                "identityfile" => {
                    if args.is_empty() {
                        return Err(SshConfigError::new(format!(
                            "{location}: IdentityFile requires a path"
                        )));
                    }
                    let value = args.join(" ");
                    current.identity_files.push(value);
                }
                "certificatefile" => {
                    if args.is_empty() {
                        return Err(SshConfigError::new(format!(
                            "{location}: CertificateFile requires a path"
                        )));
                    }
                    let value = args.join(" ");
                    if current.certificate_file.is_none() {
                        current.certificate_file = Some(value);
                    }
                }
                "proxyjump" => {
                    let value = args.join(" ");
                    if value.trim().is_empty() {
                        return Err(SshConfigError::new(format!(
                            "{location}: ProxyJump requires a value"
                        )));
                    }
                    if current.proxy_jump.is_none() {
                        current.proxy_jump = Some(value);
                    }
                }
                "proxycommand" => {
                    let value = args.join(" ");
                    if value.trim().is_empty() {
                        return Err(SshConfigError::new(format!(
                            "{location}: ProxyCommand requires a value"
                        )));
                    }
                    if current.proxy_command.is_none() {
                        current.proxy_command = Some(value);
                    }
                }
                "include" => {
                    return Err(SshConfigError::new(format!(
                        "{location}: Include is only supported when loading from a file"
                    )));
                }
                "match" => {
                    if current.has_directives() {
                        blocks.push(std::mem::take(&mut current));
                    }
                    let criteria = parse_match_criteria(&args)
                        .map_err(|message| SshConfigError::new(format!("{location}: {message}")))?;
                    current = ConfigBlock {
                        selector: BlockSelector::Match(criteria),
                        ..ConfigBlock::default()
                    };
                }
                _ => {}
            }
            if blocks.len() > MAX_CONFIG_BLOCKS {
                return Err(SshConfigError::new(format!(
                    "{location}: config exceeds the block limit"
                )));
            }
        }
        if current.has_directives() {
            blocks.push(current);
        }
        Ok(Self { blocks })
    }
}

/// Expand a leading `~` or `~/` with the home directory (`HOME`, then
/// `USERPROFILE`). Other paths are returned unchanged.
#[must_use]
pub fn expand_config_path(path: &str) -> String {
    if path == "~" {
        return home_dir().unwrap_or_else(|| path.to_string());
    }
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            let mut expanded = home;
            if !expanded.ends_with('/') {
                expanded.push('/');
            }
            expanded.push_str(rest);
            return expanded;
        }
    }
    path.to_string()
}

fn home_dir() -> Option<String> {
    std::env::var("HOME")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok().filter(|v| !v.is_empty()))
}

/// Load a config from an `env:VAR` / `file:PATH` reference. For
/// `file:` the file is loaded with `Include` expansion (leading `~/`
/// expanded); for `env:` the variable's content is parsed as config
/// text (so `Include` is refused).
pub fn load_config_ref(reference: &str) -> Result<SshConfig, SshConfigError> {
    let trimmed = reference.trim();
    if let Some(name) = trimmed.strip_prefix("env:") {
        if name.is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(SshConfigError::new(format!(
                "invalid SSH config env reference `{reference}`"
            )));
        }
        let text = std::env::var(name).map_err(|_| {
            SshConfigError::new(format!(
                "SSH config env reference env:{name} is not set in the environment"
            ))
        })?;
        return SshConfig::parse(&text);
    }
    if let Some(path) = trimmed.strip_prefix("file:") {
        if path.is_empty() {
            return Err(SshConfigError::new(
                "invalid SSH config file reference (expected file:PATH)".to_string(),
            ));
        }
        let expanded = expand_config_path(path);
        return SshConfig::load(Path::new(&expanded)).map_err(|error| {
            SshConfigError::new(format!("SSH config file `{expanded}`: {}", error.message()))
        });
    }
    Err(SshConfigError::new(format!(
        "SSH config reference must be `env:VAR` or `file:PATH`, got `{reference}`"
    )))
}

impl SshConfigError {
    fn message(&self) -> &str {
        &self.message
    }
}

/// Parse a `ProxyJump` directive value (`[user@]host[:port]` hops,
/// comma-separated; `none` disables jumping) without token expansion.
pub fn parse_proxy_jump(value: &str) -> Result<Vec<ProxyJumpHop>, SshConfigError> {
    parse_proxy_jump_for(value, "", 22, None)
}

/// Parse a `ProxyJump` value, expanding `%h` (original host), `%p`
/// (port), `%r` (remote user), and `%%` before parsing hops.
pub fn parse_proxy_jump_for(
    value: &str,
    host: &str,
    port: u16,
    user: Option<&str>,
) -> Result<Vec<ProxyJumpHop>, SshConfigError> {
    let expanded = expand_tokens(value, host, port, user, false);
    let trimmed = expanded.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    if trimmed
        .split(',')
        .filter(|part| !part.trim().is_empty())
        .count()
        > MAX_PROXY_JUMP_HOPS
    {
        return Err(SshConfigError::new(format!(
            "ProxyJump chain exceeds {MAX_PROXY_JUMP_HOPS} hops"
        )));
    }
    let mut hops = Vec::new();
    for raw in trimmed.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(SshConfigError::new(
                "ProxyJump contains an empty hop".to_string(),
            ));
        }
        hops.push(parse_proxy_jump_hop(raw)?);
    }
    Ok(hops)
}

fn parse_proxy_jump_hop(spec: &str) -> Result<ProxyJumpHop, SshConfigError> {
    if spec.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SshConfigError::new(
            "invalid ProxyJump hop (whitespace or control character); \
             ProxyCommand-style commands are not supported"
                .to_string(),
        ));
    }
    let (user, rest) = match spec.rsplit_once('@') {
        Some((user, rest)) => {
            if user.is_empty() {
                return Err(SshConfigError::new(
                    "ProxyJump hop has an empty user".to_string(),
                ));
            }
            validate_user(user)?;
            (Some(user.to_string()), rest)
        }
        None => (None, spec),
    };
    let (host, port) = if let Some(after) = rest.strip_prefix('[') {
        let Some((host, tail)) = after.split_once(']') else {
            return Err(SshConfigError::new(
                "unterminated `[` in ProxyJump host".to_string(),
            ));
        };
        if host.is_empty() {
            return Err(SshConfigError::new(
                "ProxyJump hop has an empty host".to_string(),
            ));
        }
        if tail.is_empty() {
            (host.to_string(), None)
        } else if let Some(port_text) = tail.strip_prefix(':') {
            (host.to_string(), Some(parse_port(port_text)?))
        } else {
            return Err(SshConfigError::new(
                "invalid ProxyJump bracket syntax".to_string(),
            ));
        }
    } else if rest.matches(':').count() == 1 {
        let (host, port_text) = rest.split_once(':').unwrap_or((rest, ""));
        (host.to_string(), Some(parse_port(port_text)?))
    } else {
        // No port (an unbracketed IPv6 literal has multiple colons).
        (rest.to_string(), None)
    };
    validate_host_name(&host)?;
    Ok(ProxyJumpHop { user, host, port })
}

fn parse_port(text: &str) -> Result<u16, SshConfigError> {
    let port: u16 = text
        .trim()
        .parse()
        .map_err(|_| SshConfigError::new(format!("invalid Port `{text}`")))?;
    if port == 0 {
        return Err(SshConfigError::new("Port must be non-zero".to_string()));
    }
    Ok(port)
}

fn validate_host_name(host: &str) -> Result<(), SshConfigError> {
    if host.is_empty() {
        return Err(SshConfigError::new("host is empty".to_string()));
    }
    if host.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '\0' | '@' | '[' | ']')
    }) {
        return Err(SshConfigError::new("invalid host name".to_string()));
    }
    Ok(())
}

fn validate_user(user: &str) -> Result<(), SshConfigError> {
    if user.is_empty() {
        return Err(SshConfigError::new("user is empty".to_string()));
    }
    if user.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SshConfigError::new("invalid user name".to_string()));
    }
    Ok(())
}

fn parse_host_patterns(args: &[String]) -> Result<Vec<HostPattern>, String> {
    parse_patterns(args, "Host")
}

fn parse_patterns(args: &[String], owner: &str) -> Result<Vec<HostPattern>, String> {
    let mut patterns = Vec::new();
    for arg in args {
        for token in arg.split(',') {
            if token.is_empty() {
                continue;
            }
            if let Some(rest) = token.strip_prefix('!') {
                if rest.is_empty() {
                    return Err(format!("negated {owner} pattern is empty"));
                }
                patterns.push(HostPattern::Negative(rest.to_string()));
            } else {
                patterns.push(HostPattern::Positive(token.to_string()));
            }
        }
    }
    if patterns.is_empty() {
        return Err(format!("{owner} has no usable patterns"));
    }
    Ok(patterns)
}

/// Every OpenSSH `Match` criterion keyword (including the ones this
/// parser rejects) so a token in criterion position is never mistaken
/// for a trailing pattern.
const MATCH_CRITERION_KEYWORDS: &[&str] = &[
    "all",
    "canonical",
    "exec",
    "final",
    "host",
    "localnetwork",
    "localuser",
    "originalhost",
    "tag",
    "user",
];

fn is_match_criterion_token(token: &str) -> bool {
    let body = token.strip_prefix('!').unwrap_or(token);
    let lower = body.to_ascii_lowercase();
    MATCH_CRITERION_KEYWORDS.contains(&lower.as_str())
}

fn parse_match_criteria(args: &[String]) -> Result<Vec<MatchCriterion>, String> {
    if args.is_empty() {
        return Err("Match requires at least one criterion".to_string());
    }
    let mut criteria = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        let raw_keyword = &args[index];
        let (negated, keyword) = match raw_keyword.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, raw_keyword.as_str()),
        };
        let keyword_lower = keyword.to_ascii_lowercase();
        index += 1;
        match keyword_lower.as_str() {
            "all" => {
                if negated {
                    return Err("Match criterion `all` cannot be negated".to_string());
                }
                if args.len() != 1 {
                    return Err("Match criterion `all` must appear alone".to_string());
                }
                criteria.push(MatchCriterion::All);
            }
            "host" | "originalhost" | "user" => {
                let mut pattern_args: Vec<String> = Vec::new();
                while index < args.len() && !is_match_criterion_token(&args[index]) {
                    pattern_args.push(args[index].clone());
                    index += 1;
                }
                if pattern_args.is_empty() {
                    return Err(format!("Match criterion `{keyword}` requires a pattern"));
                }
                let patterns = parse_patterns(&pattern_args, &format!("Match {keyword}"))?;
                criteria.push(match keyword_lower.as_str() {
                    "host" => MatchCriterion::Host { negated, patterns },
                    "originalhost" => MatchCriterion::OriginalHost { negated, patterns },
                    _ => MatchCriterion::User { negated, patterns },
                });
            }
            "exec" => {
                return Err(
                    "Match criterion `exec` is not supported (Limnium does not spawn subprocesses)"
                        .to_string(),
                );
            }
            "canonical" | "final" | "localnetwork" | "localuser" | "tag" => {
                return Err(format!("Match criterion `{keyword}` is not supported"));
            }
            other => {
                return Err(format!("unknown Match criterion `{other}`"));
            }
        }
    }
    Ok(criteria)
}

fn single_value(args: &[String], keyword: &str, location: &str) -> Result<String, SshConfigError> {
    if args.is_empty() {
        return Err(SshConfigError::new(format!(
            "{location}: {keyword} requires a value"
        )));
    }
    if args.len() > 1 {
        return Err(SshConfigError::new(format!(
            "{location}: {keyword} takes a single value"
        )));
    }
    Ok(args[0].clone())
}

fn split_keyword(tokens: Vec<String>) -> Result<(String, Vec<String>), String> {
    let mut iter = tokens.into_iter();
    let first = iter.next().ok_or_else(|| "empty directive".to_string())?;
    if let Some((keyword, value)) = first.split_once('=') {
        if keyword.is_empty() {
            return Err("missing directive keyword".to_string());
        }
        let mut args = Vec::new();
        if !value.is_empty() {
            args.push(value.to_string());
        }
        args.extend(iter);
        Ok((keyword.to_string(), args))
    } else {
        Ok((first, iter.collect()))
    }
}

fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(active) = quote {
            if c == active {
                quote = None;
            } else if c == '\\' && active == '"' && matches!(chars.peek(), Some('"' | '\\')) {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else {
                current.push(c);
            }
            continue;
        }
        match c {
            '#' => break,
            '"' | '\'' => {
                quote = Some(c);
                in_token = true;
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote".to_string());
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn expand_tokens(
    value: &str,
    host: &str,
    port: u16,
    user: Option<&str>,
    allow_home: bool,
) -> String {
    if !(value.contains('%') || allow_home && value.starts_with('~')) {
        return value.to_string();
    }
    let port_text = port.to_string();
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('h') => out.push_str(host),
            Some('p') => out.push_str(&port_text),
            Some('r') => out.push_str(user.unwrap_or("")),
            Some('%') | None => out.push('%'),
            Some('d') if allow_home => out.push_str(&home_dir().unwrap_or_default()),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
        }
    }
    if allow_home {
        expand_config_path(&out)
    } else {
        out
    }
}

fn load_lines(
    path: &Path,
    depth: usize,
    lines: &mut Vec<SourceLine>,
) -> Result<(), SshConfigError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(SshConfigError::new(format!(
            "Include nesting exceeds {MAX_INCLUDE_DEPTH} levels at {}",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| SshConfigError::new(format!("cannot read {}: {error}", path.display())))?;
    let source = path.display().to_string();
    let base_dir = path.parent().unwrap_or_else(|| Path::new(""));
    for (index, line) in text.lines().enumerate() {
        if lines.len() >= MAX_CONFIG_LINES {
            return Err(SshConfigError::new(format!(
                "{source}:{}: config exceeds the line limit",
                index + 1
            )));
        }
        let tokens = tokenize(line)
            .map_err(|message| SshConfigError::new(format!("{source}:{}: {message}", index + 1)))?;
        if tokens.is_empty() {
            continue;
        }
        let (keyword, args) = split_keyword(tokens)
            .map_err(|message| SshConfigError::new(format!("{source}:{}: {message}", index + 1)))?;
        if keyword.eq_ignore_ascii_case("include") {
            if args.is_empty() {
                return Err(SshConfigError::new(format!(
                    "{source}:{}: Include requires a path",
                    index + 1
                )));
            }
            for pattern in &args {
                for include_path in expand_include_pattern(pattern, base_dir)? {
                    if include_path.is_file() {
                        load_lines(&include_path, depth + 1, lines)?;
                    }
                }
            }
            continue;
        }
        lines.push(SourceLine {
            source: source.clone(),
            number: index + 1,
            text: line.to_string(),
        });
    }
    Ok(())
}

fn expand_include_pattern(pattern: &str, base_dir: &Path) -> Result<Vec<PathBuf>, SshConfigError> {
    let expanded = expand_config_path(pattern);
    let path = PathBuf::from(&expanded);
    let joined = if path.is_absolute() {
        path
    } else {
        base_dir.join(path)
    };
    let file_name = joined
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    if !joined.to_string_lossy().contains(['*', '?']) {
        return Ok(vec![joined]);
    }
    if file_name.is_empty() || !file_name.contains(['*', '?']) {
        return Err(SshConfigError::new(format!(
            "Include pattern `{pattern}` may only use wildcards in the final path component"
        )));
    }
    let parent = joined.parent().unwrap_or_else(|| Path::new("."));
    if parent.to_string_lossy().contains(['*', '?']) {
        return Err(SshConfigError::new(format!(
            "Include pattern `{pattern}` may only use wildcards in the final path component"
        )));
    }
    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(SshConfigError::new(format!(
                "cannot read Include directory {}: {error}",
                parent.display()
            )))
        }
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if glob_match_exact(&file_name, &name) && entry.path().is_file() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names.into_iter().map(|name| parent.join(name)).collect())
}

fn glob_match_exact(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star: Option<usize> = None;
    let mut star_match = 0usize;
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = Some(pi);
            pi += 1;
            star_match = ti;
        } else if let Some(star_index) = star {
            pi = star_index + 1;
            star_match += 1;
            ti = star_match;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-ssh-config-test-{}-{name}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn host_patterns_wildcards_negation_and_first_match() {
        let config = SshConfig::parse(
            "\
            Host *.example !secret.example\n\
              User first\n\
              Port 2200\n\
            Host build-*\n\
              HostName build.internal\n\
              IdentityFile ~/.ssh/build_key\n\
              IdentityFile ~/.ssh/second_key\n\
            Host *\n\
              User fallback\n\
              Port 2222\n\
              HostName should-not-win.example\n\
              ProxyJump jump1\n\
            ",
        )
        .expect("parse");
        let host = config.resolve("app.example").expect("resolve");
        assert_eq!(
            host.hostname, "should-not-win.example",
            "the first matching HostName directive wins (from Host *)"
        );
        assert_eq!(host.port, 2200);
        assert_eq!(host.user.as_deref(), Some("first"));
        assert_eq!(host.proxy_jump.as_deref(), Some("jump1"));
        assert!(host.identity_files.is_empty(), "no identity file set");

        let negated = config.resolve("secret.example").expect("resolve negated");
        assert_eq!(negated.port, 2222, "negated wildcard block is skipped");
        assert_eq!(negated.user.as_deref(), Some("fallback"));

        let build = config.resolve("build-01").expect("resolve build");
        assert_eq!(build.hostname, "build.internal");
        assert_eq!(build.port, 2222, "first match wins set port");
        assert_eq!(
            build.identity_files,
            vec![
                expand_config_path("~/.ssh/build_key"),
                expand_config_path("~/.ssh/second_key"),
            ],
            "identity files accumulate in file order with ~ expanded"
        );

        // First matching block supplies each scalar independently.
        let config = SshConfig::parse(
            "Host a*\n  HostName one\nHost ab\n  HostName two\n  User second\n  Port 2022\n",
        )
        .expect("parse");
        let host = config.resolve("abc").expect("resolve");
        assert_eq!(host.hostname, "one");
        assert_eq!(host.user, None, "only Host ab sets User");
        assert_eq!(host.port, 22, "Host ab does not match abc");
        let ab = config.resolve("ab").expect("resolve ab");
        assert_eq!(ab.hostname, "one", "earlier Host a* wins for HostName");
        assert_eq!(ab.user.as_deref(), Some("second"));
        assert_eq!(ab.port, 2022);
        assert_eq!(ab.alias, "ab");
    }

    #[test]
    fn proxies_and_proxycommand_fail_closed() {
        let config = SshConfig::parse(
            "Host via-jump\n  HostName target.lan\n  Port 2202\n  User backup\n  ProxyJump bastion\n\
             Host jumpcmd\n  ProxyCommand ssh -W %h:%p bastion\n",
        )
        .expect("parse");
        let host = config.resolve("via-jump").expect("resolve");
        assert_eq!(host.hostname, "target.lan");
        assert_eq!(host.port, 2202);
        let hops = host.effective_proxy_jump().expect("hops");
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].host, "bastion");
        assert_eq!(hops[0].user, None);
        assert_eq!(hops[0].port, None);

        let refused = config.resolve("jumpcmd").expect("resolve proxycommand");
        let error = refused
            .effective_proxy_jump()
            .expect_err("ProxyCommand is refused");
        assert!(error.to_string().contains("ProxyCommand"), "{error}");

        // ProxyJump takes precedence over ProxyCommand (OpenSSH rule).
        let config =
            SshConfig::parse("Host both\n  ProxyCommand ssh -W %h:%p bad\n  ProxyJump good\n")
                .expect("parse");
        let hops = config
            .resolve("both")
            .expect("resolve")
            .effective_proxy_jump()
            .expect("ProxyJump wins");
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].host, "good");

        // Token expansion in ProxyJump against the target host/port/user.
        let config = SshConfig::parse(
            "Host app\n  HostName app.lan\n  User ops\n  Port 2223\n  ProxyJump ops@jump-%h:%p\n",
        )
        .expect("parse");
        let host = config.resolve_effective("app").expect("resolve app");
        assert_eq!(host.proxy_jump.as_deref(), Some("ops@jump-app:2223"));
        let hops = host.proxy_jump_hops().expect("hops");
        assert_eq!(hops[0].host, "jump-app");
        assert_eq!(hops[0].port, Some(2223));
        assert_eq!(hops[0].user.as_deref(), Some("ops"));
    }

    #[test]
    fn proxy_jump_spec_forms_and_bounds() {
        let hops = parse_proxy_jump("  ").expect("empty");
        assert!(hops.is_empty(), "empty jump list");
        assert!(
            parse_proxy_jump("NONE").expect("none").is_empty(),
            "none disables jumping"
        );
        let hops = parse_proxy_jump("alice@hop1:2200,bob@[2001:db8::1]:22,plain").expect("hops");
        assert_eq!(
            hops,
            vec![
                ProxyJumpHop {
                    user: Some("alice".to_string()),
                    host: "hop1".to_string(),
                    port: Some(2200),
                },
                ProxyJumpHop {
                    user: Some("bob".to_string()),
                    host: "2001:db8::1".to_string(),
                    port: Some(22),
                },
                ProxyJumpHop {
                    user: None,
                    host: "plain".to_string(),
                    port: None,
                },
            ]
        );
        assert!(parse_proxy_jump("alice@").is_err(), "empty host");
        assert!(parse_proxy_jump("@hop").is_err(), "empty user");
        assert!(parse_proxy_jump("hop:0").is_err(), "zero port");
        assert!(parse_proxy_jump("hop:notaport").is_err());
        assert!(parse_proxy_jump("hop1,,hop2").is_err(), "empty hop");
        assert!(
            parse_proxy_jump("ssh -W %h:%p jump").is_err(),
            "ProxyCommand-style commands are rejected"
        );
        assert!(
            parse_proxy_jump("a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q").is_err(),
            "hop limit enforced"
        );
        let hop = parse_proxy_jump("hop:22").expect("hop").remove(0);
        assert_eq!(hop.port, Some(22));
        let hop = parse_proxy_jump("[hop]:2200")
            .expect("bracketed hop")
            .remove(0);
        assert_eq!(hop.host, "hop");
        assert_eq!(hop.port, Some(2200));
    }

    #[test]
    fn include_expands_inline_with_deterministic_order() {
        let dir = temp_dir("include");
        let conf_d = dir.join("conf.d");
        std::fs::create_dir_all(&conf_d).expect("conf.d");
        std::fs::write(
            conf_d.join("10-first.conf"),
            "Host shared\n  User from-first\n  Port 2100\n",
        )
        .expect("first");
        std::fs::write(
            conf_d.join("20-second.conf"),
            "Host shared\n  User from-second\n  Port 2200\n  HostName later.lan\n",
        )
        .expect("second");
        std::fs::write(
            dir.join("main.conf"),
            format!(
                "Host shared\n  HostName early.lan\nInclude {}\nHost other\n  ProxyJump shared\n",
                conf_d
                    .join("*.conf")
                    .display()
                    .to_string()
                    .replace('\\', "/")
            ),
        )
        .expect("main");
        let config = SshConfig::load(&dir.join("main.conf")).expect("load");
        let shared = config.resolve("shared").expect("resolve");
        assert_eq!(shared.hostname, "early.lan", "inline Host retained");
        assert_eq!(shared.user.as_deref(), Some("from-first"));
        assert_eq!(shared.port, 2100);
        assert_eq!(shared.proxy_jump, None);
        let other = config.resolve_effective("other").expect("resolve other");
        let hops = other.proxy_jump_hops().expect("hops");
        assert_eq!(hops[0].host, "shared");

        // Missing included files are skipped; Include in text-only parse
        // is refused rather than silently ignored.
        std::fs::write(
            dir.join("missing.conf"),
            format!(
                "Include {}\nHost h\n  HostName h.lan\n",
                dir.join("nope-*.conf").display()
            ),
        )
        .expect("missing include");
        let config = SshConfig::load(&dir.join("missing.conf")).expect("missing include ok");
        assert_eq!(config.resolve("h").expect("resolve").hostname, "h.lan");
        let error =
            SshConfig::parse("Include other.conf\n").expect_err("text parse refuses Include");
        assert!(error.to_string().contains("Include"), "{error}");

        // Relative include resolves against the including file directory.
        std::fs::write(dir.join("child.conf"), "Host child\n  Port 2999\n").expect("child");
        std::fs::write(dir.join("parent.conf"), "Include child.conf\n").expect("parent");
        let config = SshConfig::load(&dir.join("parent.conf")).expect("load parent");
        assert_eq!(config.resolve("child").expect("resolve child").port, 2999);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn syntax_errors_and_unknown_directives() {
        let config = SshConfig::parse("Host x\n  Port 0\n");
        let error = config.expect_err("port zero rejected");
        assert!(error.to_string().contains("Port"), "{error}");
        let error = SshConfig::parse("Host\n").expect_err("Host needs pattern");
        assert!(error.to_string().contains("Host"), "{error}");
        let error =
            SshConfig::parse("Host x\n  User \"unterminated\n").expect_err("unterminated quote");
        assert!(error.to_string().contains("quote"), "{error}");
        let config = SshConfig::parse(
            "# comment\nHost=x\n  UnknownDirective whatever secret-value\n  HostName=x.lan\n",
        )
        .expect("unknown directives ignored");
        let host = config.resolve("x").expect("resolve");
        assert_eq!(host.hostname, "x.lan");
        let error = config
            .resolve("bad host")
            .expect_err("invalid alias rejected");
        assert!(error.to_string().contains("alias"), "{error}");
    }

    #[test]
    fn windows_paths_keep_unquoted_backslashes() {
        let config = SshConfig::parse(
            "Host win\n  HostName win.lan\n  IdentityFile C:\\Users\\me\\.ssh\\id_ed25519\n  CertificateFile \"C:\\Users\\me\\.ssh\\id_ed25519-cert.pub\"\n",
        )
        .expect("parse");
        let host = config.resolve("win").expect("resolve");
        assert_eq!(
            host.identity_files.first().map(String::as_str),
            Some("C:\\Users\\me\\.ssh\\id_ed25519")
        );
        assert_eq!(
            host.certificate_file.as_deref(),
            Some("C:\\Users\\me\\.ssh\\id_ed25519-cert.pub")
        );
    }

    #[test]
    fn match_blocks_evaluate_all_host_originalhost_and_patterns() {
        let config = SshConfig::parse(
            "Match all\n  Port 2100\n\
             Match host *.example,!bad.example\n  User listed\n\
             Match host app.example web.example\n  HostName multi.internal\n",
        )
        .expect("parse match");
        let app = config.resolve("app.example").expect("resolve app");
        assert_eq!(app.port, 2100, "Match all sets the port");
        assert_eq!(
            app.user.as_deref(),
            Some("listed"),
            "comma-separated host patterns with negation"
        );
        assert_eq!(
            app.hostname, "multi.internal",
            "space-separated host patterns select the HostName"
        );

        let bad = config.resolve("bad.example").expect("resolve bad");
        assert_eq!(bad.port, 2100);
        assert_eq!(bad.user, None, "negated pattern excludes bad.example");
        assert_eq!(bad.hostname, "bad.example");

        let other = config.resolve("elsewhere.org").expect("resolve other");
        assert_eq!(other.port, 2100);
        assert_eq!(other.user, None, "host patterns require a positive match");
        assert_eq!(other.hostname, "elsewhere.org");
    }

    #[test]
    fn match_host_uses_effective_hostname_and_originalhost_uses_alias() {
        let config = SshConfig::parse(
            "Match host nas.internal\n  ProxyJump early\n\
             Host nas\n  HostName nas.internal\n\
             Match host nas.internal\n  User matched-hostname\n\
             Match originalhost nas\n  Port 2222\n",
        )
        .expect("parse");
        let host = config.resolve("nas").expect("resolve");
        assert_eq!(host.hostname, "nas.internal");
        assert_eq!(host.user.as_deref(), Some("matched-hostname"));
        assert_eq!(host.port, 2222);
        assert_eq!(
            host.proxy_jump, None,
            "Match host before HostName takes effect does not match"
        );
    }

    #[test]
    fn match_user_evaluates_against_context_and_config_user() {
        let config = SshConfig::parse(
            "Host alice-host\n  User alice\n\
             Match user alice\n  Port 2400\n\
             Match user bob\n  Port 2500\n\
             Match host *.example user alice\n  ProxyJump alice-jump\n",
        )
        .expect("parse");
        let config_user = config.resolve("alice-host").expect("resolve config user");
        assert_eq!(
            config_user.port, 2400,
            "Match user sees the User set earlier"
        );
        assert_eq!(config_user.proxy_jump, None);

        let bob = config
            .resolve_with_context("alice-host", &SshResolveContext::with_user("bob"))
            .expect("resolve supplied bob");
        assert_eq!(
            bob.port, 2500,
            "supplied target user overrides config User for Match"
        );
        assert_eq!(
            bob.user.as_deref(),
            Some("alice"),
            "resolved config user is unchanged"
        );

        let combined = config
            .resolve_with_context("app.example", &SshResolveContext::with_user("alice"))
            .expect("resolve combined");
        assert_eq!(combined.proxy_jump.as_deref(), Some("alice-jump"));
        let combined_bob = config
            .resolve_with_context("app.example", &SshResolveContext::with_user("bob"))
            .expect("resolve combined bob");
        assert_eq!(combined_bob.proxy_jump, None, "combined criteria are ANDed");

        let no_user = SshConfig::parse(
            "Match user alice\n  Port 2600\n\
             Match !user alice\n  User negated\n",
        )
        .expect("parse no user");
        let plain = no_user.resolve("any").expect("resolve no user");
        assert_eq!(
            plain.port, 22,
            "without a context user a positive Match user does not match"
        );
        assert_eq!(
            plain.user.as_deref(),
            Some("negated"),
            "negated Match user matches when no user is known"
        );
    }

    #[test]
    fn match_rejects_unsupported_and_malformed_criteria() {
        for criterion in [
            "exec true",
            "canonical",
            "final",
            "localuser alice",
            "localnetwork 10.0.0.0/8",
            "tag foo",
        ] {
            let text = format!("Match {criterion}\n  Port 2200\n");
            let error = SshConfig::parse(&text).expect_err("unsupported criterion rejected");
            let keyword = criterion.split_whitespace().next().expect("keyword");
            assert!(error.to_string().contains(keyword), "{criterion}: {error}");
            assert!(
                error.to_string().contains("not supported"),
                "{criterion}: {error}"
            );
        }
        let error = SshConfig::parse("Match bogus x\n").expect_err("unknown criterion rejected");
        assert!(error.to_string().contains("bogus"), "{error}");
        let error = SshConfig::parse("Match all host app\n").expect_err("all must appear alone");
        assert!(error.to_string().contains("all"), "{error}");
        let error = SshConfig::parse("Match !all\n").expect_err("all cannot be negated");
        assert!(error.to_string().contains("all"), "{error}");
        let error = SshConfig::parse("Match host\n").expect_err("host needs a pattern");
        assert!(error.to_string().contains("host"), "{error}");
        let error = SshConfig::parse("Match\n").expect_err("Match needs criteria");
        assert!(error.to_string().contains("Match"), "{error}");
    }

    #[test]
    fn match_blocks_load_from_temp_config_file() {
        let dir = temp_dir("match");
        let path = dir.join("ssh_config");
        std::fs::write(
            &path,
            "Host nas\n  HostName nas.internal\n\
             Match host nas.internal user backup\n  Port 2222\n  IdentityFile ~/.ssh/nas_key\n\
             Match originalhost nas !user root\n  ProxyJump bastion\n",
        )
        .expect("write");
        let config = load_config_ref(&format!("file:{}", path.display())).expect("load");
        let resolved = config
            .resolve_effective_with_context("nas", &SshResolveContext::with_user("backup"))
            .expect("resolve backup");
        assert_eq!(resolved.hostname, "nas.internal");
        assert_eq!(resolved.port, 2222);
        assert_eq!(resolved.proxy_jump.as_deref(), Some("bastion"));
        assert_eq!(
            resolved.identity_files,
            vec![expand_config_path("~/.ssh/nas_key")],
            "Match IdentityFile expands ~"
        );
        let root = config
            .resolve_with_context("nas", &SshResolveContext::with_user("root"))
            .expect("resolve root");
        assert_eq!(
            root.port, 22,
            "combined host+user criterion does not match root"
        );
        assert_eq!(
            root.proxy_jump, None,
            "negated user criterion excludes root"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_reference_loading_and_paths() {
        let dir = temp_dir("ref");
        let path = dir.join("config");
        std::fs::write(
            &path,
            "Host nas\n  HostName nas.local\n  IdentityFile ~/.ssh/id_ed25519\n",
        )
        .expect("write config");
        let config = load_config_ref(&format!("file:{}", path.display())).expect("load ref");
        let host = config.resolve("nas").expect("resolve");
        assert_eq!(host.hostname, "nas.local");
        assert_eq!(
            expand_config_path(&host.identity_files[0]),
            format!(
                "{}/.ssh/id_ed25519",
                home_dir().expect("home dir available in tests")
            )
        );
        let env_name = "LIMNIUM_TEST_SSH_CONFIG_TEXT";
        std::env::set_var(env_name, "Host envhost\n  HostName env.lan\n");
        let config = load_config_ref(&format!("env:{env_name}")).expect("env ref");
        assert_eq!(
            config.resolve("envhost").expect("resolve").hostname,
            "env.lan"
        );
        let error = load_config_ref("raw-config-text").expect_err("raw reference refused");
        assert!(error.to_string().contains("env:VAR"), "{error}");
        let error = load_config_ref("file:").expect_err("empty file ref refused");
        assert!(error.to_string().contains("file:PATH"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificate_file_first_match_expands_tokens_and_requires_path() {
        let config = SshConfig::parse(
            "Host nas\n  HostName nas.lan\n  User ops\n  CertificateFile ~/.ssh/id_%r-cert-%p.pub\n\
             Host *\n  CertificateFile /fallback/cert.pub\n",
        )
        .expect("parse");
        let host = config
            .resolve_with_context("nas", &SshResolveContext::with_user("backup"))
            .expect("resolve nas");
        assert_eq!(
            host.certificate_file.as_deref(),
            Some(expand_config_path("~/.ssh/id_backup-cert-22.pub").as_str()),
            "first matching CertificateFile wins with %r/%p expanded"
        );
        let other = config.resolve("other").expect("resolve other");
        assert_eq!(
            other.certificate_file.as_deref(),
            Some("/fallback/cert.pub"),
            "Host * fallback supplies CertificateFile"
        );
        assert_eq!(
            config
                .resolve("nas")
                .expect("resolve nas")
                .certificate_file
                .as_deref(),
            Some(expand_config_path("~/.ssh/id_ops-cert-22.pub").as_str()),
            "config User feeds %r when the context has no user"
        );
        let error = SshConfig::parse("Host nas\n  CertificateFile\n")
            .expect_err("missing CertificateFile path refused");
        assert!(
            error
                .to_string()
                .contains("CertificateFile requires a path"),
            "{error}"
        );
    }
}
