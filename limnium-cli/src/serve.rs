//! CLI glue for `limnium serve` and `limnium agent` (#30).
//!
//! The protocol and server live in `limnium-core::{serve, agent,
//! remote, http}`; this module only resolves CLI flags and defaults.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use limnium_core::agent::{run_agent, AgentOptions, AgentReport};
use limnium_core::serve::{parse_token_spec, ServeConfig, Server, DEFAULT_BIND};
use limnium_core::{SnapshotOptions, VaultError};

/// Inputs for `limnium serve`.
pub struct ServeCli<'a> {
    pub vault_dir: &'a Path,
    pub bind: Option<&'a str>,
    pub tokens: &'a [String],
    pub config: Option<&'a Path>,
    pub json: bool,
}

/// Load config, bind the server, print its address, and block until
/// the process is terminated.
///
/// # Errors
///
/// Returns [`VaultError`] on config, bind, or vault setup failures.
pub fn serve_blocking(args: &ServeCli<'_>) -> Result<(), VaultError> {
    let mut config = match args.config {
        Some(path) => ServeConfig::load_file(path)?,
        None => ServeConfig::load(args.vault_dir)?,
    };
    for spec in args.tokens {
        let (name, host) = parse_token_spec(spec)?;
        config.hosts.insert(name, host);
    }
    if config.hosts.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "no client tokens configured: add hosts to {}/serve.json \
             or pass --token name=token[:quota_bytes]",
            args.vault_dir.display()
        )));
    }
    let bind = args
        .bind
        .map(str::to_string)
        .or_else(|| config.bind.clone())
        .unwrap_or_else(|| DEFAULT_BIND.to_string());
    let mut server = Server::start(args.vault_dir, &bind, config)?;
    if args.json {
        println!(
            "{}",
            serde_json::json!({
                "serving": args.vault_dir.to_string_lossy(),
                "url": server.url(),
                "addr": server.local_addr().to_string(),
            })
        );
    } else {
        println!("serving {} on {}", args.vault_dir.display(), server.url());
    }
    let _ = std::io::stdout().flush();
    server.wait();
    Ok(())
}

/// Default local staging vault (`~/.limnium/agent-vault`).
#[must_use]
pub fn default_staging_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map_or_else(
            || PathBuf::from("limnium-agent-vault"),
            |home| PathBuf::from(home).join(".limnium").join("agent-vault"),
        )
}

/// Run one agent pass: snapshot the source into the staging vault and
/// push new manifests/slabs to `remote`.
///
/// # Errors
///
/// Returns [`VaultError`] on snapshot, network, or protocol failure.
pub fn agent_once(
    remote: &str,
    source: &Path,
    token: Option<&str>,
    tag: &str,
    staging: Option<&Path>,
) -> Result<AgentReport, VaultError> {
    let staging = staging.map_or_else(default_staging_dir, Path::to_path_buf);
    run_agent(&AgentOptions {
        remote: remote.to_string(),
        source: source.to_path_buf(),
        staging,
        token: token.map(str::to_string),
        tag: tag.to_string(),
        snapshot_options: SnapshotOptions::default(),
    })
}

/// Derive the remote URL from the global `--vault` argument for
/// `limnium agent --vault <url>`.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when `--vault` is not an http(s) URL.
pub fn remote_url(vault_arg: &Path) -> Result<String, VaultError> {
    let text = vault_arg.to_string_lossy().to_string();
    if text.starts_with("http://") || text.starts_with("https://") {
        Ok(text)
    } else {
        Err(VaultError::Corrupt(
            "agent requires --vault http://host:port (the remote serve endpoint); \
             use --staging DIR for the local queue vault"
                .to_string(),
        ))
    }
}
