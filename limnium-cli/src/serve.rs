//! CLI glue for `limnium serve` and `limnium agent` (#30).
//!
//! The protocol and server live in `limnium-core::{serve, agent,
//! remote, http}`; this module only resolves CLI flags and defaults.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use limnium_core::agent::{run_agent, AgentOptions, AgentReport};
use limnium_core::serve::{parse_token_spec, ServeConfig, Server, TlsInfo, DEFAULT_BIND};
use limnium_core::{
    parse_pause_window, ClientTlsOptions, RateLimitConfig, SnapshotOptions, VaultError,
};

/// Inputs for `limnium serve`.
#[allow(clippy::struct_excessive_bools)]
pub struct ServeCli<'a> {
    pub vault_dir: &'a Path,
    pub bind: Option<&'a str>,
    pub tokens: &'a [String],
    pub config: Option<&'a Path>,
    pub json: bool,
    /// Enable the read-only `WebDAV` snapshot bridge at `/dav/` (#97).
    pub webdav: bool,
    /// Enable the read-only browser restore portal at `/ui` (#214).
    pub ui: bool,
    /// Enable the mobile companion PWA at `/companion` (#305).
    pub companion: bool,
    /// Bandwidth limit flags (#97); `None` leaves the config value.
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
    pub burst_bytes: Option<u64>,
    /// `HH:MM-HH:MM` UTC pause windows (replaces config windows).
    pub pause_windows: &'a [String],
    /// PEM certificate chain file for in-process TLS; `None` keeps the
    /// config value.
    pub tls_cert: Option<&'a Path>,
    /// PEM private key file for in-process TLS; `None` keeps the config
    /// value.
    pub tls_key: Option<&'a Path>,
    /// PEM file with CA certificate(s) trusted for client certificates
    /// (mTLS); `None` keeps the config value.
    pub tls_client_ca: Option<&'a Path>,
    /// Explicitly require a client certificate (implied when
    /// `tls_client_ca` is set).
    pub tls_require_client_cert: bool,
    /// TLS key-exchange negotiation policy (#292): `compat`,
    /// `hybrid-preferred`, or `hybrid-required`; `None` keeps the
    /// config value (or the `LIMNIUM_TLS_KX` environment variable).
    pub tls_kx: Option<&'a str>,
    /// X25519 recipient identity file for sealed-metadata vaults (#253);
    /// overrides `serve.json` `identity`.
    pub identity: Option<&'a Path>,
}

/// Build a [`RateLimitConfig`] from CLI bandwidth flags, layered over
/// `base` (config-file limits). `None` flags keep the base value;
/// non-empty `pause_windows` replaces the base windows.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for zero rates/burst or malformed
/// pause-window literals.
pub fn merge_limit_flags(
    base: &RateLimitConfig,
    upload_bps: Option<u64>,
    download_bps: Option<u64>,
    burst_bytes: Option<u64>,
    pause_windows: &[String],
) -> Result<RateLimitConfig, VaultError> {
    let mut limits = base.clone();
    if let Some(rate) = upload_bps {
        limits.upload_bps = Some(rate);
    }
    if let Some(rate) = download_bps {
        limits.download_bps = Some(rate);
    }
    if let Some(burst) = burst_bytes {
        limits.burst_bytes = Some(burst);
    }
    if !pause_windows.is_empty() {
        let mut windows = Vec::with_capacity(pause_windows.len());
        for text in pause_windows {
            windows.push(parse_pause_window(text)?);
        }
        limits.pause_windows = windows;
    }
    limits.validate()?;
    Ok(limits)
}

fn is_loopback_bind(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    let host = bind
        .rsplit_once(':')
        .map_or(bind, |(host, _port)| host)
        .trim_matches(['[', ']']);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Print the human-readable TLS startup summary (no secrets or
/// certificate contents).
fn print_tls_startup(tls_info: &TlsInfo) {
    println!("tls: enabled");
    if tls_info.mtls {
        println!(
            "tls mtls: {} ({} client CA cert(s), {} certificate(s) in chain)",
            if tls_info.require_client_cert {
                "required"
            } else {
                "optional"
            },
            tls_info.client_ca_count,
            tls_info.cert_chain_len
        );
    } else {
        println!(
            "tls certificate chain: {} certificate(s)",
            tls_info.cert_chain_len
        );
    }
    if !tls_info.protocols.is_empty() {
        println!("tls protocols: {}", tls_info.protocols.join(", "));
    }
    if !tls_info.cipher_suites.is_empty() {
        println!("tls cipher suites: {}", tls_info.cipher_suites.join(", "));
    }
    if !tls_info.kx_groups.is_empty() {
        println!(
            "tls key exchange: policy {} · groups {}",
            tls_info.kx_policy,
            tls_info.kx_groups.join(", ")
        );
    }
}

/// Load config, bind the server, print its address, and block until
/// the process is terminated.
///
/// # Errors
///
/// Returns [`VaultError`] on config, bind, or vault setup failures.
#[allow(clippy::too_many_lines)]
pub fn serve_blocking(args: &ServeCli<'_>) -> Result<(), VaultError> {
    let mut config = match args.config {
        Some(path) => ServeConfig::load_file(path)?,
        None => ServeConfig::load(args.vault_dir)?,
    };
    for spec in args.tokens {
        let (name, host) = parse_token_spec(spec)?;
        config.hosts.insert(name, host);
    }
    if args.webdav {
        config.webdav = true;
    }
    if args.ui {
        config.ui = true;
    }
    if args.companion {
        config.companion = true;
    }
    if let Some(cert) = args.tls_cert {
        config.tls_cert = Some(cert.to_path_buf());
    }
    if let Some(key) = args.tls_key {
        config.tls_key = Some(key.to_path_buf());
    }
    if let Some(ca) = args.tls_client_ca {
        config.tls_client_ca = Some(ca.to_path_buf());
    }
    if args.tls_require_client_cert {
        config.require_client_cert = true;
    }
    if let Some(kx) = args.tls_kx {
        // Validate eagerly so a typo fails before binding the listener.
        let policy = limnium_core::tls_pq::TlsKxPolicy::parse(kx)?;
        config.tls_kx = Some(policy.as_str().to_string());
    }
    if let Some(identity) = args.identity {
        config.identity = Some(identity.to_path_buf());
    }
    config.limits = merge_limit_flags(
        &config.limits,
        args.upload_bps,
        args.download_bps,
        args.burst_bytes,
        args.pause_windows,
    )?;
    let bind = args
        .bind
        .map(str::to_string)
        .or_else(|| config.bind.clone())
        .unwrap_or_else(|| DEFAULT_BIND.to_string());
    if (config.ui || config.companion) && config.hosts.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "the browser portal requires client tokens: add hosts to {}/serve.json \
             or pass --token name=token[:quota_bytes]",
            args.vault_dir.display()
        )));
    }
    if config.hosts.is_empty() {
        if !config.webdav {
            return Err(VaultError::Corrupt(format!(
                "no client tokens configured: add hosts to {}/serve.json \
                 or pass --token name=token[:quota_bytes]",
                args.vault_dir.display()
            )));
        }
        // Anonymous WebDAV is read-only, but still requires a loopback
        // bind: an unauthenticated network listener is not a boundary.
        if !is_loopback_bind(&bind) {
            return Err(VaultError::Corrupt(format!(
                "WebDAV without client tokens requires a loopback --bind (got {bind}); \
                 add --token name=token to serve on a network interface"
            )));
        }
    }
    let mut server = Server::start(args.vault_dir, &bind, config.clone())?;
    let tls_info = server.tls_info();
    if args.json {
        println!(
            "{}",
            serde_json::json!({
                "serving": args.vault_dir.to_string_lossy(),
                "url": server.url(),
                "addr": server.local_addr().to_string(),
                "webdav": config.webdav,
                "ui": config.ui,
                "ui_url": if config.ui { Some(format!("{}/ui", server.url())) } else { None },
                "companion": config.companion,
                "companion_url": if config.companion { Some(format!("{}/companion", server.url())) } else { None },
                "tls": server.is_tls(),
                "mtls": tls_info.mtls,
                "tls_kx_policy": tls_info.kx_policy,
                "tls_kx_groups": tls_info.kx_groups,
                "tls_info": &tls_info,
                "dav_url": if config.webdav { Some(format!("{}/dav/", server.url())) } else { None },
                "limits": config.limits,
            })
        );
    } else {
        println!("serving {} on {}", args.vault_dir.display(), server.url());
        if server.is_tls() {
            print_tls_startup(&tls_info);
        }
        if config.webdav {
            println!("webdav (read-only): {}/dav/", server.url());
        }
        if config.ui {
            println!("browser portal (read-only): {}/ui", server.url());
        }
        if !config.limits.is_unlimited() {
            println!("limits: {}", config.limits.render());
        }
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
    limits: &RateLimitConfig,
) -> Result<AgentReport, VaultError> {
    agent_once_with_tls(
        remote,
        source,
        token,
        tag,
        staging,
        &ClientTlsOptions::default(),
        limits,
    )
}

/// Like [`agent_once`], with client TLS options (custom CA trust
/// anchors and/or an mTLS client certificate/key) for an `https://`
/// serve endpoint.
///
/// # Errors
///
/// Returns [`VaultError`] on snapshot, TLS-option, network, or protocol
/// failure.
#[allow(clippy::too_many_arguments)]
pub fn agent_once_with_tls(
    remote: &str,
    source: &Path,
    token: Option<&str>,
    tag: &str,
    staging: Option<&Path>,
    tls: &ClientTlsOptions,
    limits: &RateLimitConfig,
) -> Result<AgentReport, VaultError> {
    let staging = staging.map_or_else(default_staging_dir, Path::to_path_buf);
    run_agent(&AgentOptions {
        remote: remote.to_string(),
        source: source.to_path_buf(),
        staging,
        token: token.map(str::to_string),
        tag: tag.to_string(),
        snapshot_options: SnapshotOptions::default(),
        limits: limits.clone(),
        tls: tls.clone(),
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
            "agent requires --vault http:// or https:// host:port (the remote serve endpoint); \
             use --staging DIR for the local queue vault"
                .to_string(),
        ))
    }
}
