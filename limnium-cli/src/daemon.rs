//! The resident daemon (#25): owns the vault's single-writer lock,
//! runs the RPO schedule, records the OS event journal (`watch`
//! feature), and serves the CLI + GUI over local JSON-line IPC — a
//! Unix socket on macOS/Linux, a named pipe on Windows (#55).
//!
//! Crash safety: a snapshot is atomic by construction (slabs + WAL
//! are durable before the manifest commits), so SIGKILL mid-run
//! leaves at most an orphaned slab or an unreferenced manifest —
//! never a torn snapshot.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::{CloudSyncSchedule, DaemonConfig, Source};
use crate::hooks::{pre_allows_snapshot, run_phase, HookEnv, HookOutcome, HookPhase, SourceHooks};
#[cfg(unix)]
use crate::ipc;
use crate::ipc::{Reply, Request};
use limnium_core::continuous::{
    decide_continuous_snapshot, ContinuousDecision, ContinuousSyncConfig,
};
use limnium_core::duplicates_monitor::{
    run_duplicates_monitor, run_duplicates_monitor_forced, status_view as monitor_status_view,
    DuplicatesMonitorOutcome, DuplicatesMonitorPatch, DuplicatesMonitorState,
};
use limnium_core::notify::{
    deliver_heartbeat, deliver_record, is_low_space_error, load_alerts, push_alert, save_alerts,
    AlertEvent, AlertKind, AlertRecord, HeartbeatPhase, HttpWebhookTransport, WebhookConfig,
};
use limnium_core::policy::{Policy, PolicyOrigin, ResolvedPolicy, TierBytes};
use limnium_core::{
    ChangeJournal, ScrubMode, ScrubOptions, SnapshotEntry, SnapshotOptions, SnapshotProgress,
    Vault, VaultError,
};

use crate::maintenance::{MaintenanceOptions, MaintenanceState};

/// `limniumd` command-line arguments. Lives in the library so `limnium man`
/// can render the daemon's man page from the same clap definition the
/// binary parses (#213).
#[derive(clap::Parser)]
#[allow(clippy::struct_excessive_bools)] // independent CLI flags
#[command(
    name = "limniumd",
    version,
    about = "Limnium resident daemon — schedules, event journals, local IPC"
)]
pub struct CliArgs {
    /// Vault directory (default: `~/.limnium/vault`, or `$LIMNIUM_VAULT`).
    #[arg(long, env = "LIMNIUM_VAULT")]
    pub vault: Option<PathBuf>,

    /// RPO override, e.g. `5m`, `15m`, `1h` (default: daemon.json).
    #[arg(long)]
    pub rpo: Option<String>,

    /// Protected source (repeatable; merged into daemon.json).
    #[arg(long)]
    pub source: Vec<PathBuf>,

    /// Record the OS event journal between snapshots (`watch` build).
    #[arg(long)]
    pub watch: bool,

    /// Snapshot every source once, then exit (cron/launchd mode).
    #[arg(long)]
    pub once: bool,

    /// X25519 recipient identity for an encrypted vault (overrides
    /// `daemon.json`'s `identity_key`, or `$LIMNIUM_IDENTITY`).
    #[arg(long, env = "LIMNIUM_IDENTITY")]
    pub identity: Option<PathBuf>,

    /// Launched by the Windows service control manager (the registered
    /// binPath carries this flag, #55). On Windows this runs the SCM
    /// dispatcher handshake (`StartServiceCtrlDispatcher`, #165) so
    /// `sc query` reports RUNNING; when the process was not started by
    /// the SCM (for example run by hand from a terminal) the flag is a
    /// no-op and the ordinary foreground daemon loop runs. Ignored on
    /// other platforms.
    #[arg(long)]
    pub service_run: bool,

    /// Shared multi-host vault mode (#7): coordinate snapshots with
    /// other hosts writing into the same vault via the engine CAS.
    /// The daemon still owns this host's schedule and local IPC.
    #[arg(long)]
    pub multi_host: bool,

    /// Serve Prometheus `/metrics` on this loopback `ip:port` (#202), e.g.
    /// `127.0.0.1:9100`. Off by default; overrides `daemon.json`'s
    /// `metrics_listen`. Only `127.0.0.1` / `[::1]` are accepted.
    #[arg(long)]
    pub metrics_listen: Option<String>,

    /// Bearer token required by `/metrics` (default: `$LIMNIUM_METRICS_TOKEN`;
    /// unset = no authentication on the loopback endpoint).
    #[arg(long, env = "LIMNIUM_METRICS_TOKEN")]
    pub metrics_token: Option<String>,
}

/// Daemon runtime options.
#[derive(Clone, Debug)]
pub struct Options {
    pub vault: PathBuf,
    pub rpo_override: Option<u64>,
    pub sources: Vec<PathBuf>,
    pub watch: bool,
    pub once: bool,
    /// Shared multi-host vault mode (#7): take `limnium.lock` shared
    /// and coordinate snapshot commits with other hosts via the engine
    /// CAS instead of holding the exclusive single-writer lock. The
    /// daemon still owns this host's schedule and local IPC.
    pub multi_host: bool,
    /// Optional recipient identity override for encrypted vaults
    /// (`vault.key` unlock); falls back to `daemon.json`'s `identity_key`.
    pub identity: Option<PathBuf>,
    /// Loopback address for the Prometheus `/metrics` endpoint (#202);
    /// overrides `daemon.json`'s `metrics_listen`. `None` = use the
    /// config, or serve nothing when that is unset too.
    pub metrics_listen: Option<std::net::SocketAddr>,
    /// Optional bearer token for `/metrics` (`--metrics-token` /
    /// `$LIMNIUM_METRICS_TOKEN`); never stored in `daemon.json`.
    pub metrics_token: Option<String>,
}

/// Files sampled by the daemon's periodic restore fire drill (#112).
const SCHEDULED_DRILL_SAMPLE_FILES: usize = 4;

/// Run the daemon until `Shutdown` arrives (or one pass with
/// `--once`). Returns a process exit code.
#[cfg(any(unix, windows))]
pub fn run(opts: &Options) -> i32 {
    run_with_stop(opts, None, None)
}

/// [`run`] with external lifecycle hooks for a service host (#165).
///
/// `stop` lets a host (the Windows Service Control Manager dispatcher)
/// request the same graceful exit as the IPC `Shutdown` request: the
/// schedule loop checks it on every wake. `ready` is invoked exactly
/// once after startup succeeds — the vault is open, policy is resolved,
/// and the local IPC endpoint is accepting — immediately before the
/// schedule loop begins, so the host can report RUNNING at the point
/// `limnium daemon status` will agree.
#[cfg(any(unix, windows))]
pub fn run_with_stop(opts: &Options, stop: Option<&AtomicBool>, ready: Option<&dyn Fn()>) -> i32 {
    match try_run(opts, stop, ready) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("limniumd: {e}");
            1
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub fn run(opts: &Options) -> i32 {
    let _ = opts;
    eprintln!("limniumd: the daemon's local IPC is unsupported on this platform; use `limnium --once` for scheduled runs");
    1
}

#[allow(clippy::struct_excessive_bools)]
struct Shared {
    /// The vault sits behind its own lock: a snapshot holds it for the
    /// whole run while `Status` and `CancelBackup` stay responsive through
    /// the outer `Shared` lock (#57).
    vault: Arc<Mutex<Vault>>,
    vault_dir: PathBuf,
    config: DaemonConfig,
    journal: ChangeJournal,
    backup_requested: bool,
    /// One-shot exclusion rules carried by a manual `Backup` request
    /// (#157); applied only to the manual pass that consumes them.
    backup_exclusions: Option<limnium_core::exclusions::ExclusionRules>,
    shutdown: bool,
    /// Source currently being snapshotted, for live Status (#25, #57).
    in_progress: Option<InFlight>,
    /// Set by `CancelBackup`; the snapshot progress callback returns
    /// `false` once it is set.
    cancel_requested: bool,
    /// Timestamp of a `ScheduleSet` RPO change; the schedule loop
    /// restarts its countdown from that instant on its next wake.
    reschedule_ms: Option<u64>,
    /// Why the schedule is holding, for live Status (#56): `battery`
    /// or `thermal`. Null while snapshots may proceed.
    paused: Option<&'static str>,
    /// Latest power/thermal reading (#56). Seeded by `try_run` before
    /// the socket appears; refreshed by the schedule when due.
    power: crate::power::PowerState,
    /// Resource class applied at startup (#215); served in `Status` and
    /// the diagnostics bundle.
    throttle: crate::throttle::ThrottleReport,
    /// Consecutive cycles maintenance was deferred for an active user
    /// (#215); reset whenever maintenance runs.
    maintenance_deferrals: u32,
    /// Last known vault status, served by Status while a snapshot holds
    /// the vault lock.
    last_status: Option<limnium_core::VaultStatusReport>,
    /// Ed25519 manifest-signing identity when `daemon.json` configures
    /// one (#5); `None` leaves snapshots unsigned.
    signer: Option<limnium_core::vaultkeys::SigningIdentity>,
    /// Recent alert-center records, newest last (#91), persisted to
    /// `<vault>/alerts.json`.
    alerts: Vec<AlertRecord>,
    /// Last anomaly scan summary (#115), served in `Status`.
    last_anomaly: Option<serde_json::Value>,
    /// Completion time (unix ms) of the last successful snapshot, for
    /// the at-risk RPO alert.
    last_snapshot_ms: u64,
    /// Set once the current at-risk episode has raised its alert so it
    /// fires once per episode, not every loop tick.
    at_risk_notified: bool,
    /// Resolved declarative policy (#114): `policy.json` when present,
    /// otherwise an in-memory migration of the legacy configs.
    resolved_policy: ResolvedPolicy,
    /// Policy maintenance cadence and last-run state (#114).
    maintenance: MaintenanceState,
    /// Serializes policy maintenance passes (scheduler + IPC).
    maintenance_gate: Arc<Mutex<()>>,
    /// Scheduled air-gap export is due but its marked volume is not
    /// attached (#209): the `waiting_for_media` alert fires once per
    /// episode.
    export_waiting: bool,
    /// Manifest of the last successful air-gap export (#209).
    last_export: Option<limnium_core::airgap::ExportManifest>,
    /// OS event watchers kept alive for the daemon's lifetime (#94).
    #[cfg(all(any(unix, windows), feature = "watch"))]
    watchers: Vec<notify::RecommendedWatcher>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct InFlight {
    source: String,
    tag: String,
    started_ms: u64,
    /// Engine progress for this run (#57).
    progress: SnapshotProgress,
}

fn load_signer(
    config: &DaemonConfig,
    vault_dir: &Path,
) -> Result<Option<limnium_core::vaultkeys::SigningIdentity>, String> {
    let Some(path) = config.signing_key.as_deref() else {
        return Ok(None);
    };
    let identity = limnium_core::vaultkeys::SigningIdentity::load(path)
        .map_err(|e| format!("signing key {}: {e}", path.display()))?;
    // Opt-in ML-DSA manifest profile (#218): the daemon signs with the
    // scheme of its configured key only when vault.toml agrees.
    let mldsa_enabled = limnium_core::VaultConfig::load_or_default(vault_dir)
        .map_err(|e| format!("vault.toml: {e}"))?
        .signing
        .mldsa;
    limnium_core::vaultkeys::validate_signing_profile(&identity, mldsa_enabled)
        .map_err(|e| e.to_string())?;
    Ok(Some(identity))
}

fn load_identity(
    path: Option<&Path>,
) -> Result<Option<limnium_core::vaultkeys::RecipientIdentity>, String> {
    match path {
        Some(path) => Ok(Some(
            limnium_core::vaultkeys::RecipientIdentity::load(path)
                .map_err(|e| format!("identity key {}: {e}", path.display()))?,
        )),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_lines)] // startup sequence: config, policy, lock, IPC, schedule
fn try_run(
    opts: &Options,
    external_stop: Option<&AtomicBool>,
    ready: Option<&dyn Fn()>,
) -> Result<i32, String> {
    let mut vault = if opts.multi_host {
        Vault::open_multi_host(&opts.vault)
    } else {
        Vault::open(&opts.vault)
    }
    .map_err(|e| format!("vault: {e} (is another limniumd or limnium command running?)"))?;
    let mut config = DaemonConfig::load(&opts.vault).map_err(|e| format!("daemon config: {e}"))?;
    if let Some(rpo) = opts.rpo_override {
        config.set_rpo(rpo);
    }
    if let Some(identity) = opts.identity.clone() {
        config.set_identity_key(Some(identity));
    }
    for source in &opts.sources {
        push_source(&mut config, source);
    }
    if !opts.once {
        config
            .save(&opts.vault)
            .map_err(|e| format!("daemon config: {e}"))?;
    }
    if config.sources.is_empty() {
        return Err(
            "no sources configured — run `limnium schedule --source <dir>` or pass --source"
                .to_string(),
        );
    }
    if vault
        .has_hardware_custody()
        .map_err(|e| format!("vault custody: {e}"))?
    {
        vault
            .unlock_with_custody()
            .map_err(|e| format!("vault custody: {e}"))?;
    } else if let Some(identity) = load_identity(config.identity_key.as_deref())? {
        vault
            .unlock_with_identity(&identity)
            .map_err(|e| format!("vault identity: {e}"))?;
    }
    // Transfer bandwidth limits / pause windows (#97) apply to routed
    // provider transfers made through the daemon's vault. When the
    // daemon config leaves transfers unlimited, keep any providers.json
    // limits the vault's router loaded.
    if !config.limits.is_unlimited() {
        vault
            .set_rate_limits(&config.limits)
            .map_err(|e| format!("daemon limits: {e}"))?;
    }
    let journal =
        ChangeJournal::open(&vault.journal_path()).map_err(|e| format!("journal: {e}"))?;
    let initial_status = vault.status().map_err(|e| format!("vault status: {e}"))?;
    let vault_dir = vault.dir().to_path_buf();
    let resolved_policy =
        limnium_core::policy::resolve_policy(&vault_dir).map_err(|e| format!("policy: {e}"))?;
    let maintenance = MaintenanceState::load(&vault_dir);
    // Move to the configured OS resource class before any snapshot work
    // (#215); every platform call outcome is kept for Status/diagnostics.
    let throttle = crate::throttle::apply(config.throttle);
    if !throttle.applied.is_empty() || !throttle.failed.is_empty() {
        telemetry(
            "throttle",
            serde_json::json!({
                "mode": throttle.mode.as_str(),
                "applied": throttle.applied,
                "failed": throttle.failed,
            }),
        );
    }
    // Probe power before the socket appears (#56): the schedule's
    // first pass reuses this reading, so clients that connect the
    // instant the socket opens see the startup snapshot, not a poll.
    let power = if config.power_policy == "ac-only" {
        crate::power::power_state()
    } else {
        crate::power::PowerState::default()
    };

    let signer = load_signer(&config, &vault_dir)?;
    let alerts = load_alerts(&vault_dir);
    let last_snapshot_ms = initial_status
        .latest
        .as_ref()
        .map_or_else(now_ms, |entry| entry.created_ms);

    let shared = Arc::new(Mutex::new(Shared {
        vault: Arc::new(Mutex::new(vault)),
        vault_dir,
        config: config.clone(),
        journal,
        backup_requested: opts.once,
        backup_exclusions: None,
        shutdown: false,
        in_progress: None,
        cancel_requested: false,
        reschedule_ms: None,
        paused: None,
        power,
        throttle,
        maintenance_deferrals: 0,
        last_status: Some(initial_status),
        signer,
        alerts,
        last_anomaly: None,
        last_snapshot_ms,
        at_risk_notified: false,
        resolved_policy,
        maintenance,
        maintenance_gate: Arc::new(Mutex::new(())),
        export_waiting: false,
        last_export: None,
        #[cfg(all(any(unix, windows), feature = "watch"))]
        watchers: Vec::new(),
    }));
    let stop = Arc::new(AtomicBool::new(false));
    // The listener: a Unix socket on macOS/Linux, a named pipe on
    // Windows — the connection handling below is platform-neutral.
    #[cfg(unix)]
    let socket = start_ipc(opts, &shared, &stop)?;
    #[cfg(windows)]
    start_ipc(opts, &shared, &stop);

    // The watcher records the OS event journal. Continuous sync (#94)
    // needs journal activity, so enabling it also starts the watchers
    // when this build has the `watch` feature.
    #[cfg(all(any(unix, windows), feature = "watch"))]
    ensure_watchers(&shared, opts.watch);
    #[cfg(not(feature = "watch"))]
    if opts.watch {
        return Err("this build has no `watch` feature; rebuild with --features watch".to_string());
    }
    #[cfg(not(feature = "watch"))]
    if config.continuous.enabled {
        telemetry(
            "error",
            serde_json::json!({
                "message": "continuous sync needs a `watch` feature build; periodic RPO snapshots continue",
            }),
        );
    }

    // Prometheus `/metrics` (#202): the CLI flag wins over daemon.json;
    // an invalid configured address is telemetry, never fatal.
    let metrics_listen = opts.metrics_listen.or_else(|| {
        config.metrics_listen.as_deref().and_then(|spec| {
            crate::metrics::parse_listen(spec)
                .map_err(|error| telemetry("metrics-error", serde_json::json!({"error": error})))
                .ok()
        })
    });
    telemetry(
        "daemon-start",
        serde_json::json!({
            "vault": opts.vault.to_string_lossy(),
            "sources": config.sources.len(),
            "rpo_secs": config.rpo_secs,
            "watch": opts.watch,
            "continuous": config.continuous.enabled,
            "once": opts.once,
            "metrics_listen": metrics_listen.map(|addr| addr.to_string()),
        }),
    );
    if let Some(addr) = metrics_listen {
        start_metrics_server(Arc::clone(&shared), addr, opts.metrics_token.clone());
    }
    // OpenTelemetry OTLP/HTTP export (#202): off unless daemon.json
    // sets `otlp`; requires the `otel` feature.
    #[cfg(feature = "otel")]
    let otlp_stop = Arc::new(AtomicBool::new(false));
    #[cfg(feature = "otel")]
    if let Some(otlp_config) = config.otlp.clone() {
        let shared_for_otlp = Arc::clone(&shared);
        crate::otel::spawn_exporter(
            otlp_config,
            Arc::clone(&otlp_stop),
            move || {
                let snapshot = metrics_snapshot(&shared_for_otlp);
                let trace = otel_snapshot(&shared_for_otlp);
                (snapshot, trace)
            },
            |error| telemetry("otel-error", serde_json::json!({ "error": error })),
        );
    }
    #[cfg(not(feature = "otel"))]
    if config.otlp.is_some() {
        telemetry(
            "error",
            serde_json::json!({
                "message": "otlp export is configured but this build has no `otel` feature; rebuild with --features otel",
            }),
        );
    }

    // The local IPC endpoint is live from here on: tell an external
    // service host (Windows SCM, #165) the daemon is RUNNING before the
    // schedule loop takes over.
    if let Some(ready) = ready {
        ready();
    }
    let code = schedule_loop(&shared, opts.once, external_stop);
    #[cfg(feature = "otel")]
    otlp_stop.store(true, Ordering::SeqCst);
    // A stopped daemon must not leave a stale socket behind: new
    // clients would hang on it instead of failing fast. (Windows has
    // no on-disk socket; the pipe dies with the process.)
    #[cfg(unix)]
    let _ = std::fs::remove_file(&socket);
    Ok(code)
}

#[cfg(unix)]
fn start_ipc(
    opts: &Options,
    shared: &Arc<Mutex<Shared>>,
    stop: &Arc<AtomicBool>,
) -> Result<PathBuf, String> {
    let socket = ipc::socket_path(&opts.vault);
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket)
        .map_err(|e| format!("bind {}: {e}", socket.display()))?;
    // The daemon IPC has no application-level auth: the trust boundary
    // is filesystem permissions. Restrict the socket to the owner
    // (0600) independently of the process umask so other local users
    // cannot connect and drive the daemon.
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(&socket);
            return Err(format!("restrict {}: {e}", socket.display()));
        }
    }
    let ipc_shared = Arc::clone(shared);
    let ipc_stop = Arc::clone(stop);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if ipc_stop.load(Ordering::Relaxed) {
                break;
            }
            let Ok(stream) = stream else { continue };
            let shared = Arc::clone(&ipc_shared);
            std::thread::spawn(move || handle_connection(stream, &shared));
        }
    });
    Ok(socket)
}

#[cfg(windows)]
fn start_ipc(opts: &Options, shared: &Arc<Mutex<Shared>>, stop: &Arc<AtomicBool>) {
    let ipc_shared = Arc::clone(shared);
    let ipc_stop = Arc::clone(stop);
    let vault_dir = opts.vault.clone();
    std::thread::spawn(move || {
        if let Err(e) = crate::pipe::serve(&vault_dir, &ipc_stop, move |stream| {
            let shared = Arc::clone(&ipc_shared);
            std::thread::spawn(move || handle_connection(stream, &shared));
        }) {
            eprintln!("limniumd: named-pipe server: {e}");
        }
    });
}

fn push_source(config: &mut DaemonConfig, path: &Path) {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if config.sources.iter().any(|s| s.path == canonical) {
        return;
    }
    let tag = canonical
        .file_name()
        .map_or_else(|| "auto".to_string(), |n| n.to_string_lossy().to_string());
    config.sources.push(Source {
        path: canonical,
        tag,
        exclusions: limnium_core::exclusions::ExclusionRules::default(),
        hooks: crate::hooks::SourceHooks::default(),
        linux: None,
        windows: None,
    });
}

/// One IPC connection: JSON lines in, replies out. Generic over the
/// transport stream (`UnixStream` / named-pipe `PipeStream`) — the
/// protocol is identical (#55).
fn handle_connection<S>(stream: S, shared: &Arc<Mutex<Shared>>)
where
    S: std::io::Read + std::io::Write,
{
    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(stream);
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Request>(&line) {
            Ok(Request::AiAsk {
                question,
                include_vault,
                path,
                dry_run,
                history,
                tools,
                stream: true,
            }) => {
                let written = handle_ai_ask_streaming(
                    reader.get_mut(),
                    shared,
                    &question,
                    include_vault,
                    path.as_deref(),
                    dry_run,
                    &history,
                    tools,
                );
                if written.is_err() {
                    break;
                }
            }
            Ok(request) => {
                let reply = handle_request(&request, shared);
                if write_reply_frame(reader.get_mut(), &reply).is_err() {
                    break;
                }
            }
            Err(e) => {
                let reply = Reply::err(format!("bad request: {e}"));
                if write_reply_frame(reader.get_mut(), &reply).is_err() {
                    break;
                }
            }
        }
        let shutdown = shared.lock().map_or(true, |s| s.shutdown);
        if shutdown {
            break;
        }
    }
}

fn vault_arc(shared: &Arc<Mutex<Shared>>) -> Result<Arc<Mutex<Vault>>, Reply> {
    let state = shared
        .lock()
        .map_err(|_| Reply::err("daemon state poisoned"))?;
    Ok(Arc::clone(&state.vault))
}

/// Run `f` with the vault lock held — never while holding the outer
/// `Shared` lock (the snapshot progress callback takes `Shared` while
/// the snapshot holds the vault lock; reversing that order would
/// deadlock).
fn with_vault<T>(
    shared: &Arc<Mutex<Shared>>,
    f: impl FnOnce(&mut Vault) -> Result<T, String>,
) -> Result<T, Reply> {
    let vault = vault_arc(shared)?;
    let mut guard = vault
        .lock()
        .map_err(|_| Reply::err("vault state poisoned"))?;
    f(&mut guard).map_err(Reply::err)
}

fn with_vault_json<T: serde::Serialize>(
    shared: &Arc<Mutex<Shared>>,
    f: impl FnOnce(&mut Vault) -> Result<T, String>,
) -> Reply {
    match with_vault(shared, f) {
        Ok(value) => match serde_json::to_value(&value) {
            Ok(value) => Reply::ok(value),
            Err(e) => Reply::err(e.to_string()),
        },
        Err(reply) => reply,
    }
}

fn handle_restore_request(
    shared: &Arc<Mutex<Shared>>,
    seq: u64,
    path: Option<&str>,
    to: &str,
    overwrite: bool,
    fidelity: Option<&str>,
) -> Reply {
    let mode = match fidelity {
        None | Some("off") => limnium_core::FidelityMode::Off,
        Some("report") => limnium_core::FidelityMode::Report,
        Some("strict") => limnium_core::FidelityMode::Strict,
        Some(other) => {
            return Reply::err(format!("unknown fidelity mode `{other}` (report | strict)"));
        }
    };
    let opts = limnium_core::RestoreOptions {
        overwrite,
        fidelity: mode,
    };
    let dest = std::path::PathBuf::from(to);
    with_vault_json(shared, |vault| {
        vault
            .restore_with(seq, path, &dest, &opts)
            .map_err(|e| e.to_string())
    })
}

fn handle_cat_request(shared: &Arc<Mutex<Shared>>, seq: u64, path: &str) -> Reply {
    match with_vault(shared, |vault| {
        let mut bytes = Vec::new();
        let size = vault
            .cat(seq, path, &mut bytes)
            .map_err(|e| e.to_string())?;
        Ok((size, bytes))
    }) {
        Ok((size, bytes)) => Reply::ok(serde_json::json!({
            "seq": seq,
            "path": path,
            "size": size,
            "data_b64": crate::ipc::base64_encode(&bytes),
        })),
        Err(reply) => reply,
    }
}

/// Cross-vault snapshot copy (#245). When the target is the daemon's
/// own vault, apply through the resident handle (the daemon holds the
/// exclusive lock); any other target vault is opened exclusively by the
/// core copy path. The source vault is only read.
fn handle_copy_request(
    shared: &Arc<Mutex<Shared>>,
    from_vault: &str,
    to: &str,
    snapshots: &[String],
    dry_run: bool,
    signing_key: Option<&str>,
) -> Reply {
    let signing = match signing_key {
        Some(path) => match limnium_core::vaultkeys::SigningIdentity::load(Path::new(path)) {
            Ok(identity) => Some(identity),
            Err(error) => return Reply::err(error.to_string()),
        },
        None => None,
    };
    let options = limnium_core::replicate::CopyOptions {
        snapshots: snapshots.to_vec(),
        dry_run,
        signing,
    };
    let target_dir = PathBuf::from(to);
    let daemon_vault = vault_arc(shared)
        .ok()
        .and_then(|vault| vault.lock().ok().map(|guard| guard.dir().to_path_buf()));
    let same_as_daemon = daemon_vault.as_deref().is_some_and(|dir| {
        match (
            std::fs::canonicalize(dir),
            std::fs::canonicalize(&target_dir),
        ) {
            (Ok(left), Ok(right)) => left == right,
            _ => dir == target_dir.as_path(),
        }
    });
    let result = if same_as_daemon {
        with_vault(shared, |vault| {
            limnium_core::replicate::copy_snapshots_into_vault(
                Path::new(from_vault),
                vault,
                &options,
            )
            .map_err(|error| error.to_string())
        })
    } else {
        limnium_core::replicate::copy_snapshots(Path::new(from_vault), &target_dir, &options)
            .map_err(|error| Reply::err(error.to_string()))
    };
    match result {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(reply) => reply,
    }
}

fn handle_sync_request(
    shared: &Arc<Mutex<Shared>>,
    from: u64,
    to: u64,
    dest: &str,
    delete: bool,
) -> Reply {
    let dest_dir = std::path::PathBuf::from(dest);
    let config = match shared.lock() {
        Ok(state) => {
            limnium_core::VaultConfig::load_or_default(&state.vault_dir).map(|config| config.remote)
        }
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    let config = match config {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    let reader = limnium_core::RemoteReader::new(config);
    let reply = with_vault_json(shared, |vault| {
        reader
            .sync(vault, from, to, &dest_dir, delete)
            .map_err(|e| e.to_string())
    });
    let report = reader.report();
    if let Some(event) =
        limnium_core::remote_read::remote_read_alert(&report, to, reply.error.as_deref())
    {
        raise_alert(shared, &event);
    }
    reply
}

/// Run a cloud sync now through the daemon (#90).
fn handle_cloud_sync_request(
    shared: &Arc<Mutex<Shared>>,
    providers: &[String],
    dry_run: bool,
    resume: bool,
    allow_archive: bool,
    max_objects: Option<usize>,
) -> Reply {
    let options = limnium_core::cloud::CloudSyncOptions {
        providers: providers.to_vec(),
        dry_run,
        resume,
        allow_archive,
        max_objects,
        bytes_per_second: None,
    };
    match with_vault_json(shared, |vault| {
        limnium_core::cloud::cloud_sync(vault, &options, &mut |_| {})
            .map_err(|error| error.to_string())
    }) {
        reply if reply.ok => {
            if let Some(result) = &reply.result {
                telemetry(
                    "cloud-sync",
                    serde_json::json!({
                        "trigger": "ipc",
                        "dry_run": dry_run,
                        "replicas_written": result["replicas_written"],
                        "bytes_written": result["bytes_written"],
                        "failures": result["failures"].as_array().map_or(0, Vec::len),
                        "complete": result["complete"],
                    }),
                );
            }
            reply
        }
        reply => reply,
    }
}

/// Persist scheduled cloud sync policy in `daemon.json` (#90).
fn handle_cloud_sync_schedule(
    shared: &Arc<Mutex<Shared>>,
    enabled: bool,
    providers: &[String],
    max_objects_per_run: Option<usize>,
    bytes_per_second: Option<u64>,
    resume: bool,
    allow_archive: bool,
) -> Reply {
    let Ok(mut state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    let mut next = state.config.clone();
    if enabled {
        if providers.is_empty() {
            return Reply::err("cloud sync schedule needs at least one provider id");
        }
        let provider_config =
            match limnium_core::provider_route::ProviderConfig::load(&state.vault_dir) {
                Ok(config) => config,
                Err(error) => return Reply::err(format!("provider config: {error}")),
            };
        for id in providers {
            if provider_config.endpoint(id).is_none() {
                return Reply::err(format!(
                    "provider `{id}` is not configured in providers.json"
                ));
            }
        }
        let every_secs = next
            .cloud_sync
            .as_ref()
            .and_then(|schedule| schedule.every_secs);
        next.cloud_sync = Some(CloudSyncSchedule {
            enabled: true,
            providers: providers.to_vec(),
            after_snapshot: true,
            max_objects_per_run,
            bytes_per_second,
            resume,
            allow_archive,
            every_secs,
        });
    } else {
        next.cloud_sync = None;
    }
    if let Err(error) = next.save(&state.vault_dir) {
        return Reply::err(format!("save daemon config: {error}"));
    }
    state.config = next;
    match serde_json::to_value(&state.config) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Configured providers, counters, egress ledger, and the daemon's
/// cloud-sync schedule (#90 GUI Settings / `limnium --daemon provider
/// list`).
fn handle_provider_list(shared: &Arc<Mutex<Shared>>) -> Reply {
    let cloud_sync = match shared.lock() {
        Ok(state) => state.config.cloud_sync.clone(),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    with_vault_json(shared, |vault| {
        let config = vault.provider_config().map_err(|error| error.to_string())?;
        Ok(serde_json::json!({
            "providers": config.providers,
            "allow_archive": config.allow_archive,
            "limits": config.limits,
            "stats": vault.provider_stats(),
            "egress": vault.provider_ledger(),
            "cloud_sync": cloud_sync,
        }))
    })
}

/// Add or replace one provider endpoint in `providers.json` (#90).
fn handle_provider_set(
    shared: &Arc<Mutex<Shared>>,
    endpoint: &limnium_core::provider_route::ProviderEndpoint,
    allow_archive: bool,
) -> Reply {
    let endpoint = endpoint.clone();
    with_vault_json(shared, |vault| {
        let config = limnium_core::cloud::set_provider_endpoint(vault, endpoint, allow_archive)
            .map_err(|error| error.to_string())?;
        serde_json::to_value(&config).map_err(|error| error.to_string())
    })
}

/// Remove one provider endpoint from `providers.json` (#90).
fn handle_provider_remove(shared: &Arc<Mutex<Shared>>, id: &str) -> Reply {
    with_vault_json(shared, |vault| {
        let config = limnium_core::cloud::remove_provider_endpoint(vault, id)
            .map_err(|error| error.to_string())?;
        serde_json::to_value(&config).map_err(|error| error.to_string())
    })
}

fn configured_endpoint(
    shared: &Arc<Mutex<Shared>>,
    id: &str,
) -> Result<(PathBuf, limnium_core::provider_route::ProviderEndpoint), Reply> {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return Err(Reply::err("daemon state poisoned")),
    };
    let config = limnium_core::provider_route::ProviderConfig::load(&vault_dir)
        .map_err(|error| Reply::err(format!("provider config: {error}")))?;
    config
        .validate()
        .map_err(|error| Reply::err(format!("provider config: {error}")))?;
    let endpoint = config.endpoint(id).cloned().ok_or_else(|| {
        Reply::err(format!(
            "provider `{id}` is not configured in providers.json"
        ))
    })?;
    Ok((vault_dir, endpoint))
}

/// Test connectivity and credentials for a configured provider (#90).
fn handle_provider_test(shared: &Arc<Mutex<Shared>>, id: &str, write_probe: bool) -> Reply {
    let (vault_dir, endpoint) = match configured_endpoint(shared, id) {
        Ok(found) => found,
        Err(reply) => return reply,
    };
    match limnium_core::cloud::test_provider_endpoint(&vault_dir, &endpoint, write_probe) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Validate/bootstrap a provider's bucket/collection layout (#90).
fn handle_provider_bootstrap(shared: &Arc<Mutex<Shared>>, id: &str, create_bucket: bool) -> Reply {
    let (vault_dir, endpoint) = match configured_endpoint(shared, id) {
        Ok(found) => found,
        Err(reply) => return reply,
    };
    match limnium_core::cloud::bootstrap_provider(&vault_dir, &endpoint, create_bucket) {
        Ok(report) => {
            if !report.layout_ok {
                return Reply::err(format!(
                    "layout validation failed for provider `{id}`: {}",
                    report.warnings.join("; ")
                ));
            }
            match serde_json::to_value(&report) {
                Ok(value) => Reply::ok(value),
                Err(error) => Reply::err(error.to_string()),
            }
        }
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Scheduled push to paired `limnium serve` targets whose `scheduled`
/// flag is set (#93). Credential references are resolved in memory;
/// failures are telemetry only and never fail the snapshot.
fn run_scheduled_serve_sync(shared: &Arc<Mutex<Shared>>) {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return,
    };
    let config = match limnium_core::target::TargetConfig::load(&vault_dir) {
        Ok(config) => config,
        Err(error) => {
            telemetry(
                "serve-sync-error",
                serde_json::json!({"error": error.to_string()}),
            );
            return;
        }
    };
    for target in config.targets {
        if !target.scheduled {
            continue;
        }
        let limnium_core::target::TargetKind::Serve { url, token_ref, .. } = &target.kind else {
            continue;
        };
        let tls = target.tls_options();
        let token = match token_ref {
            Some(reference) => match limnium_core::target::resolve_token_ref(reference) {
                Ok(token) => Some(token),
                Err(error) => {
                    telemetry(
                        "serve-sync-error",
                        serde_json::json!({"target": target.id, "error": error.to_string()}),
                    );
                    continue;
                }
            },
            None => None,
        };
        let identity = crate::config::DaemonConfig::load(&vault_dir)
            .ok()
            .and_then(|cfg| cfg.identity_key);
        match limnium_core::agent::push_vault_to_serve_with_identity(
            &vault_dir,
            url,
            token.as_deref(),
            &tls,
            &limnium_core::RateLimitConfig::default(),
            identity.as_deref(),
        ) {
            Ok(report) => telemetry(
                "serve-sync",
                serde_json::json!({
                    "target": target.id,
                    "remote": report.remote,
                    "latest_seq": report.latest_seq,
                    "pushed_manifests": report.pushed_manifests,
                    "skipped_manifests": report.skipped_manifests,
                    "uploaded_slabs": report.uploaded_slabs,
                    "uploaded_bytes": report.uploaded_bytes,
                    "deduped_slabs": report.deduped_slabs,
                    "deduped_bytes": report.deduped_bytes,
                }),
            ),
            Err(error) => telemetry(
                "serve-sync-error",
                serde_json::json!({"target": target.id, "error": error.to_string()}),
            ),
        }
    }
}

/// Scheduled cloud sync after a successful snapshot (+ retention
/// prune). Never holds the outer `Shared` lock while taking the vault
/// lock.
fn run_scheduled_cloud_sync(shared: &Arc<Mutex<Shared>>, schedule: &CloudSyncSchedule) {
    if !schedule.enabled || !schedule.after_snapshot || schedule.providers.is_empty() {
        return;
    }
    let Some(vault) = vault_arc(shared).ok() else {
        return;
    };
    let options = limnium_core::cloud::CloudSyncOptions {
        providers: schedule.providers.clone(),
        dry_run: false,
        resume: schedule.resume,
        allow_archive: schedule.allow_archive,
        max_objects: schedule.max_objects_per_run,
        bytes_per_second: schedule.bytes_per_second,
    };
    let outcome = if let Ok(mut guard) = vault.lock() {
        limnium_core::cloud::cloud_sync(&mut guard, &options, &mut |_| {})
    } else {
        telemetry(
            "cloud-sync",
            serde_json::json!({"trigger": "schedule", "complete": false, "error": "vault state poisoned"}),
        );
        return;
    };
    match outcome {
        Ok(report) => telemetry(
            "cloud-sync",
            serde_json::json!({
                "trigger": "schedule",
                "providers": report.providers,
                "replicas_written": report.replicas_written,
                "replicas_skipped": report.replicas_skipped,
                "replicas_deferred": report.replicas_deferred,
                "bytes_written": report.bytes_written,
                "failures": report.failures.len(),
                "complete": report.complete,
            }),
        ),
        Err(error) => telemetry(
            "cloud-sync",
            serde_json::json!({
                "trigger": "schedule",
                "complete": false,
                "error": error.to_string(),
            }),
        ),
    }
}

fn space_scan_options(
    summary_depth: Option<usize>,
    top: usize,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
) -> limnium_core::space::ScanOptions {
    limnium_core::space::ScanOptions {
        max_depth,
        max_entries,
        summary_depth: summary_depth.unwrap_or(limnium_core::space::DEFAULT_SUMMARY_DEPTH),
        top,
    }
}

/// Build source `DuplicateOptions` from the shared IPC scan fields.
#[allow(clippy::too_many_arguments)]
fn duplicate_options_from_fields(
    min_jaccard: f64,
    chunk_kb: Option<u32>,
    min_file_size: u64,
    max_file_size: Option<u64>,
    extensions: &[String],
    perceptual: bool,
    perceptual_max_distance: u32,
    max_files: Option<usize>,
) -> Result<limnium_core::duplicates::DuplicateOptions, String> {
    let chunk_sizes = match chunk_kb {
        Some(kb) => {
            let Some(avg) = usize::try_from(kb).ok().and_then(|kb| kb.checked_mul(1024)) else {
                return Err(format!("--chunk-kb {kb} overflows"));
            };
            limnium_core::duplicates::ChunkSizes::from_avg(avg)
                .map_err(|error| error.to_string())?
        }
        None => limnium_core::duplicates::ChunkSizes::default(),
    };
    Ok(limnium_core::duplicates::DuplicateOptions {
        min_jaccard,
        chunk_sizes,
        min_file_size,
        max_file_size,
        extensions: extensions.to_vec(),
        perceptual,
        perceptual_max_distance,
        max_files,
        ..limnium_core::duplicates::DuplicateOptions::default()
    })
}

fn handle_duplicates_scan_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::DuplicatesScan {
        paths,
        from_snapshots,
        include_snapshots,
        seqs,
        min_jaccard,
        chunk_kb,
        min_file_size,
        max_file_size,
        extensions,
        perceptual,
        perceptual_max_distance,
        max_files,
        only_exact,
        top_clusters,
    } = request
    else {
        return Reply::err("internal: not a duplicates scan request");
    };
    let opts = match duplicate_options_from_fields(
        *min_jaccard,
        *chunk_kb,
        *min_file_size,
        *max_file_size,
        extensions,
        *perceptual,
        *perceptual_max_distance,
        *max_files,
    ) {
        Ok(opts) => opts,
        Err(error) => return Reply::err(error),
    };
    let live_paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let scan_vault = *from_snapshots || *include_snapshots || !seqs.is_empty();
    if *from_snapshots && !*include_snapshots && !live_paths.is_empty() {
        return Reply::err(
            "--from-snapshots scans snapshots instead of live paths; drop --path or add --include-snapshots",
        );
    }
    if live_paths.is_empty() && !scan_vault {
        return Reply::err("pass at least one --path or --from-snapshots");
    }
    let mut report = if scan_vault {
        match with_vault(shared, |vault| {
            limnium_core::duplicates::scan_duplicates(Some(&*vault), &live_paths, seqs, &opts)
                .map_err(|error| error.to_string())
        }) {
            Ok(report) => report,
            Err(reply) => return reply,
        }
    } else {
        match limnium_core::duplicates::scan_duplicates(None, &live_paths, &[], &opts) {
            Ok(report) => report,
            Err(error) => return Reply::err(error.to_string()),
        }
    };
    if *only_exact {
        report.near_clusters.clear();
        report.perceptual_clusters.clear();
    }
    if let Some(top) = top_clusters {
        report.exact_clusters.truncate(*top);
        report.near_clusters.truncate(*top);
        report.perceptual_clusters.truncate(*top);
    }
    match serde_json::to_value(&report) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Smart junk scan over IPC (`limnium space junk`). Read-only; with
/// `plan`, also builds a safe cleanup plan for the discovered candidate
/// files using the existing plan/backup APIs (never moves files).
fn handle_space_junk_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::SpaceJunk {
        paths,
        min_age_days,
        large_file_bytes,
        max_entries,
        max_depth,
        categories,
        include_hidden,
        now_ms,
        plan,
        backup,
        tag,
    } = request
    else {
        return Reply::err("internal: not a space junk request");
    };
    if paths.is_empty() {
        return Reply::err("space junk requires at least one --path");
    }
    if *backup && !*plan {
        return Reply::err("--backup requires --plan-out");
    }
    if *plan && paths.len() != 1 {
        return Reply::err("space junk --plan-out requires exactly one --path");
    }
    let opts = limnium_core::junk::JunkOptions {
        now_ms: now_ms.unwrap_or_else(limnium_core::now_ms),
        min_age_days: *min_age_days,
        large_file_bytes: *large_file_bytes,
        max_entries: *max_entries,
        max_depth: *max_depth,
        categories: categories.clone(),
        include_hidden: *include_hidden,
    };
    let roots: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let report = match limnium_core::junk::scan_junk(&roots, &opts) {
        Ok(report) => report,
        Err(error) => return Reply::err(error.to_string()),
    };
    if !*plan {
        return match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        };
    }
    let root = Path::new(&paths[0]);
    let tag = tag
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("pre-cleanup");
    let plan = if *backup {
        match with_vault(shared, |vault| {
            limnium_core::junk::plan_junk_cleanup(Some(vault), root, &report, Some(tag))
                .map_err(|error| error.to_string())
        }) {
            Ok(plan) => plan,
            Err(reply) => return reply,
        }
    } else {
        match limnium_core::junk::plan_junk_cleanup(None, root, &report, None) {
            Ok(plan) => plan,
            Err(error) => return Reply::err(error.to_string()),
        }
    };
    match serde_json::to_value(serde_json::json!({"report": report, "plan": plan})) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Build a safe cleanup plan over IPC (`limnium reclaim cleanup --daemon`).
/// With `backup` and without `dry_run`, the source is snapshotted into the
/// vault before the file list is fingerprinted.
fn handle_space_cleanup_plan_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::SpaceCleanupPlan {
        source,
        candidates,
        reason,
        selector,
        backup,
        tag,
        dry_run,
    } = request
    else {
        return Reply::err("internal: not a space cleanup plan request");
    };
    let default_reason = reason
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let candidates: Vec<limnium_core::space::CleanupCandidate> = candidates
        .iter()
        .cloned()
        .map(|mut candidate| {
            if candidate.reason.trim().is_empty() {
                if let Some(text) = default_reason {
                    candidate.reason = text.to_string();
                }
            }
            candidate
        })
        .collect();
    let selector = selector
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("manual");
    let tag = tag
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("pre-cleanup");
    let plan = if *backup && !*dry_run {
        match with_vault(shared, |vault| {
            limnium_core::space::plan_cleanup_with_backup(
                Some(vault),
                Path::new(source),
                &candidates,
                selector,
                Some(tag),
            )
            .map_err(|error| error.to_string())
        }) {
            Ok(plan) => plan,
            Err(reply) => return reply,
        }
    } else {
        let mut plan = match limnium_core::space::build_cleanup_plan(
            Path::new(source),
            &candidates,
            selector,
            None,
            None,
        ) {
            Ok(plan) => plan,
            Err(error) => return Reply::err(error.to_string()),
        };
        if *backup && *dry_run {
            plan.notes
                .push("dry run: no vault backup snapshot was created".to_string());
        }
        plan
    };
    match serde_json::to_value(&plan) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Execute a reviewed cleanup plan over IPC (`limnium reclaim execute
/// --daemon`). Confirmation, plan digest, and per-file revalidation are
/// enforced by the core [`limnium_core::space::execute_cleanup_plan`].
fn handle_space_cleanup_execute_request(request: &Request) -> Reply {
    let Request::SpaceCleanupExecute {
        plan,
        confirm,
        trash_dir,
        dry_run,
    } = request
    else {
        return Reply::err("internal: not a space cleanup execute request");
    };
    match limnium_core::space::execute_cleanup_plan(
        plan,
        confirm.as_deref(),
        trash_dir.as_deref().map(Path::new),
        *dry_run,
    ) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Restore a cleanup plan's pre-cleanup vault snapshot over IPC
/// (`limnium reclaim undo --daemon`).
fn handle_space_cleanup_undo_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::SpaceCleanupUndo {
        plan,
        to,
        path,
        overwrite,
    } = request
    else {
        return Reply::err("internal: not a space cleanup undo request");
    };
    let result = with_vault(shared, |vault| {
        let report = limnium_core::space::restore_cleanup_backup(
            vault,
            plan,
            Path::new(to),
            path.as_deref(),
            *overwrite,
        )
        .map_err(|error| error.to_string())?;
        let mut value = serde_json::to_value(&report).map_err(|error| error.to_string())?;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "plan_id".to_string(),
                serde_json::Value::String(plan.plan_id.clone()),
            );
            if let Some(seq) = plan.backup_seq {
                object.insert("backup_seq".to_string(), serde_json::json!(seq));
            }
        }
        Ok(value)
    });
    match result {
        Ok(value) => Reply::ok(value),
        Err(reply) => reply,
    }
}

/// Build an exact-duplicate-only cleanup plan over IPC
/// (`limnium duplicates cleanup --daemon`). Only live exact-duplicate
/// losers are selected ([`limnium_core::duplicates::select_exact_cleanup`]);
/// near/perceptual clusters and snapshot copies are never candidates.
#[allow(clippy::too_many_lines)] // one IPC handler mirroring the direct CLI flow
fn handle_duplicates_cleanup_plan_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::DuplicatesCleanupPlan {
        paths,
        policy,
        min_jaccard,
        chunk_kb,
        min_file_size,
        max_file_size,
        extensions,
        perceptual,
        perceptual_max_distance,
        max_files,
        backup,
        tag,
        dry_run,
    } = request
    else {
        return Reply::err("internal: not a duplicates cleanup plan request");
    };
    if paths.len() != 1 {
        return Reply::err("duplicates cleanup requires exactly one --path");
    }
    let policy_text = policy
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("newest-wins");
    let Some(policy) = limnium_core::duplicates::DuplicatePolicy::parse(policy_text) else {
        return Reply::err(format!(
            "unknown duplicate policy `{policy_text}` (newest-wins | largest-wins | keep-all | decide-later)"
        ));
    };
    let opts = match duplicate_options_from_fields(
        *min_jaccard,
        *chunk_kb,
        *min_file_size,
        *max_file_size,
        extensions,
        *perceptual,
        *perceptual_max_distance,
        *max_files,
    ) {
        Ok(opts) => opts,
        Err(error) => return Reply::err(error),
    };
    let source = PathBuf::from(&paths[0]);
    let report = match limnium_core::duplicates::scan_live_duplicates(
        std::slice::from_ref(&source),
        &opts,
    ) {
        Ok(report) => report,
        Err(error) => return Reply::err(error.to_string()),
    };
    let selection = limnium_core::duplicates::select_exact_cleanup(&report, policy);
    let selector = format!("duplicates:exact:{}", policy.as_str());
    let tag = tag
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("pre-cleanup");
    let plan = if *backup && !*dry_run {
        let snapshot_options = limnium_core::SnapshotOptions {
            avg_chunk_size: Some(u32::try_from(opts.chunk_sizes.avg).unwrap_or(u32::MAX)),
            ..limnium_core::SnapshotOptions::default()
        };
        match with_vault(shared, |vault| {
            limnium_core::space::plan_cleanup_with_backup_options(
                Some(vault),
                &source,
                &selection.candidates,
                &selector,
                Some(tag),
                &snapshot_options,
            )
            .map_err(|error| error.to_string())
        }) {
            Ok(plan) => plan,
            Err(reply) => return reply,
        }
    } else {
        let mut plan = match limnium_core::space::build_cleanup_plan(
            &source,
            &selection.candidates,
            &selector,
            None,
            None,
        ) {
            Ok(plan) => plan,
            Err(error) => return Reply::err(error.to_string()),
        };
        if *backup && *dry_run {
            plan.notes
                .push("dry run: no vault backup snapshot was created".to_string());
        }
        plan
    };
    let plan_value = match serde_json::to_value(&plan) {
        Ok(value) => value,
        Err(error) => return Reply::err(error.to_string()),
    };
    Reply::ok(serde_json::json!({
        "plan": plan_value,
        "selected": selection,
        "summary": {
            "files_scanned": report.files_scanned,
            "bytes_scanned": report.bytes_scanned,
            "exact_clusters": report.exact_clusters.len(),
            "near_clusters": report.near_clusters.len(),
            "perceptual_clusters": report.perceptual_clusters.len(),
            "exact_reclaimable_bytes": report.exact_reclaimable_bytes,
            "similar_potential_bytes": report.similar_potential_bytes,
        }
    }))
}

fn shared_vault_dir(shared: &Arc<Mutex<Shared>>) -> Result<PathBuf, Reply> {
    shared
        .lock()
        .map(|state| state.vault_dir.clone())
        .map_err(|_| Reply::err("daemon state poisoned"))
}

fn ai_config_value(
    vault_dir: &Path,
    config: &limnium_core::ai::AiConfig,
    changed: bool,
) -> Result<serde_json::Value, String> {
    let config_path = vault_dir.join(limnium_core::ai::AI_CONFIG_FILE);
    let validation = config.validate();
    let mut value = serde_json::to_value(config).map_err(|error| error.to_string())?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "endpoint".to_string(),
            serde_json::json!(limnium_core::ai::redact_endpoint(&config.endpoint)),
        );
        object.insert(
            "config_path".to_string(),
            serde_json::json!(config_path.display().to_string()),
        );
        object.insert("changed".to_string(), serde_json::json!(changed));
        object.insert(
            "configured".to_string(),
            serde_json::json!(config.is_configured()),
        );
        object.insert("valid".to_string(), serde_json::json!(validation.is_ok()));
        if let Err(error) = &validation {
            object.insert(
                "validation_error".to_string(),
                serde_json::json!(error.to_string()),
            );
        }
    }
    Ok(value)
}

fn ai_config_reply(shared: &Arc<Mutex<Shared>>) -> Reply {
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    let config = match limnium_core::ai::AiConfig::load(&vault_dir) {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    match ai_config_value(&vault_dir, &config, false) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error),
    }
}

/// Apply a partial AI config patch over IPC (`limnium ai config --daemon`,
/// GUI Settings → AI assistant). Credential references only: a raw
/// secret passed as `api_key_ref` is refused before anything is saved;
/// the reply shows the reference, never a resolved value.
#[allow(clippy::too_many_lines)]
fn handle_ai_config_set_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::AiConfigSet {
        endpoint,
        model,
        api_key_ref,
        clear_api_key_ref,
        max_output_tokens,
        timeout_secs,
        input_cost_per_million_usd,
        output_cost_per_million_usd,
        allow_insecure_http,
        json_mode,
        max_requests_per_call,
        temperature,
    } = request
    else {
        return Reply::err("internal: not an ai config set request");
    };
    if api_key_ref.is_some() && *clear_api_key_ref {
        return Reply::err("api_key_ref and clear_api_key_ref are mutually exclusive");
    }
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    let mut config = match limnium_core::ai::AiConfig::load(&vault_dir) {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    let mut changed = false;
    if let Some(value) = endpoint {
        config.endpoint = value.trim().to_string();
        changed = true;
    }
    if let Some(value) = model {
        config.model = value.trim().to_string();
        changed = true;
    }
    if let Some(reference) = api_key_ref {
        let reference = reference.trim();
        if let Err(error) = limnium_core::target::validate_token_ref(reference) {
            return Reply::err(format!("AI api_key_ref: {error}"));
        }
        config.api_key_ref = Some(reference.to_string());
        changed = true;
    }
    if *clear_api_key_ref {
        config.api_key_ref = None;
        changed = true;
    }
    if let Some(value) = max_output_tokens {
        config.max_output_tokens = *value;
        changed = true;
    }
    if let Some(value) = timeout_secs {
        config.timeout_secs = *value;
        changed = true;
    }
    if let Some(value) = input_cost_per_million_usd {
        config.input_cost_per_million_usd = Some(*value);
        changed = true;
    }
    if let Some(value) = output_cost_per_million_usd {
        config.output_cost_per_million_usd = Some(*value);
        changed = true;
    }
    if let Some(value) = allow_insecure_http {
        config.allow_insecure_http = *value;
        changed = true;
    }
    if let Some(value) = json_mode {
        config.json_mode = *value;
        changed = true;
    }
    if let Some(value) = max_requests_per_call {
        config.max_requests_per_call = *value;
        changed = true;
    }
    if let Some(value) = temperature {
        config.temperature = *value;
        changed = true;
    }
    if changed {
        if let Err(error) = config.validate() {
            return Reply::err(error.to_string());
        }
        if let Err(error) = config.save(&vault_dir) {
            return Reply::err(error.to_string());
        }
    }
    match ai_config_value(&vault_dir, &config, changed) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error),
    }
}

fn handle_ai_test_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::AiTest { dry_run } = request else {
        return Reply::err("internal: not an ai test request");
    };
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    let config = match limnium_core::ai::AiConfig::load(&vault_dir) {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    match limnium_core::ai::test_connection(&config, *dry_run) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Config + metadata context for an `ai-ask` request, built with all
/// daemon/vault locks released before any model call starts.
struct PreparedAiAsk {
    config: limnium_core::ai::AiConfig,
    context: limnium_core::ai::AskContext,
    policy: limnium_core::ai::AskVaultToolPolicy,
}

fn prepare_ai_ask(
    shared: &Arc<Mutex<Shared>>,
    include_vault: bool,
    path: Option<&str>,
) -> Result<PreparedAiAsk, Reply> {
    let vault_dir = shared_vault_dir(shared)?;
    let config = limnium_core::ai::AiConfig::load(&vault_dir)
        .map_err(|error| Reply::err(error.to_string()))?;
    let mut context = limnium_core::ai::AskContext::default();
    if include_vault {
        let vault_context = with_vault(shared, |vault| {
            let status = vault.status().map_err(|error| error.to_string())?;
            let snapshots = vault.snapshots().to_vec();
            Ok(limnium_core::ai::ask_vault_context(&status, &snapshots))
        })?;
        context.vault = Some(vault_context);
    }
    if let Some(dir) = path {
        let scan_opts = limnium_core::space::ScanOptions {
            max_entries: Some(5_000),
            summary_depth: 1,
            top: 5,
            ..limnium_core::space::ScanOptions::default()
        };
        let scan = limnium_core::space::scan_directory(Path::new(dir), &scan_opts)
            .map_err(|error| Reply::err(error.to_string()))?;
        context.space = Some(limnium_core::ai::ask_space_context(&scan));
    }
    let policy = shared.lock().map_or_else(
        |_| limnium_core::ai::AskVaultToolPolicy::default(),
        |state| {
            let rules = &state.config.exclusions;
            limnium_core::ai::AskVaultToolPolicy {
                exclude: rules.patterns.clone(),
                min_size: rules.min_size,
                max_size: rules.max_size,
            }
        },
    );
    Ok(PreparedAiAsk {
        config,
        context,
        policy,
    })
}

fn handle_ai_ask_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::AiAsk {
        question,
        include_vault,
        path,
        dry_run,
        history,
        tools,
        stream,
    } = request
    else {
        return Reply::err("internal: not an ai ask request");
    };
    let PreparedAiAsk {
        config,
        context,
        policy,
    } = match prepare_ai_ask(shared, *include_vault, path.as_deref()) {
        Ok(prepared) => prepared,
        Err(reply) => return reply,
    };
    let options = limnium_core::ai::AskOptions {
        history: history.clone(),
        tools: *tools,
        stream: *stream,
    };
    let mut backend = |name: &str, raw_args: &str| -> std::result::Result<String, String> {
        with_vault(shared, |vault| {
            limnium_core::ai::execute_ask_vault_tool_with_policy(vault, name, raw_args, &policy)
        })
        .map_err(|reply| {
            reply
                .error
                .unwrap_or_else(|| "vault unavailable".to_string())
        })
    };
    match limnium_core::ai::answer_question_with_options_and_backend(
        &config,
        question,
        &context,
        &options,
        *dry_run,
        Some(&mut backend),
        &mut |_| {},
    ) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

/// One newline-terminated JSON frame on the IPC connection.
fn write_ipc_frame<S: std::io::Write, T: serde::Serialize>(
    stream: &mut S,
    value: &T,
) -> std::io::Result<()> {
    let mut out = serde_json::to_string(value).unwrap_or_default();
    out.push('\n');
    stream.write_all(out.as_bytes())
}

/// One newline-terminated [`Reply`] frame on the IPC connection.
fn write_reply_frame<S: std::io::Write>(stream: &mut S, reply: &Reply) -> std::io::Result<()> {
    write_ipc_frame(stream, reply)
}

#[derive(serde::Serialize)]
struct AiAskDeltaFrame<'a> {
    ok: bool,
    delta: &'a str,
}

/// Streaming `ai-ask` over a live IPC connection: zero or more
/// `{"ok":true,"delta":"<text>"}` frames as deltas arrive, then one
/// final [`Reply`] frame (`{"ok":true,"result":...}` or
/// `{"ok":false,"error":...}`). All daemon/vault locks are released
/// while the model call streams; a write failure is returned so the
/// connection loop can close.
#[allow(clippy::too_many_arguments)]
fn handle_ai_ask_streaming<S: std::io::Write>(
    stream: &mut S,
    shared: &Arc<Mutex<Shared>>,
    question: &str,
    include_vault: bool,
    path: Option<&str>,
    dry_run: bool,
    history: &[limnium_core::ai::AskHistoryTurn],
    tools: bool,
) -> std::io::Result<()> {
    let prepared = match prepare_ai_ask(shared, include_vault, path) {
        Ok(prepared) => prepared,
        Err(reply) => return write_reply_frame(stream, &reply),
    };
    let options = limnium_core::ai::AskOptions {
        history: history.to_vec(),
        tools,
        stream: true,
    };
    let policy = prepared.policy.clone();
    let mut backend = |name: &str, raw_args: &str| -> std::result::Result<String, String> {
        with_vault(shared, |vault| {
            limnium_core::ai::execute_ask_vault_tool_with_policy(vault, name, raw_args, &policy)
        })
        .map_err(|reply| {
            reply
                .error
                .unwrap_or_else(|| "vault unavailable".to_string())
        })
    };
    let mut write_error: Option<std::io::Error> = None;
    let outcome = limnium_core::ai::answer_question_with_options_and_backend(
        &prepared.config,
        question,
        &prepared.context,
        &options,
        dry_run,
        Some(&mut backend),
        &mut |delta| {
            if write_error.is_some() || delta.is_empty() {
                return;
            }
            let frame = AiAskDeltaFrame { ok: true, delta };
            if let Err(error) = write_ipc_frame(stream, &frame) {
                write_error = Some(error);
            }
        },
    );
    if let Some(error) = write_error {
        return Err(error);
    }
    let reply = match outcome {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    };
    write_reply_frame(stream, &reply)
}

/// Advisory duplicate review over a live and/or vault snapshot scan
/// (`limnium ai duplicates`). Read-only: scans live paths and/or vault
/// snapshots, sends cluster metadata only, and never deletes or moves
/// files (Trust law; snapshot members are immutable and suggestions
/// remain advisory).
#[allow(clippy::too_many_lines)]
fn handle_ai_duplicates_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::AiDuplicates {
        paths,
        from_snapshots,
        include_snapshots,
        seqs,
        min_jaccard,
        chunk_kb,
        min_file_size,
        max_file_size,
        extensions,
        perceptual,
        perceptual_max_distance,
        max_files,
        max_clusters,
        max_members_per_cluster,
        max_prompt_bytes,
        dry_run,
    } = request
    else {
        return Reply::err("internal: not an ai duplicates request");
    };
    let opts = match duplicate_options_from_fields(
        *min_jaccard,
        *chunk_kb,
        *min_file_size,
        *max_file_size,
        extensions,
        *perceptual,
        *perceptual_max_distance,
        *max_files,
    ) {
        Ok(opts) => opts,
        Err(error) => return Reply::err(error),
    };
    let roots: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let live_paths: Vec<PathBuf> = if *from_snapshots && !*include_snapshots {
        Vec::new()
    } else {
        roots
    };
    let scan_vault = *from_snapshots || *include_snapshots || !seqs.is_empty();
    if *from_snapshots && !*include_snapshots && !paths.is_empty() {
        return Reply::err(
            "--from-snapshots scans snapshots instead of live paths; drop --path or add --include-snapshots",
        );
    }
    if live_paths.is_empty() && !scan_vault {
        return Reply::err("ai duplicates requires at least one --path <dir> or --from-snapshots");
    }
    let report = if scan_vault {
        match with_vault(shared, |vault| {
            limnium_core::duplicates::scan_duplicates(Some(&*vault), &live_paths, seqs, &opts)
                .map_err(|error| error.to_string())
        }) {
            Ok(report) => report,
            Err(reply) => return reply,
        }
    } else {
        match limnium_core::duplicates::scan_duplicates(None, &live_paths, &[], &opts) {
            Ok(report) => report,
            Err(error) => return Reply::err(error.to_string()),
        }
    };
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    let config = match limnium_core::ai::AiConfig::load(&vault_dir) {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    let review_opts = limnium_core::ai::AiDuplicateReviewOptions {
        max_clusters: *max_clusters,
        max_members_per_cluster: *max_members_per_cluster,
        max_prompt_bytes: *max_prompt_bytes,
    };
    match limnium_core::ai::review_duplicates(&config, &report, &review_opts, *dry_run) {
        Ok(review) => match serde_json::to_value(&review) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

fn handle_ai_organize_plan_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::AiOrganizePlan {
        root,
        max_files,
        dry_run,
    } = request
    else {
        return Reply::err("internal: not an ai organize plan request");
    };
    if root.trim().is_empty() {
        return Reply::err("ai organize plan needs a root directory");
    }
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    let config = match limnium_core::ai::AiConfig::load(&vault_dir) {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    let max_files = max_files.unwrap_or(limnium_core::organize::DEFAULT_ORGANIZE_MAX_FILES);
    match limnium_core::organize::plan_organize(&config, Path::new(root), max_files, *dry_run) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Apply a confirmed organize plan over IPC. Confirmation, digest
/// verification, filesystem revalidation, the pre-organize vault
/// snapshot (unless `no_backup`), journaling, and moves are all
/// enforced by the core organizer.
fn handle_ai_organize_apply_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::AiOrganizeApply {
        plan,
        confirm,
        no_backup,
        tag,
        plan_file,
    } = request
    else {
        return Reply::err("internal: not an ai organize apply request");
    };
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    let tag = tag
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(limnium_core::organize::ORGANIZE_BACKUP_TAG);
    let plan_file_path = plan_file.as_deref().map(Path::new);
    let opts = limnium_core::organize::OrganizeApplyOptions {
        confirm: confirm.as_deref(),
        journal_dir: &vault_dir,
        backup_tag: tag,
        no_backup: *no_backup,
        plan_file: plan_file_path,
    };
    if *no_backup {
        match limnium_core::organize::apply_organize_plan(plan, None, &opts) {
            Ok(report) => match serde_json::to_value(&report) {
                Ok(value) => Reply::ok(value),
                Err(error) => Reply::err(error.to_string()),
            },
            Err(error) => Reply::err(error.to_string()),
        }
    } else {
        let result = with_vault(shared, |vault| {
            let report = limnium_core::organize::apply_organize_plan(plan, Some(vault), &opts)
                .map_err(|error| error.to_string())?;
            vault.checkpoint().map_err(|error| error.to_string())?;
            Ok(report)
        });
        match result {
            Ok(report) => match serde_json::to_value(&report) {
                Ok(value) => Reply::ok(value),
                Err(error) => Reply::err(error.to_string()),
            },
            Err(reply) => reply,
        }
    }
}

fn handle_ai_organize_undo_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::AiOrganizeUndo { plan } = request else {
        return Reply::err("internal: not an ai organize undo request");
    };
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    match limnium_core::organize::undo_organize_plan(plan, &vault_dir) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

fn handle_recovery_media_plan_request(request: &Request) -> Reply {
    let Request::RecoveryMediaPlan {
        image,
        device,
        kit_to,
    } = request
    else {
        return Reply::err("internal: not a recovery media plan request");
    };
    match limnium_core::recovery_media::recovery_media_plan(
        Path::new(image),
        Path::new(device),
        kit_to.as_deref().map(Path::new),
    ) {
        Ok(plan) => match serde_json::to_value(&plan) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

fn handle_recovery_media_write_request(shared: &Arc<Mutex<Shared>>, request: &Request) -> Reply {
    let Request::RecoveryMediaWrite {
        image,
        device,
        kit_to,
        confirm,
        verify,
        bin_dir,
    } = request
    else {
        return Reply::err("internal: not a recovery media write request");
    };
    let vault_dir = match shared_vault_dir(shared) {
        Ok(dir) => dir,
        Err(reply) => return reply,
    };
    let options = limnium_core::recovery_media::RecoveryMediaWriteOptions {
        verify: *verify,
        bin_dir: bin_dir.as_ref().map(PathBuf::from),
        vault_dir: Some(vault_dir),
    };
    match limnium_core::recovery_media::recovery_media_write(
        Path::new(image),
        Path::new(device),
        kit_to.as_deref().map(Path::new),
        confirm,
        &options,
        None,
    ) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error.to_string()),
    }
}

#[allow(clippy::too_many_lines)] // single IPC dispatcher over every Request
fn handle_request(request: &Request, shared: &Arc<Mutex<Shared>>) -> Reply {
    match request {
        Request::Ping => Reply::ok(serde_json::json!({
            "pong": true,
            "version": env!("CARGO_PKG_VERSION"),
        })),
        Request::Status => handle_status(shared),
        Request::Backup { exclusions } => {
            if let Some(rules) = exclusions {
                if let Err(error) = rules.validate() {
                    return Reply::err(format!("invalid exclusions: {error}"));
                }
            }
            let Ok(mut state) = shared.lock() else {
                return Reply::err("daemon state poisoned");
            };
            state.backup_requested = true;
            state.backup_exclusions.clone_from(exclusions);
            Reply::ok(serde_json::json!({"scheduled": true}))
        }
        Request::CancelBackup => handle_cancel_backup(shared),
        Request::Schedule => handle_schedule(shared),
        Request::ScheduleSet {
            rpo_secs,
            add_source,
            remove_source,
            limits,
            continuous,
            duplicates_monitor,
            exclusions,
            hooks,
            export,
        } => handle_schedule_set(
            shared,
            *rpo_secs,
            add_source.as_deref(),
            remove_source.as_deref(),
            limits.as_ref(),
            continuous.as_ref(),
            duplicates_monitor.as_ref(),
            exclusions.as_ref(),
            hooks.as_deref(),
            export.as_ref(),
        ),
        Request::ExportRun { to, rotate, verify } => {
            handle_export_run(shared, to.as_deref(), *rotate, verify.as_deref())
        }
        Request::SetApfsSnapshot { enabled } => handle_set_apfs_snapshot(shared, *enabled),
        Request::PauseSchedule { paused, until_ms } => {
            handle_pause_schedule(shared, *paused, *until_ms)
        }
        Request::Snapshots => with_vault_json(shared, |vault| {
            serde_json::to_value(vault.snapshots()).map_err(|e| e.to_string())
        }),
        Request::Tree { seq } => with_vault_json(shared, |vault| {
            vault.snapshot_tree(*seq).map_err(|e| e.to_string())
        }),
        Request::FileVersions { path } => with_vault_json(shared, |vault| {
            vault.file_versions(path).map_err(|e| e.to_string())
        }),
        Request::Search { query } => with_vault_json(shared, |vault| {
            vault.search(query).map_err(|e| e.to_string())
        }),
        Request::PathHistory { path, source, tag } => with_vault_json(shared, |vault| {
            limnium_core::path_history(
                vault,
                path,
                &limnium_core::HistoryOptions {
                    source: source.clone(),
                    tag: tag.clone(),
                },
            )
            .map_err(|e| e.to_string())
        }),
        Request::IndexStatus => with_vault_json(shared, |vault| {
            Ok::<_, String>(limnium_core::search_index::index_status(vault))
        }),
        Request::IndexBuild => with_vault_json(shared, |vault| {
            limnium_core::search_index::build_index(vault).map_err(|e| e.to_string())
        }),
        Request::IndexClear => with_vault_json(shared, |vault| {
            limnium_core::search_index::clear_index(vault).map_err(|e| e.to_string())
        }),
        Request::IndexExtract { options } => with_vault_json(shared, |vault| {
            limnium_core::text_extract::build_extracted_index(vault, options)
                .map_err(|e| e.to_string())
        }),
        Request::SemanticFetch => with_vault_json(shared, |vault| {
            limnium_core::semantic::fetch_pinned_semantic_model(vault).map_err(|e| e.to_string())
        }),
        Request::SemanticBuild { options, model } => with_vault_json(shared, |vault| {
            limnium_core::semantic::build_semantic_index(vault, options, model)
                .map_err(|e| e.to_string())
        }),
        Request::SemanticStatus => with_vault_json(shared, |vault| {
            Ok::<_, String>(limnium_core::semantic::semantic_status(vault))
        }),
        Request::SemanticClear => with_vault_json(shared, |vault| {
            limnium_core::semantic::clear_semantic_index(vault).map_err(|e| e.to_string())
        }),
        Request::ClassifyScan { options } => with_vault_json(shared, |vault| {
            limnium_core::classify::scan_vault(vault, options).map_err(|e| e.to_string())
        }),
        Request::ClassifyStatus => with_vault_json(shared, |vault| {
            Ok(limnium_core::classify::status(vault.dir()))
        }),
        Request::ClassifyReport => with_vault_json(shared, |vault| {
            limnium_core::classify::build_report(vault.dir()).map_err(|e| e.to_string())
        }),
        Request::Restore {
            seq,
            path,
            to,
            overwrite,
            fidelity,
        } => handle_restore_request(
            shared,
            *seq,
            path.as_deref(),
            to,
            *overwrite,
            fidelity.as_deref(),
        ),
        Request::RestoreEstimate { seq, path } => with_vault_json(shared, |vault| {
            vault
                .restore_estimate(*seq, path.as_deref())
                .map_err(|e| e.to_string())
        }),
        Request::Ls { seq, path } => with_vault_json(shared, |vault| {
            vault.ls(*seq, path.as_deref()).map_err(|e| e.to_string())
        }),
        Request::Cat { seq, path } => handle_cat_request(shared, *seq, path),
        Request::Diff { from, to, path } => with_vault_json(shared, |vault| {
            vault
                .diff(*from, *to, path.as_deref())
                .map_err(|e| e.to_string())
        }),
        Request::Sync {
            from,
            to,
            dest,
            delete,
        } => handle_sync_request(shared, *from, *to, dest, *delete),
        Request::Analyze {
            seqs,
            min_jaccard,
            min_containment,
            paths,
            memory_budget_bytes,
        } => with_vault_json(shared, |vault| {
            limnium_core::analyze_with_options(
                vault,
                seqs,
                &limnium_core::AnalyzeOptions {
                    min_jaccard: *min_jaccard,
                    min_containment: *min_containment,
                    path_prefixes: paths.clone(),
                    memory_budget_bytes: *memory_budget_bytes,
                },
            )
            .map_err(|e| e.to_string())
        }),
        Request::Reconstruct {
            recovered,
            recovered_seqs,
            oracles,
            min_jaccard,
            min_containment,
            embedded_dates,
            paths,
            memory_budget_bytes,
        } => with_vault_json(shared, |vault| {
            let options = limnium_core::ReconstructOptions {
                min_jaccard: *min_jaccard,
                min_containment: *min_containment,
                embedded_dates: *embedded_dates,
                max_embedded_files: limnium_core::embedded_meta::EMBEDDED_META_MAX_FILES,
                path_prefixes: paths.clone(),
                memory_budget_bytes: *memory_budget_bytes,
            };
            if recovered_seqs.is_empty() {
                let plan =
                    limnium_core::reconstruct_with_options(vault, *recovered, oracles, &options)
                        .map_err(|e| e.to_string())?;
                serde_json::to_value(plan).map_err(|e| e.to_string())
            } else {
                let batch = limnium_core::reconstruct_many_with_options(
                    vault,
                    recovered_seqs,
                    oracles,
                    &options,
                )
                .map_err(|e| e.to_string())?;
                serde_json::to_value(batch).map_err(|e| e.to_string())
            }
        }),
        Request::RestoreListing { seq } => with_vault_json(shared, |vault| {
            vault.restore_listing(*seq).map_err(|e| e.to_string())
        }),
        Request::Costs => with_vault_json(shared, |vault| {
            let mut report = vault.costs().map_err(|e| e.to_string())?;
            crate::health::attach_costs_audit(vault.dir(), &mut report);
            serde_json::to_value(&report).map_err(|e| e.to_string())
        }),
        Request::ConsolidateMerge {
            seqs,
            policy,
            to,
            min_jaccard,
            min_containment,
            reconstruct,
            reconstruct_seqs,
            oracles,
            embedded_dates,
            paths,
            memory_budget_bytes,
            force,
        } => {
            let parsed = match parse_merge_policy(policy) {
                Ok(parsed) => parsed,
                Err(error) => return Reply::err(error),
            };
            let options = limnium_core::MergeOptions {
                policy: parsed,
                min_jaccard: *min_jaccard,
                min_containment: *min_containment,
                reconstruct: *reconstruct,
                reconstruct_seqs: reconstruct_seqs.clone(),
                oracles: oracles.clone(),
                embedded_dates: *embedded_dates,
                path_prefixes: paths.clone(),
                memory_budget_bytes: *memory_budget_bytes,
                force: *force,
            };
            with_vault_json(shared, |vault| {
                let dest = std::path::PathBuf::from(to);
                let report = limnium_core::merge_with_options(vault, seqs, &dest, &options)
                    .map_err(|e| e.to_string())?;
                serde_json::to_value(&report).map_err(|e| e.to_string())
            })
        }
        Request::Copy {
            from_vault,
            to,
            snapshots,
            dry_run,
            signing_key,
        } => handle_copy_request(
            shared,
            from_vault,
            to,
            snapshots,
            *dry_run,
            signing_key.as_deref(),
        ),
        Request::CloudSync {
            providers,
            dry_run,
            resume,
            allow_archive,
            max_objects,
        } => handle_cloud_sync_request(
            shared,
            providers,
            *dry_run,
            resume.unwrap_or(true),
            *allow_archive,
            *max_objects,
        ),
        Request::CloudSyncSchedule {
            enabled,
            providers,
            max_objects_per_run,
            bytes_per_second,
            resume,
            allow_archive,
        } => handle_cloud_sync_schedule(
            shared,
            *enabled,
            providers,
            *max_objects_per_run,
            *bytes_per_second,
            resume.unwrap_or(true),
            allow_archive.unwrap_or(false),
        ),
        Request::ProviderList => handle_provider_list(shared),
        Request::ProviderSet {
            endpoint,
            allow_archive,
        } => handle_provider_set(shared, endpoint, *allow_archive),
        Request::ProviderRemove { id } => handle_provider_remove(shared, id),
        Request::ProviderTest { id, write_probe } => handle_provider_test(shared, id, *write_probe),
        Request::ProviderBootstrap { id, create_bucket } => {
            handle_provider_bootstrap(shared, id, *create_bucket)
        }
        Request::Verify { .. } => {
            with_vault_json(shared, |vault| verify_request_value(vault, request))
        }
        Request::AnchorStatus => handle_anchor_status(shared),
        Request::Drill {
            seq,
            seed,
            sample,
            rpo_target_ms,
            rto_target_ms,
        } => handle_drill_request(shared, *seq, *seed, *sample, *rpo_target_ms, *rto_target_ms),
        Request::SpaceScan {
            path,
            summary_depth,
            top,
            max_depth,
            max_entries,
        } => {
            let opts = space_scan_options(*summary_depth, *top, *max_depth, *max_entries);
            match limnium_core::space::scan_directory(Path::new(path), &opts) {
                Ok(report) => match serde_json::to_value(&report) {
                    Ok(value) => Reply::ok(value),
                    Err(error) => Reply::err(error.to_string()),
                },
                Err(error) => Reply::err(error.to_string()),
            }
        }
        Request::SpaceHistory { source, limit } => with_vault_json(shared, |vault| {
            limnium_core::space::snapshot_history(vault, source.as_deref(), *limit)
                .map_err(|error| error.to_string())
        }),
        Request::SpaceDiff {
            from,
            to,
            path,
            top,
        } => with_vault_json(shared, |vault| {
            limnium_core::space::time_travel_diff(vault, *from, *to, path.as_deref(), *top)
                .map_err(|error| error.to_string())
        }),
        Request::SpaceSnapshot {
            seq,
            summary_depth,
            top,
        } => with_vault_json(shared, |vault| {
            let seq = match seq {
                Some(seq) => *seq,
                None => vault
                    .latest()
                    .map(|entry| entry.seq)
                    .ok_or_else(|| "no snapshots in vault".to_string())?,
            };
            let opts = space_scan_options(*summary_depth, *top, None, None);
            limnium_core::space::scan_snapshot(vault, seq, &opts).map_err(|error| error.to_string())
        }),
        Request::SpaceLibraries { home } => {
            match crate::config::resolve_home_dir(home.as_deref().map(Path::new)) {
                Ok(home) => match serde_json::to_value(
                    limnium_core::libraries::discover_media_libraries_report(&home),
                ) {
                    Ok(value) => Reply::ok(value),
                    Err(error) => Reply::err(error.to_string()),
                },
                Err(error) => Reply::err(error.to_string()),
            }
        }
        Request::SpaceReclaim {
            retention,
            source,
            candidates,
            tier_policy,
            free_bytes,
            capacity_bytes,
            growth_window,
            now_ms,
        } => with_vault_json(shared, |vault| {
            let tier_policy = match *tier_policy {
                Some(policy) => {
                    policy.validate().map_err(|error| error.to_string())?;
                    Some(policy)
                }
                None => Some(
                    limnium_core::VaultConfig::load_or_default(vault.dir())
                        .map_err(|error| error.to_string())?
                        .tiers,
                ),
            };
            let opts = limnium_core::space::ReclaimOptions {
                retention: retention.clone(),
                cleanup_source: source.as_ref().map(PathBuf::from),
                cleanup_candidates: candidates.clone(),
                tier_policy,
                now_ms: now_ms.unwrap_or_else(limnium_core::now_ms),
                free_bytes: *free_bytes,
                capacity_bytes: *capacity_bytes,
                growth_window: *growth_window,
            };
            limnium_core::space::simulate_reclaim(vault, &opts).map_err(|error| error.to_string())
        }),
        Request::SpaceJunk { .. } => handle_space_junk_request(shared, request),
        Request::SpaceCleanupPlan { .. } => handle_space_cleanup_plan_request(shared, request),
        Request::SpaceCleanupExecute { .. } => handle_space_cleanup_execute_request(request),
        Request::SpaceCleanupUndo { .. } => handle_space_cleanup_undo_request(shared, request),
        Request::DuplicatesCleanupPlan { .. } => {
            handle_duplicates_cleanup_plan_request(shared, request)
        }
        Request::DuplicatesScan { .. } => handle_duplicates_scan_request(shared, request),
        Request::DuplicatesMonitorRun { force, now_ms } => {
            handle_duplicates_monitor_run(shared, *force, *now_ms)
        }
        Request::Notifications => handle_notifications(shared),
        Request::NotificationsSet {
            add_webhook,
            remove_webhook,
            clear_webhooks,
        } => handle_notifications_set(
            shared,
            add_webhook.as_ref(),
            remove_webhook.as_deref(),
            *clear_webhooks,
        ),
        Request::NotifyTest { kind } => handle_notify_test(shared, kind.as_deref()),
        Request::ServeTokens => handle_serve_tokens(shared),
        Request::ServeTokenUpdate {
            action,
            label,
            write,
            snapshots,
            path_prefix,
            expires_ms,
        } => handle_serve_token_update(
            shared,
            action,
            label,
            *write,
            snapshots,
            path_prefix.as_deref(),
            *expires_ms,
        ),
        Request::Policy {
            years,
            growth_bytes,
            restore_bytes,
        } => handle_policy_get(shared, *years, *growth_bytes, *restore_bytes),
        Request::PolicyValidate => handle_policy_validate(shared),
        Request::PolicyExplain {
            years,
            growth_bytes,
            restore_bytes,
        } => handle_policy_explain(shared, *years, *growth_bytes, *restore_bytes),
        Request::PolicyPlan {
            years,
            growth_bytes,
            restore_bytes,
            enforce,
        } => handle_policy_plan(shared, *years, *growth_bytes, *restore_bytes, *enforce),
        Request::PolicyApply { policy, dry_run } => {
            handle_policy_apply(shared, policy.as_deref(), *dry_run)
        }
        Request::PolicyReload => handle_policy_reload(shared),
        Request::PolicyRun {
            dry_run,
            force,
            confirm_destructive,
            now_ms,
        } => handle_policy_run(shared, *dry_run, *force, *confirm_destructive, *now_ms),
        Request::PolicyMigrate { write } => handle_policy_migrate(shared, *write),
        Request::Holds => handle_holds(shared),
        Request::HoldsSet {
            add,
            remove,
            dry_run,
        } => handle_holds_set(shared, add, remove, *dry_run),
        Request::AiConfigGet => ai_config_reply(shared),
        Request::AiConfigSet { .. } => handle_ai_config_set_request(shared, request),
        Request::AiTest { .. } => handle_ai_test_request(shared, request),
        Request::AiAsk { .. } => handle_ai_ask_request(shared, request),
        Request::AiDuplicates { .. } => handle_ai_duplicates_request(shared, request),
        Request::AiOrganizePlan { .. } => handle_ai_organize_plan_request(shared, request),
        Request::AiOrganizeApply { .. } => handle_ai_organize_apply_request(shared, request),
        Request::AiOrganizeUndo { .. } => handle_ai_organize_undo_request(shared, request),
        Request::RecoveryMediaPlan { .. } => handle_recovery_media_plan_request(request),
        Request::RecoveryMediaWrite { .. } => handle_recovery_media_write_request(shared, request),
        Request::Shutdown => handle_shutdown_request(shared),
    }
}

fn handle_drill_request(
    shared: &Arc<Mutex<Shared>>,
    seq: Option<u64>,
    seed: u64,
    sample: usize,
    recovery_point_ms: Option<u64>,
    restore_time_ms: Option<u64>,
) -> Reply {
    with_vault_json(shared, |vault| {
        let opts = limnium_core::DrillOptions {
            seq,
            seed,
            sample_count: sample,
            scratch_parent: None,
            keep_scratch: false,
            rpo_target_ms: recovery_point_ms,
            rto_target_ms: restore_time_ms,
        };
        let report = limnium_core::run_drill(vault, &opts).map_err(|e| e.to_string())?;
        serde_json::to_value(&report).map_err(|e| e.to_string())
    })
}

fn handle_shutdown_request(shared: &Arc<Mutex<Shared>>) -> Reply {
    let Ok(mut state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    state.shutdown = true;
    Reply::ok(serde_json::json!({"shutdown": true}))
}

/// The vault status plus schedule context for GUI clients (#25, #56,
/// #57): `rpo_secs`, `health`, `in_progress` (with live `progress`),
/// `schedule_paused`, and `paused` when the power policy or the user is
/// holding the schedule (`reason`: `battery`, `thermal`, or `user`).
/// While a snapshot holds the vault lock, the last cached status is
/// served so progress stays observable.
#[allow(clippy::too_many_lines)]
fn handle_status(shared: &Arc<Mutex<Shared>>) -> Reply {
    let (
        vault,
        vault_dir,
        rpo_secs,
        in_progress,
        paused,
        schedule_paused,
        paused_until_ms,
        maintenance,
        policy_source,
        policy_file,
        last_anomaly,
        duplicates_monitor,
        throttle,
        export_schedule,
        last_export,
        export_waiting,
    ) = {
        let Ok(state) = shared.lock() else {
            return Reply::err("daemon state poisoned");
        };
        let policy_file = Policy::path(&state.vault_dir).exists();
        (
            Arc::clone(&state.vault),
            state.vault_dir.clone(),
            state.config.rpo_secs,
            state.in_progress.clone(),
            state.paused,
            state.config.is_schedule_paused(limnium_core::now_ms()),
            state
                .config
                .paused_until_ms
                .filter(|until| *until > limnium_core::now_ms()),
            state.maintenance.clone(),
            state.resolved_policy.source,
            policy_file,
            state.last_anomaly.clone(),
            state.config.duplicates_monitor.clone(),
            state.throttle.clone(),
            state.config.export.clone(),
            state.last_export.clone(),
            state.export_waiting,
        )
    };
    let status = match vault.try_lock() {
        Ok(vault) => match vault.status() {
            Ok(status) => {
                if let Ok(mut state) = shared.lock() {
                    state.last_status = Some(status.clone());
                }
                status
            }
            Err(e) => return Reply::err(e.to_string()),
        },
        Err(std::sync::TryLockError::WouldBlock) => {
            let cached = shared
                .lock()
                .ok()
                .and_then(|state| state.last_status.clone());
            match cached {
                Some(status) => status,
                None => return Reply::err("vault busy (snapshot in progress)"),
            }
        }
        Err(std::sync::TryLockError::Poisoned(_)) => return Reply::err("vault state poisoned"),
    };
    match serde_json::to_value(&status) {
        Ok(mut value) => {
            // Schedule context for GUI clients.
            if let Some(obj) = value.as_object_mut() {
                obj.insert("rpo_secs".to_string(), serde_json::json!(rpo_secs));
                obj.insert(
                    "health".to_string(),
                    serde_json::json!(crate::health::load(&vault_dir)),
                );
                obj.insert(
                    "coverage".to_string(),
                    serde_json::json!(crate::health::load_coverage(&vault_dir)
                        .map_or(serde_json::Value::Null, |l| serde_json::json!(l.coverage))),
                );
                obj.insert("in_progress".to_string(), serde_json::json!(in_progress));
                obj.insert(
                    "maintenance".to_string(),
                    crate::maintenance::status_view(&maintenance),
                );
                obj.insert(
                    "export".to_string(),
                    serde_json::json!({
                        "schedule": export_schedule,
                        "last": last_export,
                        "waiting_for_media": export_waiting,
                    }),
                );
                obj.insert(
                    "duplicates_monitor".to_string(),
                    monitor_status_view(
                        &duplicates_monitor,
                        &DuplicatesMonitorState::load(&vault_dir),
                    ),
                );
                obj.insert(
                    "policy".to_string(),
                    serde_json::json!({
                        "source": policy_source,
                        "policy_file": policy_file,
                    }),
                );
                // Effective resource class (#215) for the app and the
                // diagnostics bundle.
                obj.insert("throttle".to_string(), serde_json::json!(throttle));
                if let Some(reason) = if schedule_paused {
                    Some("user")
                } else {
                    paused
                } {
                    obj.insert("paused".to_string(), serde_json::json!({"reason": reason}));
                }
                obj.insert(
                    "schedule_paused".to_string(),
                    serde_json::json!(schedule_paused),
                );
                if let Some(until) = paused_until_ms {
                    obj.insert("paused_until_ms".to_string(), serde_json::json!(until));
                }
                obj.insert(
                    "holds".to_string(),
                    serde_json::json!(
                        limnium_core::anomaly::list_holds(&vault_dir).unwrap_or_default()
                    ),
                );
                if let Some(anomaly) = &last_anomaly {
                    obj.insert("anomaly".to_string(), anomaly.clone());
                }
            }
            Reply::ok(value)
        }
        Err(e) => Reply::err(e.to_string()),
    }
}

/// Read-only catalog anchor verification status (#203): the same check
/// as `limnium anchor verify`, with no side effects — never signs,
/// records an alert, or writes anything.
fn handle_anchor_status(shared: &Arc<Mutex<Shared>>) -> Reply {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    let anchor = match limnium_core::load_catalog_anchor(&vault_dir) {
        Ok(Some(anchor)) => anchor,
        Ok(None) => return Reply::ok(serde_json::json!({ "present": false })),
        Err(e) => return Reply::err(e.to_string()),
    };
    match limnium_core::verify_catalog_anchor(&vault_dir, &anchor) {
        Ok(verification) => match serde_json::to_value(&verification) {
            Ok(mut value) => {
                if let Some(object) = value.as_object_mut() {
                    object.insert("present".to_string(), serde_json::json!(true));
                }
                Reply::ok(value)
            }
            Err(e) => Reply::err(e.to_string()),
        },
        Err(e) => Reply::err(e.to_string()),
    }
}

/// Pause or resume scheduled snapshot cycles (`Request::PauseSchedule`):
/// persist `<vault>/daemon.json`, update the live schedule, and emit
/// telemetry on change. Manual backups (`Request::Backup`, `--once`)
/// still run while paused; the schedule loop skips due cycles and
/// continuous triggers until resumed.
fn handle_pause_schedule(
    shared: &Arc<Mutex<Shared>>,
    paused: bool,
    until_ms: Option<u64>,
) -> Reply {
    let Ok(mut state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    let now = limnium_core::now_ms();
    let mut next = state.config.clone();
    let previous = next.is_schedule_paused(now);
    let now_paused = if paused {
        if let Some(until) = until_ms.filter(|until| *until > now) {
            next.set_paused_until(Some(until), now)
        } else if until_ms.is_some() {
            // A deadline already in the past resumes instead of pausing.
            next.set_paused(false);
            false
        } else {
            next.set_paused(true);
            next.is_schedule_paused(now)
        }
    } else {
        next.set_paused(false);
        next.is_schedule_paused(now)
    };
    if let Err(e) = next.save(&state.vault_dir) {
        return Reply::err(format!("save daemon config: {e}"));
    }
    state.config = next;
    if now_paused {
        state.paused = Some("user");
    } else if state.paused == Some("user") {
        state.paused = None;
    }
    let value = match serde_json::to_value(&state.config) {
        Ok(value) => value,
        Err(e) => return Reply::err(e.to_string()),
    };
    drop(state);
    if previous != now_paused {
        telemetry(
            "schedule-paused",
            serde_json::json!({"paused": now_paused, "until_ms": until_ms}),
        );
    }
    Reply::ok(value)
}

/// The daemon's live schedule config: sources, RPO, retention, power
/// policy, signing key (#26 GUI Settings).
fn handle_schedule(shared: &Arc<Mutex<Shared>>) -> Reply {
    let Ok(state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    match serde_json::to_value(&state.config) {
        Ok(value) => Reply::ok(value),
        Err(e) => Reply::err(e.to_string()),
    }
}

/// Apply a partial schedule update, persist `<vault>/daemon.json`, and
/// return the full updated config. `None` fields leave the setting
/// untouched.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_schedule_set(
    shared: &Arc<Mutex<Shared>>,
    rpo_secs: Option<u64>,
    add_source: Option<&str>,
    remove_source: Option<&str>,
    limits: Option<&limnium_core::RateLimitConfig>,
    continuous: Option<&ContinuousSyncConfig>,
    duplicates_monitor: Option<&DuplicatesMonitorPatch>,
    exclusions: Option<&crate::ipc::ExclusionUpdate>,
    hooks: Option<&crate::ipc::HooksUpdate>,
    export: Option<&crate::ipc::ExportSchedulePatch>,
) -> Reply {
    if let Some(limits) = limits {
        if let Err(e) = limits.validate() {
            return Reply::err(format!("invalid limits: {e}"));
        }
    }
    if let Some(continuous) = continuous {
        if let Err(e) = continuous.validate() {
            return Reply::err(format!("invalid continuous sync: {e}"));
        }
    }
    if let Some(update) = exclusions {
        if let Err(e) = update.exclusions.validate() {
            return Reply::err(format!("invalid exclusions: {e}"));
        }
    }
    if let Some(update) = hooks {
        if let Err(e) = update.hooks.validate() {
            return Reply::err(format!("invalid hooks: {e}"));
        }
    }
    let Ok(mut state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    if rpo_secs == Some(0) {
        return Reply::err("rpo_secs must be greater than zero");
    }
    let mut next = state.config.clone();
    if let Some(secs) = rpo_secs {
        next.set_rpo(secs);
    }
    if let Some(path) = remove_source {
        let trimmed = path.trim();
        let canonical = std::fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
        let raw = PathBuf::from(trimmed);
        let before = next.sources.len();
        next.sources
            .retain(|s| s.path != canonical && s.path != raw);
        if next.sources.len() == before {
            return Reply::err(format!("source not configured: {trimmed}"));
        }
    }
    if let Some(path) = add_source {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Reply::err("source path is empty");
        }
        let canonical = std::fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
        let tag = canonical
            .file_name()
            .map_or_else(|| "auto".to_string(), |n| n.to_string_lossy().to_string());
        if let Some(existing) = next.sources.iter_mut().find(|s| s.path == canonical) {
            existing.tag = tag;
        } else {
            next.sources.push(Source {
                path: canonical,
                tag,
                exclusions: limnium_core::exclusions::ExclusionRules::default(),
                hooks: crate::hooks::SourceHooks::default(),
                linux: None,
                windows: None,
            });
        }
    }
    if let Some(update) = hooks {
        match next.source_mut_by_path_or_tag(&update.source) {
            Some(source) => source.hooks = update.hooks.clone(),
            None => return Reply::err(format!("source not configured: {}", update.source)),
        }
    }
    if let Some(patch) = export {
        if let Err(error) = next.apply_export_patch(patch) {
            return Reply::err(error);
        }
    }
    if let Some(update) = exclusions {
        if let Some(path) = &update.source {
            let trimmed = path.trim();
            let canonical =
                std::fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
            let raw = PathBuf::from(trimmed);
            let Some(source) = next
                .sources
                .iter_mut()
                .find(|s| s.path == canonical || s.path == raw)
            else {
                return Reply::err(format!("source not configured: {trimmed}"));
            };
            source.exclusions = update.exclusions.clone();
        } else {
            next.set_exclusions(update.exclusions.clone());
        }
    }
    if remove_source.is_some() && next.sources.is_empty() {
        return Reply::err("cannot remove the last configured source");
    }
    if let Some(limits) = limits {
        next.set_limits(limits.clone());
    }
    if let Some(continuous) = continuous {
        next.set_continuous(continuous.clone());
    }
    if let Some(patch) = duplicates_monitor {
        let mut monitor = next.duplicates_monitor.clone();
        monitor.apply_patch(patch);
        if let Err(error) = monitor.validate() {
            return Reply::err(format!("invalid duplicates monitor: {error}"));
        }
        next.set_duplicates_monitor(monitor);
    }
    if let Err(e) = next.save(&state.vault_dir) {
        return Reply::err(format!("save daemon config: {e}"));
    }
    if rpo_secs.is_some() {
        state.reschedule_ms = Some(now_ms());
    }
    state.config = next;
    let value = match serde_json::to_value(&state.config) {
        Ok(value) => value,
        Err(e) => return Reply::err(e.to_string()),
    };
    // Apply to the vault's provider router after releasing the outer
    // Shared lock (lock order: vault -> Shared).
    let vault = Arc::clone(&state.vault);
    drop(state);
    // Enabling continuous sync at runtime starts the watchers (watch
    // feature builds) against the current source list.
    #[cfg(all(any(unix, windows), feature = "watch"))]
    ensure_watchers(shared, false);
    if let Some(limits) = limits {
        let Ok(mut vault) = vault.lock() else {
            return Reply::err("vault state poisoned");
        };
        if let Err(e) = vault.set_rate_limits(limits) {
            return Reply::err(format!("apply limits: {e}"));
        }
    }
    Reply::ok(value)
}

/// Run one recurring duplicates monitor tick (#96, #111) against the
/// daemon's current `duplicates_monitor` config. The clock is injected
/// (`now_ms` parameter) so timing tests never sleep.
fn run_duplicates_monitor_tick(
    shared: &Arc<Mutex<Shared>>,
    now: u64,
    force: bool,
) -> Result<DuplicatesMonitorOutcome, String> {
    let (config, vault_dir) = match shared.lock() {
        Ok(state) => (
            state.config.duplicates_monitor.clone(),
            state.vault_dir.clone(),
        ),
        Err(_) => return Err("daemon state poisoned".to_string()),
    };
    let outcome = if force {
        run_duplicates_monitor_forced(&vault_dir, &config, now)
    } else {
        run_duplicates_monitor(&vault_dir, &config, now)
    }
    .map_err(|error| format!("duplicates monitor: {error}"))?;
    if outcome.report.ran {
        telemetry(
            "duplicates-monitor",
            serde_json::json!({
                "now_ms": outcome.report.now_ms,
                "first_run": outcome.report.first_run,
                "scanned_files": outcome.report.scanned_files,
                "clusters": outcome.report.clusters,
                "new_clusters": outcome.report.new_clusters,
                "bytes_reclaimable": outcome.report.bytes_reclaimable,
                "errors": outcome.report.errors.len(),
            }),
        );
    }
    if let Some(alert) = &outcome.alert {
        raise_alert(shared, alert);
    }
    Ok(outcome)
}

/// One-shot monitor tick over IPC (`limnium duplicates monitor`, direct
/// or `--daemon`). A disabled monitor is refused with an explicit error.
fn handle_duplicates_monitor_run(
    shared: &Arc<Mutex<Shared>>,
    force: bool,
    now_ms_override: Option<u64>,
) -> Reply {
    let enabled = shared
        .lock()
        .is_ok_and(|state| state.config.duplicates_monitor.enabled);
    if !enabled {
        return Reply::err(
            "duplicates monitor is disabled; enable it with `limnium schedule --duplicates-monitor <secs>`",
        );
    }
    let now = now_ms_override.unwrap_or_else(now_ms);
    match run_duplicates_monitor_tick(shared, now, force) {
        Ok(outcome) => match serde_json::to_value(&outcome.report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error),
    }
}

/// Toggle the opt-in macOS APFS local-snapshot hook (#93) in
/// `daemon.json` and the running daemon.
fn handle_set_apfs_snapshot(shared: &Arc<Mutex<Shared>>, enabled: bool) -> Reply {
    let Ok(mut state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    let mut next = state.config.clone();
    next.apfs_snapshot = enabled;
    if let Err(error) = next.save(&state.vault_dir) {
        return Reply::err(format!("save daemon config: {error}"));
    }
    state.config = next;
    match serde_json::to_value(&state.config) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Cancel the in-flight snapshot (#57): sets the cancel flag the
/// progress callback observes. Honest reply when nothing is running.
fn handle_cancel_backup(shared: &Arc<Mutex<Shared>>) -> Reply {
    let Ok(mut state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    let in_flight = state
        .in_progress
        .as_ref()
        .map(|f| (f.source.clone(), f.tag.clone()));
    match in_flight {
        Some((source, tag)) => {
            state.cancel_requested = true;
            Reply::ok(serde_json::json!({
                "cancelled": true,
                "source": source,
                "tag": tag,
            }))
        }
        None => Reply::ok(serde_json::json!({
            "cancelled": false,
            "message": "no snapshot in flight",
        })),
    }
}

/// Notification config + redacted webhook summaries + alert-center
/// history (#91).
fn notifications_reply(state: &Shared) -> Reply {
    Reply::ok(serde_json::json!({
        "config": state.config.notifications,
        "webhooks": limnium_core::notify::summarize_webhooks(&state.config.notifications),
        "alerts": state.alerts,
    }))
}

fn handle_notifications(shared: &Arc<Mutex<Shared>>) -> Reply {
    let Ok(state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    notifications_reply(&state)
}

/// List scoped share token metadata from `<vault>/serve.json` (#250).
fn handle_serve_tokens(shared: &Arc<Mutex<Shared>>) -> Reply {
    let vault_dir = {
        let Ok(state) = shared.lock() else {
            return Reply::err("daemon state poisoned");
        };
        state.vault_dir.clone()
    };
    let config = match limnium_core::serve::ServeConfig::load(&vault_dir) {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    Reply::ok(serde_json::json!({
        "tokens": config.token_listing(limnium_core::now_ms()),
    }))
}

/// Create or revoke a scoped share token in `<vault>/serve.json` (#250).
#[allow(clippy::too_many_arguments)]
fn handle_serve_token_update(
    shared: &Arc<Mutex<Shared>>,
    action: &str,
    label: &str,
    write: bool,
    snapshots: &[u64],
    path_prefix: Option<&str>,
    expires_ms: Option<u64>,
) -> Reply {
    let vault_dir = {
        let Ok(state) = shared.lock() else {
            return Reply::err("daemon state poisoned");
        };
        state.vault_dir.clone()
    };
    let path = vault_dir.join(limnium_core::serve::SERVE_CONFIG_FILE);
    let mut config = match limnium_core::serve::ServeConfig::load_file(&path) {
        Ok(config) => config,
        Err(error) => return Reply::err(error.to_string()),
    };
    let now = limnium_core::now_ms();
    match action {
        "add" => {
            let scope = limnium_core::serve::TokenScope {
                write,
                approve: false,
                snapshots: snapshots.to_vec(),
                path_prefix: path_prefix.unwrap_or_default().to_string(),
            };
            let secret = match config.add_token(label, scope, expires_ms, now) {
                Ok(secret) => secret,
                Err(error) => return Reply::err(error.to_string()),
            };
            if let Err(error) = config.save_file(&path) {
                return Reply::err(error.to_string());
            }
            Reply::ok(serde_json::json!({
                "label": label,
                "token": secret,
                "config": path.to_string_lossy(),
                "expires_ms": expires_ms,
                "notice": "the token secret is shown once; store it now",
            }))
        }
        "revoke" => {
            if !config.revoke_token(label) {
                return Reply::err(format!("no share token labelled `{label}`"));
            }
            if let Err(error) = config.save_file(&path) {
                return Reply::err(error.to_string());
            }
            Reply::ok(serde_json::json!({
                "revoked": label,
                "config": path.to_string_lossy(),
            }))
        }
        other => Reply::err(format!("unknown serve token action `{other}`")),
    }
}

/// Apply a webhook config change, persist `daemon.json`, and return the
/// new config + summaries + alert history.
fn handle_notifications_set(
    shared: &Arc<Mutex<Shared>>,
    add_webhook: Option<&WebhookConfig>,
    remove_webhook: Option<&str>,
    clear_webhooks: Option<bool>,
) -> Reply {
    let Ok(mut state) = shared.lock() else {
        return Reply::err("daemon state poisoned");
    };
    let mut next = state.config.clone();
    if clear_webhooks == Some(true) {
        next.notifications.clear_webhooks();
    }
    if let Some(webhook) = add_webhook {
        if let Err(error) = next.notifications.add_webhook(webhook.clone()) {
            return Reply::err(error.to_string());
        }
    }
    if let Some(url) = remove_webhook {
        if !next.notifications.remove_webhook(url) {
            return Reply::err(format!(
                "webhook not configured: {}",
                limnium_core::redact_webhook_url(url)
            ));
        }
    }
    if let Err(error) = next.save(&state.vault_dir) {
        return Reply::err(format!("save daemon config: {error}"));
    }
    state.config = next;
    notifications_reply(&state)
}

/// Send a test alert through the configured webhooks and return the
/// per-webhook outcomes (labels/errors redacted). Never records an
/// alert-center entry: test deliveries are not real events.
fn handle_notify_test(shared: &Arc<Mutex<Shared>>, kind: Option<&str>) -> Reply {
    let kind = match kind {
        Some(text) => match AlertKind::parse(text) {
            Some(kind) => kind,
            None => {
                return Reply::err(format!(
                    "unknown alert event `{text}` (expected one of: {})",
                    AlertKind::ALL
                        .iter()
                        .map(|kind| kind.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        },
        None => AlertKind::Test,
    };
    let config = match shared.lock() {
        Ok(state) => state.config.notifications.clone(),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    let message = if kind == AlertKind::Test {
        "This is a Limnium test alert — webhook delivery is working.".to_string()
    } else {
        format!("This is a Limnium test alert for `{}`.", kind.as_str())
    };
    let record = AlertEvent::new(kind, message)
        .with_detail("test", true)
        .to_record(now_ms());
    let outcomes = deliver_record(&config, &record, &HttpWebhookTransport);
    let delivered = outcomes.iter().filter(|outcome| outcome.ok).count();
    let failed = outcomes.len() - delivered;
    Reply::ok(serde_json::json!({
        "event": kind.as_str(),
        "matched": outcomes.len(),
        "delivered": delivered,
        "failed": failed,
        "results": outcomes,
    }))
}

/// Guardrail / maintenance status snapshot shared by the policy IPC
/// handlers.
fn current_tier_bytes(shared: &Arc<Mutex<Shared>>) -> TierBytes {
    let Ok(state) = shared.lock() else {
        return TierBytes::default();
    };
    let vault = Arc::clone(&state.vault);
    let cached = state.last_status.clone();
    drop(state);
    if let Ok(guard) = vault.try_lock() {
        if let Ok(status) = guard.status() {
            return TierBytes {
                hot: status.hot_bytes,
                warm: status.warm_bytes,
                cold: status.cold_bytes,
            };
        }
    }
    match cached {
        Some(status) => TierBytes {
            hot: status.hot_bytes,
            warm: status.warm_bytes,
            cold: status.cold_bytes,
        },
        None => TierBytes::default(),
    }
}

fn policy_plan_options(
    current: TierBytes,
    years: u32,
    growth_bytes: u64,
    restore_bytes: u64,
) -> limnium_core::policy::PlanOptions {
    limnium_core::policy::PlanOptions {
        years,
        now_ms: now_ms(),
        current,
        annual_growth_bytes: growth_bytes,
        annual_restore_bytes: restore_bytes,
        ..limnium_core::policy::PlanOptions::default()
    }
}

fn policy_snapshot(
    shared: &Arc<Mutex<Shared>>,
) -> Result<(ResolvedPolicy, MaintenanceState, PathBuf), Reply> {
    let state = shared
        .lock()
        .map_err(|_| Reply::err("daemon state poisoned"))?;
    Ok((
        state.resolved_policy.clone(),
        state.maintenance.clone(),
        state.vault_dir.clone(),
    ))
}

fn policy_view_value(
    shared: &Arc<Mutex<Shared>>,
    years: u32,
    growth_bytes: u64,
    restore_bytes: u64,
) -> Result<serde_json::Value, String> {
    let (resolved, maintenance, vault_dir) =
        policy_snapshot(shared).map_err(|reply| reply.error.unwrap_or_default())?;
    let current = current_tier_bytes(shared);
    let options = policy_plan_options(current, years, growth_bytes, restore_bytes);
    let explanation = resolved
        .policy
        .explain(&options)
        .map_err(|error| error.to_string())?;
    Ok(serde_json::json!({
        "source": resolved.source,
        "migration": resolved.migration,
        "policy_file": Policy::path(&vault_dir).exists(),
        "policy": explanation.policy,
        "sections": explanation.sections,
        "projection": explanation.projection,
        "guardrails": explanation.projection.guardrails,
        "maintenance": crate::maintenance::status_view(&maintenance),
    }))
}

fn handle_policy_get(
    shared: &Arc<Mutex<Shared>>,
    years: u32,
    growth_bytes: u64,
    restore_bytes: u64,
) -> Reply {
    match policy_view_value(shared, years, growth_bytes, restore_bytes) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error),
    }
}

fn handle_policy_validate(shared: &Arc<Mutex<Shared>>) -> Reply {
    let (resolved, _maintenance, _vault_dir) = match policy_snapshot(shared) {
        Ok(snapshot) => snapshot,
        Err(reply) => return reply,
    };
    if let Err(error) = resolved.policy.validate() {
        return Reply::err(error.to_string());
    }
    let current = current_tier_bytes(shared);
    let options = policy_plan_options(current, 3, 0, 0);
    let projection = match resolved.policy.plan(&options) {
        Ok(projection) => projection,
        Err(error) => return Reply::err(error.to_string()),
    };
    let (apply_safe, refusal) = match resolved.policy.validate_for_apply(&current, now_ms()) {
        Ok(_) => (true, None),
        Err(error) => (false, Some(error.to_string())),
    };
    Reply::ok(serde_json::json!({
        "valid": true,
        "apply_safe": apply_safe,
        "refusal": refusal,
        "source": resolved.source,
        "migration": resolved.migration,
        "policy": resolved.policy,
        "guardrails": projection.guardrails,
        "projection": projection,
    }))
}

fn handle_policy_explain(
    shared: &Arc<Mutex<Shared>>,
    years: u32,
    growth_bytes: u64,
    restore_bytes: u64,
) -> Reply {
    let (resolved, _maintenance, _vault_dir) = match policy_snapshot(shared) {
        Ok(snapshot) => snapshot,
        Err(reply) => return reply,
    };
    let current = current_tier_bytes(shared);
    let options = policy_plan_options(current, years, growth_bytes, restore_bytes);
    match resolved.policy.explain(&options) {
        Ok(explanation) => {
            match serde_json::to_value(serde_json::json!({
                "source": resolved.source,
                "migration": resolved.migration,
                "explanation": explanation,
            })) {
                Ok(value) => Reply::ok(value),
                Err(error) => Reply::err(error.to_string()),
            }
        }
        Err(error) => Reply::err(error.to_string()),
    }
}

fn handle_policy_plan(
    shared: &Arc<Mutex<Shared>>,
    years: u32,
    growth_bytes: u64,
    restore_bytes: u64,
    enforce: bool,
) -> Reply {
    let (resolved, _maintenance, _vault_dir) = match policy_snapshot(shared) {
        Ok(snapshot) => snapshot,
        Err(reply) => return reply,
    };
    let current = current_tier_bytes(shared);
    let options = policy_plan_options(current, years, growth_bytes, restore_bytes);
    let projection = match resolved.policy.plan(&options) {
        Ok(projection) => projection,
        Err(error) => return Reply::err(error.to_string()),
    };
    if enforce {
        if let Err(error) = resolved.policy.enforce_guardrails(&projection) {
            return Reply::err(error.to_string());
        }
    }
    match serde_json::to_value(serde_json::json!({
        "source": resolved.source,
        "migration": resolved.migration,
        "dry_run": true,
        "plan": projection,
    })) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

fn handle_policy_apply(
    shared: &Arc<Mutex<Shared>>,
    document: Option<&Policy>,
    dry_run: bool,
) -> Reply {
    let (vault, vault_dir, existing_config) = match shared.lock() {
        Ok(state) => (
            Arc::clone(&state.vault),
            state.vault_dir.clone(),
            state.config.clone(),
        ),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    let candidate = match document {
        Some(document) => document.clone(),
        None => match limnium_core::policy::resolve_policy(&vault_dir) {
            Ok(resolved) => resolved.policy,
            Err(error) => return Reply::err(format!("policy: {error}")),
        },
    };
    let Ok(mut guard) = vault.lock() else {
        return Reply::err("vault state poisoned");
    };
    let current = match guard.status() {
        Ok(status) => TierBytes {
            hot: status.hot_bytes,
            warm: status.warm_bytes,
            cold: status.cold_bytes,
        },
        Err(error) => return Reply::err(format!("vault status: {error}")),
    };
    let plan = match crate::policy_apply::prepare_policy_apply(
        &vault_dir,
        &candidate,
        &existing_config,
        &current,
        now_ms(),
    ) {
        Ok(plan) => plan,
        Err(error) => return Reply::err(error.to_string()),
    };
    let signer = match load_signer(&plan.daemon, &vault_dir) {
        Ok(signer) => signer,
        Err(error) => return Reply::err(error),
    };
    if !dry_run {
        if let Err(error) = crate::policy_apply::persist_policy_apply(&vault_dir, &plan) {
            return Reply::err(format!("policy apply: {error}"));
        }
        if let Err(error) = guard.set_tier_config(plan.tier_config.clone()) {
            return Reply::err(format!("tier config: {error}"));
        }
        if !plan.daemon.limits.is_unlimited() {
            if let Err(error) = guard.set_rate_limits(&plan.daemon.limits) {
                return Reply::err(format!("limits: {error}"));
            }
        }
    }
    drop(guard);
    if !dry_run {
        let Ok(mut state) = shared.lock() else {
            return Reply::err("daemon state poisoned");
        };
        state.config = plan.daemon.clone();
        state.signer = signer;
        state.resolved_policy = ResolvedPolicy {
            policy: plan.policy.clone(),
            source: PolicyOrigin::File,
            migration: None,
        };
        state.reschedule_ms = Some(now_ms());
        state.maintenance.mark_all_due();
    }
    let report = plan.report(dry_run);
    telemetry(
        "policy-apply",
        serde_json::json!({
            "dry_run": dry_run,
            "applied": report.applied,
            "written_files": report.written_files,
            "warnings": report.warnings,
        }),
    );
    match serde_json::to_value(&report) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

fn handle_policy_reload(shared: &Arc<Mutex<Shared>>) -> Reply {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    let resolved = match limnium_core::policy::resolve_policy(&vault_dir) {
        Ok(resolved) => resolved,
        Err(error) => return Reply::err(format!("policy: {error}")),
    };
    if let Err(error) = resolved.policy.validate() {
        return Reply::err(format!("policy: {error}"));
    }
    {
        let Ok(mut state) = shared.lock() else {
            return Reply::err("daemon state poisoned");
        };
        state.resolved_policy = resolved;
    }
    match policy_view_value(shared, 3, 0, 0) {
        Ok(mut value) => {
            if let Some(object) = value.as_object_mut() {
                object.insert("reloaded".to_string(), serde_json::json!(true));
            }
            Reply::ok(value)
        }
        Err(error) => Reply::err(error),
    }
}

/// Reload the resolved policy from disk, run one maintenance pass, and
/// persist the resulting cadence state. Returns the outcome so callers
/// can serialize the report; alerts are raised through the alert center.
/// Run due database backups (#302) on the daemon's schedule loop. Each
/// source's `--schedule-secs` cadence is evaluated inside
/// `limnium_core::db::backup_due`; failures are reported as telemetry
/// and never abort the snapshot schedule.
fn run_scheduled_db_backups(shared: &Arc<Mutex<Shared>>) {
    let (vault, vault_dir) = match shared.lock() {
        Ok(state) => (Arc::clone(&state.vault), state.vault_dir.clone()),
        Err(_) => return,
    };
    let Ok(config) = limnium_core::db::load_config(&vault_dir) else {
        return;
    };
    if config
        .sources
        .iter()
        .all(|source| source.schedule_secs.is_none())
    {
        return;
    }
    let backend: Arc<dyn limnium_core::credentials::KeychainBackend> =
        Arc::new(limnium_core::credentials::SystemKeychain);
    let now = now_ms();
    let Ok(mut vault_guard) = vault.lock() else {
        return;
    };
    match limnium_core::db::backup_due(&mut vault_guard, now, backend) {
        Ok(report) => {
            for entry in &report.reports {
                telemetry(
                    "db-backup",
                    serde_json::json!({
                        "source": entry.source,
                        "engine": entry.engine,
                        "kind": entry.kind,
                        "backup_id": entry.backup_id,
                        "snapshot_seq": entry.snapshot.as_ref().map(|s| s.seq),
                        "bytes": entry.bytes_written,
                    }),
                );
            }
            for failure in &report.failures {
                telemetry(
                    "error",
                    serde_json::json!({
                        "message": format!(
                            "scheduled db backup failed for {}: {}",
                            failure.source, failure.error
                        ),
                    }),
                );
            }
        }
        Err(error) => telemetry(
            "error",
            serde_json::json!({
                "message": format!("scheduled db backups failed: {error}"),
            }),
        ),
    }
}

fn run_policy_maintenance(
    shared: &Arc<Mutex<Shared>>,
    options: &MaintenanceOptions,
) -> Result<crate::maintenance::MaintenanceOutcome, String> {
    let (vault, vault_dir, daemon_config, gate) = match shared.lock() {
        Ok(state) => (
            Arc::clone(&state.vault),
            state.vault_dir.clone(),
            state.config.clone(),
            Arc::clone(&state.maintenance_gate),
        ),
        Err(_) => return Err("daemon state poisoned".to_string()),
    };
    let _gate = gate
        .lock()
        .map_err(|_| "maintenance gate poisoned".to_string())?;
    let resolved = limnium_core::policy::resolve_policy(&vault_dir)
        .map_err(|error| format!("policy: {error}"))?;
    let mut daemon_config = daemon_config;
    let mut state = match shared.lock() {
        Ok(shared_state) => shared_state.maintenance.clone(),
        Err(_) => return Err("daemon state poisoned".to_string()),
    };
    let outcome = {
        let mut vault_guard = vault
            .lock()
            .map_err(|_| "vault state poisoned".to_string())?;
        crate::maintenance::run_maintenance(
            &mut vault_guard,
            &vault_dir,
            &resolved.policy,
            &mut daemon_config,
            &mut state,
            options,
        )
    };
    if !options.dry_run {
        if let Err(error) = state.save(&vault_dir) {
            telemetry(
                "error",
                serde_json::json!({
                    "message": format!("maintenance state save failed: {error}"),
                }),
            );
        }
    }
    {
        let Ok(mut shared_state) = shared.lock() else {
            return Err("daemon state poisoned".to_string());
        };
        shared_state.resolved_policy = resolved;
        shared_state.maintenance = state;
        if shared_state.config.retention != daemon_config.retention {
            shared_state.config.retention = daemon_config.retention;
        }
    }
    for alert in &outcome.alerts {
        raise_alert(shared, alert);
    }
    telemetry(
        "maintenance",
        serde_json::json!({
            "now_ms": outcome.report.now_ms,
            "dry_run": options.dry_run,
            "force": options.force,
            "cycle": outcome.report.cycle,
            "ok": outcome.report.ok,
            "actions": outcome
                .report
                .actions
                .iter()
                .map(|action| serde_json::json!({
                    "action": action.action,
                    "due": action.due,
                    "ran": action.ran,
                    "dry_run": action.dry_run,
                    "ok": action.ok,
                    "summary": action.summary,
                    "error": action.error,
                    "skipped_reason": action.skipped_reason,
                }))
                .collect::<Vec<_>>(),
        }),
    );
    Ok(outcome)
}

fn handle_policy_run(
    shared: &Arc<Mutex<Shared>>,
    dry_run: bool,
    force: bool,
    confirm_destructive: bool,
    now_ms_override: Option<u64>,
) -> Reply {
    let options = MaintenanceOptions {
        dry_run,
        force,
        confirm_destructive,
        now_ms: now_ms_override,
    };
    match run_policy_maintenance(shared, &options) {
        Ok(outcome) => match serde_json::to_value(&outcome.report) {
            Ok(value) => Reply::ok(value),
            Err(error) => Reply::err(error.to_string()),
        },
        Err(error) => Reply::err(error),
    }
}

fn handle_policy_migrate(shared: &Arc<Mutex<Shared>>, write: bool) -> Reply {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    if write && Policy::path(&vault_dir).exists() {
        return Reply::err(format!(
            "{}: policy already exists; refusing to overwrite",
            limnium_core::policy::POLICY_FILE
        ));
    }
    let migration = match limnium_core::policy::migrate_from_vault(&vault_dir) {
        Ok(migration) => migration,
        Err(error) => return Reply::err(error.to_string()),
    };
    let mut written = false;
    if write {
        if let Err(error) = migration.policy.save(&vault_dir) {
            return Reply::err(error.to_string());
        }
        written = true;
        if let Ok(mut state) = shared.lock() {
            state.resolved_policy = ResolvedPolicy {
                policy: migration.policy.clone(),
                source: PolicyOrigin::File,
                migration: None,
            };
        }
    }
    match serde_json::to_value(serde_json::json!({
        "written": written,
        "policy": migration.policy,
        "migration": migration.report,
    })) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// List legal holds recorded in `<vault>/daemon.json`.
fn handle_holds(shared: &Arc<Mutex<Shared>>) -> Reply {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    match limnium_core::anomaly::list_holds(&vault_dir) {
        Ok(holds) => Reply::ok(serde_json::json!({
            "holds": holds,
            "config_file": vault_dir
                .join(limnium_core::anomaly::DAEMON_CONFIG_FILE)
                .to_string_lossy(),
        })),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Add/remove snapshot legal holds, updating both `daemon.json` and the
/// daemon's in-memory retention policy so the next prune honours them.
fn handle_holds_set(
    shared: &Arc<Mutex<Shared>>,
    add: &[u64],
    remove: &[u64],
    dry_run: bool,
) -> Reply {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    let mut report = limnium_core::anomaly::HoldReport {
        dry_run,
        requested: Vec::new(),
        added: Vec::new(),
        already_held: Vec::new(),
        removed: Vec::new(),
        not_held: Vec::new(),
        holds: match limnium_core::anomaly::list_holds(&vault_dir) {
            Ok(holds) => holds,
            Err(error) => return Reply::err(error.to_string()),
        },
        config_file: vault_dir
            .join(limnium_core::anomaly::DAEMON_CONFIG_FILE)
            .to_string_lossy()
            .to_string(),
        written: false,
    };
    if !add.is_empty() {
        match limnium_core::anomaly::pin_snapshots(&vault_dir, add, dry_run) {
            Ok(result) => {
                report.requested = result.requested;
                report.added = result.added;
                report.already_held = result.already_held;
                report.holds = result.holds;
                report.written |= result.written;
            }
            Err(error) => return Reply::err(error.to_string()),
        }
    }
    if !remove.is_empty() {
        match limnium_core::anomaly::unpin_snapshots(&vault_dir, remove, dry_run) {
            Ok(result) => {
                report.requested = result.requested;
                report.removed = result.removed;
                report.not_held = result.not_held;
                report.holds = result.holds;
                report.written |= result.written;
            }
            Err(error) => return Reply::err(error.to_string()),
        }
    }
    if let Ok(mut state) = shared.lock() {
        if let Some(retention) = state.config.retention.as_mut() {
            retention.hold.clone_from(&report.holds);
        }
    }
    match serde_json::to_value(&report) {
        Ok(value) => Reply::ok(value),
        Err(error) => Reply::err(error.to_string()),
    }
}

/// Record an alert in the alert center, emit it in the daemon log, and
/// deliver it to matching webhooks on a background thread so a slow
/// webhook never stalls the RPO schedule. An unconfigured vault sends
/// nothing over the network.
fn raise_alert(shared: &Arc<Mutex<Shared>>, event: &AlertEvent) {
    let record = event.to_record(now_ms());
    let (config, alerts_snapshot, vault_dir) = {
        let Ok(mut state) = shared.lock() else {
            return;
        };
        push_alert(&mut state.alerts, record.clone());
        let snapshot = state.alerts.clone();
        (
            state.config.notifications.clone(),
            snapshot,
            state.vault_dir.clone(),
        )
    };
    let _ = save_alerts(&vault_dir, &alerts_snapshot);
    telemetry(
        "alert",
        serde_json::json!({
            "kind": record.kind.as_str(),
            "title": record.title,
            "message": record.message,
        }),
    );
    if config.webhooks.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("limnium-notify".to_string())
        .spawn(move || {
            let outcomes = deliver_record(&config, &record, &HttpWebhookTransport);
            let failed = outcomes.iter().filter(|outcome| !outcome.ok).count();
            if failed > 0 {
                telemetry(
                    "webhook-error",
                    serde_json::json!({"failed": failed, "results": outcomes}),
                );
            }
        });
}

/// Latest completed snapshot metadata for OTLP trace export (#202).
#[cfg(feature = "otel")]
fn otel_snapshot(shared: &Arc<Mutex<Shared>>) -> Option<crate::otel::OtelSnapshot> {
    let vault = shared.lock().ok().map(|state| Arc::clone(&state.vault))?;
    let guard = vault.try_lock().ok()?;
    let entry = guard.latest()?;
    Some(crate::otel::OtelSnapshot {
        seq: entry.seq,
        created_ms: entry.created_ms,
        duration_ms: entry.duration_ms,
        logical_bytes: entry.logical_bytes,
        root: entry.root.clone(),
    })
}

/// Build one scrape's [`crate::metrics::MetricsSnapshot`] from the shared
/// state plus the on-disk verify-coverage ledger (#202). Vault figures
/// come from a fresh status when the vault lock is free, otherwise from
/// the cached status a running snapshot leaves behind.
#[allow(clippy::too_many_lines)]
fn metrics_snapshot(shared: &Arc<Mutex<Shared>>) -> crate::metrics::MetricsSnapshot {
    let (
        vault_dir,
        rpo,
        last_ms,
        paused,
        schedule_paused,
        in_progress,
        cached_status,
        alerts,
        maintenance,
        vault,
    ) = shared.lock().map_or_else(
        |_| {
            (
                PathBuf::new(),
                0,
                0,
                None,
                false,
                false,
                None,
                Vec::new(),
                MaintenanceState::default(),
                None,
            )
        },
        |state| {
            (
                state.vault_dir.clone(),
                state.config.rpo_secs,
                state.last_snapshot_ms,
                state.paused,
                state.config.is_schedule_paused(now_ms()),
                state.in_progress.is_some(),
                state.last_status.clone(),
                state.alerts.clone(),
                state.maintenance.clone(),
                Some(Arc::clone(&state.vault)),
            )
        },
    );
    let status = vault
        .and_then(|vault| vault.try_lock().ok().and_then(|guard| guard.status().ok()))
        .or(cached_status);
    let mut alerts_by_kind = std::collections::BTreeMap::new();
    for alert in &alerts {
        *alerts_by_kind
            .entry(alert.kind.as_str().to_string())
            .or_insert(0usize) += 1;
    }
    let coverage = (!vault_dir.as_os_str().is_empty())
        .then(|| crate::health::load_coverage(&vault_dir))
        .flatten();
    let paused_reason = paused
        .or(schedule_paused.then_some("user"))
        .map(str::to_string);
    let db_list = (!vault_dir.as_os_str().is_empty())
        .then(|| limnium_core::db::list(&vault_dir, None).ok())
        .flatten();
    let db_last_backup_ms = db_list.as_ref().and_then(|list| {
        list.sources
            .iter()
            .filter_map(|status| status.state.last_success_ms)
            .max()
    });
    crate::metrics::MetricsSnapshot {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        now_ms: now_ms(),
        last_success_ms: (last_ms > 0).then_some(last_ms),
        rpo_target_secs: rpo,
        snapshots: status.as_ref().map(|s| s.snapshots),
        slabs: status.as_ref().map(|s| s.slabs),
        slab_bytes: status.as_ref().map(|s| s.slab_bytes),
        pending_reclaim_bytes: status.as_ref().map(|s| s.pending_reclaim_bytes),
        tombstones: status.as_ref().map(|s| s.tombstones),
        hot_bytes: status.as_ref().map(|s| s.hot_bytes),
        warm_bytes: status.as_ref().map(|s| s.warm_bytes),
        cold_bytes: status.as_ref().map(|s| s.cold_bytes),
        latest_seq: status
            .as_ref()
            .and_then(|s| s.latest.as_ref())
            .map(|entry| entry.seq),
        latest_logical_bytes: status
            .as_ref()
            .and_then(|s| s.latest.as_ref())
            .map(|entry| entry.logical_bytes),
        latest_duration_ms: status
            .as_ref()
            .and_then(|s| s.latest.as_ref())
            .map(|entry| entry.duration_ms),
        verify_coverage: coverage.as_ref().map(|ledger| ledger.coverage),
        verify_universe: coverage.as_ref().map(|ledger| ledger.universe),
        maintenance_last_run_ms: maintenance.last_run_ms,
        maintenance_cycle: maintenance.cycle,
        paused_reason,
        snapshot_in_progress: in_progress,
        alerts_by_kind,
        db_sources: db_list.as_ref().map(|list| list.sources.len()),
        db_backups: db_list.as_ref().map(|list| list.backups.len()),
        db_segments: db_list.as_ref().map(|list| list.segments),
        db_last_backup_ms,
    }
}

/// Serve `/metrics` on `addr` from a dedicated thread (#202). Each scrape
/// renders from the shared state and never takes the vault lock; bind
/// failures are telemetry, never fatal.
fn start_metrics_server(
    shared: Arc<Mutex<Shared>>,
    addr: std::net::SocketAddr,
    token: Option<String>,
) {
    let listener = match std::net::TcpListener::bind(addr) {
        Ok(listener) => listener,
        Err(error) => {
            telemetry(
                "metrics-error",
                serde_json::json!({"address": addr.to_string(), "error": error.to_string()}),
            );
            return;
        }
    };
    let _ = std::thread::Builder::new()
        .name("limnium-metrics".to_string())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let body = crate::metrics::render(&metrics_snapshot(&shared));
                let response = crate::metrics::handle_request(&head, token.as_deref(), &body);
                let _ = stream.write_all(&response.to_wire());
                let _ = stream.flush();
                if response.status != 200 {
                    telemetry(
                        "metrics-request",
                        serde_json::json!({"status": response.status}),
                    );
                }
            }
        });
}

/// Ping the dead-man's-switch heartbeat for `phase` (#211) on a background
/// thread so a slow monitor never stalls the RPO schedule. A vault with
/// no configured heartbeat sends nothing over the network.
fn send_heartbeat(shared: &Arc<Mutex<Shared>>, phase: HeartbeatPhase, message: Option<String>) {
    let config = match shared.lock() {
        Ok(state) => state.config.notifications.clone(),
        Err(_) => return,
    };
    if config.heartbeat.is_none() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("limnium-heartbeat".to_string())
        .spawn(move || {
            let outcome = deliver_heartbeat(
                &config,
                phase,
                message.as_deref(),
                now_ms(),
                &HttpWebhookTransport,
            );
            match outcome {
                Some(outcome) if outcome.ok => telemetry(
                    "heartbeat",
                    serde_json::json!({"phase": phase.as_str(), "status": outcome.status}),
                ),
                Some(outcome) => telemetry(
                    "heartbeat-error",
                    serde_json::json!({"phase": phase.as_str(), "error": outcome.error}),
                ),
                None => {}
            }
        });
}

/// Run an air-gap export with the vault locked (#209). Shared by the
/// schedule loop and `Request::ExportRun`; updates `last_export` and the
/// schedule's `last_run_ms` on success.
fn export_with_vault(
    shared: &Arc<Mutex<Shared>>,
    to: &Path,
    options: &limnium_core::airgap::ExportOptions,
) -> Result<limnium_core::airgap::ExportReport, String> {
    let report = {
        let Ok(state) = shared.lock() else {
            return Err("daemon state poisoned".to_string());
        };
        let Ok(vault) = state.vault.lock() else {
            return Err("vault state poisoned".to_string());
        };
        limnium_core::airgap::export(&vault, to, options).map_err(|e| e.to_string())?
    };
    if let Ok(mut state) = shared.lock() {
        state.export_waiting = false;
        state.last_export = Some(report.manifest.clone());
        if let Some(schedule) = state.config.export.as_mut() {
            schedule.last_run_ms = Some(options.now_ms);
        }
        let vault_dir = state.vault_dir.clone();
        if let Err(error) = state.config.save(&vault_dir) {
            telemetry(
                "error",
                serde_json::json!({"message": format!("save daemon config: {error}")}),
            );
        }
    }
    Ok(report)
}

/// Run the scheduled air-gap export when due (#209). The volume is
/// identified by its marker file: when it is absent, the export waits
/// (`waiting_for_media` telemetry + one alert per episode) and the
/// schedule retries on the next cycle.
fn run_scheduled_export(shared: &Arc<Mutex<Shared>>) {
    let (schedule, identity, now) = match shared.lock() {
        Ok(state) => (
            state.config.export.clone(),
            state.config.identity_key.clone(),
            now_ms(),
        ),
        Err(_) => return,
    };
    let Some(schedule) = schedule else {
        return;
    };
    if !schedule.is_due(now) {
        return;
    }
    let marked = limnium_core::airgap::media(&schedule.to)
        .ok()
        .flatten()
        .is_some();
    if !marked {
        telemetry(
            "export-waiting",
            serde_json::json!({"to": schedule.to.display().to_string()}),
        );
        let already_notified = shared.lock().is_ok_and(|state| state.export_waiting);
        if !already_notified {
            raise_alert(
                shared,
                &AlertEvent::new(
                    AlertKind::WaitingForMedia,
                    format!(
                        "Air-gap export to {} is due, but the volume is not attached or not \
                         marked (attach the disk, or mark a new one once with `limnium export \
                         init --to <dir>`)",
                        schedule.to.display()
                    ),
                )
                .with_detail("to", schedule.to.display().to_string()),
            );
            if let Ok(mut state) = shared.lock() {
                state.export_waiting = true;
            }
        }
        return;
    }
    let options = limnium_core::airgap::ExportOptions {
        rotate: schedule.rotate,
        verify: schedule.verify,
        recovery_kit: true,
        bin_dir: None,
        identity,
        now_ms: now,
        seed: now,
    };
    match export_with_vault(shared, &schedule.to, &options) {
        Ok(report) => telemetry(
            "export",
            serde_json::json!({
                "set": report.manifest.set,
                "files": report.manifest.files,
                "bytes": report.manifest.bytes,
                "verify_ok": report.manifest.verify_ok,
                "rotated": report.rotated,
            }),
        ),
        Err(error) => {
            telemetry(
                "error",
                serde_json::json!({"message": format!("air-gap export failed: {error}")}),
            );
            raise_alert(
                shared,
                &AlertEvent::new(
                    AlertKind::ExportFailure,
                    format!(
                        "Air-gap export to {} failed: {error}",
                        schedule.to.display()
                    ),
                )
                .with_detail("to", schedule.to.display().to_string()),
            );
        }
    }
}

/// `Request::ExportRun` (#209): run an air-gap export now.
fn handle_export_run(
    shared: &Arc<Mutex<Shared>>,
    to: Option<&str>,
    rotate: Option<u32>,
    verify: Option<&str>,
) -> Reply {
    let parsed_verify = match verify {
        Some(text) => match limnium_core::airgap::ExportVerify::parse(text) {
            Some(mode) => Some(mode),
            None => {
                return Reply::err(format!(
                    "invalid export verify `{text}` (use sample, full, or none)"
                ));
            }
        },
        None => None,
    };
    let (schedule, identity) = match shared.lock() {
        Ok(state) => (
            state.config.export.clone(),
            state.config.identity_key.clone(),
        ),
        Err(_) => return Reply::err("daemon state poisoned"),
    };
    let Some(to) = to
        .map(PathBuf::from)
        .or_else(|| schedule.as_ref().map(|schedule| schedule.to.clone()))
    else {
        return Reply::err(
            "no export volume: pass --to <dir> or configure `limnium schedule --export-to <dir>`"
                .to_string(),
        );
    };
    let rotate = rotate.or_else(|| schedule.as_ref().and_then(|schedule| schedule.rotate));
    if rotate == Some(0) {
        return Reply::err("rotate must keep at least one export set".to_string());
    }
    let verify = parsed_verify
        .or_else(|| schedule.as_ref().map(|schedule| schedule.verify))
        .unwrap_or_default();
    let now = now_ms();
    let options = limnium_core::airgap::ExportOptions {
        rotate,
        verify,
        recovery_kit: true,
        bin_dir: None,
        identity,
        now_ms: now,
        seed: now,
    };
    match export_with_vault(shared, &to, &options) {
        Ok(report) => {
            telemetry(
                "export",
                serde_json::json!({
                    "set": report.manifest.set,
                    "files": report.manifest.files,
                    "bytes": report.manifest.bytes,
                    "verify_ok": report.manifest.verify_ok,
                    "rotated": report.rotated,
                }),
            );
            match serde_json::to_value(&report) {
                Ok(value) => Reply::ok(value),
                Err(error) => Reply::err(error.to_string()),
            }
        }
        Err(error) => {
            raise_alert(
                shared,
                &AlertEvent::new(
                    AlertKind::ExportFailure,
                    format!("Air-gap export to {} failed: {error}", to.display()),
                )
                .with_detail("to", to.display().to_string()),
            );
            Reply::err(error)
        }
    }
}

/// Raise one `at_risk` alert when the time since the last successful
/// snapshot exceeds twice the configured RPO; re-arms after the next
/// successful snapshot.
fn check_at_risk(shared: &Arc<Mutex<Shared>>) {
    let (rpo_secs, last_ms, notified) = match shared.lock() {
        Ok(state) => (
            state.config.rpo_secs,
            state.last_snapshot_ms,
            state.at_risk_notified,
        ),
        Err(_) => return,
    };
    if rpo_secs == 0 {
        return;
    }
    let age_secs = now_ms().saturating_sub(last_ms) / 1_000;
    let at_risk = age_secs > rpo_secs.saturating_mul(2);
    if at_risk && !notified {
        if let Ok(mut state) = shared.lock() {
            state.at_risk_notified = true;
        }
        raise_alert(
            shared,
            &AlertEvent::new(
                AlertKind::AtRisk,
                format!("No successful snapshot for {age_secs} s (RPO {rpo_secs} s)"),
            )
            .with_detail("age_secs", age_secs)
            .with_detail("rpo_secs", rpo_secs)
            .with_detail("last_snapshot_ms", last_ms),
        );
    } else if !at_risk && notified {
        if let Ok(mut state) = shared.lock() {
            state.at_risk_notified = false;
        }
    }
}

fn verify_value(
    vault: &mut Vault,
    sample: Option<usize>,
    seed: u64,
) -> Result<serde_json::Value, String> {
    let outcome = vault
        .verify(None, sample.map(|count| (seed, count)))
        .map_err(|e| e.to_string())?;
    let universe = vault
        .drop_prefix_universe(Some(outcome.snapshot))
        .unwrap_or_default();
    let coverage = crate::health::record_verify(vault.dir(), &outcome, &universe);
    let record = crate::health::save_scrub_verify(
        vault.dir(),
        outcome.verified,
        outcome.failed.len(),
        sample.is_some(),
        outcome.plaintext_bytes,
        if sample.is_some() { "sample" } else { "full" },
    );
    Ok(serde_json::json!({
        "last_verify_ms": record.last_verify_ms,
        "verified": record.verified,
        "failed": record.failed,
        "sampled": record.sampled,
        "plaintext_bytes": record.plaintext_bytes,
        "coverage": coverage.coverage,
    }))
}

fn verify_frames_value(
    vault: &mut Vault,
    sample: Option<usize>,
    seed: u64,
) -> Result<serde_json::Value, String> {
    let report = vault
        .verify_frames(None, sample.map(|count| (seed, count)), 8)
        .map_err(|e| e.to_string())?;
    crate::health::record_frame_verify(vault.dir(), &report);
    serde_json::to_value(&report).map_err(|e| e.to_string())
}

fn verify_request_value(vault: &mut Vault, request: &Request) -> Result<serde_json::Value, String> {
    let Request::Verify {
        sample,
        seed,
        frames,
        scrub,
        percent,
        max_retrieval_gb,
        dry_run,
        repair,
    } = request
    else {
        return Err("internal: expected a verify request".to_string());
    };
    if *frames {
        return verify_frames_value(vault, *sample, *seed);
    }
    let use_scrub =
        scrub.is_some() || percent.is_some() || max_retrieval_gb.is_some() || *dry_run || *repair;
    if !use_scrub {
        return verify_value(vault, *sample, *seed);
    }
    let mode = match scrub.as_deref() {
        Some("full") => ScrubMode::Full,
        Some("hashes") => ScrubMode::Hashes,
        Some("sample") => ScrubMode::Sample,
        Some(other) => {
            return Err(format!(
                "unknown scrub mode `{other}` (full | sample | hashes)"
            ));
        }
        None if percent.is_some() || sample.is_some() => ScrubMode::Sample,
        None => ScrubMode::Full,
    };
    if mode != ScrubMode::Sample && (sample.is_some() || percent.is_some()) {
        return Err("--scrub full/hashes ignores sample/percent; remove them".to_string());
    }
    if mode == ScrubMode::Hashes && max_retrieval_gb.is_some() {
        return Err("--scrub hashes reads the manifest only; remove max_retrieval_gb".to_string());
    }
    let (sample_count, pct) = match mode {
        ScrubMode::Sample => (
            *sample,
            if sample.is_some() {
                None
            } else {
                Some(percent.unwrap_or(1.0))
            },
        ),
        _ => (None, None),
    };
    let opts = ScrubOptions {
        seq: None,
        seed: *seed,
        mode,
        sample_count,
        percent: pct,
        max_retrieval_gb: *max_retrieval_gb,
        pricing: None,
        dry_run: *dry_run,
        repair: *repair,
    };
    scrub_value(vault, &opts)
}

fn scrub_value(vault: &mut Vault, opts: &ScrubOptions) -> Result<serde_json::Value, String> {
    let report = vault.scrub(opts).map_err(|e| e.to_string())?;
    if !opts.dry_run {
        crate::health::save_scrub_verify(
            vault.dir(),
            report.verified,
            report.failed.len(),
            report.sampled,
            report.plaintext_bytes,
            &report.mode,
        );
    }
    // Hash-only mode verified no drops: leave the coverage ledger
    // untouched (and never re-parse a manifest it already reported as
    // corrupt).
    let coverage = if opts.dry_run || report.mode == "hashes" {
        crate::health::load_coverage(vault.dir())
            .map_or(serde_json::Value::Null, |l| serde_json::json!(l.coverage))
    } else {
        let universe = vault
            .drop_prefix_universe(Some(report.snapshot))
            .map_err(|e| e.to_string())?;
        serde_json::json!(
            crate::health::record_verified(vault.dir(), &report.drops, &universe).coverage
        )
    };
    let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("coverage".to_string(), coverage);
    }
    Ok(value)
}

fn parse_merge_policy(policy: &str) -> Result<limnium_core::MergePolicy, String> {
    match policy {
        "newest-wins" => Ok(limnium_core::MergePolicy::NewestWins),
        "largest-wins" => Ok(limnium_core::MergePolicy::LargestWins),
        "keep-all" => Ok(limnium_core::MergePolicy::KeepAll),
        other => Err(format!(
            "unknown merge policy `{other}` (newest-wins | largest-wins | keep-all)"
        )),
    }
}

/// Run one command-hook phase for `source`, emitting a `hooks` telemetry
/// event and one `hook_failure` alert per failed command (#196). Never
/// fails the snapshot: outcomes are returned for the caller's summary.
fn run_snapshot_hooks(
    shared: &Arc<Mutex<Shared>>,
    source: &Source,
    hooks: &SourceHooks,
    phase: HookPhase,
    env: &HookEnv,
) -> Vec<HookOutcome> {
    if hooks.is_empty() {
        return Vec::new();
    }
    let outcomes = run_phase(hooks, phase, env, None);
    if outcomes.is_empty() {
        return outcomes;
    }
    telemetry(
        "hooks",
        serde_json::json!({
            "tag": source.tag,
            "source": source.path.display().to_string(),
            "phase": phase.as_str(),
            "outcomes": &outcomes,
        }),
    );
    for outcome in outcomes.iter().filter(|outcome| !outcome.ok) {
        raise_alert(
            shared,
            &AlertEvent::new(
                AlertKind::HookFailure,
                format!(
                    "{} hook for {} failed ({}): {}",
                    phase.label(),
                    source.tag,
                    outcome.failure_reason(),
                    outcome.command
                ),
            )
            .with_detail("tag", source.tag.clone())
            .with_detail("phase", phase.as_str())
            .with_detail("command", outcome.command.clone())
            .with_detail("exit_code", outcome.exit_code)
            .with_detail("timed_out", outcome.timed_out)
            .with_detail("output", outcome.output.clone()),
        );
    }
    outcomes
}

/// Snapshot one source, marking it in-flight in `Shared` so live
/// Status shows the run and its progress. Returns whether the
/// snapshot succeeded.
fn run_source_snapshot(shared: &Arc<Mutex<Shared>>, source: &Source) -> bool {
    run_source_snapshot_extra(shared, source, None)
}

/// [`run_source_snapshot`] with optional one-shot exclusion rules
/// (a manual `Backup` request's `exclusions`, #157) combined with the
/// configured global + per-source rules.
fn run_source_snapshot_extra(
    shared: &Arc<Mutex<Shared>>,
    source: &Source,
    extra: Option<&limnium_core::exclusions::ExclusionRules>,
) -> bool {
    let (signer, exclusions) = shared.lock().map_or_else(
        |_| (None, limnium_core::exclusions::ExclusionRules::default()),
        |state| {
            let mut rules = state.config.exclusions_for(source);
            if let Some(extra) = extra {
                rules = rules.combined(extra);
            }
            (state.signer.clone(), rules)
        },
    );
    let snapshot_policy = source
        .linux
        .as_ref()
        .and_then(|linux| linux.snapshot.clone());
    let windows_vss = source
        .windows
        .as_ref()
        .and_then(|windows| windows.vss.clone());
    // Production default on Windows is `preferred` (VSS attempted for
    // every source, falling back to live reads with the reason recorded).
    #[cfg(target_os = "windows")]
    let windows_vss = Some(windows_vss.unwrap_or_else(|| {
        limnium_core::snapshot_session::default_windows_policy()
            .describe()
            .to_string()
    }));
    run_source_snapshot_with(shared, source, |vault, on_progress| {
        let opts = SnapshotOptions {
            signing: signer.clone(),
            exclusions: exclusions.clone(),
            snapshot_policy: snapshot_policy.clone(),
            windows_vss: windows_vss.clone(),
            ..SnapshotOptions::default()
        };
        vault.snapshot_with_progress(&source.path, &source.tag, &opts, on_progress)
    })
}

/// [`run_source_snapshot`] with an injectable snapshot call: the
/// default is the engine-backed `snapshot_with_progress`; tests drive
/// a slow deterministic callback to observe live Status + cancel.
#[allow(clippy::too_many_lines)]
fn run_source_snapshot_with<F>(shared: &Arc<Mutex<Shared>>, source: &Source, snapshot: F) -> bool
where
    F: FnOnce(
        &mut Vault,
        &mut dyn FnMut(SnapshotProgress) -> bool,
    ) -> limnium_core::Result<SnapshotEntry>,
{
    // Dead-man's-switch heartbeat (#211): the monitor learns the cycle
    // started; success and failure pings follow below.
    send_heartbeat(
        shared,
        HeartbeatPhase::Start,
        Some(format!("snapshot {} started", source.tag)),
    );
    // Pre-snapshot volume guardrail (#114): when the resolved policy sets
    // `guardrails.min_free_space_bytes`, measure free space on the vault
    // volume before starting the snapshot. Below the floor the snapshot is
    // skipped (no in-progress state, snapshot call never invoked), a
    // deterministic `snapshot-skipped` telemetry event is emitted and a
    // `LowSpace` alert is raised. A measurement failure is telemetry-only
    // and fails open (like the APFS hook) so a statfs error never halts
    // backups.
    let (vault_dir, min_free_space) = match shared.lock() {
        Ok(state) => (
            state.vault_dir.clone(),
            state.resolved_policy.policy.guardrails.min_free_space_bytes,
        ),
        Err(_) => return false,
    };
    if let Some(required_bytes) = min_free_space {
        match limnium_core::policy::available_space_bytes(&vault_dir) {
            Ok(available_bytes) => {
                if limnium_core::policy::check_min_free_space(required_bytes, available_bytes)
                    .is_err()
                {
                    telemetry(
                        "snapshot-skipped",
                        serde_json::json!({
                            "tag": source.tag,
                            "source": source.path.display().to_string(),
                            "reason": "min_free_space",
                            "available_bytes": available_bytes,
                            "required_bytes": required_bytes,
                        }),
                    );
                    raise_alert(
                        shared,
                        &AlertEvent::new(
                            AlertKind::LowSpace,
                            format!(
                                "Snapshot of {} skipped: {available_bytes} bytes free on the \
                                 vault volume, below the min_free_space_bytes floor of \
                                 {required_bytes} bytes",
                                source.tag
                            ),
                        )
                        .with_detail("tag", source.tag.clone())
                        .with_detail("source", source.path.display().to_string())
                        .with_detail("reason", "min_free_space")
                        .with_detail("available_bytes", available_bytes)
                        .with_detail("required_bytes", required_bytes),
                    );
                    return false;
                }
            }
            Err(error) => telemetry(
                "error",
                serde_json::json!({
                    "message": format!(
                        "min_free_space check for {} failed: {error}",
                        source.path.display()
                    ),
                }),
            ),
        }
    }
    // Pre-snapshot command hooks (#196): user-configured quiesce commands
    // for this source run before anything captures the source (including
    // the APFS local snapshot). Under the default `abort` policy a
    // failing pre hook skips the snapshot — the source may be
    // half-quiesced — records `snapshot-skipped` telemetry, and the
    // `post` hooks still run so nothing is left quiesced.
    let hook_env = HookEnv {
        source_path: source.path.display().to_string(),
        source_tag: source.tag.clone(),
        snapshot_seq: None,
    };
    let pre_hooks = run_snapshot_hooks(shared, source, &source.hooks, HookPhase::Pre, &hook_env);
    if !pre_allows_snapshot(source.hooks.on_pre_failure, &pre_hooks) {
        telemetry(
            "snapshot-skipped",
            serde_json::json!({
                "tag": source.tag,
                "source": source.path.display().to_string(),
                "reason": "pre_hook",
            }),
        );
        run_snapshot_hooks(shared, source, &source.hooks, HookPhase::Post, &hook_env);
        return false;
    }
    // Opt-in macOS APFS local-snapshot consistency hook (#93): runs
    // before the snapshot so the backup reads a consistent filesystem
    // point-in-time. Never fails the snapshot; the outcome (including
    // the snapshot name) is recorded in the daemon telemetry event.
    let apfs_requested = match shared.lock() {
        Ok(state) => state.config.apfs_snapshot,
        Err(_) => return false,
    };
    let apfs = if apfs_requested {
        let outcome = limnium_core::apfs::create_local_snapshot(true);
        telemetry(
            "apfs-snapshot",
            serde_json::json!({
                "tag": source.tag,
                "status": outcome.status,
                "snapshot": outcome.snapshot,
                "warning": outcome.warning,
            }),
        );
        Some(outcome)
    } else {
        None
    };
    let vault = match shared.lock() {
        Ok(mut state) => {
            state.in_progress = Some(InFlight {
                source: source.path.display().to_string(),
                tag: source.tag.clone(),
                started_ms: now_ms(),
                progress: SnapshotProgress::default(),
            });
            state.cancel_requested = false;
            Arc::clone(&state.vault)
        }
        Err(_) => return false,
    };
    let outcome = {
        let Ok(mut guard) = vault.lock() else {
            clear_in_flight(shared);
            return false;
        };
        let mut on_progress = |progress: SnapshotProgress| -> bool {
            let proceed = match shared.lock() {
                Ok(mut state) => {
                    if let Some(in_flight) = state.in_progress.as_mut() {
                        in_flight.progress = progress;
                    }
                    !state.cancel_requested
                }
                Err(_) => false,
            };
            #[cfg(debug_assertions)]
            if proceed && test_hold_progress() {
                return wait_for_test_cancel(shared);
            }
            proceed
        };
        snapshot(&mut guard, &mut on_progress)
    };
    // Clear in-flight state whichever way the snapshot ended.
    let (seen, cloud_sync) = match shared.lock() {
        Ok(mut state) => {
            state.in_progress = None;
            state.cancel_requested = false;
            let seen = if outcome.is_ok() {
                state.journal.drain().map_or(0, |p| p.len())
            } else {
                0
            };
            (seen, state.config.cloud_sync.clone())
        }
        Err(_) => (0, None),
    };
    // Post-snapshot command hooks (#196): `post_on_failure` only after a
    // failed attempt, then `post` always (success or not) so a source is
    // never left quiesced. Failures are telemetry + `hook_failure`
    // alerts and never change the snapshot outcome.
    let post_env = HookEnv {
        snapshot_seq: outcome.as_ref().ok().map(|entry| entry.seq),
        ..hook_env
    };
    let post_on_failure_hooks = if outcome.is_err() {
        run_snapshot_hooks(
            shared,
            source,
            &source.hooks,
            HookPhase::PostOnFailure,
            &post_env,
        )
    } else {
        Vec::new()
    };
    let post_hooks = run_snapshot_hooks(shared, source, &source.hooks, HookPhase::Post, &post_env);
    let hooks_failed = pre_hooks
        .iter()
        .chain(post_on_failure_hooks.iter())
        .chain(post_hooks.iter())
        .filter(|outcome| !outcome.ok)
        .count();
    match outcome {
        Ok(entry) => {
            // Ransomware / anomaly monitoring (#115): scan the new
            // snapshot delta, pin pre-incident holds, and alert on new
            // incidents BEFORE retention can prune anything.
            run_anomaly_monitor(shared, &vault, entry.seq);
            let retention = shared
                .lock()
                .ok()
                .and_then(|state| state.config.retention.clone());
            // Retention (#18): prune under the configured policy right
            // after a successful snapshot.
            let pruned = retention.and_then(|policy| {
                vault
                    .lock()
                    .ok()
                    .and_then(|mut guard| guard.prune_with_policy(&policy).ok())
                    .map(|report| report.pruned_snapshots)
            });
            let mut snapshot_event = serde_json::json!({
                "seq": entry.seq,
                "tag": entry.tag,
                "new_drops": entry.new_drops,
                "new_slabs": entry.new_slabs,
                "logical_bytes": entry.logical_bytes,
                "duration_ms": entry.duration_ms,
                "journal_paths_seen": seen,
                "pruned_snapshots": pruned,
                "excluded_files": entry.excluded_files,
                "excluded_bytes": entry.excluded_bytes,
            });
            if let Some(session) = &entry.snapshot_session {
                snapshot_event["snapshot_session"] =
                    serde_json::to_value(session).unwrap_or(serde_json::Value::Null);
            }
            if let Some(outcome) = &apfs {
                snapshot_event["apfs_snapshot"] =
                    serde_json::to_value(outcome).unwrap_or(serde_json::Value::Null);
            }
            if !source.hooks.is_empty() {
                snapshot_event["hooks"] = serde_json::json!({
                    "pre": pre_hooks,
                    "post": post_hooks,
                    "failed": hooks_failed,
                });
            }
            telemetry("snapshot", snapshot_event);
            // Scheduled cloud sync (#90): after the snapshot (and its
            // prune), sync new slabs to the configured providers. Fail-open:
            // a sync error is telemetry and never fails the snapshot.
            if let Some(schedule) = cloud_sync {
                run_scheduled_cloud_sync(shared, &schedule);
            }
            // Scheduled `limnium serve` target pushes (#93): pair-once
            // serve targets marked `scheduled` receive the vault's new
            // slabs + manifests. Fail-open like cloud sync.
            run_scheduled_serve_sync(shared);
            // A successful snapshot resets the at-risk timer.
            if let Ok(mut state) = shared.lock() {
                state.last_snapshot_ms = now_ms();
                state.at_risk_notified = false;
            }
            let mut event = AlertEvent::new(
                AlertKind::SnapshotSuccess,
                format!(
                    "Snapshot #{} ({}) completed: {} new drop(s), {} new slab(s), \
                     {} logical bytes in {} ms",
                    entry.seq,
                    entry.tag,
                    entry.new_drops,
                    entry.new_slabs,
                    entry.logical_bytes,
                    entry.duration_ms
                ),
            )
            .with_detail("seq", entry.seq)
            .with_detail("tag", entry.tag.clone())
            .with_detail("new_drops", entry.new_drops)
            .with_detail("new_slabs", entry.new_slabs)
            .with_detail("logical_bytes", entry.logical_bytes)
            .with_detail("duration_ms", entry.duration_ms);
            if let Some(pruned) = pruned {
                event = event.with_detail("pruned_snapshots", pruned);
            }
            if let Some(name) = apfs.as_ref().and_then(|outcome| outcome.snapshot.as_ref()) {
                event = event.with_detail("apfs_snapshot", name.clone());
            }
            if hooks_failed > 0 {
                event = event.with_detail("hooks_failed", hooks_failed);
            }
            raise_alert(shared, &event);
            send_heartbeat(
                shared,
                HeartbeatPhase::Success,
                Some(format!(
                    "snapshot #{} ({}) ok: {} new drop(s) in {} ms",
                    entry.seq, entry.tag, entry.new_drops, entry.duration_ms
                )),
            );
            true
        }
        Err(VaultError::Cancelled) => {
            telemetry(
                "snapshot-cancelled",
                serde_json::json!({
                    "tag": source.tag,
                    "source": source.path.display().to_string(),
                }),
            );
            false
        }
        Err(error) => {
            let error_text = error.to_string();
            telemetry(
                "error",
                serde_json::json!({
                    "message": format!("snapshot of {} failed: {error}", source.path.display()),
                }),
            );
            let mut event = AlertEvent::new(
                AlertKind::SnapshotFailure,
                format!("Snapshot of {} failed: {error_text}", source.tag),
            )
            .with_detail("tag", source.tag.clone())
            .with_detail("error", error_text.clone());
            if hooks_failed > 0 {
                event = event.with_detail("hooks_failed", hooks_failed);
            }
            raise_alert(shared, &event);
            send_heartbeat(
                shared,
                HeartbeatPhase::Failure,
                Some(format!("snapshot {} failed: {error_text}", source.tag)),
            );
            if is_low_space_error(&error_text) {
                raise_alert(
                    shared,
                    &AlertEvent::new(
                        AlertKind::LowSpace,
                        format!(
                            "Storage is full while snapshotting {}: {error_text}",
                            source.tag
                        ),
                    )
                    .with_detail("tag", source.tag.clone()),
                );
            }
            false
        }
    }
}

/// Ransomware / anomaly monitoring after a successful snapshot (#115):
/// analyze snapshot deltas with the configured thresholds, pin
/// pre-incident recovery points as legal holds before retention prunes,
/// record the summary for `Status`, and raise an `audit_anomaly` alert
/// (which fans out to configured webhooks) for each newly detected
/// incident. Quarantined snapshot sequence numbers ride in the alert
/// details and the status summary.
#[allow(clippy::too_many_lines)]
fn run_anomaly_monitor(shared: &Arc<Mutex<Shared>>, vault: &Arc<Mutex<Vault>>, new_seq: u64) {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return,
    };
    let thresholds = limnium_core::policy::load_anomaly_thresholds(&vault_dir).unwrap_or_default();
    let now = now_ms();
    let report = {
        let Ok(mut guard) = vault.lock() else {
            return;
        };
        match limnium_core::anomaly::analyze_vault(&mut guard, &thresholds, now) {
            Ok(report) => report,
            Err(error) => {
                telemetry(
                    "error",
                    serde_json::json!({
                        "message": format!("anomaly scan failed: {error}"),
                    }),
                );
                return;
            }
        }
    };
    // Pin pre-incident recovery points through the existing legal-hold
    // mechanism BEFORE retention can prune them.
    let pin = if report.recovery.hold_candidates.is_empty() {
        None
    } else {
        match limnium_core::anomaly::apply_recommended_holds(&vault_dir, &report, false) {
            Ok(pin) => Some(pin),
            Err(error) => {
                telemetry(
                    "error",
                    serde_json::json!({
                        "message": format!("anomaly hold pin failed: {error}"),
                    }),
                );
                None
            }
        }
    };
    let summary = serde_json::json!({
        "generated_ms": now,
        "anomalous": report.anomalous,
        "max_severity": report.max_severity.as_str(),
        "incidents": report.incidents.len(),
        "clean_snapshots": report.recovery.clean_snapshots,
        "quarantined_snapshots": report.recovery.quarantined_snapshots,
        "recommended_seq": report.recovery.recommended_seq,
        "hold_candidates": report.recovery.hold_candidates,
        "holds": pin.as_ref().map(|pin| pin.holds.clone()).unwrap_or_default(),
    });
    let mut events: Vec<AlertEvent> = Vec::new();
    {
        let Ok(mut state) = shared.lock() else {
            return;
        };
        state.last_anomaly = Some(summary);
        if let Some(pin) = &pin {
            if let Some(retention) = state.config.retention.as_mut() {
                retention.hold.clone_from(&pin.holds);
            }
        }
        let mut pending_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for incident in &report.incidents {
            // Only alert when the just-written snapshot is part of the
            // incident (its to_seq), so historical incidents do not
            // re-fire after restart.
            if incident.last_seq != new_seq {
                continue;
            }
            let already = state.alerts.iter().any(|alert| {
                alert
                    .details
                    .get("phase")
                    .and_then(serde_json::Value::as_str)
                    == Some("anomaly")
                    && alert
                        .details
                        .get("incident_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(incident.id.as_str())
            });
            if already || !pending_ids.insert(incident.id.clone()) {
                continue;
            }
            let kinds: Vec<&str> = incident
                .signals
                .iter()
                .map(|signal| signal.kind.as_str())
                .collect();
            let message = format!(
                "Anomaly incident {} on source `{}`: {} signal(s) [{}] (severity {}) across \
                 snapshots #{}..{}; clean recovery point #{} is protected; {} snapshot(s) \
                 quarantined",
                incident.id,
                incident.source,
                incident.signals.len(),
                kinds.join(", "),
                incident.severity.as_str(),
                incident.first_seq,
                incident.last_seq,
                incident.pre_incident_seq,
                report.recovery.quarantined_snapshots.len(),
            );
            let event = AlertEvent::new(AlertKind::AuditAnomaly, message)
                .with_detail("phase", "anomaly")
                .with_detail("incident_id", incident.id.clone())
                .with_detail("severity", incident.severity.as_str())
                .with_detail("source", incident.source.clone())
                .with_detail("first_seq", incident.first_seq)
                .with_detail("last_seq", incident.last_seq)
                .with_detail("pre_incident_seq", incident.pre_incident_seq)
                .with_detail(
                    "recommended_seq",
                    report.recovery.recommended_seq.unwrap_or(0),
                )
                .with_detail(
                    "quarantined_snapshots",
                    serde_json::json!(report.recovery.quarantined_snapshots),
                )
                .with_detail("signals", serde_json::json!(kinds));
            events.push(event);
        }
    }
    for event in &events {
        raise_alert(shared, event);
    }
}

fn clear_in_flight(shared: &Arc<Mutex<Shared>>) {
    if let Ok(mut state) = shared.lock() {
        state.in_progress = None;
        state.cancel_requested = false;
    }
}

/// Test harness (#57): when `LIMNIUM_TEST_PROGRESS_HOLD_FILE` names an
/// existing file, the progress callback blocks until `CancelBackup`
/// arrives, making live-progress + cancel integration tests
/// deterministic instead of race-prone.
#[cfg(debug_assertions)]
fn test_hold_progress() -> bool {
    std::env::var_os("LIMNIUM_TEST_PROGRESS_HOLD_FILE")
        .is_some_and(|path| PathBuf::from(path).exists())
}

#[cfg(debug_assertions)]
fn wait_for_test_cancel(shared: &Arc<Mutex<Shared>>) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if shared.lock().map_or(true, |state| state.cancel_requested) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Why the schedule should hold this cycle under the configured
/// power policy (#56): `battery` or `thermal`. `None` = run now.
/// The first cycle reuses the probe `try_run` took before the socket
/// appeared; later cycles poll fresh, off the state lock. (Platforms
/// without a power probe report healthy, so nothing ever holds.)
fn hold_reason(shared: &Arc<Mutex<Shared>>, first_cycle: &mut bool) -> Option<&'static str> {
    if !*first_cycle {
        let fresh = crate::power::power_state();
        if let Ok(mut state) = shared.lock() {
            state.power = fresh;
        }
    }
    *first_cycle = false;
    let (policy, power) = match shared.lock() {
        Ok(state) => (state.config.power_policy.clone(), state.power),
        Err(_) => return None,
    };
    if policy == "ac-only" {
        power.pause_reason()
    } else {
        None
    }
}

/// Sample-verify the vault between RPO cycles and record the health
/// fact the audit produced.
#[allow(clippy::too_many_lines)]
fn run_periodic_audit(shared: &Arc<Mutex<Shared>>, cycle: u64) {
    const AUDIT_SAMPLE_DROPS: usize = 64;
    let Ok(vault) = shared.lock().map(|state| Arc::clone(&state.vault)) else {
        return;
    };
    let Ok(mut vault) = vault.lock() else {
        return;
    };
    let opts = ScrubOptions {
        seq: None,
        seed: cycle,
        mode: ScrubMode::Sample,
        sample_count: Some(AUDIT_SAMPLE_DROPS),
        percent: None,
        max_retrieval_gb: None,
        pricing: None,
        dry_run: false,
        repair: false,
    };
    match vault.scrub(&opts) {
        Ok(report) => {
            let universe = vault
                .drop_prefix_universe(Some(report.snapshot))
                .unwrap_or_default();
            let coverage = crate::health::record_verified(vault.dir(), &report.drops, &universe);
            let record = crate::health::save_scrub_verify(
                vault.dir(),
                report.verified,
                report.failed.len(),
                true,
                report.plaintext_bytes,
                &report.mode,
            );
            telemetry(
                "verify",
                serde_json::json!({
                    "verified": record.verified,
                    "failed": record.failed,
                    "plaintext_bytes": record.plaintext_bytes,
                    "coverage": coverage.coverage,
                    "mode": report.mode,
                    "retrieval_gb": report.retrieval_gb,
                }),
            );
            if !report.failed.is_empty() {
                raise_alert(
                    shared,
                    &AlertEvent::new(
                        AlertKind::AuditAnomaly,
                        format!(
                            "Scheduled audit found {} failed drop(s) out of {} verified",
                            report.failed.len(),
                            report.verified
                        ),
                    )
                    .with_detail("phase", "scrub")
                    .with_detail("failed", report.failed.len())
                    .with_detail("verified", report.verified)
                    .with_detail("mode", report.mode.clone()),
                );
            }
        }
        Err(error) => {
            raise_alert(
                shared,
                &AlertEvent::new(
                    AlertKind::AuditAnomaly,
                    format!("Scheduled audit failed: {error}"),
                )
                .with_detail("phase", "scrub"),
            );
        }
    }
    // Scheduled restore fire drill (#112): restore a sample of files into
    // an isolated scratch directory, verify content + metadata, and emit
    // the pass/fail RPO/RTO evidence. Read-only: the vault is untouched.
    let drill_opts = limnium_core::DrillOptions {
        seq: None,
        seed: cycle,
        sample_count: SCHEDULED_DRILL_SAMPLE_FILES,
        scratch_parent: None,
        keep_scratch: false,
        rpo_target_ms: None,
        rto_target_ms: None,
    };
    match limnium_core::run_drill(&mut vault, &drill_opts) {
        Ok(report) => {
            telemetry(
                "drill",
                serde_json::json!({
                    "passed": report.passed,
                    "snapshot": report.snapshot,
                    "files_selected": report.files_selected,
                    "files_passed": report.files_passed,
                    "files_failed": report.files_failed,
                    "drops_verified": report.drops_verified,
                    "rto_ms": report.rto_ms,
                    "rpo_age_ms": report.rpo_age_ms,
                    "rpo_compliant": report.rpo_compliant,
                    "scratch_cleaned": report.scratch_cleaned,
                }),
            );
            if !report.passed {
                raise_alert(
                    shared,
                    &AlertEvent::new(
                        AlertKind::AuditAnomaly,
                        format!(
                            "Scheduled restore drill failed: {} of {} sampled file(s) failed",
                            report.files_failed, report.files_selected
                        ),
                    )
                    .with_detail("phase", "drill")
                    .with_detail("snapshot", report.snapshot)
                    .with_detail("files_selected", report.files_selected)
                    .with_detail("files_passed", report.files_passed)
                    .with_detail("files_failed", report.files_failed),
                );
            }
        }
        Err(error) => {
            telemetry(
                "error",
                serde_json::json!({
                    "message": format!("scheduled restore drill failed: {error}"),
                }),
            );
            raise_alert(
                shared,
                &AlertEvent::new(
                    AlertKind::AuditAnomaly,
                    format!("Scheduled restore drill failed: {error}"),
                )
                .with_detail("phase", "drill"),
            );
        }
    }
}

/// Scheduled recurring duplicates monitor (#96, #111): only runs when
/// the opt-in monitor is enabled; the default config is off.
fn run_scheduled_duplicates_monitor(shared: &Arc<Mutex<Shared>>) {
    let enabled = shared
        .lock()
        .is_ok_and(|state| state.config.duplicates_monitor.enabled);
    if !enabled {
        return;
    }
    if let Err(error) = run_duplicates_monitor_tick(shared, now_ms(), false) {
        telemetry(
            "error",
            serde_json::json!({
                "message": format!("scheduled duplicates monitor failed: {error}"),
            }),
        );
    }
}

/// Scheduled `SaaS` source sync (#300): sources whose `sync_every_secs`
/// cadence in `<vault>/sources.json` is due are synced into the vault.
/// Fail-open: errors are telemetry and never disturb the snapshot
/// schedule. Air-gapped vaults with no source cadences do nothing.
fn run_scheduled_source_sync(shared: &Arc<Mutex<Shared>>) {
    let vault_dir = match shared.lock() {
        Ok(state) => state.vault_dir.clone(),
        Err(_) => return,
    };
    let now = now_ms();
    let Ok(due) = limnium_core::saas::scheduled_source_ids(&vault_dir, now) else {
        return;
    };
    if due.is_empty() {
        return;
    }
    let Some(vault) = vault_arc(shared).ok() else {
        return;
    };
    for id in due {
        let outcome = if let Ok(mut guard) = vault.lock() {
            limnium_core::saas::sync_source(
                &mut guard,
                &id,
                &limnium_core::saas::SourceSyncOptions::default(),
            )
        } else {
            telemetry(
                "error",
                serde_json::json!({
                    "message": format!("scheduled source sync `{id}` failed: vault state poisoned"),
                }),
            );
            continue;
        };
        match outcome {
            Ok(report) => telemetry(
                "source-sync",
                serde_json::json!({
                    "source": id,
                    "snapshot": report.snapshot.seq,
                    "files_written": report.files_written,
                    "files_deleted": report.files_deleted,
                    "tombstones_recorded": report.tombstones_recorded,
                    "trigger": "schedule",
                }),
            ),
            Err(error) => telemetry(
                "error",
                serde_json::json!({
                    "message": format!("scheduled source sync `{id}` failed: {error}"),
                }),
            ),
        }
    }
}

/// Scheduled policy maintenance (#114): only runs when `<vault>/policy.json`
/// exists so legacy `daemon.json`-only vaults keep their existing
/// behaviour until the owner opts in by writing or applying a policy.
fn run_scheduled_maintenance(shared: &Arc<Mutex<Shared>>) {
    let (enabled, mode, deferrals) = shared.lock().map_or(
        (false, crate::throttle::ThrottleMode::Background, 0),
        |state| {
            (
                Policy::path(&state.vault_dir).exists(),
                state.config.throttle,
                state.maintenance_deferrals,
            )
        },
    );
    if !enabled {
        return;
    }
    // Background resource class (#215): scrub/drill/audit work waits for an
    // idle stretch, bounded so a permanently busy machine still runs it.
    let activity = if mode == crate::throttle::ThrottleMode::Background {
        crate::throttle::user_active(crate::throttle::DEFAULT_IDLE_SECS)
    } else {
        None
    };
    match crate::throttle::maintenance_decision(mode, activity, deferrals) {
        crate::throttle::MaintenanceDecision::DeferUserActive => {
            if let Ok(mut state) = shared.lock() {
                state.maintenance_deferrals = deferrals.saturating_add(1);
            }
            telemetry(
                "maintenance-deferred",
                serde_json::json!({
                    "reason": "user_active",
                    "consecutive": deferrals.saturating_add(1),
                    "limit": crate::throttle::MAX_MAINTENANCE_DEFERRALS,
                }),
            );
            return;
        }
        crate::throttle::MaintenanceDecision::RunDeferredBudgetExhausted => {
            telemetry(
                "maintenance-deferral-exhausted",
                serde_json::json!({"consecutive": deferrals}),
            );
        }
        crate::throttle::MaintenanceDecision::Run => {}
    }
    let result = run_policy_maintenance(shared, &MaintenanceOptions::default());
    if let Ok(mut state) = shared.lock() {
        state.maintenance_deferrals = 0;
    }
    if let Err(error) = result {
        telemetry(
            "error",
            serde_json::json!({
                "message": format!("scheduled policy maintenance failed: {error}"),
            }),
        );
    }
}

/// Pure continuous-sync trigger evaluation over the daemon's current
/// journal, last snapshot time, and continuous config (#94). A prior
/// continuous attempt (even a failed one) counts as the interval floor
/// so a failing snapshot is not retried every poll tick.
fn continuous_decision_for_state(
    state: &Shared,
    now: u64,
    last_attempt_ms: u64,
) -> ContinuousDecision {
    let input = limnium_core::continuous::ContinuousInput {
        pending_changes: state.journal.pending(),
        first_pending_ms: state.journal.first_pending_ms(),
        last_change_ms: state.journal.last_pending_ms(),
        last_snapshot_ms: state.last_snapshot_ms.max(last_attempt_ms),
        now_ms: now,
    };
    decide_continuous_snapshot(input, &state.config.continuous)
}

/// What one schedule-loop wake should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScheduleWake {
    /// Daemon shutdown was requested.
    Shutdown,
    /// Nothing is due yet.
    Idle,
    /// An explicit `Backup` request (or `--once`) runs regardless of pause.
    RunManual,
    /// The RPO clock is due and the schedule is running.
    RunScheduled,
    /// The RPO clock is due but the user paused scheduled snapshots.
    Paused,
}

/// Pure wake decision for the RPO loop with an injectable clock.
/// Manual requests always run (even while paused); a user pause skips
/// only scheduled cycles; `next_due_ms` is compared with `now_ms`.
fn schedule_wake(
    now_ms: u64,
    next_due_ms: u64,
    manual: bool,
    paused: bool,
    shutdown: bool,
) -> ScheduleWake {
    if shutdown {
        return ScheduleWake::Shutdown;
    }
    if manual {
        return ScheduleWake::RunManual;
    }
    if now_ms < next_due_ms {
        return ScheduleWake::Idle;
    }
    if paused {
        ScheduleWake::Paused
    } else {
        ScheduleWake::RunScheduled
    }
}

/// The RPO loop: snapshot every source when due or on request.
/// Scheduled passes hold while the power policy says the host can't
/// take them (#56) or while the user paused the schedule
/// (`limnium schedule --pause`); explicit requests always run. With
/// continuous sync enabled (#94) pending OS event journal activity also
/// triggers a snapshot once the debounce/idle window elapses.
#[allow(clippy::too_many_lines)]
fn schedule_loop(shared: &Arc<Mutex<Shared>>, once: bool, stop: Option<&AtomicBool>) -> i32 {
    const AUDIT_EVERY_CYCLES: u64 = 12;
    /// How long a held schedule waits before re-polling power.
    const HOLD_RECHECK_MS: u64 = 5_000;
    let mut next_due = now_ms();
    let mut cycle: u64 = 0;
    // Current hold's reason, so `paused` telemetry fires once per
    // hold episode instead of every cycle.
    let mut paused: Option<&'static str> = None;
    // Until the first due cycle runs, power comes from `try_run`.
    let mut first_cycle = true;
    // Time of the last continuous-triggered attempt (interval floor).
    let mut continuous_attempt_ms: u64 = 0;
    loop {
        // An external stop (Windows SCM `SERVICE_CONTROL_STOP`, #165)
        // behaves exactly like an IPC `Shutdown` request.
        let external_stop = stop.is_some_and(|flag| flag.load(Ordering::Relaxed));
        let (wake, sources, continuous, schedule_paused, manual_exclusions) = match shared.lock() {
            Ok(mut state) => {
                if state.shutdown || external_stop {
                    (
                        ScheduleWake::Shutdown,
                        Vec::new(),
                        ContinuousDecision::Idle,
                        false,
                        None,
                    )
                } else {
                    if let Some(changed_ms) = state.reschedule_ms.take() {
                        next_due = changed_ms + state.config.rpo_secs * 1_000;
                    }
                    let manual = state.backup_requested;
                    let now = now_ms();
                    let paused = state.config.is_schedule_paused(now);
                    let wake = schedule_wake(now, next_due, manual, paused, false);
                    state.backup_requested = false;
                    let manual_exclusions = if manual {
                        state.backup_exclusions.take()
                    } else {
                        state.backup_exclusions = None;
                        None
                    };
                    let due = !matches!(wake, ScheduleWake::Idle);
                    let continuous = if due {
                        ContinuousDecision::Idle
                    } else {
                        continuous_decision_for_state(&state, now, continuous_attempt_ms)
                    };
                    (
                        wake,
                        state.config.sources.clone(),
                        continuous,
                        paused,
                        manual_exclusions,
                    )
                }
            }
            Err(_) => return 1,
        };
        if wake == ScheduleWake::Shutdown {
            telemetry("daemon-stop", serde_json::json!({}));
            return 0;
        }
        if wake != ScheduleWake::Idle {
            // Manual passes (`Backup` request, `--once`) always run:
            // an explicit user action beats both the power policy and
            // the user pause. A paused schedule skips its due cycle;
            // like a power hold the cycle stays due and is re-checked
            // every HOLD_RECHECK_MS so Resume catches up promptly.
            let hold = if matches!(wake, ScheduleWake::RunManual) {
                None
            } else if matches!(wake, ScheduleWake::Paused) {
                let _ = hold_reason(shared, &mut first_cycle);
                Some("user")
            } else {
                hold_reason(shared, &mut first_cycle)
            };
            if let Some(reason) = hold {
                if paused != Some(reason) {
                    telemetry("paused", serde_json::json!({"reason": reason}));
                }
                paused = Some(reason);
                if let Ok(mut state) = shared.lock() {
                    state.paused = Some(reason);
                }
                // Keep the cycle due, re-checking power every few
                // seconds; `in_progress` stays null and per-source
                // accounting does not advance while held.
                next_due = now_ms() + HOLD_RECHECK_MS;
            } else {
                paused = None;
                if let Ok(mut state) = shared.lock() {
                    state.paused = None;
                }
                for source in &sources {
                    if run_source_snapshot_extra(shared, source, manual_exclusions.as_ref()) && once
                    {
                        run_scheduled_maintenance(shared);
                        run_scheduled_db_backups(shared);
                        run_scheduled_export(shared);
                        run_scheduled_duplicates_monitor(shared);
                        return 0;
                    }
                }
                cycle += 1;
                run_scheduled_maintenance(shared);
                run_scheduled_db_backups(shared);
                run_scheduled_export(shared);
                if cycle.is_multiple_of(AUDIT_EVERY_CYCLES) {
                    run_periodic_audit(shared, cycle);
                }
                let rpo = shared.lock().map_or(300, |s| s.config.rpo_secs);
                next_due = now_ms() + rpo * 1_000;
            }
        } else if let ContinuousDecision::Snapshot { pending, reason } = continuous {
            continuous_attempt_ms = now_ms();
            let hold = if schedule_paused {
                let _ = hold_reason(shared, &mut first_cycle);
                Some("user")
            } else {
                hold_reason(shared, &mut first_cycle)
            };
            if let Some(reason_text) = hold {
                if paused != Some(reason_text) {
                    telemetry("paused", serde_json::json!({"reason": reason_text}));
                }
                paused = Some(reason_text);
                if let Ok(mut state) = shared.lock() {
                    state.paused = Some(reason_text);
                }
                next_due = now_ms() + HOLD_RECHECK_MS;
            } else {
                paused = None;
                if let Ok(mut state) = shared.lock() {
                    state.paused = None;
                }
                telemetry(
                    "continuous-trigger",
                    serde_json::json!({
                        "pending": pending,
                        "reason": reason.as_str(),
                    }),
                );
                for source in &sources {
                    run_source_snapshot(shared, source);
                }
                let rpo = shared.lock().map_or(300, |s| s.config.rpo_secs);
                next_due = now_ms() + rpo * 1_000;
            }
        }
        check_at_risk(shared);
        run_scheduled_duplicates_monitor(shared);
        run_scheduled_source_sync(shared);
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(all(any(unix, windows), feature = "watch"))]
fn start_watchers(
    shared: &Arc<Mutex<Shared>>,
    sources: &[Source],
) -> Vec<notify::RecommendedWatcher> {
    use notify::Watcher;
    let (tx, rx) = std::sync::mpsc::channel::<notify::Event>();
    let mut watchers = Vec::new();
    for source in sources {
        let tx = tx.clone();
        match notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
            if let Ok(event) = res {
                let _ = tx.send(event);
            }
        }) {
            Ok(mut watcher) => {
                if let Err(e) = watcher.watch(&source.path, notify::RecursiveMode::Recursive) {
                    telemetry(
                        "error",
                        serde_json::json!({
                            "message": format!("watcher for {} failed: {e}", source.path.display()),
                        }),
                    );
                    continue;
                }
                watchers.push(watcher);
            }
            Err(e) => telemetry(
                "error",
                serde_json::json!({"message": format!("watcher init failed: {e}")}),
            ),
        }
    }
    let journal_shared = Arc::clone(shared);
    std::thread::spawn(move || {
        while let Ok(event) = rx.recv() {
            let paths = event.paths;
            if paths.is_empty() {
                continue;
            }
            if let Ok(mut state) = journal_shared.lock() {
                let _ = state.journal.record(&paths);
            }
        }
    });
    watchers
}

/// Start the OS event watchers once if `--watch` was requested or
/// continuous sync is enabled (#94). Idempotent: an already-started
/// watcher set stays in place, and enabling continuous sync over IPC
/// starts watching against the current source list.
#[cfg(all(any(unix, windows), feature = "watch"))]
fn ensure_watchers(shared: &Arc<Mutex<Shared>>, watch_flag: bool) {
    let sources = {
        let Ok(state) = shared.lock() else {
            return;
        };
        if !state.watchers.is_empty() || !(watch_flag || state.config.continuous.enabled) {
            return;
        }
        state.config.sources.clone()
    };
    if sources.is_empty() {
        return;
    }
    let watchers = start_watchers(shared, &sources);
    if let Ok(mut state) = shared.lock() {
        state.watchers = watchers;
    }
}

fn telemetry(event: &str, value: serde_json::Value) {
    let line = serde_json::json!({"event": event, "ts_ms": limnium_core::now_ms()});
    let merged = match (line, value) {
        (serde_json::Value::Object(mut a), serde_json::Value::Object(b)) => {
            for (k, v) in b {
                a.insert(k, v);
            }
            serde_json::Value::Object(a)
        }
        (other, _) => other,
    };
    // A closed or broken stdout must never take the daemon down.
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{merged}");
    let _ = out.flush();
}

fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::time::Instant;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-daemon-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn test_shared(vault_dir: &Path) -> Arc<Mutex<Shared>> {
        let vault = Vault::open(vault_dir).expect("open vault");
        let status = vault.status().expect("status");
        let journal = ChangeJournal::open(&vault.journal_path()).expect("journal");
        Arc::new(Mutex::new(Shared {
            vault: Arc::new(Mutex::new(vault)),
            vault_dir: vault_dir.to_path_buf(),
            config: DaemonConfig::default(),
            journal,
            backup_requested: false,
            backup_exclusions: None,
            shutdown: false,
            in_progress: None,
            cancel_requested: false,
            reschedule_ms: None,
            paused: None,
            power: crate::power::PowerState::default(),
            throttle: crate::throttle::ThrottleReport::default(),
            maintenance_deferrals: 0,
            last_status: Some(status),
            signer: None,
            alerts: Vec::new(),
            last_anomaly: None,
            last_snapshot_ms: now_ms(),
            at_risk_notified: false,
            resolved_policy: limnium_core::policy::resolve_policy(vault_dir).unwrap_or_else(|_| {
                ResolvedPolicy {
                    policy: Policy::default(),
                    source: PolicyOrigin::Migrated,
                    migration: None,
                }
            }),
            maintenance: MaintenanceState::load(vault_dir),
            maintenance_gate: Arc::new(Mutex::new(())),
            export_waiting: false,
            last_export: None,
            #[cfg(all(any(unix, windows), feature = "watch"))]
            watchers: Vec::new(),
        }))
    }

    #[test]
    fn status_carries_progress_during_snapshot_and_cancel_works() {
        let dir = temp_dir("progress");
        let shared = test_shared(&dir.join("vault"));
        let source = Source {
            path: dir.join("src"),
            tag: "test".to_string(),
            exclusions: limnium_core::exclusions::ExclusionRules::default(),
            hooks: crate::hooks::SourceHooks::default(),
            linux: None,
            windows: None,
        };
        let worker = Arc::clone(&shared);
        let worker_source = source.clone();
        // Deterministic slow snapshot: reports progress steps through
        // the same callback the engine uses, then waits for cancel.
        let handle = std::thread::spawn(move || {
            run_source_snapshot_with(&worker, &worker_source, |_vault, on_progress| {
                assert!(on_progress(SnapshotProgress {
                    files_done: 0,
                    files_total: 10,
                    bytes_done: 0,
                    bytes_total: 1_000,
                }));
                assert!(on_progress(SnapshotProgress {
                    files_done: 4,
                    files_total: 10,
                    bytes_done: 400,
                    bytes_total: 1_000,
                }));
                loop {
                    if !on_progress(SnapshotProgress {
                        files_done: 7,
                        files_total: 10,
                        bytes_done: 700,
                        bytes_total: 1_000,
                    }) {
                        return Err(VaultError::Cancelled);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
        });

        // Status stays responsive while the snapshot holds the vault
        // lock and carries the live progress payload.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_progress = false;
        while Instant::now() < deadline {
            let reply = handle_request(&Request::Status, &shared);
            assert!(reply.ok, "{reply:?}");
            let value = reply.result.expect("status result");
            let in_progress = &value["in_progress"];
            if in_progress["progress"]["files_done"].as_u64() == Some(7) {
                assert_eq!(in_progress["tag"], "test");
                assert_eq!(in_progress["progress"]["files_total"], 10);
                assert_eq!(in_progress["progress"]["bytes_done"], 700);
                assert_eq!(in_progress["progress"]["bytes_total"], 1_000);
                saw_progress = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_progress, "Status must expose live snapshot progress");

        let cancel = handle_request(&Request::CancelBackup, &shared);
        assert!(cancel.ok, "{cancel:?}");
        let cancel = cancel.result.expect("cancel result");
        assert_eq!(cancel["cancelled"], true);
        assert_eq!(cancel["source"], source.path.display().to_string());

        assert!(
            !handle.join().expect("snapshot thread"),
            "cancelled run reports failure"
        );

        // In-flight state is cleared; nothing in flight is an honest reply.
        let status = handle_request(&Request::Status, &shared)
            .result
            .expect("status result");
        assert!(status["in_progress"].is_null(), "{status}");
        let cancel = handle_request(&Request::CancelBackup, &shared)
            .result
            .expect("cancel result");
        assert_eq!(cancel["cancelled"], false, "{cancel}");

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    fn hooks_run_around_daemon_snapshots_and_raise_hook_failure_alerts() {
        use crate::hooks::{PreFailurePolicy, SourceHooks};
        use std::sync::atomic::AtomicBool;

        let dir = temp_dir("hooks");
        let shared = test_shared(&dir.join("vault"));
        let src = dir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        let marker = dir.join("marker.log");
        let append = |text: &str| format!("echo {text} >> '{}'", marker.display());
        let lines = || {
            std::fs::read_to_string(&marker)
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let set = |hooks: Option<crate::ipc::HooksUpdate>| {
            handle_request(
                &Request::ScheduleSet {
                    rpo_secs: None,
                    add_source: if hooks.is_none() {
                        Some(src.display().to_string())
                    } else {
                        None
                    },
                    remove_source: None,
                    limits: None,
                    continuous: None,
                    duplicates_monitor: None,
                    exclusions: None,
                    hooks: hooks.map(Box::new),
                    export: None,
                },
                &shared,
            )
        };

        assert!(set(None).ok);
        let hooks = SourceHooks {
            pre: vec![append("pre")],
            post: vec![append("post")],
            post_on_failure: vec![append("pof")],
            timeout_secs: Some(30),
            on_pre_failure: PreFailurePolicy::Abort,
        };
        // Configured by tag over IPC and reflected in the returned config.
        let reply = set(Some(crate::ipc::HooksUpdate {
            source: "src".to_string(),
            hooks: hooks.clone(),
        }));
        assert!(reply.ok, "{reply:?}");
        assert_eq!(
            reply.result.expect("result")["sources"][0]["hooks"]["timeout_secs"],
            30
        );
        let source = shared.lock().expect("shared").config.sources[0].clone();
        assert_eq!(source.hooks, hooks);

        // Invalid hooks and unknown sources are refused without changes.
        let invalid = set(Some(crate::ipc::HooksUpdate {
            source: "src".to_string(),
            hooks: SourceHooks {
                timeout_secs: Some(0),
                ..SourceHooks::default()
            },
        }));
        assert!(!invalid.ok);
        assert!(invalid.error.unwrap_or_default().contains("invalid hooks"));
        let unknown = set(Some(crate::ipc::HooksUpdate {
            source: "nope".to_string(),
            hooks: hooks.clone(),
        }));
        assert!(!unknown.ok);
        assert!(unknown
            .error
            .unwrap_or_default()
            .contains("source not configured"));
        let source = shared.lock().expect("shared").config.sources[0].clone();
        assert_eq!(source.hooks, hooks);

        let entry = SnapshotEntry {
            seq: 1,
            root: "00".repeat(32),
            created_ms: 0,
            tag: "src".to_string(),
            source: src.display().to_string(),
            manifest: "snap.json".to_string(),
            new_slabs: 0,
            new_drops: 0,
            logical_bytes: 0,
            regular_files: 0,
            duration_ms: 0,
            signature: None,
            excluded_files: 0,
            excluded_bytes: 0,
            snapshot_session: None,
            device: None,
            recovered: false,
        };

        // Success: pre then post, never post_on_failure.
        assert!(run_source_snapshot_with(&shared, &source, |_, _| Ok(
            entry.clone()
        )));
        assert_eq!(lines(), vec!["pre", "post"]);

        // Failure: pre, post_on_failure, then post.
        assert!(!run_source_snapshot_with(&shared, &source, |_, _| Err(
            VaultError::Corrupt("boom".to_string())
        )));
        assert_eq!(lines(), vec!["pre", "post", "pre", "pof", "post"]);

        // A failing pre hook aborts under the default policy: the
        // snapshot closure never runs, post still runs, and a
        // `hook_failure` alert is recorded.
        let failing = SourceHooks {
            pre: vec![format!("{}; exit 2", append("pre"))],
            post: hooks.post.clone(),
            ..SourceHooks::default()
        };
        assert!(
            set(Some(crate::ipc::HooksUpdate {
                source: "src".to_string(),
                hooks: failing.clone(),
            }))
            .ok
        );
        let source = shared.lock().expect("shared").config.sources[0].clone();
        let called = AtomicBool::new(false);
        let ran = run_source_snapshot_with(&shared, &source, |_, _| {
            called.store(true, AtomicOrdering::Relaxed);
            Ok(entry.clone())
        });
        assert!(!ran);
        assert!(!called.load(AtomicOrdering::Relaxed));
        assert_eq!(
            lines(),
            vec!["pre", "post", "pre", "pof", "post", "pre", "post"]
        );
        let status = handle_request(&Request::Status, &shared)
            .result
            .expect("status");
        assert!(status["in_progress"].is_null(), "{status}");
        let alerts = shared.lock().expect("shared").alerts.clone();
        let hook_alerts: Vec<_> = alerts
            .iter()
            .filter(|alert| alert.kind == AlertKind::HookFailure)
            .collect();
        assert_eq!(hook_alerts.len(), 1, "{alerts:?}");
        assert!(
            hook_alerts[0]
                .message
                .contains("pre-snapshot hook for src failed (exit code 2)"),
            "{}",
            hook_alerts[0].message
        );
        assert_eq!(hook_alerts[0].details["phase"], "pre");
        assert_eq!(hook_alerts[0].details["exit_code"], 2);
        assert_eq!(hook_alerts[0].details["timed_out"], false);
        assert!(hook_alerts[0].details.contains_key("command"));

        // `continue` snapshots anyway; the failure is still alerted.
        let mut continue_hooks = failing;
        continue_hooks.on_pre_failure = PreFailurePolicy::Continue;
        assert!(
            set(Some(crate::ipc::HooksUpdate {
                source: "src".to_string(),
                hooks: continue_hooks,
            }))
            .ok
        );
        let source = shared.lock().expect("shared").config.sources[0].clone();
        let called = AtomicBool::new(false);
        let ran = run_source_snapshot_with(&shared, &source, |_, _| {
            called.store(true, AtomicOrdering::Relaxed);
            Ok(entry)
        });
        assert!(ran);
        assert!(called.load(AtomicOrdering::Relaxed));
        let alerts = shared.lock().expect("shared").alerts.clone();
        let hook_alerts = alerts
            .iter()
            .filter(|alert| alert.kind == AlertKind::HookFailure)
            .count();
        assert_eq!(hook_alerts, 2);

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn alerts_are_recorded_redacted_and_at_risk_fires_once() {
        let dir = temp_dir("alerts");
        let shared = test_shared(&dir.join("vault"));

        // Default: no webhooks configured, so a test alert matches none.
        let reply = handle_request(&Request::NotifyTest { kind: None }, &shared);
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(value["matched"], 0, "{value}");
        assert_eq!(value["delivered"], 0, "{value}");

        // HTTPS webhooks are accepted and never leak their token in the reply.
        let secret_url = "https://hooks.example.com/secret-token-xyz";
        let reply = handle_request(
            &Request::NotificationsSet {
                add_webhook: Some(WebhookConfig::new(secret_url, Vec::new())),
                remove_webhook: None,
                clear_webhooks: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        let summary = serde_json::to_string(&value["webhooks"]).expect("summary");
        assert!(!summary.contains("secret-token-xyz"), "{summary}");
        assert!(summary.contains("https://hooks.example.com/…"), "{summary}");
        let reply = handle_request(
            &Request::NotificationsSet {
                add_webhook: None,
                remove_webhook: Some(secret_url.to_string()),
                clear_webhooks: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");

        // Invalid schemes are refused without echoing the URL.
        let bad_url = "ftp://hooks.example.com/secret-token-xyz";
        let reply = handle_request(
            &Request::NotificationsSet {
                add_webhook: Some(WebhookConfig::new(bad_url, Vec::new())),
                remove_webhook: None,
                clear_webhooks: None,
            },
            &shared,
        );
        assert!(!reply.ok, "{reply:?}");
        let error = reply.error.expect("error");
        assert!(error.contains("http:// or https://"), "{error}");
        assert!(!error.contains("secret-token-xyz"), "{error}");

        // Add a valid webhook; the reply summary never exposes the token.
        let url = "http://127.0.0.1:9/hook?token=DAEMON-SECRET";
        let reply = handle_request(
            &Request::NotificationsSet {
                add_webhook: Some(WebhookConfig::new(url, vec![AlertKind::SnapshotFailure])),
                remove_webhook: None,
                clear_webhooks: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        let summary = serde_json::to_string(&value["webhooks"]).expect("summary");
        assert!(!summary.contains("DAEMON-SECRET"), "{summary}");
        assert!(summary.contains("http://127.0.0.1:9/…"), "{summary}");
        assert_eq!(
            value["config"]["webhooks"][0]["url"].as_str(),
            Some(url),
            "config keeps the raw URL for removal"
        );

        // Removing an unknown webhook errors with a redacted label.
        let reply = handle_request(
            &Request::NotificationsSet {
                add_webhook: None,
                remove_webhook: Some("http://127.0.0.1:9/missing?token=MISSING-SECRET".to_string()),
                clear_webhooks: None,
            },
            &shared,
        );
        assert!(!reply.ok, "{reply:?}");
        let error = reply.error.expect("error");
        assert!(!error.contains("MISSING-SECRET"), "{error}");
        assert!(error.contains("webhook not configured"), "{error}");

        // Clearing removes every webhook.
        let reply = handle_request(
            &Request::NotificationsSet {
                add_webhook: None,
                remove_webhook: None,
                clear_webhooks: Some(true),
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(
            value["config"]["webhooks"].as_array().map(Vec::len),
            Some(0)
        );

        // The at-risk alert fires once per episode, is recorded in the
        // alert center, persisted, and re-arms once the vault recovers.
        {
            let mut state = shared.lock().expect("lock");
            state.config.rpo_secs = 300;
            state.last_snapshot_ms = now_ms().saturating_sub(700_000);
        }
        check_at_risk(&shared);
        check_at_risk(&shared);
        let alerts = shared.lock().expect("lock").alerts.clone();
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].kind, AlertKind::AtRisk);
        assert!(
            alerts[0].message.contains("RPO 300 s"),
            "{}",
            alerts[0].message
        );
        let persisted = limnium_core::notify::load_alerts(&dir.join("vault"));
        assert_eq!(persisted, alerts, "alert history persisted to alerts.json");

        {
            let mut state = shared.lock().expect("lock");
            state.last_snapshot_ms = now_ms();
        }
        check_at_risk(&shared);
        assert!(!shared.lock().expect("lock").at_risk_notified);
        // The alert center reply carries the recorded alert.
        let reply = handle_request(&Request::Notifications, &shared);
        let value = reply.result.expect("result");
        assert_eq!(value["alerts"].as_array().map(Vec::len), Some(1), "{value}");
        assert_eq!(value["alerts"][0]["kind"], "at_risk", "{value}");

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn continuous_sync_trigger_reads_journal_and_config() {
        let dir = temp_dir("continuous");
        let shared = test_shared(&dir.join("vault"));
        {
            let mut state = shared.lock().expect("lock");
            state
                .journal
                .record(&[dir.join("src/a.txt")])
                .expect("record");
            state.last_snapshot_ms = 0;
            // Disabled by default: pending activity stays idle.
            assert_eq!(
                continuous_decision_for_state(&state, now_ms(), 0),
                ContinuousDecision::Idle
            );
            state.config.continuous = ContinuousSyncConfig::from_secs(5);
            let first = state.journal.first_pending_ms().expect("first change");
            let last = state.journal.last_pending_ms().expect("last change");
            assert!(first <= last);
            assert_eq!(
                continuous_decision_for_state(&state, last, 0),
                ContinuousDecision::Wait {
                    remaining_ms: 5_000
                }
            );
            assert_eq!(
                continuous_decision_for_state(&state, last + 60_000, 0),
                ContinuousDecision::Snapshot {
                    pending: 1,
                    reason: limnium_core::continuous::ContinuousTriggerReason::Debounced,
                }
            );
            // Draining the journal (a committed snapshot) returns idle.
            state.journal.drain().expect("drain");
            assert_eq!(
                continuous_decision_for_state(&state, last + 60_000, 0),
                ContinuousDecision::Idle
            );
        }
        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_set_continuous_config_persists() {
        let dir = temp_dir("continuous-ipc");
        let shared = test_shared(&dir.join("vault"));
        let enabled = ContinuousSyncConfig::from_secs(12);
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: Some(enabled.clone()),
                duplicates_monitor: None,
                exclusions: None,
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(value["continuous"]["enabled"], true);
        assert_eq!(value["continuous"]["debounce_secs"], 12);
        assert_eq!(
            DaemonConfig::load(&dir.join("vault"))
                .expect("load")
                .continuous,
            enabled
        );
        // Omitted continuous leaves the setting untouched.
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: Some(600),
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: None,
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        assert_eq!(shared.lock().expect("lock").config.continuous, enabled);
        // Disabling persists.
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: Some(ContinuousSyncConfig::disabled()),
                duplicates_monitor: None,
                exclusions: None,
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        assert_eq!(
            DaemonConfig::load(&dir.join("vault"))
                .expect("load")
                .continuous,
            ContinuousSyncConfig::disabled()
        );
        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn schedule_set_exclusions_roundtrip_and_backup_one_shot() {
        use crate::ipc::ExclusionUpdate;
        use limnium_core::exclusions::ExclusionRules;

        let dir = temp_dir("exclusions-ipc");
        let src = dir.join("src");
        std::fs::create_dir_all(&src).expect("src dir");
        let shared = test_shared(&dir.join("vault"));
        let src_text = src.to_string_lossy().to_string();

        // Global rules + a new source in one request.
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: Some(src_text.clone()),
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: Some(ExclusionUpdate {
                    source: None,
                    exclusions: ExclusionRules {
                        patterns: vec!["*.iso".to_string()],
                        min_size: Some(10),
                        max_size: Some(100),
                    },
                }),
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(value["exclusions"]["patterns"][0], "*.iso");
        assert_eq!(value["exclusions"]["max_size"], 100);
        assert!(
            value["sources"][0]["exclusions"].is_null(),
            "source has no own rules yet"
        );

        // Per-source rules replace that source's own rules only.
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: Some(ExclusionUpdate {
                    source: Some(src_text.clone()),
                    exclusions: ExclusionRules::from_patterns(["*.tmp"]),
                }),
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(value["sources"][0]["exclusions"]["patterns"][0], "*.tmp");
        assert_eq!(
            value["exclusions"]["patterns"][0], "*.iso",
            "global untouched"
        );
        let loaded = DaemonConfig::load(&dir.join("vault")).expect("reload");
        assert_eq!(loaded.exclusions.patterns, vec!["*.iso"]);
        assert_eq!(loaded.sources[0].exclusions.patterns, vec!["*.tmp"]);
        let effective = loaded.exclusions_for(&loaded.sources[0]);
        assert_eq!(effective.patterns, vec!["*.iso", "*.tmp"]);

        // Invalid rules and unknown sources are refused without mutating.
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: Some(ExclusionUpdate {
                    source: None,
                    exclusions: ExclusionRules::from_patterns(["/"]),
                }),
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(!reply.ok, "{reply:?}");
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: Some(ExclusionUpdate {
                    source: Some("/no/such/source".to_string()),
                    exclusions: ExclusionRules::from_patterns(["*.log"]),
                }),
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(!reply.ok, "{reply:?}");
        assert_eq!(
            shared.lock().expect("lock").config.exclusions.patterns,
            vec!["*.iso"],
            "refused updates leave the config untouched"
        );

        // One-shot backup exclusions are validated and held for the
        // next manual pass only.
        let reply = handle_request(
            &Request::Backup {
                exclusions: Some(ExclusionRules::from_patterns(["*.bak"])),
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        {
            let state = shared.lock().expect("lock");
            assert!(state.backup_requested);
            assert_eq!(
                state
                    .backup_exclusions
                    .as_ref()
                    .map(|rules| rules.patterns.clone()),
                Some(vec!["*.bak".to_string()])
            );
        }
        let reply = handle_request(
            &Request::Backup {
                exclusions: Some(ExclusionRules::from_patterns(["/"])),
            },
            &shared,
        );
        assert!(!reply.ok, "{reply:?}");

        // Clearing replaces configured rules with an empty set.
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: Some(ExclusionUpdate {
                    source: None,
                    exclusions: ExclusionRules::default(),
                }),
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        assert!(shared.lock().expect("lock").config.exclusions.is_empty());
        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn duplicates_monitor_tick_raises_alert_on_new_cluster_with_injectable_clock() {
        let dir = temp_dir("dups-monitor");
        let vault_dir = dir.join("vault");
        let mon = dir.join("mon");
        std::fs::create_dir_all(&mon).expect("mon dir");
        let first = vec![0xABu8; 90_000];
        std::fs::write(mon.join("a.bin"), &first).expect("write a");
        std::fs::write(mon.join("b.bin"), &first).expect("write b");
        let shared = test_shared(&vault_dir);

        // Disabled by default: one-shot refuses.
        let refused = handle_request(
            &Request::DuplicatesMonitorRun {
                force: true,
                now_ms: Some(1_000),
            },
            &shared,
        );
        assert!(!refused.ok, "{refused:?}");
        assert!(
            refused.error.unwrap_or_default().contains("disabled"),
            "disabled error"
        );

        let patch = DuplicatesMonitorPatch {
            enabled: Some(true),
            interval_secs: Some(60),
            paths: Some(vec![mon.clone()]),
            min_file_size: Some(0),
            include_perceptual: Some(false),
            max_files: Some(1_000),
        };
        let reply = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: Some(patch),
                exclusions: None,
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(value["duplicates_monitor"]["enabled"], true, "{value}");
        assert_eq!(value["duplicates_monitor"]["interval_secs"], 60);
        let persisted = DaemonConfig::load(&vault_dir).expect("load config");
        assert!(persisted.duplicates_monitor.enabled);
        assert_eq!(persisted.duplicates_monitor.paths, vec![mon.clone()]);

        // Invalid monitor patches are refused and leave the config as-is.
        let bad = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: Some(DuplicatesMonitorPatch {
                    interval_secs: Some(1),
                    ..DuplicatesMonitorPatch::default()
                }),
                exclusions: None,
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(!bad.ok, "{bad:?}");
        assert!(
            bad.error.unwrap_or_default().contains("at least"),
            "interval validation"
        );
        assert_eq!(
            shared
                .lock()
                .expect("lock")
                .config
                .duplicates_monitor
                .interval_secs,
            60,
            "invalid patch must not mutate config"
        );

        // Baseline tick: due first run, silent, state persisted.
        let t0 = 1_000_000u64;
        let outcome = run_duplicates_monitor_tick(&shared, t0, false).expect("baseline tick");
        assert!(outcome.report.due && outcome.report.ran);
        assert!(outcome.report.first_run, "first run baseline");
        assert_eq!(outcome.report.clusters, 1);
        assert_eq!(outcome.report.new_clusters, 0);
        assert!(outcome.alert.is_none(), "baseline is silent");
        assert!(
            shared.lock().expect("lock").alerts.is_empty(),
            "expected no alerts"
        );

        // Idle tick before the interval: no rescan, no alert.
        let idle = run_duplicates_monitor_tick(&shared, t0 + 59_999, false).expect("idle tick");
        assert!(!idle.report.due && !idle.report.ran);
        assert!(idle.alert.is_none(), "idle tick raises no alert");

        // Duplicate cluster changes (a new pair arrives) -> next due tick
        // raises one DuplicatesFound alert recorded in memory + alerts.json.
        let second = vec![0xCDu8; 70_000];
        std::fs::write(mon.join("c.bin"), &second).expect("write c");
        std::fs::write(mon.join("d.bin"), &second).expect("write d");
        let found = run_duplicates_monitor_tick(&shared, t0 + 60_000, false).expect("due tick");
        assert!(found.report.due && found.report.ran);
        assert!(!found.report.first_run, "baseline established");
        assert_eq!(found.report.clusters, 2);
        assert_eq!(found.report.new_clusters, 1);
        assert_eq!(found.report.bytes_reclaimable, 160_000);
        let alert = found.alert.expect("new cluster alert");
        assert_eq!(alert.kind, AlertKind::DuplicatesFound);
        assert_eq!(alert.details["new_clusters"], 1);
        let alerts = shared.lock().expect("lock").alerts.clone();
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].kind, AlertKind::DuplicatesFound);
        assert!(
            alerts[0].message.contains("1 new duplicate cluster"),
            "{}",
            alerts[0].message
        );
        let persisted_alerts = limnium_core::notify::load_alerts(&vault_dir);
        assert_eq!(persisted_alerts, alerts, "alerts persisted to alerts.json");
        assert!(!alerts[0].message.contains('/'), "paths redacted");

        // IPC parity: injectable clock due/idle, and a forced run with no
        // new clusters does not raise a second alert.
        let ipc_idle = handle_request(
            &Request::DuplicatesMonitorRun {
                force: false,
                now_ms: Some(t0 + 60_001),
            },
            &shared,
        );
        assert!(ipc_idle.ok, "{ipc_idle:?}");
        let value = ipc_idle.result.expect("idle result");
        assert_eq!(value["due"], false, "{value}");
        assert_eq!(value["ran"], false, "{value}");
        let ipc_forced = handle_request(
            &Request::DuplicatesMonitorRun {
                force: true,
                now_ms: Some(t0 + 60_001),
            },
            &shared,
        );
        assert!(ipc_forced.ok, "{ipc_forced:?}");
        let value = ipc_forced.result.expect("forced result");
        assert_eq!(value["due"], true, "{value}");
        assert_eq!(value["new_clusters"], 0, "{value}");
        assert_eq!(
            shared.lock().expect("lock").alerts.len(),
            1,
            "no duplicate alert on a steady forced run"
        );

        // Status exposes the monitor state; files are never deleted.
        let status = handle_status(&shared);
        let value = status.result.expect("status result");
        assert_eq!(value["duplicates_monitor"]["enabled"], true, "{value}");
        assert_eq!(value["duplicates_monitor"]["known_clusters"], 2);
        assert!(
            value["duplicates_monitor"]["last_summary"]["clusters"].is_u64(),
            "{value}"
        );
        assert_eq!(
            std::fs::read(mon.join("a.bin")).expect("a"),
            first,
            "no deletion"
        );
        assert_eq!(
            std::fs::read(mon.join("c.bin")).expect("c"),
            second,
            "no deletion"
        );

        // Disabling persists and refuses further runs.
        let off = handle_request(
            &Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: Some(DuplicatesMonitorPatch {
                    enabled: Some(false),
                    ..DuplicatesMonitorPatch::default()
                }),
                exclusions: None,
                hooks: None,
                export: None,
            },
            &shared,
        );
        assert!(off.ok, "{off:?}");
        assert_eq!(
            off.result.expect("off")["duplicates_monitor"]["enabled"],
            false
        );
        let refused = handle_request(
            &Request::DuplicatesMonitorRun {
                force: true,
                now_ms: Some(t0 + 120_000),
            },
            &shared,
        );
        assert!(!refused.ok, "{refused:?}");

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_wake_decision_honors_manual_pause_and_clock() {
        // Shutdown wins over everything.
        assert_eq!(
            schedule_wake(0, 0, true, false, true),
            ScheduleWake::Shutdown
        );
        // Before the due clock: idle, even while paused.
        assert_eq!(
            schedule_wake(10, 20, false, false, false),
            ScheduleWake::Idle
        );
        assert_eq!(
            schedule_wake(10, 20, false, true, false),
            ScheduleWake::Idle
        );
        // Due on the clock (>=): scheduled run when running, paused when paused.
        assert_eq!(
            schedule_wake(20, 20, false, false, false),
            ScheduleWake::RunScheduled
        );
        assert_eq!(
            schedule_wake(25, 20, false, false, false),
            ScheduleWake::RunScheduled
        );
        assert_eq!(
            schedule_wake(20, 20, false, true, false),
            ScheduleWake::Paused
        );
        // Manual requests (Backup / --once) always run, even early or paused.
        assert_eq!(
            schedule_wake(5, 20, true, true, false),
            ScheduleWake::RunManual
        );
        assert_eq!(
            schedule_wake(20, 20, true, true, false),
            ScheduleWake::RunManual
        );
    }

    #[test]
    fn pause_schedule_ipc_persists_and_status_reflects_paused() {
        let dir = temp_dir("pause-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        assert!(!shared.lock().expect("lock").config.paused);

        let reply = handle_request(
            &Request::PauseSchedule {
                paused: true,
                until_ms: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(value["paused"], true, "{value}");
        assert!(shared.lock().expect("lock").config.paused);
        assert!(
            DaemonConfig::load(&vault_dir).expect("load").paused,
            "paused persists to daemon.json"
        );
        assert_eq!(shared.lock().expect("lock").paused, Some("user"));

        let status = handle_status(&shared);
        let value = status.result.expect("status result");
        assert_eq!(value["schedule_paused"], true, "{value}");
        assert_eq!(value["paused"]["reason"], "user", "{value}");
        let schedule = handle_request(&Request::Schedule, &shared)
            .result
            .expect("schedule result");
        assert_eq!(schedule["paused"], true, "{schedule}");
        // Manual backups remain requestable while paused.
        let backup = handle_request(&Request::Backup { exclusions: None }, &shared);
        assert!(backup.ok, "{backup:?}");
        assert!(shared.lock().expect("lock").backup_requested);

        let reply = handle_request(
            &Request::PauseSchedule {
                paused: false,
                until_ms: None,
            },
            &shared,
        );
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("result");
        assert_eq!(value["paused"], false, "{value}");
        assert!(!shared.lock().expect("lock").config.paused);
        assert!(!DaemonConfig::load(&vault_dir).expect("load").paused);
        assert_eq!(shared.lock().expect("lock").paused, None);
        let status = handle_status(&shared);
        let value = status.result.expect("status result");
        assert_eq!(value["schedule_paused"], false, "{value}");
        assert!(
            value.get("paused").is_none(),
            "resume clears the user paused reason: {value}"
        );

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apfs_snapshot_toggle_updates_daemon_config_and_disk() {
        let dir = temp_dir("apfs-toggle");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        assert!(!shared.lock().expect("lock").config.apfs_snapshot);
        let reply = handle_request(&Request::SetApfsSnapshot { enabled: true }, &shared);
        assert!(reply.ok, "{reply:?}");
        assert!(shared.lock().expect("lock").config.apfs_snapshot);
        let persisted: DaemonConfig = serde_json::from_str(
            &std::fs::read_to_string(vault_dir.join("daemon.json")).expect("daemon.json"),
        )
        .expect("daemon json");
        assert!(persisted.apfs_snapshot);
        let off = handle_request(&Request::SetApfsSnapshot { enabled: false }, &shared);
        assert!(off.ok, "{off:?}");
        assert!(!shared.lock().expect("lock").config.apfs_snapshot);
        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----- AI IPC tests -------------------------------------------------

    struct MockAiState {
        requests: usize,
        status: u16,
        content: String,
        bodies: Vec<serde_json::Value>,
        /// Queued SSE replies (each a list of raw `data: ...` chunks).
        sse_queue: std::collections::VecDeque<Vec<String>>,
    }

    struct MockAi {
        endpoint: String,
        state: Arc<Mutex<MockAiState>>,
    }

    impl MockAi {
        fn start() -> Self {
            use std::net::TcpListener;
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ai");
            let addr = listener.local_addr().expect("mock ai addr");
            let state = Arc::new(Mutex::new(MockAiState {
                requests: 0,
                status: 200,
                content: "{\"ok\":true}".to_string(),
                bodies: Vec::new(),
                sse_queue: std::collections::VecDeque::new(),
            }));
            let thread_state = Arc::clone(&state);
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let state = Arc::clone(&thread_state);
                    std::thread::spawn(move || {
                        let _ = handle_mock_ai(stream, &state);
                    });
                }
            });
            Self {
                endpoint: format!("http://{addr}/v1/chat/completions"),
                state,
            }
        }

        fn endpoint(&self) -> &str {
            &self.endpoint
        }

        fn set_content(&self, content: &str) {
            let mut state = self.state.lock().expect("mock ai state");
            state.status = 200;
            state.content = content.to_string();
        }

        /// Queue an SSE reply for the next request built from payload
        /// events (each becomes `data: <payload>\n\n`; pass `"[DONE]"`
        /// for the terminal sentinel).
        fn queue_sse_events(&self, events: &[&str]) {
            let chunks: Vec<String> = events
                .iter()
                .map(|event| format!("data: {event}\n\n"))
                .collect();
            self.state
                .lock()
                .expect("mock ai state")
                .sse_queue
                .push_back(chunks);
        }

        fn request_count(&self) -> usize {
            self.state.lock().expect("mock ai state").requests
        }

        fn bodies(&self) -> Vec<serde_json::Value> {
            self.state.lock().expect("mock ai state").bodies.clone()
        }
    }

    fn handle_mock_ai(
        stream: std::net::TcpStream,
        state: &Arc<Mutex<MockAiState>>,
    ) -> std::io::Result<()> {
        use std::io::{BufRead, BufReader, Read};
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line)? == 0 {
            return Ok(());
        }
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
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
            reader.read_exact(&mut body)?;
        }
        let body_json = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default();
        let sse_chunks = {
            let mut guard = state.lock().expect("mock ai state");
            guard.requests += 1;
            guard.bodies.push(body_json);
            guard.sse_queue.pop_front()
        };
        let stream = reader.get_mut();
        if let Some(chunks) = sse_chunks {
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )?;
            stream.flush()?;
            for text in chunks {
                stream.write_all(format!("{:x}\r\n{}\r\n", text.len(), text).as_bytes())?;
                stream.flush()?;
            }
            stream.write_all(b"0\r\n\r\n")?;
            return stream.flush();
        }
        let (status, response_body) = {
            let guard = state.lock().expect("mock ai state");
            let completion = serde_json::json!({
                "id": "chatcmpl-daemon-mock",
                "object": "chat.completion",
                "model": "mock-model",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": guard.content},
                    "finish_reason": "stop"
                }],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
            });
            (guard.status, completion.to_string())
        };
        let head = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(response_body.as_bytes())?;
        stream.flush()
    }

    fn ai_config_set(
        endpoint: Option<&str>,
        model: Option<&str>,
        api_key_ref: Option<&str>,
        clear_api_key_ref: bool,
    ) -> Request {
        Request::AiConfigSet {
            endpoint: endpoint.map(str::to_string),
            model: model.map(str::to_string),
            api_key_ref: api_key_ref.map(str::to_string),
            clear_api_key_ref,
            max_output_tokens: None,
            timeout_secs: None,
            input_cost_per_million_usd: None,
            output_cost_per_million_usd: None,
            allow_insecure_http: None,
            json_mode: None,
            max_requests_per_call: None,
            temperature: None,
        }
    }

    fn configure_mock_ai(vault_dir: &Path, shared: &Arc<Mutex<Shared>>, endpoint: &str) {
        let _ = vault_dir;
        let reply = handle_request(
            &ai_config_set(Some(endpoint), Some("mock-model"), None, false),
            shared,
        );
        assert!(reply.ok, "configure mock ai: {reply:?}");
    }

    #[test]
    fn ai_config_get_set_over_ipc_redacts_and_rejects_raw_secrets() {
        let dir = temp_dir("ai-config-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);

        let get = handle_request(&Request::AiConfigGet, &shared);
        assert!(get.ok, "{get:?}");
        let value = get.result.expect("config result");
        assert_eq!(value["configured"], false);
        assert_eq!(value["changed"], false);
        assert_eq!(value["valid"], false);
        assert!(value["validation_error"].is_string(), "{value}");
        assert!(
            value["config_path"]
                .as_str()
                .unwrap_or("")
                .ends_with("ai.json"),
            "{value}"
        );

        let mut set_request = ai_config_set(
            Some("http://127.0.0.1:11434/v1/chat/completions"),
            Some("llama3"),
            Some("env:LIMNIUM_TEST_DAEMON_AI_KEY"),
            false,
        );
        if let Request::AiConfigSet {
            max_output_tokens,
            timeout_secs,
            input_cost_per_million_usd,
            output_cost_per_million_usd,
            json_mode,
            ..
        } = &mut set_request
        {
            *max_output_tokens = Some(512);
            *timeout_secs = Some(30);
            *input_cost_per_million_usd = Some(0.5);
            *output_cost_per_million_usd = Some(1.5);
            *json_mode = Some(false);
        }
        let set = handle_request(&set_request, &shared);
        assert!(set.ok, "{set:?}");
        let value = set.result.expect("set result");
        assert_eq!(value["configured"], true);
        assert_eq!(value["changed"], true);
        assert_eq!(value["valid"], true);
        assert_eq!(value["model"], "llama3");
        assert_eq!(value["api_key_ref"], "env:LIMNIUM_TEST_DAEMON_AI_KEY");
        assert_eq!(value["max_output_tokens"], 512);
        assert_eq!(value["timeout_secs"], 30);
        assert_eq!(value["json_mode"], false);
        assert_eq!(value["input_cost_per_million_usd"], 0.5);
        assert_eq!(value["output_cost_per_million_usd"], 1.5);
        let stored = std::fs::read_to_string(vault_dir.join("ai.json")).expect("ai.json");
        assert!(stored.contains("\"model\": \"llama3\""), "{stored}");
        assert!(
            stored.contains("\"api_key_ref\": \"env:LIMNIUM_TEST_DAEMON_AI_KEY\""),
            "{stored}"
        );

        // Raw secrets are refused and never echoed back.
        let raw = handle_request(
            &ai_config_set(None, None, Some("sk-raw-secret-value"), false),
            &shared,
        );
        assert!(!raw.ok, "raw secret must be refused: {raw:?}");
        let error = raw.error.unwrap_or_default();
        assert!(
            error.contains("env:NAME") && error.contains("file:PATH"),
            "error should explain the reference-only rule: {error}"
        );
        assert!(
            !error.contains("sk-raw-secret-value"),
            "raw secret must not be echoed: {error}"
        );

        let cleared = handle_request(&ai_config_set(None, None, None, true), &shared);
        assert!(cleared.ok, "{cleared:?}");
        let value = cleared.result.expect("clear result");
        assert!(value["api_key_ref"].is_null(), "{value}");
        assert_eq!(value["changed"], true);

        // Invalid patches fail validation without touching ai.json.
        let invalid = handle_request(
            &Request::AiConfigSet {
                endpoint: None,
                model: Some("x".to_string()),
                api_key_ref: None,
                clear_api_key_ref: false,
                max_output_tokens: Some(0),
                timeout_secs: None,
                input_cost_per_million_usd: None,
                output_cost_per_million_usd: None,
                allow_insecure_http: None,
                json_mode: None,
                max_requests_per_call: None,
                temperature: None,
            },
            &shared,
        );
        assert!(!invalid.ok, "max_output_tokens=0 must fail: {invalid:?}");
        let error = invalid.error.unwrap_or_default();
        assert!(error.contains("max_output_tokens"), "{error}");
        let stored = std::fs::read_to_string(vault_dir.join("ai.json")).expect("ai.json");
        assert!(!stored.contains("\"model\": \"x\""), "{stored}");

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ai_test_and_ask_over_ipc_use_mock_endpoint() {
        let dir = temp_dir("ai-test-ask-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        let mock = MockAi::start();
        configure_mock_ai(&vault_dir, &shared, mock.endpoint());

        let dry = handle_request(&Request::AiTest { dry_run: true }, &shared);
        assert!(dry.ok, "{dry:?}");
        let value = dry.result.expect("dry test result");
        assert_eq!(value["dry_run"], true);
        assert_eq!(value["sent"], false);
        assert!(value["preview"].is_object(), "{value}");
        assert_eq!(mock.request_count(), 0, "dry run sends nothing");

        mock.set_content("{\"ok\":true}");
        let live = handle_request(&Request::AiTest { dry_run: false }, &shared);
        assert!(live.ok, "{live:?}");
        let value = live.result.expect("live test result");
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["sent"], true);
        assert_eq!(value["usage"]["total_tokens"], 18);
        assert_eq!(mock.request_count(), 1);

        let space = dir.join("space");
        std::fs::create_dir_all(&space).expect("space dir");
        std::fs::write(space.join("a.txt"), b"hello").expect("write space file");
        mock.set_content("The vault has no snapshots yet.");
        let ask = handle_request(
            &Request::AiAsk {
                question: "summarize my vault".to_string(),
                include_vault: true,
                path: Some(space.display().to_string()),
                dry_run: false,
                history: Vec::new(),
                tools: false,
                stream: false,
            },
            &shared,
        );
        assert!(ask.ok, "{ask:?}");
        let value = ask.result.expect("ask result");
        assert_eq!(value["answer"], "The vault has no snapshots yet.");
        assert_eq!(value["context_included"], true, "{value}");
        assert_eq!(value["sent"], true);
        let sources: Vec<&str> = value["context_sources"]
            .as_array()
            .expect("context sources")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert!(sources.contains(&"vault"), "sources: {sources:?}");
        assert!(
            sources.iter().any(|source| source.starts_with("space:")),
            "sources: {sources:?}"
        );
        assert_eq!(mock.request_count(), 2);

        let dry = handle_request(
            &Request::AiAsk {
                question: "summarize my vault".to_string(),
                include_vault: false,
                path: None,
                dry_run: true,
                history: Vec::new(),
                tools: false,
                stream: false,
            },
            &shared,
        );
        assert!(dry.ok, "{dry:?}");
        let value = dry.result.expect("dry ask result");
        assert_eq!(value["sent"], false);
        assert!(value["preview"].is_object(), "{value}");
        assert_eq!(mock.request_count(), 2, "dry ask sends nothing");

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ai_ask_over_ipc_passes_history_and_tools_to_the_model() {
        let dir = temp_dir("ai-ask-history-tools-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        let mock = MockAi::start();
        configure_mock_ai(&vault_dir, &shared, mock.endpoint());
        mock.set_content("follow-up answer");
        let history = vec![limnium_core::ai::AskHistoryTurn {
            question: "first q".to_string(),
            answer: "first a".to_string(),
        }];
        let ask = handle_request(
            &Request::AiAsk {
                question: "second q".to_string(),
                include_vault: false,
                path: None,
                dry_run: false,
                history,
                tools: false,
                stream: false,
            },
            &shared,
        );
        assert!(ask.ok, "{ask:?}");
        let value = ask.result.expect("ask result");
        assert_eq!(value["answer"], "follow-up answer");
        assert_eq!(value["history_turns"], 1);
        let bodies = mock.bodies();
        let messages = bodies[0]["messages"].as_array().expect("messages");
        assert_eq!(messages.len(), 4);
        assert_eq!(messages[1]["content"], "Question: first q");
        assert_eq!(messages[2]["role"], "assistant");
        assert_eq!(messages[2]["content"], "first a");
        assert_eq!(messages[3]["content"], "Question: second q");
        assert!(bodies[0].get("tools").is_none());

        // Tools pass through the IPC request once the budget allows the loop.
        let raised = handle_request(
            &Request::AiConfigSet {
                endpoint: None,
                model: None,
                api_key_ref: None,
                clear_api_key_ref: false,
                max_output_tokens: None,
                timeout_secs: None,
                input_cost_per_million_usd: None,
                output_cost_per_million_usd: None,
                allow_insecure_http: None,
                json_mode: None,
                max_requests_per_call: Some(2),
                temperature: None,
            },
            &shared,
        );
        assert!(raised.ok, "{raised:?}");
        mock.set_content("tools answer");
        let tools_ask = handle_request(
            &Request::AiAsk {
                question: "tool q".to_string(),
                include_vault: false,
                path: None,
                dry_run: false,
                history: Vec::new(),
                tools: true,
                stream: false,
            },
            &shared,
        );
        assert!(tools_ask.ok, "{tools_ask:?}");
        let value = tools_ask.result.expect("tools result");
        assert_eq!(value["answer"], "tools answer");
        let bodies = mock.bodies();
        let last = bodies.last().expect("last request");
        let tool_names: Vec<&str> = last["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .filter_map(|tool| tool["function"]["name"].as_str())
            .collect();
        assert_eq!(tool_names.len(), 8, "{tool_names:?}");
        for expected in [
            "find_snapshots",
            "search_files",
            "file_versions",
            "snapshot_diff",
            "restore_preview",
        ] {
            assert!(
                tool_names.contains(&expected),
                "{expected} in {tool_names:?}"
            );
        }

        // Dry run with tools previews the schema and sends nothing.
        let before = mock.request_count();
        let dry = handle_request(
            &Request::AiAsk {
                question: "q".to_string(),
                include_vault: false,
                path: None,
                dry_run: true,
                history: Vec::new(),
                tools: true,
                stream: false,
            },
            &shared,
        );
        assert!(dry.ok, "{dry:?}");
        let value = dry.result.expect("dry");
        assert_eq!(value["preview"]["tools"], true);
        assert_eq!(mock.request_count(), before);

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// In-memory stream for driving `handle_connection` directly: reads
    /// from `input`, appends every write to `output`.
    struct MemoryStream {
        input: std::io::Cursor<Vec<u8>>,
        output: Arc<Mutex<Vec<u8>>>,
    }

    impl std::io::Read for MemoryStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.input, buf)
        }
    }

    impl std::io::Write for MemoryStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output
                .lock()
                .expect("output buffer")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn drive_connection(shared: &Arc<Mutex<Shared>>, input: &str) -> Vec<serde_json::Value> {
        let output = Arc::new(Mutex::new(Vec::new()));
        let stream = MemoryStream {
            input: std::io::Cursor::new(input.as_bytes().to_vec()),
            output: Arc::clone(&output),
        };
        handle_connection(stream, shared);
        let text =
            String::from_utf8(output.lock().expect("output buffer").clone()).expect("utf8 frames");
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("frame json"))
            .collect()
    }

    #[test]
    fn ai_ask_streaming_over_connection_writes_delta_then_result_frames_and_continues() {
        let dir = temp_dir("ai-ask-stream-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        let mock = MockAi::start();
        configure_mock_ai(&vault_dir, &shared, mock.endpoint());
        let delta_one = serde_json::json!({
            "model": "mock-model",
            "choices": [{"index": 0, "delta": {"content": "streamed "}}]
        })
        .to_string();
        let delta_two = serde_json::json!({
            "choices": [{"index": 0, "delta": {"content": "answer"}}]
        })
        .to_string();
        mock.queue_sse_events(&[&delta_one, &delta_two, "[DONE]"]);
        let ask = serde_json::json!({
            "cmd": "ai-ask",
            "question": "stream?",
            "include_vault": false,
            "dry_run": false,
            "history": [],
            "tools": false,
            "stream": true
        });
        let frames = drive_connection(&shared, &format!("{ask}\n{{\"cmd\":\"ping\"}}\n"));
        assert_eq!(
            frames.len(),
            4,
            "2 deltas + result + ping reply: {frames:?}"
        );
        assert_eq!(frames[0]["ok"], true);
        assert_eq!(frames[0]["delta"], "streamed ");
        assert_eq!(frames[1]["delta"], "answer");
        assert_eq!(frames[2]["ok"], true);
        assert!(
            frames[2].get("delta").is_none(),
            "final frame has no delta: {}",
            frames[2]
        );
        assert_eq!(frames[2]["result"]["answer"], "streamed answer");
        assert_eq!(frames[2]["result"]["streamed"], true);
        assert_eq!(frames[3]["ok"], true);
        assert_eq!(frames[3]["result"]["pong"], true, "connection continues");
        let bodies = mock.bodies();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["stream"], true);

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ai_ask_streaming_error_frame_and_streamed_tool_loop_over_connection() {
        // Unconfigured endpoint -> one error frame, then the connection
        // keeps serving later requests.
        let dir = temp_dir("ai-ask-stream-error-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        let ask = serde_json::json!({
            "cmd": "ai-ask",
            "question": "q",
            "stream": true
        });
        let frames = drive_connection(&shared, &format!("{ask}\n{{\"cmd\":\"ping\"}}\n"));
        assert_eq!(frames.len(), 2, "{frames:?}");
        assert_eq!(frames[0]["ok"], false);
        assert!(
            frames[0]["error"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "{:?}",
            frames[0]
        );
        assert_eq!(frames[1]["result"]["pong"], true, "connection continues");

        // Streamed tool loop over the connection: two streamed model
        // rounds (tool call then final answer), shared caps/trace.
        let mock = MockAi::start();
        configure_mock_ai(&vault_dir, &shared, mock.endpoint());
        let raised = handle_request(
            &Request::AiConfigSet {
                endpoint: None,
                model: None,
                api_key_ref: None,
                clear_api_key_ref: false,
                max_output_tokens: None,
                timeout_secs: None,
                input_cost_per_million_usd: None,
                output_cost_per_million_usd: None,
                allow_insecure_http: None,
                json_mode: None,
                max_requests_per_call: Some(2),
                temperature: None,
            },
            &shared,
        );
        assert!(raised.ok, "{raised:?}");
        let tool_chunk = serde_json::json!({
            "model": "mock-model",
            "choices": [{"index": 0, "delta": {"tool_calls": [{
                "index": 0,
                "id": "call_ipc",
                "type": "function",
                "function": {"name": "context_overview", "arguments": "{}"}
            }]}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
        })
        .to_string();
        let answer_chunk = serde_json::json!({
            "choices": [{"index": 0, "delta": {"content": "tool done"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
        })
        .to_string();
        mock.queue_sse_events(&[&tool_chunk, "[DONE]"]);
        mock.queue_sse_events(&[&answer_chunk, "[DONE]"]);
        let tool_ask = serde_json::json!({
            "cmd": "ai-ask",
            "question": "tool q",
            "include_vault": true,
            "dry_run": false,
            "history": [],
            "tools": true,
            "stream": true
        });
        let frames = drive_connection(&shared, &format!("{tool_ask}\n"));
        assert_eq!(frames.len(), 2, "1 delta + final result: {frames:?}");
        assert_eq!(frames[0]["delta"], "tool done");
        assert_eq!(frames[1]["ok"], true);
        let result = &frames[1]["result"];
        assert_eq!(result["answer"], "tool done");
        assert_eq!(result["streamed"], true);
        assert_eq!(result["tool_calls"][0]["name"], "context_overview");
        assert!(result["tool_calls"][0].get("error").is_none(), "{result}");
        assert_eq!(result["usage"]["total_tokens"], 21);
        assert!(result["context_included"].as_bool().unwrap_or(false));
        let bodies = mock.bodies();
        assert_eq!(bodies.len(), 2);
        for body in &bodies {
            assert_eq!(body["stream"], true);
            assert_eq!(body["tools"].as_array().map(Vec::len), Some(8));
        }

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ai_duplicates_review_over_ipc_returns_advisory_suggestions() {
        let dir = temp_dir("ai-duplicates-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        let mock = MockAi::start();
        configure_mock_ai(&vault_dir, &shared, mock.endpoint());

        let root = dir.join("live");
        std::fs::create_dir_all(root.join("copy")).expect("live dirs");
        let bytes: Vec<u8> = (0..120_000u32)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        std::fs::write(root.join("a.bin"), &bytes).expect("write a");
        std::fs::write(root.join("copy/b.bin"), &bytes).expect("write b");

        // Compute the exact scan the handler will perform so the mock
        // reply uses the real cluster id and member paths.
        let opts = duplicate_options_from_fields(
            limnium_core::duplicates::DEFAULT_MIN_JACCARD,
            Some(16),
            0,
            None,
            &[],
            false,
            limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
            None,
        )
        .expect("duplicate options");
        let scan =
            limnium_core::duplicates::scan_live_duplicates(std::slice::from_ref(&root), &opts)
                .expect("scan live duplicates");
        let cluster = scan.exact_clusters.first().expect("one exact cluster");
        assert_eq!(cluster.members.len(), 2, "expected a two-member cluster");
        let keep = cluster.members[0].path.clone();
        let delete = cluster.members[1].path.clone();
        let response = serde_json::json!({
            "clusters": [{
                "id": cluster.id,
                "keep": [keep],
                "delete": [delete],
                "confidence": 0.95,
                "reason": "byte-identical copy"
            }]
        });
        mock.set_content(&response.to_string());

        let dry = handle_request(
            &Request::AiDuplicates {
                paths: vec![root.display().to_string()],
                from_snapshots: false,
                include_snapshots: false,
                seqs: Vec::new(),
                min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
                chunk_kb: Some(16),
                min_file_size: 0,
                max_file_size: None,
                extensions: Vec::new(),
                perceptual: false,
                perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
                max_files: None,
                max_clusters: 10,
                max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
                max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
                dry_run: true,
            },
            &shared,
        );
        assert!(dry.ok, "{dry:?}");
        let value = dry.result.expect("dry review result");
        assert_eq!(value["dry_run"], true);
        assert_eq!(value["sent"], false);
        assert_eq!(value["clusters_sent"], 1, "{value}");
        assert!(value["preview"].is_object(), "{value}");
        assert_eq!(mock.request_count(), 0, "dry run sends nothing");

        let live = handle_request(
            &Request::AiDuplicates {
                paths: vec![root.display().to_string()],
                from_snapshots: false,
                include_snapshots: false,
                seqs: Vec::new(),
                min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
                chunk_kb: Some(16),
                min_file_size: 0,
                max_file_size: None,
                extensions: Vec::new(),
                perceptual: false,
                perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
                max_files: None,
                max_clusters: 10,
                max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
                max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
                dry_run: false,
            },
            &shared,
        );
        assert!(live.ok, "{live:?}");
        let value = live.result.expect("live review result");
        assert_eq!(value["sent"], true);
        assert_eq!(value["dry_run"], false);
        let suggestions = value["suggestions"].as_array().expect("suggestions");
        assert_eq!(suggestions.len(), 1, "{value}");
        let suggestion = &suggestions[0];
        assert_eq!(suggestion["cluster_id"], cluster.id);
        assert_eq!(suggestion["kind"], "exact");
        assert_eq!(suggestion["trust"], "exact");
        assert_eq!(suggestion["advisory"], true);
        assert_eq!(suggestion["delete_bytes"], 120_000);
        assert_eq!(mock.request_count(), 1);
        // Nothing was deleted or moved.
        assert!(root.join("a.bin").exists() && root.join("copy/b.bin").exists());

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ai_duplicates_snapshot_only_review_over_ipc_is_advisory() {
        let dir = temp_dir("ai-duplicates-snapshot-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        let mock = MockAi::start();
        configure_mock_ai(&vault_dir, &shared, mock.endpoint());

        let src = dir.join("src");
        std::fs::create_dir_all(src.join("copy")).expect("src dirs");
        let bytes: Vec<u8> = (0..120_000u32)
            .map(|i| (i.wrapping_mul(17) % 251) as u8)
            .collect();
        std::fs::write(src.join("a.bin"), &bytes).expect("write a");
        std::fs::write(src.join("copy/b.bin"), &bytes).expect("write b");
        let vault_arc = vault_arc(&shared).expect("vault arc");
        let snap = vault_arc
            .lock()
            .expect("vault lock")
            .snapshot(&src, "snap-only", &limnium_core::SnapshotOptions::default())
            .expect("snapshot");
        assert_eq!(snap.seq, 1, "one snapshot");

        let opts = duplicate_options_from_fields(
            limnium_core::duplicates::DEFAULT_MIN_JACCARD,
            Some(16),
            0,
            None,
            &[],
            false,
            limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
            None,
        )
        .expect("duplicate options");
        let scan = {
            let guard = vault_arc.lock().expect("vault lock");
            limnium_core::duplicates::scan_duplicates(Some(&*guard), &[], &[], &opts)
                .expect("scan snapshots")
        };
        assert_eq!(scan.snapshots_scanned, vec![1], "snapshot scanned");
        assert!(scan.roots.is_empty(), "no live roots scanned");
        let cluster = scan.exact_clusters.first().expect("one exact cluster");
        assert_eq!(cluster.members.len(), 2, "expected a two-member cluster");
        assert!(
            cluster.members.iter().all(|member| matches!(
                member.origin,
                limnium_core::duplicates::MemberOrigin::Snapshot { seq: 1, .. }
            )),
            "snapshot members only: {:?}",
            cluster.members
        );
        let keep = cluster.members[0].path.clone();
        let delete = cluster.members[1].path.clone();
        mock.set_content(
            &serde_json::json!({
                "clusters": [{
                    "id": cluster.id,
                    "keep": [keep],
                    "delete": [delete],
                    "confidence": 0.9,
                    "reason": "identical snapshot copies"
                }]
            })
            .to_string(),
        );

        // Missing --path and snapshot flags is refused.
        let missing = handle_request(
            &Request::AiDuplicates {
                paths: Vec::new(),
                from_snapshots: false,
                include_snapshots: false,
                seqs: Vec::new(),
                min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
                chunk_kb: Some(16),
                min_file_size: 0,
                max_file_size: None,
                extensions: Vec::new(),
                perceptual: false,
                perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
                max_files: None,
                max_clusters: 10,
                max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
                max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
                dry_run: true,
            },
            &shared,
        );
        assert!(
            !missing.ok,
            "no paths and no snapshot flags fails: {missing:?}"
        );
        assert!(
            missing.error.as_deref().unwrap_or("").contains("--path")
                && missing
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("--from-snapshots"),
            "{:?}",
            missing.error
        );

        // Conflicting live path + snapshot-only flag is refused.
        let conflict = handle_request(
            &Request::AiDuplicates {
                paths: vec![src.display().to_string()],
                from_snapshots: true,
                include_snapshots: false,
                seqs: Vec::new(),
                min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
                chunk_kb: Some(16),
                min_file_size: 0,
                max_file_size: None,
                extensions: Vec::new(),
                perceptual: false,
                perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
                max_files: None,
                max_clusters: 10,
                max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
                max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
                dry_run: true,
            },
            &shared,
        );
        assert!(
            !conflict.ok,
            "snapshot-only plus --path is refused: {conflict:?}"
        );

        // Snapshot-only dry run uses the snapshot scan and sends nothing.
        let dry = handle_request(
            &Request::AiDuplicates {
                paths: Vec::new(),
                from_snapshots: true,
                include_snapshots: false,
                seqs: vec![1],
                min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
                chunk_kb: Some(16),
                min_file_size: 0,
                max_file_size: None,
                extensions: Vec::new(),
                perceptual: false,
                perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
                max_files: None,
                max_clusters: 10,
                max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
                max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
                dry_run: true,
            },
            &shared,
        );
        assert!(dry.ok, "{dry:?}");
        let value = dry.result.expect("snapshot dry review");
        assert_eq!(value["dry_run"], true);
        assert_eq!(value["sent"], false);
        assert_eq!(value["clusters_sent"], 1, "{value}");
        assert!(value["preview"].is_object(), "{value}");
        assert_eq!(mock.request_count(), 0, "dry run sends nothing");

        // Live snapshot-only review returns validated advisory suggestions.
        let live = handle_request(
            &Request::AiDuplicates {
                paths: Vec::new(),
                from_snapshots: true,
                include_snapshots: false,
                seqs: vec![1],
                min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
                chunk_kb: Some(16),
                min_file_size: 0,
                max_file_size: None,
                extensions: Vec::new(),
                perceptual: false,
                perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
                max_files: None,
                max_clusters: 10,
                max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
                max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
                dry_run: false,
            },
            &shared,
        );
        assert!(live.ok, "{live:?}");
        let value = live.result.expect("snapshot live review");
        assert_eq!(value["sent"], true);
        let suggestions = value["suggestions"].as_array().expect("suggestions");
        assert_eq!(suggestions.len(), 1, "{value}");
        let suggestion = &suggestions[0];
        assert_eq!(suggestion["cluster_id"], cluster.id);
        assert_eq!(suggestion["trust"], "exact");
        assert_eq!(suggestion["advisory"], true);
        assert_eq!(mock.request_count(), 1);
        // Snapshot members are immutable; live files and the vault stay intact.
        assert!(
            src.join("a.bin").exists() && src.join("copy/b.bin").exists(),
            "snapshot review never deletes or moves files"
        );
        assert_eq!(
            vault_arc.lock().expect("vault lock").snapshots().len(),
            1,
            "snapshot untouched"
        );

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ai_organize_plan_apply_undo_over_ipc_enforces_confirm_and_tamper_checks() {
        let dir = temp_dir("ai-organize-ipc");
        let vault_dir = dir.join("vault");
        let shared = test_shared(&vault_dir);
        let mock = MockAi::start();
        configure_mock_ai(&vault_dir, &shared, mock.endpoint());

        let root = dir.join("root");
        std::fs::create_dir_all(&root).expect("root dir");
        std::fs::write(root.join("note.txt"), b"notes").expect("write note");

        mock.set_content(
            &serde_json::json!({
                "moves": [{
                    "from": "note.txt",
                    "to": "docs/note.txt",
                    "reason": "text document"
                }]
            })
            .to_string(),
        );

        let dry = handle_request(
            &Request::AiOrganizePlan {
                root: root.display().to_string(),
                max_files: None,
                dry_run: true,
            },
            &shared,
        );
        assert!(dry.ok, "{dry:?}");
        let value = dry.result.expect("dry plan result");
        assert_eq!(value["dry_run"], true);
        assert_eq!(value["sent"], false);
        assert!(value["plan"].is_null(), "{value}");
        assert!(value["preview"].is_object(), "{value}");
        assert_eq!(mock.request_count(), 0, "dry plan sends nothing");

        let plan_reply = handle_request(
            &Request::AiOrganizePlan {
                root: root.display().to_string(),
                max_files: None,
                dry_run: false,
            },
            &shared,
        );
        assert!(plan_reply.ok, "{plan_reply:?}");
        let value = plan_reply.result.expect("plan result");
        assert_eq!(value["sent"], true);
        assert_eq!(value["moves_proposed"], 1, "{value}");
        let plan: limnium_core::organize::OrganizePlan =
            serde_json::from_value(value["plan"].clone()).expect("plan json");
        assert_eq!(plan.moves.len(), 1);
        assert_eq!(plan.moves[0].from, "note.txt");
        assert_eq!(plan.moves[0].to, "docs/note.txt");
        assert_eq!(mock.request_count(), 1);
        assert!(
            root.join("note.txt").exists() && !root.join("docs/note.txt").exists(),
            "planning must never move files"
        );

        // Missing and wrong confirmations are refused without touching files.
        let missing = handle_request(
            &Request::AiOrganizeApply {
                plan: plan.clone(),
                confirm: None,
                no_backup: false,
                tag: None,
                plan_file: None,
            },
            &shared,
        );
        assert!(!missing.ok, "missing confirm must fail: {missing:?}");
        let error = missing.error.unwrap_or_default();
        assert!(
            error.contains("refusing to apply organize plan without confirmation"),
            "{error}"
        );
        let wrong = handle_request(
            &Request::AiOrganizeApply {
                plan: plan.clone(),
                confirm: Some("0000000000000000".to_string()),
                no_backup: false,
                tag: None,
                plan_file: None,
            },
            &shared,
        );
        assert!(!wrong.ok, "wrong confirm must fail: {wrong:?}");
        let error = wrong.error.unwrap_or_default();
        assert!(error.contains("confirmation does not match"), "{error}");
        assert!(
            root.join("note.txt").exists(),
            "refusals leave files untouched"
        );

        // A tampered plan (moves edited under the old plan id) is refused.
        let mut tampered = plan.clone();
        tampered.moves[0].to = "docs/tampered.txt".to_string();
        let tamper = handle_request(
            &Request::AiOrganizeApply {
                plan: tampered,
                confirm: Some(plan.plan_id.clone()),
                no_backup: false,
                tag: None,
                plan_file: None,
            },
            &shared,
        );
        assert!(!tamper.ok, "tampered plan must fail: {tamper:?}");
        let error = tamper.error.unwrap_or_default();
        assert!(error.contains("integrity check failed"), "{error}");
        assert!(
            root.join("note.txt").exists(),
            "tampered plan leaves files untouched"
        );

        // Apply with the exact plan id takes a pre-organize snapshot and journals.
        let applied = handle_request(
            &Request::AiOrganizeApply {
                plan: plan.clone(),
                confirm: Some(plan.plan_id.clone()),
                no_backup: false,
                tag: Some("pre-organize".to_string()),
                plan_file: Some("/tmp/organize-plan.json".to_string()),
            },
            &shared,
        );
        assert!(applied.ok, "{applied:?}");
        let value = applied.result.expect("apply result");
        assert_eq!(value["status"], "applied", "{value}");
        assert_eq!(value["applied"].as_array().map(Vec::len), Some(1));
        assert!(value["backup_seq"].as_u64().is_some(), "{value}");
        assert!(
            value["undo_command"]
                .as_str()
                .unwrap_or("")
                .contains("/tmp/organize-plan.json"),
            "{value}"
        );
        let journal_path = value["journal_path"]
            .as_str()
            .expect("journal path")
            .to_string();
        assert!(
            std::path::Path::new(&journal_path).exists(),
            "journal must exist at {journal_path}"
        );
        assert!(journal_path.starts_with(&vault_dir.display().to_string()));
        assert!(
            root.join("docs/note.txt").exists() && !root.join("note.txt").exists(),
            "apply performs the move"
        );

        // Re-applying while the journal exists is refused.
        let reapply = handle_request(
            &Request::AiOrganizeApply {
                plan: plan.clone(),
                confirm: Some(plan.plan_id.clone()),
                no_backup: false,
                tag: None,
                plan_file: None,
            },
            &shared,
        );
        assert!(!reapply.ok, "re-apply must fail: {reapply:?}");
        let error = reapply.error.unwrap_or_default();
        assert!(error.contains("journal already exists"), "{error}");

        // Undo reverses the journaled move and removes the created directory.
        let undo = handle_request(&Request::AiOrganizeUndo { plan: plan.clone() }, &shared);
        assert!(undo.ok, "{undo:?}");
        let value = undo.result.expect("undo result");
        assert_eq!(value["status"], "undone", "{value}");
        assert_eq!(value["reversed"].as_array().map(Vec::len), Some(1));
        assert_eq!(value["remaining"].as_array().map(Vec::len), Some(0));
        assert!(
            root.join("note.txt").exists() && !root.join("docs/note.txt").exists(),
            "undo restores the original path"
        );
        assert!(
            !root.join("docs").exists(),
            "empty created directory is removed on undo"
        );

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn min_free_space_guardrail_skips_snapshot_and_raises_low_space_alert() {
        let dir = temp_dir("min-free-space");
        let vault_dir = dir.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("vault dir");
        let mut policy = limnium_core::policy::Policy::default();
        policy.guardrails.min_free_space_bytes = Some(u64::MAX / 2);
        policy.save(&vault_dir).expect("policy.json");
        let shared = test_shared(&vault_dir);
        let source = Source {
            path: dir.join("src"),
            tag: "data".to_string(),
            exclusions: limnium_core::exclusions::ExclusionRules::default(),
            hooks: crate::hooks::SourceHooks::default(),
            linux: None,
            windows: None,
        };
        let mut called = false;
        let ok = run_source_snapshot_with(&shared, &source, |_vault, _progress| {
            called = true;
            Err(VaultError::Cancelled)
        });
        assert!(!ok, "snapshot below the free-space floor is skipped");
        assert!(!called, "snapshot closure must not be invoked");
        {
            let state = shared.lock().expect("state");
            assert!(state.in_progress.is_none(), "no in-progress state left");
            let low_space = state
                .alerts
                .iter()
                .find(|alert| alert.kind == AlertKind::LowSpace)
                .expect("low-space alert");
            assert_eq!(
                low_space.details.get("reason").and_then(|v| v.as_str()),
                Some("min_free_space")
            );
            let available = low_space
                .details
                .get("available_bytes")
                .and_then(serde_json::Value::as_u64)
                .expect("available bytes detail");
            assert!(available < u64::MAX / 2);
            assert_eq!(
                low_space
                    .details
                    .get("required_bytes")
                    .and_then(serde_json::Value::as_u64),
                Some(u64::MAX / 2)
            );
            assert_eq!(
                low_space.details.get("tag").and_then(|v| v.as_str()),
                Some("data")
            );
        }
        // Alert persisted through the alert center.
        let persisted = load_alerts(&vault_dir);
        assert!(persisted
            .iter()
            .any(|alert| alert.kind == AlertKind::LowSpace));

        // A tiny floor is met and the snapshot closure runs normally.
        policy.guardrails.min_free_space_bytes = Some(1);
        policy.save(&vault_dir).expect("policy.json");
        {
            let mut state = shared.lock().expect("state");
            state.resolved_policy =
                limnium_core::policy::resolve_policy(&vault_dir).expect("resolve policy");
        }
        let mut ran = false;
        let ok = run_source_snapshot_with(&shared, &source, |_vault, _progress| {
            ran = true;
            Err(VaultError::Cancelled)
        });
        assert!(!ok, "closure returns Cancelled");
        assert!(ran, "tiny floor lets the snapshot closure run");

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_media_plan_and_write_handlers_roundtrip() {
        let dir = temp_dir("recovery-media");
        let vault_dir = dir.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("vault dir");
        let shared = test_shared(&vault_dir);
        let image = dir.join("installer.img");
        let bytes = b"ipc recovery media bytes".repeat(32);
        std::fs::write(&image, &bytes).expect("image");
        let target = dir.join("target.img");
        let plan_reply = handle_request(
            &Request::RecoveryMediaPlan {
                image: image.display().to_string(),
                device: target.display().to_string(),
                kit_to: None,
            },
            &shared,
        );
        assert!(plan_reply.ok, "{plan_reply:?}");
        let plan = plan_reply.result.expect("plan result");
        let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
        assert_eq!(plan["image_bytes"], bytes.len() as u64);
        assert!(
            !target.exists(),
            "planning must never create or touch the target"
        );

        let wrong = handle_request(
            &Request::RecoveryMediaWrite {
                image: image.display().to_string(),
                device: target.display().to_string(),
                kit_to: None,
                confirm: "0000".to_string(),
                verify: true,
                bin_dir: None,
            },
            &shared,
        );
        assert!(!wrong.ok, "wrong plan id must be refused: {wrong:?}");
        assert!(!target.exists());

        let write_reply = handle_request(
            &Request::RecoveryMediaWrite {
                image: image.display().to_string(),
                device: target.display().to_string(),
                kit_to: None,
                confirm: plan_id.clone(),
                verify: true,
                bin_dir: None,
            },
            &shared,
        );
        assert!(write_reply.ok, "{write_reply:?}");
        let report = write_reply.result.expect("report result");
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["verified"], true, "{report}");
        assert_eq!(report["bytes_written"], bytes.len() as u64);
        assert_eq!(report["plan"]["plan_id"], plan_id.as_str());
        assert_eq!(std::fs::read(&target).expect("target"), bytes);

        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
