//! `limniumd` — the resident daemon. Thin shell over
//! `limnium_cli::daemon`: parses arguments, resolves the vault
//! directory, runs until `Shutdown` (or `--once`).

use std::process::ExitCode;

use clap::Parser;
use limnium_cli::config;
use limnium_cli::daemon::{self, Options};

#[derive(Parser)]
#[allow(clippy::struct_excessive_bools)] // independent CLI flags
#[command(
    name = "limniumd",
    version,
    about = "Limnium resident daemon — schedules, event journals, local IPC"
)]
struct Args {
    /// Vault directory (default: `~/.limnium/vault`, or `$LIMNIUM_VAULT`).
    #[arg(long, env = "LIMNIUM_VAULT")]
    vault: Option<std::path::PathBuf>,

    /// RPO override, e.g. `5m`, `15m`, `1h` (default: daemon.json).
    #[arg(long)]
    rpo: Option<String>,

    /// Protected source (repeatable; merged into daemon.json).
    #[arg(long)]
    source: Vec<std::path::PathBuf>,

    /// Record the OS event journal between snapshots (`watch` build).
    #[arg(long)]
    watch: bool,

    /// Snapshot every source once, then exit (cron/launchd mode).
    #[arg(long)]
    once: bool,

    /// X25519 recipient identity for an encrypted vault (overrides
    /// `daemon.json`'s `identity_key`, or `$LIMNIUM_IDENTITY`).
    #[arg(long, env = "LIMNIUM_IDENTITY")]
    identity: Option<std::path::PathBuf>,

    /// Launched by the Windows service control manager (the registered
    /// binPath carries this flag, #55). On Windows this runs the SCM
    /// dispatcher handshake (`StartServiceCtrlDispatcher`, #165) so
    /// `sc query` reports RUNNING; when the process was not started by
    /// the SCM (for example run by hand from a terminal) the flag is a
    /// no-op and the ordinary foreground daemon loop runs. Ignored on
    /// other platforms.
    #[arg(long)]
    service_run: bool,

    /// Shared multi-host vault mode (#7): coordinate snapshots with
    /// other hosts writing into the same vault via the engine CAS.
    /// The daemon still owns this host's schedule and local IPC.
    #[arg(long)]
    multi_host: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let vault_dir = args.vault.unwrap_or_else(config::default_vault_dir);
    let rpo = args
        .rpo
        .as_deref()
        .map(|text| match config::parse_rpo(text) {
            Ok(secs) => secs,
            Err(e) => {
                eprintln!("limniumd: {e}");
                std::process::exit(2);
            }
        });
    let options = Options {
        vault: vault_dir,
        rpo_override: rpo,
        sources: args.source,
        watch: args.watch,
        once: args.once,
        multi_host: args.multi_host,
        identity: args.identity,
    };
    // Windows service launches (#165): `--service-run` enters the SCM
    // dispatcher handshake. `run_service` returns `None` when the
    // process was not started by the SCM (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT),
    // in which case the daemon runs in the foreground exactly as before.
    #[cfg(target_os = "windows")]
    let code = if args.service_run {
        limnium_cli::service::run_service(&options).unwrap_or_else(|| daemon::run(&options))
    } else {
        daemon::run(&options)
    };
    #[cfg(not(target_os = "windows"))]
    let code = {
        let _ = args.service_run;
        daemon::run(&options)
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}
