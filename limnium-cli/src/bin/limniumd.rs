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
    /// binPath carries this flag, #55). The daemon loop is identical;
    /// the flag marks SCM launch so the future SCM handshake (see
    /// `service.rs`'s documented tradeoff) can key off it.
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
    // The service-run marker changes nothing today (see the arg doc).
    let _ = args.service_run;
    let code = daemon::run(&Options {
        vault: vault_dir,
        rpo_override: rpo,
        sources: args.source,
        watch: args.watch,
        once: args.once,
        multi_host: args.multi_host,
        identity: args.identity,
    });
    ExitCode::from(code.clamp(0, 255) as u8)
}
