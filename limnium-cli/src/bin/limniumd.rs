//! `limniumd` — the resident daemon. Thin shell over
//! `limnium_cli::daemon`: parses arguments, resolves the vault
//! directory, runs until `Shutdown` (or `--once`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use limnium_cli::daemon::{self, Options};

#[derive(Parser)]
#[command(
    name = "limniumd",
    version,
    about = "Limnium resident daemon — schedules, event journals, local IPC"
)]
struct Args {
    /// Vault directory (default: `~/.limnium/vault`, or `$LIMNIUM_VAULT`).
    #[arg(long, env = "LIMNIUM_VAULT")]
    vault: Option<PathBuf>,

    /// RPO override, e.g. `5m`, `15m`, `1h` (default: daemon.json).
    #[arg(long)]
    rpo: Option<String>,

    /// Protected source (repeatable; merged into daemon.json).
    #[arg(long)]
    source: Vec<PathBuf>,

    /// Record the OS event journal between snapshots (`watch` build).
    #[arg(long)]
    watch: bool,

    /// Snapshot every source once, then exit (cron/launchd mode).
    #[arg(long)]
    once: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let vault_dir = args.vault.clone().unwrap_or_else(default_vault_dir);
    let rpo = args
        .rpo
        .as_deref()
        .map(|text| match limnium_cli::config::parse_rpo(text) {
            Ok(secs) => secs,
            Err(e) => {
                eprintln!("limniumd: {e}");
                std::process::exit(2);
            }
        });
    let code = daemon::run(&Options {
        vault: vault_dir,
        rpo_override: rpo,
        sources: args.source,
        watch: args.watch,
        once: args.once,
    });
    ExitCode::from(code.clamp(0, 255) as u8)
}

fn default_vault_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from("limnium.vault"),
        |home| Path::new(&home).join(".limnium").join("vault"),
    )
}
