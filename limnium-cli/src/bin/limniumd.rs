//! `limniumd` — the resident daemon. Thin shell over
//! `limnium_cli::daemon`: parses arguments, resolves the vault
//! directory, runs until `Shutdown` (or `--once`).

use std::process::ExitCode;

/// Return large snapshot buffers to the OS immediately so bounded batch
/// backups keep process RSS near the live batch working set.
#[global_allocator]
static GLOBAL_ALLOCATOR: limnium_core::MmapLargeAllocator = limnium_core::MmapLargeAllocator;

use clap::Parser;
use limnium_cli::config;
use limnium_cli::daemon::{self, CliArgs, Options};

fn main() -> ExitCode {
    let args = CliArgs::parse();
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
    let metrics_listen = match args.metrics_listen.as_deref() {
        Some(spec) => match limnium_cli::metrics::parse_listen(spec) {
            Ok(addr) => Some(addr),
            Err(error) => {
                eprintln!("limniumd: {error}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let options = Options {
        vault: vault_dir,
        rpo_override: rpo,
        sources: args.source,
        watch: args.watch,
        once: args.once,
        multi_host: args.multi_host,
        identity: args.identity,
        metrics_listen,
        metrics_token: args.metrics_token,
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
