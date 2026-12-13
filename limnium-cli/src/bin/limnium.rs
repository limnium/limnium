//! `limnium` — the CLI client. Works standalone (direct vault
//! access) or as a client of `limniumd` when the daemon is running.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use limnium_cli::config::{self, DaemonConfig, Source};
use limnium_cli::fmtutil::fmt_bytes;
use limnium_cli::ipc::{self, Request};
use limnium_core::{SnapshotOptions, Vault};

#[derive(Parser)]
#[command(
    name = "limnium",
    version,
    about = "Limnium — the place of the lake: backup and multi-tier access",
    after_help = "Run `limniumd` to schedule snapshots automatically."
)]
struct Cli {
    /// Vault directory (default: `~/.limnium/vault`, or `$LIMNIUM_VAULT`).
    #[arg(long, global = true, env = "LIMNIUM_VAULT")]
    vault: Option<PathBuf>,

    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Prefer the running daemon over direct vault access.
    #[arg(long, global = true)]
    daemon: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, Subcommand)]
enum DaemonAction {
    /// Install and start the service (launchd on macOS, systemd on Linux).
    Install,
    /// Stop and remove the service.
    Uninstall,
    /// Report whether the service is installed and loaded.
    Status,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the vault if it does not exist.
    Init,
    /// Snapshot a source tree into the vault (incremental; unchanged
    /// files are carried forward without being read).
    Backup {
        /// The tree to protect.
        source: PathBuf,
        /// Label recorded with the snapshot.
        #[arg(long, default_value = "manual")]
        tag: String,
        /// `FastCDC` average chunk size in KiB (default: engine, 256 KiB).
        #[arg(long)]
        chunk_kb: Option<u32>,
    },
    /// List snapshots.
    Snapshots,
    /// Vault status: counts, bytes on disk, the reduction figure.
    Status,
    /// Restore a snapshot (or one subtree) into a destination.
    Restore {
        /// Snapshot sequence number (see `snapshots`).
        seq: u64,
        /// Restore only this subtree.
        #[arg(long)]
        path: Option<String>,
        /// Destination directory.
        #[arg(long)]
        to: PathBuf,
        /// Replace existing files.
        #[arg(long)]
        overwrite: bool,
    },
    /// Prune old snapshots, keeping the newest N.
    Prune {
        #[arg(long, default_value_t = 7)]
        keep_latest: usize,
    },
    /// BLAKE3-verify snapshot drops (all, or a deterministic sample).
    Verify {
        #[arg(long)]
        seq: Option<u64>,
        /// Verify only N sampled drops (seeded, reproducible).
        #[arg(long)]
        sample: Option<usize>,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Install, remove, or inspect the daemon's system service.
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Configure the daemon's schedule (`<vault>/daemon.json`).
    Schedule {
        /// Add/replace this protected source.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Time between snapshots: `90`, `5m`, `15m`, `1h`, `1d`.
        #[arg(long)]
        rpo: Option<String>,
        /// Show the current schedule.
        #[arg(long)]
        list: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let vault_dir = cli.vault.clone().unwrap_or_else(default_vault_dir);
    let json = cli.json;
    let cmd_kind = cmd_kind(&cli.cmd);

    // Daemon-first commands: when the daemon is running, drive it.
    if cli.daemon && !matches!(cli.cmd, Cmd::Init | Cmd::Schedule { .. }) {
        return run_via_daemon(&vault_dir, &cli.cmd);
    }

    let result = match cli.cmd {
        Cmd::Init => init_vault(&vault_dir),
        Cmd::Backup {
            source,
            tag,
            chunk_kb,
        } => {
            let opts = SnapshotOptions {
                avg_chunk_size: chunk_kb.map(|kb| kb * 1_024),
                ..SnapshotOptions::default()
            };
            with_vault(&vault_dir, |vault| -> CmdResult {
                vault
                    .snapshot(&source, &tag, &opts)
                    .map(|entry| serde_json::to_value(&entry).expect("entry serializes"))
            })
        }
        Cmd::Snapshots => with_vault(&vault_dir, |vault| -> CmdResult {
            serde_json::to_value(vault.snapshots())
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        Cmd::Status => with_vault(&vault_dir, |vault| -> CmdResult {
            serde_json::to_value(vault.status()?)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        Cmd::Restore {
            seq,
            path,
            to,
            overwrite,
        } => with_vault(&vault_dir, |vault| -> CmdResult {
            let report = vault.restore(seq, path.as_deref(), &to, overwrite)?;
            serde_json::to_value(&report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        Cmd::Prune { keep_latest } => with_vault(&vault_dir, |vault| -> CmdResult {
            let report = vault.prune_keep_latest(keep_latest)?;
            serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        Cmd::Verify { seq, sample, seed } => with_vault(&vault_dir, |vault| -> CmdResult {
            let (verified, failed, bytes) = vault.verify(seq, sample.map(|c| (seed, c)))?;
            Ok(serde_json::json!({
                "snapshot": seq,
                "verified": verified,
                "failed": failed,
                "plaintext_bytes": bytes,
            }))
        }),
        Cmd::Schedule { source, rpo, list } => schedule(&vault_dir, source, rpo, list),
        Cmd::Daemon { action } => daemon_service(&vault_dir, action),
    };

    match result {
        Ok(value) => {
            if json {
                println!("{value}");
            } else {
                print_human(cmd_kind, &value);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": e.to_string()})
                );
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run_via_daemon(vault_dir: &Path, cmd: &Cmd) -> std::process::ExitCode {
    let request = match cmd {
        Cmd::Status => Request::Status,
        Cmd::Backup { .. } => Request::Backup,
        Cmd::Snapshots => Request::Snapshots,
        _ => Request::Ping,
    };
    match ipc::call(vault_dir, &request) {
        Ok(reply) if reply.ok => {
            println!(
                "{}",
                reply.result.unwrap_or(serde_json::json!({"ok": true}))
            );
            std::process::ExitCode::SUCCESS
        }
        Ok(reply) => {
            eprintln!("daemon error: {}", reply.error.unwrap_or_default());
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("error: daemon not reachable ({e}); retrying without --daemon");
            std::process::ExitCode::FAILURE
        }
    }
}

type CmdResult = Result<serde_json::Value, limnium_core::VaultError>;

fn with_vault(vault_dir: &Path, f: impl FnOnce(&mut Vault) -> CmdResult) -> CmdResult {
    let mut vault = Vault::open(vault_dir)?;
    let value = f(&mut vault)?;
    vault.checkpoint()?;
    Ok(value)
}

fn init_vault(vault_dir: &Path) -> CmdResult {
    let vault = Vault::open(vault_dir)?;
    Ok(serde_json::json!({
        "dir": vault.dir().to_string_lossy(),
        "snapshots": vault.snapshots().len(),
    }))
}

fn schedule(
    vault_dir: &Path,
    source: Option<PathBuf>,
    rpo: Option<String>,
    list: bool,
) -> CmdResult {
    Vault::open(vault_dir)?;
    let mut cfg = DaemonConfig::load(vault_dir)?;
    let show = list || (source.is_none() && rpo.is_none());
    if let Some(src) = source {
        let canonical = std::fs::canonicalize(&src).unwrap_or(src);
        let tag = canonical
            .file_name()
            .map_or_else(|| "auto".to_string(), |n| n.to_string_lossy().to_string());
        let entry = Source {
            path: canonical,
            tag,
        };
        if let Some(existing) = cfg.sources.iter_mut().find(|s| s.path == entry.path) {
            existing.tag = entry.tag;
        } else {
            cfg.sources.push(entry);
        }
    }
    if let Some(rpo_text) = rpo {
        cfg.set_rpo(config::parse_rpo(&rpo_text)?);
    }
    cfg.save(vault_dir)?;
    if show {
        let value = serde_json::to_value(&cfg)
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
        return Ok(value);
    }
    Ok(serde_json::json!({
        "sources": cfg.sources.len(),
        "rpo_secs": cfg.rpo_secs,
    }))
}

fn daemon_service(vault_dir: &Path, action: DaemonAction) -> CmdResult {
    let service = limnium_cli::service::Service::detect();
    let message = match action {
        DaemonAction::Install => {
            let exe = std::env::current_exe()?;
            service.install(&exe, vault_dir)?
        }
        DaemonAction::Uninstall => service.uninstall()?,
        DaemonAction::Status => {
            let (installed, state) = service.status();
            format!(
                "service {}: {}",
                if installed {
                    "installed"
                } else {
                    "not installed"
                },
                state
            )
        }
    };
    Ok(serde_json::json!({"message": message}))
}

fn default_vault_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from("limnium.vault"),
        |home| Path::new(&home).join(".limnium").join("vault"),
    )
}

fn print_human(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "init" => {
            println!("vault ready at {}", value["dir"].as_str().unwrap_or("?"));
        }
        "backup" => {
            println!(
                "snapshot #{} · tag {} · {} files · +{} new drops · {} logical · {} ms",
                value["seq"],
                value["tag"].as_str().unwrap_or("?"),
                value["regular_files"],
                value["new_drops"],
                fmt_bytes(value["logical_bytes"].as_u64().unwrap_or(0)),
                value["duration_ms"],
            );
        }
        "snapshots" => print_snapshot_table(value),
        "status" => print_status(value),
        other => print_report(other, value),
    }
    let _ = std::io::stdout().flush();
}

fn print_snapshot_table(value: &serde_json::Value) {
    let Some(list) = value.as_array() else {
        return;
    };
    println!(
        "{:<4} {:<20} {:<10} {:>7} {:>12} {:>10}",
        "#", "created", "tag", "files", "logical", "new drops"
    );
    for entry in list {
        println!(
            "{:<4} {:<20} {:<10} {:>7} {:>12} {:>10}",
            entry["seq"],
            limnium_cli::fmtutil::fmt_time(entry["created_ms"].as_u64().unwrap_or(0)),
            entry["tag"].as_str().unwrap_or("?"),
            entry["regular_files"],
            fmt_bytes(entry["logical_bytes"].as_u64().unwrap_or(0)),
            entry["new_drops"],
        );
    }
}

fn print_status(value: &serde_json::Value) {
    println!(
        "vault {} · {} snapshots · {} slabs · {} on disk",
        value["dir"].as_str().unwrap_or("?"),
        value["snapshots"],
        value["slabs"],
        fmt_bytes(value["slab_bytes"].as_u64().unwrap_or(0)),
    );
    let latest = &value["latest"];
    if !latest.is_object() {
        return;
    }
    let logical = latest["logical_bytes"].as_u64().unwrap_or(0);
    let stored = value["slab_bytes"].as_u64().unwrap_or(0);
    let ratio = stored
        .checked_sub(0)
        .filter(|s| *s > 0)
        .map_or_else(String::new, |_| {
            format!(" ({:.1}×)", logical as f64 / stored as f64)
        });
    println!(
        "latest #{} ({}) · {} files · {} logical · {} stored on disk{ratio}",
        latest["seq"],
        latest["tag"].as_str().unwrap_or("?"),
        latest["regular_files"],
        fmt_bytes(logical),
        fmt_bytes(stored),
    );
}

fn print_report(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "restore" => {
            let skipped = value["skipped"].as_array().map_or(0, Vec::len);
            println!(
                "restored {} files ({}) · {} skipped",
                value["files"],
                fmt_bytes(value["bytes"].as_u64().unwrap_or(0)),
                skipped,
            );
        }
        "prune" => {
            println!(
                "pruned {} snapshots · reclaimed {} · {} drops, {} slabs removed",
                value["pruned_snapshots"],
                fmt_bytes(value["reclaimed_bytes"].as_u64().unwrap_or(0)),
                value["dead_drops"],
                value["dead_slabs"],
            );
        }
        "verify" => {
            let failed = value["failed"].as_array().map_or(0, Vec::len);
            println!(
                "verified {} drops ({}) · {} failed",
                value["verified"],
                fmt_bytes(value["plaintext_bytes"].as_u64().unwrap_or(0)),
                failed,
            );
        }
        "daemon" => {
            println!("{}", value["message"].as_str().unwrap_or("?"));
        }
        "schedule" => {
            let Some(sources) = value["sources"].as_array() else {
                return;
            };
            println!(
                "schedule: every {} s, {} source(s)",
                value["rpo_secs"],
                sources.len()
            );
            for source in sources {
                println!(
                    "  · {} (tag {})",
                    source["path"].as_str().unwrap_or("?"),
                    source["tag"].as_str().unwrap_or("?")
                );
            }
        }
        _ => {}
    }
}

fn cmd_kind(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::Init => "init",
        Cmd::Backup { .. } => "backup",
        Cmd::Snapshots => "snapshots",
        Cmd::Status => "status",
        Cmd::Restore { .. } => "restore",
        Cmd::Prune { .. } => "prune",
        Cmd::Verify { .. } => "verify",
        Cmd::Schedule { .. } => "schedule",
        Cmd::Daemon { .. } => "daemon",
    }
}
