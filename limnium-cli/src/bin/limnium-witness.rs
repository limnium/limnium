//! `limnium-witness`: pure-Rust append-only transparency witness server
//! for Limnium catalog anchors (#216).
//!
//! Serves the CT-style Merkle log described in
//! [`limnium_cli::witness_server`]. Point `limnium anchor witness --url`
//! at it to record receipts, and `limnium anchor verify --witness
//! <url|dir>` at it (or at a synced copy of `--data`) to detect
//! rollbacks and split views.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "limnium-witness",
    version,
    about = "Append-only transparency witness for Limnium catalog anchors (#216): CT-style Merkle log, signed tree heads, and consistency proofs over HTTP (GET /sth, GET /consistency?first=N&second=M, POST /submit, GET /info)"
)]
struct Cli {
    /// Bind address (default loopback; put TLS in front for remote use).
    #[arg(long, default_value = "127.0.0.1:7879")]
    bind: String,
    /// Witness data directory (created on first use; holds witness.key,
    /// leaves.json, and witness.json).
    #[arg(long)]
    data: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match limnium_cli::witness_server::serve_blocking(&cli.data, &cli.bind) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
