//! Local IPC between clients (`limnium`, the GUI) and `limniumd`:
//! JSON lines over a Unix domain socket beside the vault (#25).

#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Socket file name inside the vault directory.
pub const SOCKET_FILE: &str = "limniumd.sock";

/// One client request. Versioned by shape: unknown commands fail
/// loudly as `unknown command`, never silently.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Ping,
    Status,
    Backup,
    Snapshots,
    /// The nested file tree of a snapshot (GUI explorer).
    Tree {
        seq: u64,
    },
    /// Every recorded revision of one path across snapshots.
    FileVersions {
        path: String,
    },
    /// Restore a snapshot (or `--path` subtree) into `to`.
    Restore {
        seq: u64,
        path: Option<String>,
        to: String,
        overwrite: bool,
    },
    /// Exact-duplicate and near-duplicate clustering across snapshots
    /// (GUI Review screen; pure vault read).
    Analyze {
        seqs: Vec<u64>,
        min_jaccard: f64,
    },
    /// Recover original paths for a recovered snapshot from oracle
    /// snapshots (GUI Review summary; pure vault read).
    Reconstruct {
        recovered: u64,
        oracles: Vec<u64>,
        min_jaccard: f64,
    },
    /// Flat listing of a snapshot for the GUI restore browser.
    RestoreListing {
        seq: u64,
    },
    /// Merge snapshots into a staging tree under `policy`, writing the
    /// decision report beside it. Losers stay in the vault.
    ConsolidateMerge {
        policy: String,
        to: String,
    },
    /// Run a BLAKE3 drop verification (all drops or a deterministic sample)
    /// and persist the result in `<vault>/health.json` (#6, #26).
    Verify {
        sample: Option<usize>,
        seed: u64,
    },
    Shutdown,
}

/// One daemon reply.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Reply {
    pub fn ok(value: Value) -> Self {
        Self {
            ok: true,
            result: Some(value),
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(message.into()),
        }
    }
}

#[must_use]
pub fn socket_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(SOCKET_FILE)
}

/// Client side: send one request, read one reply.
#[cfg(unix)]
pub fn call(vault_dir: &Path, request: &Request) -> std::io::Result<Reply> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket_path(vault_dir))?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    let mut line = serde_json::to_string(request)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response)?;
    if response.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "daemon closed the connection without a reply",
        ));
    }
    serde_json::from_str(&response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

#[cfg(not(unix))]
pub fn call(vault_dir: &Path, _request: &Request) -> std::io::Result<Reply> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "daemon IPC is not available on this platform (socket would be {})",
            socket_path(vault_dir).display()
        ),
    ))
}
