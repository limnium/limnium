//! Local IPC between clients (`limnium`, the GUI) and `limniumd`:
//! JSON lines over a Unix domain socket (macOS/Linux) or a named
//! pipe (Windows) beside the vault (#25, #55). The `Request`/`Reply`
//! wire format is identical on every platform.

#[cfg(any(unix, windows))]
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Socket file name inside the vault directory (Unix).
pub const SOCKET_FILE: &str = "limniumd.sock";

/// One client request. Versioned by shape: unknown commands fail
/// loudly as `unknown command`, never silently.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Ping,
    Status,
    Backup,
    /// Cancel the daemon's in-flight snapshot, if any (#57).
    CancelBackup,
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
    /// Per-tier stored bytes × the vault's price config → monthly cost
    /// projection (#59), with audit health context.
    Costs,
    /// Merge snapshots into a staging tree under `policy`, writing the
    /// decision report beside it. Losers stay in the vault.
    ConsolidateMerge {
        policy: String,
        to: String,
    },
    /// Run a BLAKE3 drop verification (all drops or a deterministic sample)
    /// and persist the result in `<vault>/health.json` (#6, #26).
    /// With `frames: true`, run the frame-level LMSK v2 audit instead (#58).
    Verify {
        sample: Option<usize>,
        seed: u64,
        #[serde(default)]
        frames: bool,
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

/// FNV-1a 64-bit — the vault identity in the Windows pipe name. Not
/// cryptographic by design: it only has to be deterministic and short,
/// so no crypto dependency is pulled in (#55). Its vectors are tested
/// on every platform (determinism law), hence the targeted allow on
/// the Unix builds that never derive a pipe name.
#[cfg_attr(not(windows), allow(dead_code))]
#[must_use]
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Named pipe for `vault_dir`: `\\.\pipe\limnium-<hash>` where `<hash>`
/// is FNV-1a 64 of the canonicalized lowercased vault path. Daemon and
/// clients derive the same name independently — no pipe file exists on
/// disk, and different vaults never collide (#55).
#[cfg(windows)]
#[must_use]
pub fn pipe_name(vault_dir: &Path) -> String {
    let canonical = std::fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf());
    let lowered = canonical.to_string_lossy().to_lowercase();
    format!(r"\\.\pipe\limnium-{:016x}", fnv1a64(lowered.as_bytes()))
}

/// Serialize one request as a JSON line (newline-terminated).
fn request_line(request: &Request) -> std::io::Result<String> {
    let mut line = serde_json::to_string(request)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    line.push('\n');
    Ok(line)
}

/// Parse one reply line; an empty reply means the daemon hung up.
fn parse_reply(response: &str) -> std::io::Result<Reply> {
    if response.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "daemon closed the connection without a reply",
        ));
    }
    serde_json::from_str(response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// Client side: send one request, read one reply (Unix socket).
#[cfg(unix)]
pub fn call(vault_dir: &Path, request: &Request) -> std::io::Result<Reply> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket_path(vault_dir))?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    let line = request_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response)?;
    parse_reply(&response)
}

/// Client side: send one request, read one reply (named pipe, #55).
#[cfg(windows)]
pub fn call(vault_dir: &Path, request: &Request) -> std::io::Result<Reply> {
    let mut stream = crate::pipe::connect(&pipe_name(vault_dir))?;
    let line = request_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response)?;
    parse_reply(&response)
}

#[cfg(not(any(unix, windows)))]
pub fn call(vault_dir: &Path, _request: &Request) -> std::io::Result<Reply> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "daemon IPC is not available on this platform (socket would be {})",
            socket_path(vault_dir).display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_is_stable_and_spreads() {
        // FNV-1a 64 reference vectors.
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[cfg(windows)]
    #[test]
    fn pipe_name_is_deterministic_per_canonical_vault() {
        let dir = std::env::temp_dir().join(format!("limnium-ipc-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let a = pipe_name(&dir);
        let b = pipe_name(&dir);
        assert_eq!(a, b, "same vault must always map to the same pipe");
        assert!(a.starts_with(r"\\.\pipe\limnium-"));
        // Case-insensitive filesystems: casing of the input must not
        // change the name (canonicalization settles it first).
        let Some(name) = dir.file_name() else {
            return; // unnamed dir: nothing to vary casing on
        };
        let mixed = dir.with_file_name(name.to_string_lossy().to_uppercase());
        let _ = std::fs::create_dir_all(&mixed);
        assert_eq!(pipe_name(&mixed), a, "casing must not change the pipe name");
        let other =
            std::env::temp_dir().join(format!("limnium-ipc-name-other-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&other);
        assert_ne!(pipe_name(&other), a, "different vaults must differ");
        let _ = std::fs::remove_dir_all(&other);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
