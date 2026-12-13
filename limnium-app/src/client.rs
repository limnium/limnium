//! Client selection: the real daemon over its IPC socket, with the
//! sample-data client as the offline fallback.

use std::path::{Path, PathBuf};

use limnium_cli::ipc::{self, Request};
use limnium_core::{FileNode, FileVersion, SnapshotEntry};

use crate::model::{
    Costs, MockClient, RestoreListing, ReviewCluster, ReviewSummary, VaultClient, VaultStatus,
};

/// Client backed by a running `limniumd`. Screen data that the daemon
/// does not serve yet (review, costs, restore listings) falls through
/// to the sample fixtures, clearly labeled in the UI.
pub struct DaemonClient {
    vault: PathBuf,
    mock: MockClient,
}

impl DaemonClient {
    /// Connect to the daemon for `vault`, if one is running.
    #[must_use]
    pub fn connect(vault: &Path) -> Option<Self> {
        #[cfg(unix)]
        if ipc::call(vault, &Request::Ping).is_ok() {
            return Some(Self {
                vault: vault.to_path_buf(),
                mock: MockClient,
            });
        }
        #[cfg(not(unix))]
        let _ = vault;
        None
    }

    #[cfg(unix)]
    fn call(&self, request: &Request) -> Option<serde_json::Value> {
        ipc::call(&self.vault, request)
            .ok()
            .filter(|r| r.ok)
            .and_then(|r| r.result)
    }
}

impl VaultClient for DaemonClient {
    fn status(&self) -> VaultStatus {
        #[cfg(unix)]
        if let Some(value) = self.call(&Request::Status) {
            let dir = value["dir"].as_str().unwrap_or("").to_string();
            let latest = &value["latest"];
            let created_ms = latest["created_ms"].as_u64().unwrap_or(0);
            let rpo_secs = value["rpo_secs"].as_u64().unwrap_or(300);
            let now_ms = limnium_core::now_ms();
            let elapsed = now_ms.saturating_sub(created_ms) / 1_000;
            return VaultStatus {
                name: std::path::Path::new(&dir)
                    .file_name()
                    .map_or_else(|| dir.clone(), |n| n.to_string_lossy().to_string()),
                protected: true,
                rpo_secs,
                last_snapshot_secs_ago: elapsed,
                next_snapshot_secs: rpo_secs.saturating_sub(elapsed),
                logical_bytes: latest["logical_bytes"].as_u64().unwrap_or(0),
                stored_bytes: value["slab_bytes"].as_u64().unwrap_or(0),
                // Health tracking (scrub/audit/redundancy) lands with
                // #6/#22; until then the GUI shows assumed-good values.
                scrub_coverage: 1.0,
                audit_hours_ago: 0,
                redundancy_ok: true,
            };
        }
        self.mock.status()
    }

    fn snapshots(&self) -> Vec<SnapshotEntry> {
        #[cfg(unix)]
        if let Some(value) = self.call(&Request::Snapshots) {
            if let Ok(list) = serde_json::from_value(value) {
                return list;
            }
        }
        Vec::new()
    }

    fn file_versions(&self, path: &str) -> Vec<FileVersion> {
        #[cfg(unix)]
        if let Some(value) = self.call(&Request::FileVersions {
            path: path.to_string(),
        }) {
            if let Ok(versions) = serde_json::from_value(value) {
                return versions;
            }
        }
        Vec::new()
    }

    fn snapshot_tree(&self) -> FileNode {
        #[cfg(unix)]
        {
            let latest = self.snapshots().last().map_or(0, |s| s.seq);
            if let Some(value) = self.call(&Request::Tree { seq: latest }) {
                if let Ok(tree) = serde_json::from_value(value) {
                    return tree;
                }
            }
        }
        FileNode {
            label: "(no snapshots)".to_string(),
            size: 0,
            kind: limnium_core::NodeKind::Dir,
            carried_ratio: 0.0,
            children: Vec::new(),
        }
    }

    fn review_summary(&self) -> ReviewSummary {
        self.mock.review_summary()
    }

    fn review_clusters(&self) -> Vec<ReviewCluster> {
        self.mock.review_clusters()
    }

    fn costs(&self) -> Costs {
        self.mock.costs()
    }

    fn restore_listing(&self, snapshot_id: u64) -> RestoreListing {
        self.mock.restore_listing(snapshot_id)
    }

    fn restore(&self, seq: u64, path: Option<&str>, to: &Path, overwrite: bool) -> Option<String> {
        #[cfg(unix)]
        {
            let request = Request::Restore {
                seq,
                path: path.map(std::string::ToString::to_string),
                to: to.to_string_lossy().to_string(),
                overwrite,
            };
            let reply = ipc::call(&self.vault, &request).ok()?;
            if reply.ok {
                let files = reply
                    .result
                    .as_ref()
                    .and_then(|v| v["files"].as_u64())
                    .unwrap_or(0);
                Some(format!("restored {files} files to {}", to.display()))
            } else {
                Some(format!(
                    "restore failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ))
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (seq, path, to, overwrite);
            None
        }
    }

    fn offline(&self) -> bool {
        false
    }
}

/// The default vault directory: `$LIMNIUM_VAULT` or `~/.limnium/vault`.
#[must_use]
pub fn default_vault_dir() -> PathBuf {
    std::env::var_os("LIMNIUM_VAULT")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| Path::new(&home).join(".limnium").join("vault"))
        })
        .unwrap_or_else(|| PathBuf::from("limnium.vault"))
}

/// Prefer the daemon; fall back to sample data when it is unreachable.
#[must_use]
pub fn pick() -> (Box<dyn VaultClient>, bool) {
    let vault = default_vault_dir();
    if let Some(client) = DaemonClient::connect(&vault) {
        return (Box::new(client), false);
    }
    (Box::new(MockClient), true)
}
