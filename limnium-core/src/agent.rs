//! `limnium agent` — push mode (#30): snapshot a source locally into
//! a staging vault (the offline queue) and push new slabs plus thin
//! manifests to a `limnium serve` endpoint.
//!
//! The staging vault is an ordinary Limnium vault: snapshots queue
//! locally and drain on the next run (idempotent — slabs and manifests
//! are content-addressed, so a retried upload of the same bytes is a
//! 200, while the server refuses any overwrite with different bytes).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::VaultIndex;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::http::{ClientTlsOptions, HttpClient};
use crate::ratelimit::{RateLimitConfig, RateLimiter};
use crate::restore::drop_universe;
use crate::serve::CatalogReply;
use crate::vault::{parse_manifest, SnapshotEntry, SnapshotOptions, Vault};

/// One agent run's inputs.
#[derive(Clone, Debug)]
pub struct AgentOptions {
    /// Serve endpoint (`http://` or `https://` host:port).
    pub remote: String,
    /// Source tree to snapshot and push.
    pub source: PathBuf,
    /// Local staging vault (the offline queue).
    pub staging: PathBuf,
    /// Bearer token for the serve endpoint.
    pub token: Option<String>,
    /// Tag recorded with the snapshot.
    pub tag: String,
    /// Snapshot knobs (engine defaults otherwise).
    pub snapshot_options: SnapshotOptions,
    /// Upload/download bandwidth limits and pause windows for the
    /// pushes (#97); default unlimited.
    pub limits: RateLimitConfig,
    /// Client TLS options for an `https://` serve endpoint: optional
    /// private/enterprise CA trust anchors and/or an mTLS client
    /// certificate/key pair.
    pub tls: ClientTlsOptions,
}

/// What one agent run did.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentReport {
    pub remote: String,
    pub staging: String,
    pub latest_seq: Option<u64>,
    pub latest_manifest: String,
    pub total_manifests: u64,
    pub pushed_manifests: u64,
    pub skipped_manifests: u64,
    pub uploaded_slabs: u64,
    pub uploaded_bytes: u64,
}

/// Snapshot the source into the staging vault and push every manifest
/// the server does not have yet (slabs first, manifest last).
///
/// # Errors
///
/// Returns [`VaultError`] on snapshot, network, protocol, or
/// integrity failures. A failed push leaves the snapshot queued in
/// the staging vault for the next run.
pub fn run_agent(opts: &AgentOptions) -> Result<AgentReport> {
    fs::create_dir_all(&opts.staging)?;
    let mut vault = Vault::open(&opts.staging)?;
    let _snapshot = vault.snapshot(&opts.source, &opts.tag, &opts.snapshot_options)?;
    vault.checkpoint()?;
    let entries: Vec<SnapshotEntry> = vault.snapshots().to_vec();
    let mut manifests: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());
    for entry in &entries {
        manifests.push((entry.manifest.clone(), vault.manifest_bytes(entry.seq)?));
    }
    drop(vault);

    let index_bytes = fs::read(opts.staging.join("vault.idx"))?;
    let index = VaultIndex::deserialize(&index_bytes)?;

    let limiter = std::sync::Arc::new(RateLimiter::from_config(&opts.limits)?);
    let client = HttpClient::new_with_tls(&opts.remote, opts.token.clone(), &opts.tls)?
        .with_limiter(limiter);
    let existing = fetch_catalog(&client)?;

    let mut report = AgentReport {
        remote: opts.remote.clone(),
        staging: opts.staging.to_string_lossy().to_string(),
        latest_seq: entries.last().map(|e| e.seq),
        latest_manifest: entries
            .last()
            .map(|e| e.manifest.clone())
            .unwrap_or_default(),
        total_manifests: manifests.len() as u64,
        ..AgentReport::default()
    };

    let mut uploaded_slabs: BTreeSet<String> = BTreeSet::new();
    for (name, bytes) in &manifests {
        if existing.contains(name) {
            report.skipped_manifests += 1;
            continue;
        }
        push_manifest(
            &opts.staging,
            &client,
            &index,
            name,
            bytes,
            &mut uploaded_slabs,
            &mut report,
        )?;
    }
    Ok(report)
}

#[derive(Deserialize)]
struct CatalogFile {
    #[serde(default)]
    snapshots: Vec<SnapshotEntry>,
}

/// Push an existing local vault's slabs and manifests to a `limnium
/// serve` endpoint without snapshotting (scheduled serve-target sync,
/// #93). Idempotent and read-only on the local vault; the caller owns
/// the vault lock.
///
/// # Errors
///
/// Returns [`VaultError`] for unreadable vault files, network,
/// protocol, or integrity failures.
pub fn push_vault_to_serve(
    vault_dir: &Path,
    remote: &str,
    token: Option<&str>,
    limits: &RateLimitConfig,
) -> Result<AgentReport> {
    push_vault_to_serve_with_tls(
        vault_dir,
        remote,
        token,
        &ClientTlsOptions::default(),
        limits,
    )
}

/// Like [`push_vault_to_serve`], with client TLS options (custom CA
/// trust anchors and/or an mTLS client certificate/key) for an
/// `https://` serve endpoint.
///
/// # Errors
///
/// Returns [`VaultError`] for unreadable vault files, invalid TLS
/// options, network, protocol, or integrity failures.
pub fn push_vault_to_serve_with_tls(
    vault_dir: &Path,
    remote: &str,
    token: Option<&str>,
    tls: &ClientTlsOptions,
    limits: &RateLimitConfig,
) -> Result<AgentReport> {
    let text = fs::read_to_string(vault_dir.join("catalog.json"))?;
    let catalog: CatalogFile = serde_json::from_str(&text)?;
    let mut entries = catalog.snapshots;
    entries.sort_by_key(|entry| entry.seq);
    let mut manifests: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());
    for entry in &entries {
        let bytes = fs::read(vault_dir.join("snapshots").join(entry.manifest.as_str()))?;
        manifests.push((entry.manifest.clone(), bytes));
    }
    let index_bytes = fs::read(vault_dir.join("vault.idx"))?;
    let index = VaultIndex::deserialize(&index_bytes)?;
    let client = HttpClient::new_with_tls(remote, token.map(str::to_string), tls)?
        .with_limiter(Arc::new(RateLimiter::from_config(limits)?));
    let existing = fetch_catalog(&client)?;
    let mut report = AgentReport {
        remote: remote.to_string(),
        staging: vault_dir.to_string_lossy().to_string(),
        latest_seq: entries.last().map(|entry| entry.seq),
        latest_manifest: entries
            .last()
            .map(|entry| entry.manifest.clone())
            .unwrap_or_default(),
        total_manifests: manifests.len() as u64,
        ..AgentReport::default()
    };
    let mut uploaded_slabs: BTreeSet<String> = BTreeSet::new();
    for (name, bytes) in &manifests {
        if existing.contains(name) {
            report.skipped_manifests += 1;
            continue;
        }
        push_manifest(
            vault_dir,
            &client,
            &index,
            name,
            bytes,
            &mut uploaded_slabs,
            &mut report,
        )?;
    }
    Ok(report)
}

fn fetch_catalog(client: &HttpClient) -> Result<BTreeSet<String>> {
    let resp = retry(|| client.get("/catalog"))?;
    resp.error_for_status("catalog")?;
    let reply: CatalogReply = serde_json::from_slice(&resp.body)?;
    Ok(reply.manifests.into_iter().map(|m| m.name).collect())
}

fn push_manifest(
    staging: &Path,
    client: &HttpClient,
    index: &VaultIndex,
    name: &str,
    bytes: &[u8],
    uploaded_slabs: &mut BTreeSet<String>,
    report: &mut AgentReport,
) -> Result<()> {
    let (blob, root_inode) = parse_manifest(bytes)?;
    let drops = drop_universe(&blob, root_inode)?;
    let mut slab_ids = BTreeSet::new();
    for drop in &drops {
        if let Some(slab_id) = index.slab_of(drop.as_bytes()) {
            slab_ids.insert(slab_id);
        }
    }
    for slab_id in slab_ids {
        let Some(record) = index.slab_record(&slab_id) else {
            continue;
        };
        let Some(locator) = record.locators.first() else {
            continue;
        };
        let slab_name = limnifs_core::locator::local_sidecar_name(locator)?.to_string();
        if uploaded_slabs.contains(&slab_name) {
            continue;
        }
        let slab_path = staging.join(&slab_name);
        let slab_bytes = fs::read(&slab_path)
            .map_err(|e| VaultError::Corrupt(format!("staging slab {slab_name}: {e}")))?;
        let slab_route = format!("/slabs/{slab_name}");
        let resp = retry(|| client.put(&slab_route, &slab_bytes, &[]))?;
        check_put_status(&resp, &slab_route)?;
        report.uploaded_slabs += 1;
        report.uploaded_bytes += slab_bytes.len() as u64;
        uploaded_slabs.insert(slab_name);
    }

    let manifest_route = format!("/manifests/{name}");
    let headers = vec![("If-None-Match".to_string(), "*".to_string())];
    let resp = retry(|| client.put(&manifest_route, bytes, &headers))?;
    check_put_status(&resp, &manifest_route)?;
    report.pushed_manifests += 1;
    Ok(())
}

fn check_put_status(resp: &crate::http::HttpResponse, route: &str) -> Result<()> {
    if resp.status == 200 || resp.status == 201 {
        return Ok(());
    }
    let body = resp.body_text();
    let snippet: String = body.chars().take(200).collect();
    Err(VaultError::Corrupt(format!(
        "PUT {route}: HTTP {} ({snippet})",
        resp.status
    )))
}

/// Retry a transport-level operation a few times with a short backoff.
/// HTTP error statuses are not retried (only connection/protocol
/// failures surface as `Err` from [`HttpClient`]).
fn retry<T>(mut op: impl FnMut() -> Result<T>) -> Result<T> {
    const ATTEMPTS: usize = 3;
    let mut last: Option<VaultError> = None;
    for attempt in 0..ATTEMPTS {
        match op() {
            Ok(value) => return Ok(value),
            Err(e) => {
                last = Some(e);
                if attempt + 1 < ATTEMPTS {
                    thread::sleep(Duration::from_millis(100 * (attempt as u64 + 1)));
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| VaultError::Corrupt("retry: no attempt made".to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::{HostConfig, ServeConfig, Server};
    use std::collections::BTreeMap;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-agent-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn push_vault_to_serve_uploads_manifests_and_slabs_idempotently() {
        let root = temp_dir("serve-push");
        let vault_dir = root.join("vault");
        let src = root.join("src");
        fs::create_dir_all(&src).expect("src");
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let data: Vec<u8> = (0..200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state & 0xFF) as u8
            })
            .collect();
        fs::write(src.join("data.txt"), data).expect("file");
        let vault = Vault::open(&vault_dir).expect("open");
        let mut vault = vault;
        vault
            .snapshot(&src, "day1", &SnapshotOptions::default())
            .expect("snapshot");
        vault.checkpoint().expect("checkpoint");
        drop(vault);

        let serve_dir = root.join("serve");
        fs::create_dir_all(&serve_dir).expect("serve dir");
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "laptop".to_string(),
            HostConfig {
                token: "agent-token".to_string(),
                quota_bytes: None,
            },
        );
        let mut server = Server::start(
            &serve_dir,
            "127.0.0.1:0",
            ServeConfig {
                bind: None,
                hosts,
                webdav: false,
                ui: false,
                limits: crate::ratelimit::RateLimitConfig::default(),
                tls_cert: None,
                tls_key: None,
                tls_client_ca: None,
                require_client_cert: false,
                tokens: BTreeMap::new(),
            },
        )
        .expect("serve");
        let report = push_vault_to_serve(
            &vault_dir,
            &server.url(),
            Some("agent-token"),
            &RateLimitConfig::default(),
        )
        .expect("push");
        assert_eq!(report.latest_seq, Some(1));
        assert_eq!(report.pushed_manifests, 1);
        assert_eq!(report.skipped_manifests, 0);
        assert!(report.uploaded_slabs >= 1, "{report:?}");
        assert!(report.uploaded_bytes > 0);

        // The pushed manifest is visible through the authenticated catalog.
        let client =
            HttpClient::new(&server.url(), Some("agent-token".to_string())).expect("client");
        let reply = client.get("/catalog").expect("catalog");
        assert_eq!(reply.status, 200);
        let catalog: CatalogReply = serde_json::from_slice(&reply.body).expect("catalog json");
        assert_eq!(catalog.manifests.len(), 1);

        // A second push skips everything (idempotent).
        let again = push_vault_to_serve(
            &vault_dir,
            &server.url(),
            Some("agent-token"),
            &RateLimitConfig::default(),
        )
        .expect("second push");
        assert_eq!(again.pushed_manifests, 0);
        assert_eq!(again.skipped_manifests, 1);
        assert_eq!(again.uploaded_slabs, 0);
        server.stop();
        let _ = fs::remove_dir_all(&root);
    }
}
