//! `limnium agent` — push mode (#30): snapshot a source locally into
//! a staging vault (the offline queue) and push new slabs plus thin
//! manifests to a `limnium serve` endpoint.
//!
//! The staging vault is an ordinary Limnium vault: snapshots queue
//! locally and drain on the next run (idempotent — slabs and manifests
//! are content-addressed, so a retried upload of the same bytes is a
//! 200, while the server refuses any overwrite with different bytes).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::VaultIndex;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::http::{ClientTlsOptions, HttpClient, HttpResponse};
use crate::ratelimit::{RateLimitConfig, RateLimiter};
use crate::restore::drop_universe;
use crate::serve::{
    hex_lower, CatalogReply, LocateReply, LocateRequest, UploadCreateRequest, UploadKind,
    UploadProgressReply, UploadSessionInfo,
};
use crate::vault::{parse_manifest_at, SnapshotEntry, SnapshotOptions, Vault};

/// Chunk size used by the agent when streaming slab uploads through
/// resumable `serve` upload sessions (#249).
pub const AGENT_UPLOAD_CHUNK_BYTES: usize = 1024 * 1024;
/// Hidden checkpoint file inside the staging/vault directory recording
/// in-progress resumable slab uploads.
pub const UPLOAD_CHECKPOINT_FILE: &str = ".agent-uploads.json";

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
    /// Candidate slabs not uploaded because every drop they carry was
    /// already indexed on the serve endpoint (cross-host dedup).
    pub deduped_slabs: u64,
    /// Bytes represented by [`Self::deduped_slabs`] that were not
    /// uploaded.
    pub deduped_bytes: u64,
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
    if vault.metadata_sealed() {
        return Err(VaultError::Corrupt(
            "agent staging vault metadata is sealed: an agent staging vault must be unsealed (push to a sealed serve endpoint seals server-side)"
                .to_string(),
        ));
    }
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

    push_outstanding_manifests(
        &opts.staging,
        &opts.remote,
        &client,
        &index,
        &manifests,
        &existing,
        &mut report,
    )?;
    Ok(report)
}

/// Push an existing local vault's slabs and manifests to a `limnium
/// serve` endpoint without snapshotting (scheduled serve-target sync,
/// #93). Idempotent on the vault's slabs/manifests; resumable upload
/// checkpoints are persisted in a hidden `.agent-uploads.json` file in
/// `vault_dir` so an interrupted push resumes after a restart. The
/// caller owns the vault lock.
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
    push_vault_to_serve_with_identity(vault_dir, remote, token, tls, limits, None)
}

/// Like [`push_vault_to_serve_with_tls`], unlocking a sealed-metadata
/// vault (#253) with `identity` so sealed manifests are pushed as
/// plaintext for the server to re-seal under its own vault key.
///
/// # Errors
///
/// Returns [`VaultError`] for unreadable vault files, a sealed vault
/// without an identity/metadata key, invalid TLS options, network,
/// protocol, or integrity failures.
pub fn push_vault_to_serve_with_identity(
    vault_dir: &Path,
    remote: &str,
    token: Option<&str>,
    tls: &ClientTlsOptions,
    limits: &RateLimitConfig,
    identity: Option<&Path>,
) -> Result<AgentReport> {
    let sealed_state = crate::vaultkeys::vault_metadata_sealed(vault_dir)?;
    let metadata_key = if crate::snapshot_fs::vault_has_encryption_keys(vault_dir) {
        let store = crate::vaultkeys::VaultKeyStore::new(vault_dir);
        if store.custody_state()?.is_some() {
            Some(store.derive_metadata_key_with_custody()?)
        } else if let Some(path) = identity {
            let identity = crate::vaultkeys::RecipientIdentity::load(path)?;
            Some(store.derive_metadata_key(&identity)?)
        } else {
            None
        }
    } else {
        None
    };
    let catalog = crate::multihost::load_catalog_with_key(vault_dir, metadata_key.as_ref())?;
    let mut entries = catalog.snapshots;
    entries.sort_by_key(|entry| entry.seq);
    let mut manifests: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());
    for entry in &entries {
        let raw = fs::read(vault_dir.join("snapshots").join(entry.manifest.as_str()))?;
        let bytes = crate::sealmeta::open_manifest(
            metadata_key.as_ref(),
            &raw,
            sealed_state,
            &format!("snapshot {} manifest", entry.seq),
        )?;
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
    push_outstanding_manifests(
        vault_dir,
        remote,
        &client,
        &index,
        &manifests,
        &existing,
        &mut report,
    )?;
    Ok(report)
}

/// Push every manifest the server does not have yet, in catalog order
/// (slabs first, manifest last).
fn push_outstanding_manifests(
    staging: &Path,
    remote: &str,
    client: &HttpClient,
    index: &VaultIndex,
    manifests: &[(String, Vec<u8>)],
    existing: &BTreeSet<String>,
    report: &mut AgentReport,
) -> Result<()> {
    let mut handled_slabs: BTreeSet<String> = BTreeSet::new();
    for (name, bytes) in manifests {
        if existing.contains(name) {
            report.skipped_manifests += 1;
            continue;
        }
        push_manifest(
            staging,
            client,
            remote,
            index,
            name,
            bytes,
            &mut handled_slabs,
            report,
        )?;
    }
    Ok(())
}

fn fetch_catalog(client: &HttpClient) -> Result<BTreeSet<String>> {
    let resp = retry(|| client.get("/catalog"))?;
    resp.error_for_status("catalog")?;
    let reply: CatalogReply = serde_json::from_slice(&resp.body)?;
    Ok(reply.manifests.into_iter().map(|m| m.name).collect())
}

/// A slab staged locally, read for remote dedup negotiation and
/// upload.
struct CandidateSlab {
    name: String,
    bytes: Vec<u8>,
    /// Lowercase hex drop ids carried by the slab header.
    drops: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn push_manifest(
    staging: &Path,
    client: &HttpClient,
    remote: &str,
    index: &VaultIndex,
    name: &str,
    bytes: &[u8],
    handled_slabs: &mut BTreeSet<String>,
    report: &mut AgentReport,
) -> Result<()> {
    let candidates = candidate_slabs(staging, index, bytes, handled_slabs)?;
    let located = locate_drops(client, &candidates)?;
    for slab in candidates {
        if is_remote_duplicate(&slab, &located) {
            report.deduped_slabs += 1;
            report.deduped_bytes += slab.bytes.len() as u64;
            handled_slabs.insert(slab.name);
            continue;
        }
        upload_slab_resumable(
            staging,
            client,
            remote,
            &slab.name,
            &slab.bytes,
            AGENT_UPLOAD_CHUNK_BYTES,
            report,
        )?;
        handled_slabs.insert(slab.name);
    }

    let manifest_route = format!("/manifests/{name}");
    let headers = vec![("If-None-Match".to_string(), "*".to_string())];
    let resp = retry(|| client.put(&manifest_route, bytes, &headers))?;
    check_put_status(&resp, &manifest_route)?;
    report.pushed_manifests += 1;
    Ok(())
}

/// Slabs referenced by a manifest that this push has not considered
/// yet, read from the staging vault with the drop ids from their own
/// headers.
fn candidate_slabs(
    staging: &Path,
    index: &VaultIndex,
    manifest_bytes: &[u8],
    handled_slabs: &BTreeSet<String>,
) -> Result<Vec<CandidateSlab>> {
    let (blob, root_inode) = parse_manifest_at(manifest_bytes, staging)?;
    let drops = drop_universe(&blob, root_inode)?;
    let mut slab_ids = BTreeSet::new();
    for drop in &drops {
        if let Some(slab_id) = index.slab_of(drop.as_bytes()) {
            slab_ids.insert(slab_id);
        }
    }
    let mut candidates = Vec::new();
    for slab_id in slab_ids {
        let Some(record) = index.slab_record(&slab_id) else {
            continue;
        };
        let Some(locator) = record.locators.first() else {
            continue;
        };
        let slab_name = limnifs_core::locator::local_sidecar_name(locator)?.to_string();
        if handled_slabs.contains(&slab_name) {
            continue;
        }
        let slab_path = staging.join(&slab_name);
        let slab_bytes = fs::read(&slab_path)
            .map_err(|e| VaultError::Corrupt(format!("staging slab {slab_name}: {e}")))?;
        let slab_drops = slab_drop_hexes(&slab_bytes);
        candidates.push(CandidateSlab {
            name: slab_name,
            bytes: slab_bytes,
            drops: slab_drops,
        });
    }
    Ok(candidates)
}

/// Drop ids carried by a slab header, lowercase hex. An unparsable
/// slab yields no drops and is uploaded unchanged.
fn slab_drop_hexes(slab_bytes: &[u8]) -> Vec<String> {
    limnifs_core::parse_slab(slab_bytes)
        .map(|view| {
            view.drop_records()
                .iter()
                .map(|record| hex_lower(record.drop_id.as_bytes()))
                .collect()
        })
        .unwrap_or_default()
}

/// Batch-query the serve drop index (`POST /locate`) for every drop of
/// the candidate slabs and return the drop ids the server can already
/// serve.
fn locate_drops(client: &HttpClient, candidates: &[CandidateSlab]) -> Result<BTreeSet<String>> {
    let requested: BTreeSet<String> = candidates
        .iter()
        .flat_map(|slab| slab.drops.iter().cloned())
        .collect();
    if requested.is_empty() {
        return Ok(BTreeSet::new());
    }
    let body = serde_json::to_vec(&LocateRequest {
        drops: requested.into_iter().collect(),
    })?;
    let resp = retry(|| client.post_json("/locate", &body))?;
    resp.error_for_status("locate")?;
    let reply: LocateReply = serde_json::from_slice(&resp.body)?;
    Ok(reply.drops.into_keys().collect())
}

/// Every drop of the slab already resolves on the server, so `/locate`
/// keeps serving those drops from the existing server slab(s): the
/// upload can be skipped without touching the manifest's validity.
fn is_remote_duplicate(slab: &CandidateSlab, located: &BTreeSet<String>) -> bool {
    !slab.drops.is_empty() && slab.drops.iter().all(|drop| located.contains(drop))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UploadCheckpoint {
    remote: String,
    name: String,
    hash: String,
    length: u64,
    session_id: String,
    offset: u64,
    updated_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UploadCheckpointFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    uploads: BTreeMap<String, UploadCheckpoint>,
}

impl Default for UploadCheckpointFile {
    fn default() -> Self {
        Self {
            version: 1,
            uploads: BTreeMap::new(),
        }
    }
}

fn checkpoint_key(remote: &str, name: &str) -> String {
    format!("{}|{name}", remote.trim_end_matches('/'))
}

fn checkpoint_path(staging: &Path) -> PathBuf {
    staging.join(UPLOAD_CHECKPOINT_FILE)
}

fn load_checkpoints(staging: &Path) -> UploadCheckpointFile {
    fs::read(checkpoint_path(staging))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_checkpoints(staging: &Path, store: &UploadCheckpointFile) -> Result<()> {
    let json = serde_json::to_vec_pretty(store)?;
    crate::vault::atomic_write(&checkpoint_path(staging), &json)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    crate::serve::hex_lower(&Sha256::digest(bytes))
}

fn http_status_error(method: &str, route: &str, resp: &HttpResponse) -> VaultError {
    let body = resp.body_text();
    let snippet: String = body.chars().take(200).collect();
    VaultError::Corrupt(format!(
        "{method} {route}: HTTP {} ({snippet})",
        resp.status
    ))
}

struct ResumeState {
    session_id: Option<String>,
    offset: u64,
    completed: bool,
}

fn load_resume_state(
    client: &HttpClient,
    remote: &str,
    name: &str,
    hash: &str,
    length: u64,
    store: &UploadCheckpointFile,
) -> Result<ResumeState> {
    let key = checkpoint_key(remote, name);
    let Some(checkpoint) = store.uploads.get(&key) else {
        return Ok(ResumeState {
            session_id: None,
            offset: 0,
            completed: false,
        });
    };
    if checkpoint.name != name
        || checkpoint.hash != hash
        || checkpoint.length != length
        || checkpoint.remote != remote
    {
        return Ok(ResumeState {
            session_id: None,
            offset: 0,
            completed: false,
        });
    }
    let route = format!("/uploads/{}", checkpoint.session_id);
    let resp = retry(|| client.get(&route))?;
    match resp.status {
        200 => {
            let Ok(info) = serde_json::from_slice::<UploadSessionInfo>(&resp.body) else {
                return Ok(ResumeState {
                    session_id: None,
                    offset: 0,
                    completed: false,
                });
            };
            if info.hash != hash || info.length != length || info.name != name {
                return Ok(ResumeState {
                    session_id: None,
                    offset: 0,
                    completed: false,
                });
            }
            Ok(ResumeState {
                session_id: (!info.completed).then(|| info.id.clone()),
                offset: info.next_offset.min(length),
                completed: info.completed,
            })
        }
        404 | 403 => Ok(ResumeState {
            session_id: None,
            offset: 0,
            completed: false,
        }),
        _ => Err(http_status_error("GET", &route, &resp)),
    }
}

fn create_upload_session(
    staging: &Path,
    client: &HttpClient,
    remote: &str,
    name: &str,
    hash: &str,
    length: u64,
    store: &mut UploadCheckpointFile,
) -> Result<(String, u64)> {
    let request = UploadCreateRequest {
        kind: UploadKind::Slab,
        name: name.to_string(),
        hash: hash.to_string(),
        length,
    };
    let body = serde_json::to_vec(&request)?;
    let resp = retry(|| client.post_json("/uploads", &body))?;
    if resp.status != 201 && resp.status != 200 {
        return Err(http_status_error("POST", "/uploads", &resp));
    }
    let info: UploadSessionInfo = serde_json::from_slice(&resp.body)
        .map_err(|error| VaultError::Corrupt(format!("POST /uploads: invalid reply: {error}")))?;
    let key = checkpoint_key(remote, name);
    store.uploads.insert(
        key,
        UploadCheckpoint {
            remote: remote.to_string(),
            name: name.to_string(),
            hash: hash.to_string(),
            length,
            session_id: info.id.clone(),
            offset: info.next_offset,
            updated_ms: crate::vault::now_ms(),
        },
    );
    save_checkpoints(staging, store)?;
    Ok((info.id, info.next_offset.min(length)))
}

#[allow(clippy::too_many_arguments)]
fn upload_slab_resumable(
    staging: &Path,
    client: &HttpClient,
    remote: &str,
    name: &str,
    bytes: &[u8],
    chunk_bytes: usize,
    report: &mut AgentReport,
) -> Result<()> {
    let chunk_bytes = chunk_bytes.max(1);
    let hash = sha256_hex(bytes);
    let length = bytes.len() as u64;
    let key = checkpoint_key(remote, name);
    let mut store = load_checkpoints(staging);
    let state = load_resume_state(client, remote, name, &hash, length, &store)?;
    if state.completed {
        store.uploads.remove(&key);
        save_checkpoints(staging, &store)?;
        report.uploaded_slabs += 1;
        report.uploaded_bytes += length;
        return Ok(());
    }
    let (session_id, mut offset) = match state.session_id {
        Some(session_id) => (session_id, state.offset),
        None => create_upload_session(staging, client, remote, name, &hash, length, &mut store)?,
    };
    let route = format!("/uploads/{session_id}");
    while offset < length {
        let end = offset.saturating_add(chunk_bytes as u64).min(length);
        let start_usize = usize::try_from(offset)
            .map_err(|_| VaultError::Corrupt(format!("upload offset {offset} out of range")))?;
        let end_usize = usize::try_from(end)
            .map_err(|_| VaultError::Corrupt(format!("upload end {end} out of range")))?;
        let Some(chunk) = bytes.get(start_usize..end_usize) else {
            return Err(VaultError::Corrupt(format!(
                "upload range {start_usize}..{end_usize} out of range"
            )));
        };
        let headers = vec![
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            (
                "Content-Range".to_string(),
                format!("bytes {offset}-{}/{length}", end - 1),
            ),
        ];
        let resp = retry(|| client.patch(&route, chunk, &headers))?;
        if resp.status != 200 {
            return Err(http_status_error("PATCH", &route, &resp));
        }
        let progress: UploadProgressReply =
            serde_json::from_slice(&resp.body).map_err(|error| {
                VaultError::Corrupt(format!("PATCH {route}: invalid reply: {error}"))
            })?;
        if progress.next_offset <= offset {
            return Err(VaultError::Corrupt(format!(
                "PATCH {route}: server did not advance offset ({})",
                progress.next_offset
            )));
        }
        offset = progress.next_offset.min(length);
        if let Some(checkpoint) = store.uploads.get_mut(&key) {
            checkpoint.offset = offset;
            checkpoint.updated_ms = crate::vault::now_ms();
        }
        save_checkpoints(staging, &store)?;
    }
    let complete_route = format!("/uploads/{session_id}/complete");
    let resp = retry(|| client.post_json(&complete_route, b"{}"))?;
    check_put_status(&resp, &complete_route)?;
    store.uploads.remove(&key);
    save_checkpoints(staging, &store)?;
    report.uploaded_slabs += 1;
    report.uploaded_bytes += length;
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
    use std::net::TcpStream;
    use std::sync::Mutex;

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

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state & 0xFF) as u8);
        }
        out
    }

    fn slab_names(dir: &Path) -> BTreeSet<String> {
        fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|entry| {
                        let name = entry.file_name().to_string_lossy().to_string();
                        let is_slab = name.starts_with("slab-")
                            && Path::new(&name)
                                .extension()
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"));
                        is_slab.then_some(name)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn snapshot_vault(dir: &Path, source: &Path, tag: &str) -> (String, Vec<u8>) {
        let mut vault = Vault::open(dir).expect("open vault");
        vault
            .snapshot(source, tag, &SnapshotOptions::default())
            .expect("snapshot");
        vault.checkpoint().expect("checkpoint");
        let entry = vault.snapshots()[0].clone();
        let bytes = vault.manifest_bytes(entry.seq).expect("manifest bytes");
        (entry.manifest, bytes)
    }

    struct DedupFixture {
        vault_first: PathBuf,
        vault_second: PathBuf,
        serve_dir: PathBuf,
        manifest_first: String,
        manifest_first_bytes: Vec<u8>,
        manifest_second: String,
        manifest_second_bytes: Vec<u8>,
        slabs_first: BTreeSet<String>,
        slab_bytes_second: u64,
        shared: Vec<u8>,
        extra: Vec<u8>,
    }

    fn dedup_fixture(root: &Path) -> DedupFixture {
        let shared = pattern(400_000, 0xA11CE);
        let extra = pattern(150_000, 0xB0B);

        // The first vault stores shared.bin and extra.bin; the second
        // stores only shared.bin. The shared content chunks identically
        // in both vaults, but the slabs differ (the second slab carries
        // a subset of the drops in the first), so the slab names differ.
        let first_source = root.join("src-first");
        fs::create_dir_all(&first_source).expect("first source");
        fs::write(first_source.join("shared.bin"), &shared).expect("shared");
        fs::write(first_source.join("extra.bin"), &extra).expect("extra");
        let second_source = root.join("src-second");
        fs::create_dir_all(&second_source).expect("second source");
        fs::write(second_source.join("shared.bin"), &shared).expect("shared");

        let first_vault = root.join("vault-first");
        let (manifest_first, manifest_first_bytes) =
            snapshot_vault(&first_vault, &first_source, "host-first");
        let second_vault = root.join("vault-second");
        let (manifest_second, manifest_second_bytes) =
            snapshot_vault(&second_vault, &second_source, "host-second");
        assert_ne!(manifest_first, manifest_second);

        let slabs_first = slab_names(&first_vault);
        let slabs_second = slab_names(&second_vault);
        assert!(!slabs_first.is_empty());
        assert!(!slabs_second.is_empty());
        assert!(
            slabs_second.is_disjoint(&slabs_first),
            "expected distinct slab names: {slabs_second:?} vs {slabs_first:?}"
        );
        let slab_bytes_second: u64 = slabs_second
            .iter()
            .map(|name| {
                fs::metadata(second_vault.join(name))
                    .expect("slab meta")
                    .len()
            })
            .sum();
        DedupFixture {
            vault_first: first_vault,
            vault_second: second_vault,
            serve_dir: root.join("serve"),
            manifest_first,
            manifest_first_bytes,
            manifest_second,
            manifest_second_bytes,
            slabs_first,
            slab_bytes_second,
            shared,
            extra,
        }
    }

    fn start_dedup_server(serve_dir: &Path, quota_second: u64) -> Server {
        fs::create_dir_all(serve_dir).expect("serve dir");
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "host-first".to_string(),
            HostConfig {
                token: "tok-first".to_string(),
                quota_bytes: None,
            },
        );
        hosts.insert(
            "host-second".to_string(),
            HostConfig {
                token: "tok-second".to_string(),
                quota_bytes: Some(quota_second),
            },
        );
        Server::start(
            serve_dir,
            "127.0.0.1:0",
            ServeConfig {
                bind: None,
                hosts,
                webdav: false,
                ui: false,
                companion: false,
                limits: RateLimitConfig::default(),
                tls_cert: None,
                tls_key: None,
                tls_client_ca: None,
                require_client_cert: false,
                tls_kx: None,
                tokens: BTreeMap::new(),
                identity: None,
            },
        )
        .expect("serve")
    }

    fn assert_remote_restore(
        root: &Path,
        url: &str,
        token: &str,
        manifest: &str,
        shared: &[u8],
        extra: Option<&[u8]>,
        label: &str,
    ) {
        let dest = root.join(format!("restore-{label}"));
        crate::remote::restore_remote(url, Some(token), None, Some(manifest), None, &dest, false)
            .expect("restore");
        assert_eq!(
            fs::read(dest.join("shared.bin")).expect("restored shared"),
            shared
        );
        match extra {
            Some(bytes) => assert_eq!(
                fs::read(dest.join("extra.bin")).expect("restored extra"),
                bytes
            ),
            None => assert!(!dest.join("extra.bin").exists()),
        }
    }

    #[test]
    fn push_vault_to_serve_dedups_shared_slabs_across_independent_vaults() {
        let root = temp_dir("serve-dedup");
        let fixture = dedup_fixture(&root);
        // The second host's quota covers only its manifest: the push
        // only fits because the shared slab is deduped and never charged.
        let quota_second = fixture.manifest_second_bytes.len() as u64;
        assert!(quota_second < fixture.slab_bytes_second);
        let mut server = start_dedup_server(&fixture.serve_dir, quota_second);

        let report_first = push_vault_to_serve(
            &fixture.vault_first,
            &server.url(),
            Some("tok-first"),
            &RateLimitConfig::default(),
        )
        .expect("push first");
        assert_eq!(report_first.pushed_manifests, 1, "{report_first:?}");
        assert!(report_first.uploaded_slabs >= 1, "{report_first:?}");
        assert_eq!(report_first.deduped_slabs, 0, "{report_first:?}");
        assert_eq!(report_first.deduped_bytes, 0, "{report_first:?}");

        let report_second = push_vault_to_serve(
            &fixture.vault_second,
            &server.url(),
            Some("tok-second"),
            &RateLimitConfig::default(),
        )
        .expect("push second");
        assert_eq!(report_second.pushed_manifests, 1, "{report_second:?}");
        assert_eq!(report_second.skipped_manifests, 0, "{report_second:?}");
        assert_eq!(report_second.uploaded_slabs, 0, "{report_second:?}");
        assert_eq!(report_second.uploaded_bytes, 0, "{report_second:?}");
        assert!(report_second.deduped_slabs >= 1, "{report_second:?}");
        assert_eq!(
            report_second.deduped_bytes, fixture.slab_bytes_second,
            "{report_second:?}"
        );

        // The server stores only the first host's slabs; the second
        // host's shared slab is never uploaded under its vault-local name.
        assert_eq!(slab_names(&fixture.serve_dir), fixture.slabs_first);

        let stats_text = fs::read_to_string(fixture.serve_dir.join(crate::serve::STATS_FILE))
            .expect("serve stats file");
        let stats: crate::serve::ServeStats =
            serde_json::from_str(&stats_text).expect("serve stats json");
        let stats_first = stats.hosts.get("host-first").expect("first host stats");
        let stats_second = stats.hosts.get("host-second").expect("second host stats");
        assert_eq!(
            stats_first.stored_bytes,
            report_first.uploaded_bytes + fixture.manifest_first_bytes.len() as u64
        );
        assert_eq!(
            stats_second.stored_bytes,
            fixture.manifest_second_bytes.len() as u64
        );

        // Restoring either host's snapshot from the server returns exact
        // bytes: the second host's drops resolve through the first slab.
        assert_remote_restore(
            &root,
            &server.url(),
            "tok-first",
            &fixture.manifest_first,
            &fixture.shared,
            Some(&fixture.extra),
            "first",
        );
        assert_remote_restore(
            &root,
            &server.url(),
            "tok-second",
            &fixture.manifest_second,
            &fixture.shared,
            None,
            "second",
        );

        server.stop();
        let _ = fs::remove_dir_all(&root);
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
                companion: false,
                limits: crate::ratelimit::RateLimitConfig::default(),
                tls_cert: None,
                tls_key: None,
                tls_client_ca: None,
                require_client_cert: false,
                tls_kx: None,
                tokens: BTreeMap::new(),
                identity: None,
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
        assert!(
            load_checkpoints(&vault_dir).uploads.is_empty(),
            "completed uploads leave no checkpoint"
        );
        server.stop();
        let _ = fs::remove_dir_all(&root);
    }

    struct ProxyState {
        target: std::net::SocketAddr,
        forward_patches: usize,
        offsets: Vec<String>,
    }

    struct FaultProxy {
        url: String,
        state: Arc<Mutex<ProxyState>>,
    }

    impl FaultProxy {
        fn start(target: std::net::SocketAddr) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fault proxy");
            let addr = listener.local_addr().expect("proxy addr");
            let state = Arc::new(Mutex::new(ProxyState {
                target,
                forward_patches: usize::MAX,
                offsets: Vec::new(),
            }));
            let thread_state = Arc::clone(&state);
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let state = Arc::clone(&thread_state);
                    thread::spawn(move || {
                        let _ = serve_proxy_connection(stream, &state);
                    });
                }
            });
            Self {
                url: format!("http://{addr}"),
                state,
            }
        }

        fn set_target(&self, target: std::net::SocketAddr) {
            self.state.lock().expect("proxy state").target = target;
        }

        fn set_forward_patches(&self, count: usize) {
            self.state.lock().expect("proxy state").forward_patches = count;
        }

        fn take_offsets(&self) -> Vec<String> {
            std::mem::take(&mut self.state.lock().expect("proxy state").offsets)
        }
    }

    fn serve_proxy_connection(
        mut stream: TcpStream,
        state: &Arc<Mutex<ProxyState>>,
    ) -> std::io::Result<()> {
        use std::io::{BufRead, BufReader, Read, Write};
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Ok(());
            }
            head.extend_from_slice(line.as_bytes());
            if line == "\r\n" || line == "\n" {
                break;
            }
        }
        let head_text = String::from_utf8_lossy(&head).to_string();
        let mut lines = head_text.lines();
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let mut content_length = 0usize;
        let mut offset: Option<String> = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "content-length" {
                content_length = value.parse::<usize>().unwrap_or(0);
            }
            if name == "content-range" {
                offset = value
                    .strip_prefix("bytes ")
                    .and_then(|spec| spec.split_once('-'))
                    .map(|(start, _)| start.trim().to_string());
            } else if name == "upload-offset" {
                offset = Some(value.to_string());
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body)?;
        }
        let forward = {
            let mut guard = state.lock().expect("proxy state");
            if method == "PATCH" {
                guard.offsets.push(offset.unwrap_or_default());
                if guard.forward_patches == 0 {
                    None
                } else {
                    guard.forward_patches = guard.forward_patches.saturating_sub(1);
                    Some(guard.target)
                }
            } else {
                Some(guard.target)
            }
        };
        let Some(target) = forward else {
            return Ok(());
        };
        let mut upstream = TcpStream::connect(target)?;
        upstream.write_all(&head)?;
        upstream.write_all(&body)?;
        upstream.flush()?;
        let mut response = Vec::new();
        upstream.read_to_end(&mut response)?;
        stream.write_all(&response)?;
        stream.flush()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn slab_upload_resumes_from_last_acknowledged_offset_across_restart() {
        let root = temp_dir("resume");
        let serve_dir = root.join("serve");
        let staging = root.join("staging");
        fs::create_dir_all(&serve_dir).expect("serve dir");
        fs::create_dir_all(&staging).expect("staging dir");
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "laptop".to_string(),
            HostConfig {
                token: "agent-token".to_string(),
                quota_bytes: None,
            },
        );
        let config = ServeConfig {
            hosts,
            ..ServeConfig::default()
        };
        let mut server =
            Server::start(&serve_dir, "127.0.0.1:0", config.clone()).expect("serve start");
        let proxy = FaultProxy::start(server.local_addr());
        // Forward the first chunk, then drop every subsequent PATCH so the
        // first attempt fails after one acknowledged chunk.
        proxy.set_forward_patches(1);
        let bytes: Vec<u8> = (0..100u32).map(|i| ((i * 7) % 251) as u8).collect();
        let name = "slab-0-resume.bin";
        let client = HttpClient::new(&proxy.url, Some("agent-token".to_string())).expect("client");
        let mut report = AgentReport::default();
        let error =
            upload_slab_resumable(&staging, &client, &proxy.url, name, &bytes, 16, &mut report)
                .expect_err("first upload interrupted");
        assert_ne!(error.to_string(), "");
        assert_eq!(report.uploaded_slabs, 0);
        let store = load_checkpoints(&staging);
        assert_eq!(store.uploads.len(), 1);
        let checkpoint = store.uploads.values().next().expect("checkpoint");
        assert_eq!(checkpoint.offset, 16, "checkpoint holds last ack offset");
        let first_offsets = proxy.take_offsets();
        assert_eq!(first_offsets.first().map(String::as_str), Some("0"));
        assert!(
            first_offsets.iter().skip(1).all(|offset| offset == "16"),
            "retry only re-attempts the unacknowledged chunk: {first_offsets:?}"
        );

        // Daemon restart: a fresh Server over the same vault, with the
        // proxy URL unchanged (only its upstream target moves).
        server.stop();
        let mut server = Server::start(&serve_dir, "127.0.0.1:0", config).expect("serve restart");
        proxy.set_target(server.local_addr());
        proxy.set_forward_patches(usize::MAX);
        proxy.take_offsets();
        let client2 =
            HttpClient::new(&proxy.url, Some("agent-token".to_string())).expect("client 2");
        let mut report2 = AgentReport::default();
        upload_slab_resumable(
            &staging,
            &client2,
            &proxy.url,
            name,
            &bytes,
            16,
            &mut report2,
        )
        .expect("resumed upload");
        assert_eq!(report2.uploaded_slabs, 1);
        assert_eq!(report2.uploaded_bytes, bytes.len() as u64);
        let resumed_offsets = proxy.take_offsets();
        assert_eq!(
            resumed_offsets.first().map(String::as_str),
            Some("16"),
            "resume starts at the last acknowledged offset: {resumed_offsets:?}"
        );
        assert!(
            !resumed_offsets.iter().any(|offset| offset == "0"),
            "resume never restarts from byte 0: {resumed_offsets:?}"
        );

        let fetched = client2.get(&format!("/slabs/{name}")).expect("get slab");
        assert_eq!(fetched.status, 200);
        assert_eq!(fetched.body, bytes);
        assert!(load_checkpoints(&staging).uploads.is_empty());
        let stats_text = fs::read_to_string(serve_dir.join("serve-stats.json")).expect("stats");
        let stats: serde_json::Value = serde_json::from_str(&stats_text).expect("stats json");
        assert_eq!(stats["hosts"]["laptop"]["stored_bytes"], 100);
        server.stop();
        let _ = fs::remove_dir_all(&root);
    }
}
