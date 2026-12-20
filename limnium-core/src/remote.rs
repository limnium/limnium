//! Remote restore over a `limnium serve` endpoint (#30): fetch only
//! the manifest, a tiny drop → slab lookup, and the slab byte ranges
//! needed to decode the requested files.
//!
//! Reads go through the engine's paged-slab reader
//! ([`limnifs_core::paged_slab::PagedSlab`]) over an HTTP Range
//! `PositionedReader`, so only the pages covering a drop's record
//! table and payload are transferred — never the whole slab set.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use limnifs_core::error::CoreError;
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::paged_slab::{PagedSlab, PositionedReader};
use limnifs_core::query::{self, PathEntry};
use limnifs_core::slab_source::SlabSource;

use crate::error::{Result, VaultError};
use crate::http::{ClientTlsOptions, HttpClient};
use crate::restore::{materialize, RestoreReport};
use crate::serve::{hex_lower, CatalogEntry, CatalogReply, LocateReply, LocateRequest};
use crate::vault::parse_manifest;

/// Result of a remote restore: the regular restore report plus
/// transfer accounting (useful for the ranged-read acceptance bound).
#[derive(Clone, Debug, serde::Serialize)]
pub struct RemoteRestoreReport {
    #[serde(flatten)]
    pub restore: RestoreReport,
    pub manifest: String,
    pub bytes_fetched: u64,
    pub requests: u64,
    pub slabs_fetched: usize,
}

/// Restore `subpath` (or the whole snapshot) from a serve endpoint.
///
/// - `seq` selects the snapshot by sequence number through `/catalog`.
/// - `manifest` names the manifest directly (wins over `seq`).
///
/// # Errors
///
/// Returns [`VaultError`] for HTTP, integrity, or filesystem failures.
pub fn restore_remote(
    remote: &str,
    token: Option<&str>,
    seq: Option<u64>,
    manifest: Option<&str>,
    subpath: Option<&str>,
    dest: &Path,
    overwrite: bool,
) -> Result<RemoteRestoreReport> {
    restore_remote_with_tls(
        remote,
        token,
        seq,
        manifest,
        subpath,
        dest,
        overwrite,
        &ClientTlsOptions::default(),
    )
}

/// Like [`restore_remote`], with client TLS options (custom CA trust
/// anchors and/or an mTLS client certificate/key) for an `https://`
/// serve endpoint.
///
/// # Errors
///
/// Returns [`VaultError`] for invalid TLS options, HTTP, integrity, or
/// filesystem failures.
#[allow(clippy::too_many_arguments)]
pub fn restore_remote_with_tls(
    remote: &str,
    token: Option<&str>,
    seq: Option<u64>,
    manifest: Option<&str>,
    subpath: Option<&str>,
    dest: &Path,
    overwrite: bool,
    tls: &ClientTlsOptions,
) -> Result<RemoteRestoreReport> {
    let client = HttpClient::new_with_tls(remote, token.map(str::to_string), tls)?;
    let manifest_name = resolve_manifest(&client, seq, manifest)?;
    let route = format!("/manifests/{manifest_name}");
    let resp = client.get(&route)?;
    if resp.status == 404 {
        return Err(VaultError::Corrupt(format!(
            "remote manifest not found: {manifest_name}"
        )));
    }
    resp.error_for_status(&route)?;
    let manifest_bytes = resp.body;
    let (blob, root_inode) = parse_manifest(&manifest_bytes)?;
    let paths = query::path_map(&blob, root_inode)?;
    let prefix = match subpath {
        Some(sub) => {
            let sub_path = Path::new(sub);
            if !paths.contains_key(sub_path) {
                return Err(VaultError::PathNotFound(sub.to_string()));
            }
            sub_path.to_path_buf()
        }
        None => PathBuf::new(),
    };
    let drops = selected_drops(&blob, &paths, &prefix);
    let drops_map = locate_drops(&client, &drops)?;
    let source = RemoteSlabSource::new(client.clone(), drops_map);
    let opts = crate::restore::RestoreOptions {
        overwrite,
        ..crate::restore::RestoreOptions::default()
    };
    let restore = materialize(&blob, &paths, &prefix, &source, dest, &opts, |_, _| {})?;
    Ok(RemoteRestoreReport {
        restore,
        manifest: manifest_name,
        bytes_fetched: client.bytes_in(),
        requests: client.requests(),
        slabs_fetched: source.opened_slabs(),
    })
}

fn resolve_manifest(
    client: &HttpClient,
    seq: Option<u64>,
    manifest: Option<&str>,
) -> Result<String> {
    if let Some(name) = manifest {
        return Ok(name.to_string());
    }
    let Some(seq) = seq else {
        return Err(VaultError::Corrupt(
            "remote restore requires a snapshot sequence number or --manifest <name>".to_string(),
        ));
    };
    let resp = client.get("/catalog")?;
    resp.error_for_status("catalog")?;
    let reply: CatalogReply = serde_json::from_slice(&resp.body)?;
    let matches: Vec<&CatalogEntry> = reply
        .manifests
        .iter()
        .filter(|m| m.seq == Some(seq))
        .collect();
    let Some(entry) = matches.iter().max_by(|a, b| a.name.cmp(&b.name)) else {
        return Err(VaultError::SnapshotNotFound(seq));
    };
    Ok(entry.name.clone())
}

fn selected_drops(
    blob: &MetadataBlob,
    paths: &BTreeMap<PathBuf, PathEntry>,
    prefix: &Path,
) -> Vec<[u8; 32]> {
    let mut ids: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (path, entry) in paths {
        if !prefix.as_os_str().is_empty() && path.strip_prefix(prefix).is_err() {
            continue;
        }
        if let Some(inode) = blob.inode_by_number(entry.inode_number) {
            for drop in query::file_drops(inode) {
                ids.insert(*drop.as_bytes());
            }
        }
    }
    ids.into_iter().collect()
}

fn locate_drops(client: &HttpClient, drops: &[[u8; 32]]) -> Result<BTreeMap<String, String>> {
    if drops.is_empty() {
        return Ok(BTreeMap::new());
    }
    let hexes: Vec<String> = drops.iter().map(|d| hex_lower(d)).collect();
    let body = serde_json::to_vec(&LocateRequest { drops: hexes })?;
    let resp = client.post_json("/locate", &body)?;
    resp.error_for_status("locate")?;
    let reply: LocateReply = serde_json::from_slice(&resp.body)?;
    if !reply.missing.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "remote server is missing {} drop(s) for this snapshot (first: {})",
            reply.missing.len(),
            reply.missing[0]
        )));
    }
    Ok(reply.drops)
}

/// A [`SlabSource`] resolving drops through server-side lookup plus
/// ranged slab reads.
struct RemoteSlabSource {
    client: HttpClient,
    drops: BTreeMap<String, String>,
    slabs: Mutex<HashMap<String, Arc<PagedSlab>>>,
    opened: AtomicU64,
}

impl RemoteSlabSource {
    fn new(client: HttpClient, drops: BTreeMap<String, String>) -> Self {
        Self {
            client,
            drops,
            slabs: Mutex::new(HashMap::new()),
            opened: AtomicU64::new(0),
        }
    }

    fn opened_slabs(&self) -> usize {
        usize::try_from(self.opened.load(Ordering::Relaxed)).unwrap_or(usize::MAX)
    }

    fn slab(&self, name: &str) -> std::result::Result<Arc<PagedSlab>, CoreError> {
        {
            let map = self.slabs.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(slab) = map.get(name) {
                return Ok(Arc::clone(slab));
            }
        }
        let reader: Arc<dyn PositionedReader> = Arc::new(HttpRangeReader {
            client: self.client.clone(),
            slab: name.to_string(),
        });
        let slab = Arc::new(PagedSlab::open(reader)?);
        self.opened.fetch_add(1, Ordering::Relaxed);
        let mut map = self.slabs.lock().unwrap_or_else(PoisonError::into_inner);
        map.insert(name.to_string(), Arc::clone(&slab));
        Ok(slab)
    }
}

impl SlabSource for RemoteSlabSource {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<std::result::Result<Vec<u8>, CoreError>> {
        let hex = hex_lower(drop_id);
        let name = self.drops.get(&hex)?;
        let slab = match self.slab(name) {
            Ok(slab) => slab,
            Err(e) => return Some(Err(e)),
        };
        slab.plaintext_for(drop_id)
    }

    fn slab_count(&self) -> usize {
        self.drops.values().collect::<BTreeSet<_>>().len()
    }

    fn drop_count(&self) -> usize {
        self.drops.len()
    }
}

/// HTTP Range-backed [`PositionedReader`] for one slab.
struct HttpRangeReader {
    client: HttpClient,
    slab: String,
}

impl PositionedReader for HttpRangeReader {
    fn read_at(&self, offset: u64, len: usize) -> std::result::Result<Vec<u8>, CoreError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
        let end_exclusive = offset
            .checked_add(len_u64)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("range read overflow: offset {offset} + len {len}"),
            })?;
        let route = format!("/slabs/{}", self.slab);
        let resp = self
            .client
            .get_range(&route, offset, end_exclusive - 1)
            .map_err(|e| CoreError::Corrupt {
                reason: format!("GET {route}: {e}"),
            })?;
        match resp.status {
            206 => Ok(resp.body),
            200 => {
                // Server ignored Range: slice in memory.
                let total = resp.body.len();
                let start = usize::try_from(offset.min(total as u64)).unwrap_or(total);
                let end = start.saturating_add(len).min(total);
                Ok(resp.body[start..end].to_vec())
            }
            416 => Ok(Vec::new()),
            code => Err(CoreError::Corrupt {
                reason: format!("GET {route}: HTTP {code} ({})", resp.body_text()),
            }),
        }
    }
}
