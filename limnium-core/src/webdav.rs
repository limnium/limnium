//! Read-only `WebDAV` snapshot bridge (#97).
//!
//! Serves a vault's snapshots as a read-only filesystem-like `WebDAV`
//! tree under `/dav/` (enabled with `limnium serve --webdav`):
//!
//! | Path | Resource |
//! |---|---|
//! | `/dav/` | root collection: `snapshots/`, `latest/`, `versions/` |
//! | `/dav/snapshots/` | collection of snapshots, named `00000001/` … |
//! | `/dav/snapshots/<seq>/<path>` | the snapshot's tree: collections and files |
//! | `/dav/latest/<path>` | alias for the newest snapshot's tree |
//! | `/dav/versions/` | path-namespace tree of every recorded file path |
//! | `/dav/versions/<path>/` | collection of `<seq>` files (each version's bytes) |
//!
//! Methods: `OPTIONS`, `GET`, `HEAD`, `PROPFIND` (Depth `0` or `1`).
//! `GET`/`HEAD` honor a single `Range: bytes=...` and read only the
//! drops intersecting that range through the vault's slab source.
//! Everything mutating (`PUT`, `DELETE`, `MKCOL`, `MOVE`, `COPY`,
//! `PROPPATCH`, `LOCK`, `UNLOCK`, `POST`, `PATCH`) is refused with
//! `405 Method Not Allowed`: the bridge never writes to snapshots,
//! manifests, the index, or slabs.
//!
//! ## Security boundary
//!
//! - Request paths are decoded segment-by-segment and validated
//!   (no `.`/`..`, NUL, backslash, embedded separators); resource
//!   lookup is entirely against the parsed manifest path map — no
//!   request-derived filesystem path is ever opened.
//! - Manifests and `vault.idx` are read locally (kept hot); slab bytes
//!   resolve through the vault's locator registry.
//! - Authentication is the serve endpoint's bearer/basic token layer;
//!   with no tokens configured the server only starts on a loopback
//!   bind (enforced by the CLI) for anonymous read-only access.
//! - Transport is whatever the serve listener uses: plain HTTP by
//!   default, or in-process TLS (HTTPS) when `tls_cert`/`tls_key` are
//!   configured (`limnium serve --tls-cert … --tls-key …`). Keep the
//!   bind on loopback / a private network when running without TLS.
//! - Encrypted vaults are not decrypted by the bridge (no identity is
//!   configured for `serve`); sealed drops fail closed with an explicit
//!   error.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::UNIX_EPOCH;

use limnifs_core::inode::Inode;
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query::{self, PathEntry};
use limnifs_core::slab_source::SlabSource;
use limnifs_core::vault::VaultIndex;

use crate::hydrate::HydrationCache;
use crate::locator::{LocatorRegistry, LocatorSlabSource};
use crate::serve::TokenScope;
use crate::vault::parse_manifest_at;

/// URL prefix of the `WebDAV` bridge.
pub const DAV_PREFIX: &str = "/dav";
/// `Allow` header advertised for read-only resources.
pub const DAV_ALLOW: &str = "OPTIONS, GET, HEAD, PROPFIND";
const INDEX_FILE: &str = "vault.idx";
const MANIFESTS_DIR: &str = "snapshots";

/// One `WebDAV` response (status, headers, body).
#[derive(Clone, Debug)]
pub struct DavResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl DavResponse {
    fn new(status: u16, reason: &'static str, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body,
        }
    }

    fn text(status: u16, reason: &'static str, body: impl Into<String>) -> Self {
        Self::new(
            status,
            reason,
            "text/plain; charset=utf-8",
            body.into().into_bytes(),
        )
    }

    fn xml(status: u16, reason: &'static str, body: String) -> Self {
        Self::new(
            status,
            reason,
            "application/xml; charset=utf-8",
            body.into_bytes(),
        )
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

// ---------------------------------------------------------------------------
// Bridge + hot manifest/index cache
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified_ns: u128,
}

struct DavSnapshot {
    seq: u64,
    created_ms: u64,
    blob: MetadataBlob,
    paths: BTreeMap<PathBuf, PathEntry>,
}

struct CachedManifest {
    stamp: FileStamp,
    snapshot: Arc<DavSnapshot>,
}

struct DavCatalog {
    manifests: BTreeMap<String, CachedManifest>,
    /// seq -> chosen manifest name (lexicographically greatest name
    /// wins when several manifests share a sequence number).
    seq_lookup: BTreeMap<u64, String>,
    index_stamp: Option<FileStamp>,
    source: Option<Arc<LocatorSlabSource>>,
    source_error: Option<String>,
}

impl DavCatalog {
    fn new() -> Self {
        Self {
            manifests: BTreeMap::new(),
            seq_lookup: BTreeMap::new(),
            index_stamp: None,
            source: None,
            source_error: None,
        }
    }

    fn snapshot(&self, seq: u64) -> Option<Arc<DavSnapshot>> {
        let name = self.seq_lookup.get(&seq)?;
        self.manifests
            .get(name)
            .map(|cached| Arc::clone(&cached.snapshot))
    }

    fn latest_seq(&self) -> Option<u64> {
        self.seq_lookup.keys().next_back().copied()
    }

    fn latest_created_ms(&self) -> u64 {
        self.latest_seq()
            .and_then(|seq| self.snapshot(seq))
            .map_or(0, |snap| snap.created_ms)
    }

    fn ordered_snapshots(&self) -> Vec<Arc<DavSnapshot>> {
        self.seq_lookup
            .values()
            .filter_map(|name| {
                self.manifests
                    .get(name)
                    .map(|cached| Arc::clone(&cached.snapshot))
            })
            .collect()
    }

    /// A catalog narrowed to a scoped token: only allowed snapshot
    /// sequence numbers and, when a path prefix is set, only paths at or
    /// below that prefix. Ancestor directories still resolve implicitly
    /// from their filtered descendants.
    fn scoped(&self, scope: &TokenScope) -> Self {
        let prefix = scope.normalized_prefix();
        let mut manifests = BTreeMap::new();
        let mut seq_lookup = BTreeMap::new();
        for (seq, name) in &self.seq_lookup {
            if !scope.allows_snapshot(*seq) {
                continue;
            }
            let Some(cached) = self.manifests.get(name) else {
                continue;
            };
            let snapshot = if prefix.is_empty() {
                Arc::clone(&cached.snapshot)
            } else {
                let paths = cached
                    .snapshot
                    .paths
                    .iter()
                    .filter(|(path, _)| {
                        let display = path.to_string_lossy().replace('\\', "/");
                        let display = display.trim_matches('/');
                        display == prefix
                            || display
                                .strip_prefix(&prefix)
                                .is_some_and(|rest| rest.starts_with('/'))
                    })
                    .map(|(path, entry)| (path.clone(), entry.clone()))
                    .collect();
                Arc::new(DavSnapshot {
                    seq: cached.snapshot.seq,
                    created_ms: cached.snapshot.created_ms,
                    blob: cached.snapshot.blob.clone(),
                    paths,
                })
            };
            manifests.insert(
                name.clone(),
                CachedManifest {
                    stamp: cached.stamp,
                    snapshot,
                },
            );
            seq_lookup.insert(*seq, name.clone());
        }
        Self {
            manifests,
            seq_lookup,
            index_stamp: self.index_stamp,
            source: self.source.clone(),
            source_error: self.source_error.clone(),
        }
    }
}

/// Read-only `WebDAV` view over a Limnium vault directory.
///
/// The bridge caches parsed manifests keyed by file stamp and reloads
/// a changed manifest or `vault.idx` on the next request, so newly
/// pushed snapshots/slabs appear without restarting the server.
pub struct WebDavBridge {
    vault_dir: PathBuf,
    manifests_dir: PathBuf,
    catalog: Mutex<DavCatalog>,
    /// Metadata key for sealed manifests (#253); `None` reads only
    /// plaintext manifests.
    metadata_key: Option<crate::sealmeta::MetadataKey>,
}

impl WebDavBridge {
    /// Open a read-only view of the vault at `vault_dir`.
    #[must_use]
    pub fn new(vault_dir: impl Into<PathBuf>) -> Self {
        let vault_dir = vault_dir.into();
        let manifests_dir = vault_dir.join(MANIFESTS_DIR);
        Self {
            vault_dir,
            manifests_dir,
            catalog: Mutex::new(DavCatalog::new()),
            metadata_key: None,
        }
    }

    /// Open a read-only view that transparently unwraps sealed metadata
    /// manifests (#253) with `metadata_key`.
    #[must_use]
    pub fn with_metadata_key(
        vault_dir: impl Into<PathBuf>,
        metadata_key: crate::sealmeta::MetadataKey,
    ) -> Self {
        let mut bridge = Self::new(vault_dir);
        bridge.metadata_key = Some(metadata_key);
        bridge
    }

    /// Handle one `WebDAV` request. `raw_path` is the request path
    /// (query already stripped) starting with `/dav`.
    pub fn handle(
        &self,
        method: &str,
        raw_path: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> DavResponse {
        self.handle_scoped(method, raw_path, headers, body, None)
    }

    /// Handle one `WebDAV` request narrowed to an optional token scope
    /// (#250): out-of-scope snapshots return 403 and out-of-scope paths
    /// are absent from the filtered catalog (404), including listings.
    #[allow(clippy::too_many_lines)]
    pub fn handle_scoped(
        &self,
        method: &str,
        raw_path: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        scope: Option<&TokenScope>,
    ) -> DavResponse {
        let Some(rest) = raw_path.strip_prefix(DAV_PREFIX) else {
            return DavResponse::text(404, "Not Found", "not found");
        };
        if !rest.is_empty() && !rest.starts_with('/') {
            return DavResponse::text(404, "Not Found", "not found");
        }
        if method == "OPTIONS" {
            return options_response();
        }
        if !matches!(method, "GET" | "HEAD" | "PROPFIND") {
            return read_only_refusal(method);
        }
        let segments = match decode_segments(rest) {
            Ok(segments) => segments,
            Err(failure) => return failure,
        };
        if let Some(scope) = scope {
            if let Some(denied) = scope_snapshot_denied(scope, &segments) {
                return denied;
            }
        }

        let mut catalog_guard = self.catalog.lock().unwrap_or_else(PoisonError::into_inner);
        self.refresh_locked(&mut catalog_guard);
        let scoped_catalog = scope
            .filter(|scope| scope.restricts_reads())
            .map(|scope| catalog_guard.scoped(scope));
        let catalog: &DavCatalog = scoped_catalog.as_ref().unwrap_or(&catalog_guard);

        let Some(resolved) = resolve(catalog, &segments) else {
            return DavResponse::text(404, "Not Found", "not found");
        };
        let is_collection = is_collection(&resolved);

        if method == "PROPFIND" {
            let depth = match parse_depth(headers) {
                Ok(depth) => depth,
                Err(failure) => return failure,
            };
            let requested = requested_props(body);
            let href = canonical_href(&segments, is_collection);
            let Some(target) = target_info(catalog, &resolved, &href) else {
                return DavResponse::text(404, "Not Found", "not found");
            };
            let mut nodes = vec![target];
            if depth == Depth::One && is_collection {
                nodes.extend(child_infos(catalog, &resolved, &href));
            }
            drop(catalog_guard);
            return propfind_response(&nodes, requested.as_deref());
        }

        // GET / HEAD
        match resolved {
            Resolved::SnapshotFile { seq, path } | Resolved::VersionFile { seq, path } => {
                let Some(snap) = catalog.snapshot(seq) else {
                    return DavResponse::text(404, "Not Found", "not found");
                };
                let Some(entry) = snap.paths.get(&path).cloned() else {
                    return DavResponse::text(404, "Not Found", "not found");
                };
                if query::is_directory(entry.mode) {
                    return DavResponse::text(404, "Not Found", "not found");
                }
                let source = catalog.source.clone();
                let source_error = catalog.source_error.clone();
                drop(catalog_guard);
                let Some(source) = source else {
                    let message = source_error.unwrap_or_else(|| "vault index unavailable".into());
                    return DavResponse::text(
                        500,
                        "Internal Server Error",
                        format!("cannot read vault slab index: {message}"),
                    );
                };
                let href = canonical_href(&segments, false);
                let node = file_node_info(seq, &path, &entry, snap.created_ms, &href);
                serve_file(
                    &snap,
                    &path,
                    &entry,
                    &node,
                    &source,
                    method == "HEAD",
                    headers.get("range").map(String::as_str),
                )
            }
            other => {
                let href = canonical_href(&segments, true);
                let Some(target) = target_info(catalog, &other, &href) else {
                    return DavResponse::text(404, "Not Found", "not found");
                };
                let children = child_infos(catalog, &other, &href);
                drop(catalog_guard);
                let html = directory_html(&target.display, &children);
                let len = html.len();
                DavResponse::new(
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    if method == "HEAD" {
                        Vec::new()
                    } else {
                        html.into_bytes()
                    },
                )
                .header("Content-Length", len.to_string())
                .header("Last-Modified", http_date(target.mtime_ms))
            }
        }
    }

    fn refresh_locked(&self, catalog: &mut DavCatalog) {
        // Manifest directory stamps: parse only new/changed manifests.
        let mut current: BTreeMap<String, FileStamp> = BTreeMap::new();
        if let Ok(entries) = fs::read_dir(&self.manifests_dir) {
            for entry in entries.flatten() {
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if !file_type.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.')
                    || !Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
                {
                    continue;
                }
                if parse_seq_name(&name).is_none() {
                    continue;
                }
                if let Some(stamp) = file_stamp(&entry.path()) {
                    current.insert(name, stamp);
                }
            }
        }

        let removed: Vec<String> = catalog
            .manifests
            .keys()
            .filter(|name| !current.contains_key(*name))
            .cloned()
            .collect();
        for name in removed {
            catalog.manifests.remove(&name);
        }
        for (name, stamp) in &current {
            let unchanged = catalog
                .manifests
                .get(name)
                .is_some_and(|cached| cached.stamp == *stamp);
            if unchanged {
                continue;
            }
            let sealed_state =
                crate::vaultkeys::vault_metadata_sealed(&self.vault_dir).unwrap_or(false);
            let Some(snap) = load_manifest_snapshot(
                &self.manifests_dir,
                name,
                *stamp,
                self.metadata_key.as_ref(),
                sealed_state,
            ) else {
                catalog.manifests.remove(name);
                continue;
            };
            catalog.manifests.insert(
                name.clone(),
                CachedManifest {
                    stamp: *stamp,
                    snapshot: Arc::new(snap),
                },
            );
        }
        // seq -> manifest name, deterministically choosing the last
        // lexicographic manifest when a sequence number repeats.
        let mut seq_lookup: BTreeMap<u64, String> = BTreeMap::new();
        for (name, cached) in &catalog.manifests {
            let seq = cached.snapshot.seq;
            let replace = seq_lookup
                .get(&seq)
                .is_none_or(|existing| existing.as_str() < name.as_str());
            if replace {
                seq_lookup.insert(seq, name.clone());
            }
        }
        catalog.seq_lookup = seq_lookup;

        // Slab index: reload when vault.idx changes.
        let index_path = self.vault_dir.join(INDEX_FILE);
        let stamp = file_stamp(&index_path);
        if stamp != catalog.index_stamp
            || (catalog.source.is_none() && catalog.source_error.is_none())
        {
            match stamp {
                None => {
                    catalog.source = None;
                    catalog.source_error = Some(format!("{} is missing", index_path.display()));
                    catalog.index_stamp = None;
                }
                Some(_) => match build_slab_source(&self.vault_dir) {
                    Ok(source) => {
                        catalog.source = Some(source);
                        catalog.source_error = None;
                    }
                    Err(error) => {
                        catalog.source = None;
                        catalog.source_error = Some(error);
                    }
                },
            }
            catalog.index_stamp = stamp;
        }
    }
}

fn parse_seq_name(name: &str) -> Option<u64> {
    crate::snapshot_fs::parse_snapshot_manifest_seq(name)
}

/// Explicit out-of-scope snapshot sequence numbers return 403 before
/// resolution. Path-level filtering happens through
/// [`DavCatalog::scoped`] (out-of-scope paths are absent, 404).
fn scope_snapshot_denied(scope: &TokenScope, segments: &[String]) -> Option<DavResponse> {
    let denied = || {
        Some(DavResponse::text(
            403,
            "Forbidden",
            "snapshot is outside this token's scope",
        ))
    };
    match segments.first().map(String::as_str) {
        Some("snapshots") => {
            if let Some(seq) = segments.get(1).and_then(|text| text.parse::<u64>().ok()) {
                if !scope.allows_snapshot(seq) {
                    return denied();
                }
            }
            None
        }
        Some("versions") => {
            let rest = &segments[1..];
            if rest.len() >= 2 {
                if let Some(seq) = rest.last().and_then(|text| text.parse::<u64>().ok()) {
                    if !scope.allows_snapshot(seq) {
                        return denied();
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    let modified_ns = modified
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    Some(FileStamp {
        len: meta.len(),
        modified_ns,
    })
}

fn modified_ms(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn load_manifest_snapshot(
    manifests_dir: &Path,
    name: &str,
    stamp: FileStamp,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
    sealed_state: bool,
) -> Option<DavSnapshot> {
    let seq = parse_seq_name(name)?;
    let path = manifests_dir.join(name);
    let raw = fs::read(&path).ok()?;
    if u64::try_from(raw.len()).ok() != Some(stamp.len) {
        // Changed between stat and read; next request re-reads.
        return None;
    }
    let bytes = crate::sealmeta::open_manifest(
        metadata_key,
        &raw,
        sealed_state,
        &format!("snapshot {seq} manifest"),
    )
    .ok()?;
    let (blob, root_inode) =
        parse_manifest_at(&bytes, manifests_dir.parent().unwrap_or(manifests_dir)).ok()?;
    let paths = query::path_map(&blob, root_inode).ok()?;
    Some(DavSnapshot {
        seq,
        created_ms: modified_ms(&path),
        blob,
        paths,
    })
}

fn build_slab_source(vault_dir: &Path) -> std::result::Result<Arc<LocatorSlabSource>, String> {
    let bytes =
        fs::read(vault_dir.join(INDEX_FILE)).map_err(|e| format!("read {INDEX_FILE}: {e}"))?;
    let index = VaultIndex::deserialize(&bytes).map_err(|e| format!("{INDEX_FILE}: {e}"))?;
    let registry = LocatorRegistry::for_vault(vault_dir);
    let hydration = Arc::new(HydrationCache::ephemeral());
    Ok(Arc::new(LocatorSlabSource::new(
        Arc::new(index),
        Arc::new(registry),
        hydration,
    )))
}

// ---------------------------------------------------------------------------
// Path decoding + resolution
// ---------------------------------------------------------------------------

fn bad_request(message: &str) -> DavResponse {
    DavResponse::text(400, "Bad Request", format!("invalid DAV path: {message}"))
}

fn read_only_refusal(method: &str) -> DavResponse {
    DavResponse::text(
        405,
        "Method Not Allowed",
        format!("read-only snapshot bridge: {method} is not permitted"),
    )
    .header("Allow", DAV_ALLOW)
}

fn options_response() -> DavResponse {
    DavResponse::new(200, "OK", "text/plain; charset=utf-8", Vec::new())
        .header("DAV", "1")
        .header("Allow", DAV_ALLOW)
        .header("MS-Author-Via", "DAV")
        .header("Accept-Ranges", "bytes")
}

fn percent_decode_segment(segment: &str) -> std::result::Result<String, DavResponse> {
    let bytes = segment.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(bad_request("truncated percent escape"));
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(bad_request("invalid percent escape"));
            };
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| bad_request("path is not valid UTF-8"))
}

fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if keep {
            out.push(*byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn decode_segments(rest: &str) -> std::result::Result<Vec<String>, DavResponse> {
    let trimmed = rest.strip_prefix('/').unwrap_or(rest);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    let mut out = Vec::with_capacity(parts.len());
    for (index, raw) in parts.iter().enumerate() {
        let is_last = index + 1 == parts.len();
        if raw.is_empty() {
            if is_last {
                continue; // trailing slash
            }
            return Err(bad_request("empty path segment"));
        }
        let decoded = percent_decode_segment(raw)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('\0')
            || decoded.contains('/')
            || decoded.contains('\\')
        {
            return Err(bad_request("disallowed path segment"));
        }
        out.push(decoded);
    }
    Ok(out)
}

fn canonical_href(segments: &[String], is_collection: bool) -> String {
    if segments.is_empty() {
        return format!("{DAV_PREFIX}/");
    }
    let mut href = String::from(DAV_PREFIX);
    for segment in segments {
        href.push('/');
        href.push_str(&percent_encode_segment(segment));
    }
    if is_collection {
        href.push('/');
    }
    href
}

#[derive(Debug)]
enum Resolved {
    Root,
    SnapshotsRoot,
    VersionsRoot,
    SnapshotDir { seq: u64, path: PathBuf },
    SnapshotFile { seq: u64, path: PathBuf },
    VersionsTreeDir { rel: PathBuf },
    VersionsFileDir { rel: PathBuf },
    VersionFile { seq: u64, path: PathBuf },
}

fn is_collection(resolved: &Resolved) -> bool {
    !matches!(
        resolved,
        Resolved::SnapshotFile { .. } | Resolved::VersionFile { .. }
    )
}

fn resolve(catalog: &DavCatalog, segments: &[String]) -> Option<Resolved> {
    let Some(first) = segments.first() else {
        return Some(Resolved::Root);
    };
    match first.as_str() {
        "snapshots" => {
            if segments.len() == 1 {
                return Some(Resolved::SnapshotsRoot);
            }
            let seq = segments[1].parse::<u64>().ok()?;
            let snap = catalog.snapshot(seq)?;
            resolve_in_snapshot(&snap, seq, &segments[2..])
        }
        "latest" => {
            let seq = catalog.latest_seq()?;
            let snap = catalog.snapshot(seq)?;
            resolve_in_snapshot(&snap, seq, &segments[1..])
        }
        "versions" => resolve_versions(catalog, &segments[1..]),
        _ => None,
    }
}

fn resolve_in_snapshot(snap: &DavSnapshot, seq: u64, rel_segments: &[String]) -> Option<Resolved> {
    if rel_segments.is_empty() {
        return Some(Resolved::SnapshotDir {
            seq,
            path: PathBuf::new(),
        });
    }
    let mut path = PathBuf::new();
    for segment in rel_segments {
        path.push(segment);
    }
    if let Some(entry) = snap.paths.get(&path) {
        if query::is_directory(entry.mode) {
            return Some(Resolved::SnapshotDir { seq, path });
        }
        return Some(Resolved::SnapshotFile { seq, path });
    }
    let has_children = snap
        .paths
        .keys()
        .any(|candidate| candidate != &path && candidate.starts_with(&path));
    if has_children {
        Some(Resolved::SnapshotDir { seq, path })
    } else {
        None
    }
}

fn all_file_paths(catalog: &DavCatalog) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    for cached in catalog.manifests.values() {
        for (path, entry) in &cached.snapshot.paths {
            if !path.as_os_str().is_empty() && !query::is_directory(entry.mode) {
                out.insert(path.clone());
            }
        }
    }
    out
}

fn resolve_versions(catalog: &DavCatalog, rel_segments: &[String]) -> Option<Resolved> {
    if rel_segments.is_empty() {
        return Some(Resolved::VersionsRoot);
    }
    let files = all_file_paths(catalog);
    let mut rel = PathBuf::new();
    for segment in rel_segments {
        rel.push(segment);
    }
    // `/dav/versions/<file path>/<seq>` — a concrete version file.
    if rel_segments.len() >= 2 {
        if let Some(last) = rel_segments.last() {
            if let Ok(seq) = last.parse::<u64>() {
                let mut parent = PathBuf::new();
                for segment in &rel_segments[..rel_segments.len() - 1] {
                    parent.push(segment);
                }
                if files.contains(&parent) {
                    return Some(Resolved::VersionFile { seq, path: parent });
                }
            }
        }
    }
    if files.contains(&rel) {
        return Some(Resolved::VersionsFileDir { rel });
    }
    let has_children = files
        .iter()
        .any(|candidate| candidate != &rel && candidate.starts_with(&rel));
    if has_children {
        Some(Resolved::VersionsTreeDir { rel })
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Resource metadata + directory children
// ---------------------------------------------------------------------------

struct NodeInfo {
    href: String,
    display: String,
    is_collection: bool,
    size: u64,
    mtime_ms: u64,
    etag: String,
    content_type: &'static str,
}

fn content_type_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("txt" | "md" | "log" | "csv" | "toml" | "yaml" | "yml") => "text/plain; charset=utf-8",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn etag_for(seed: &str) -> String {
    format!("\"{:016x}\"", fnv1a(seed))
}

fn display_name_for(path: &Path, fallback: &str) -> String {
    path.file_name().map_or_else(
        || fallback.to_string(),
        |name| name.to_string_lossy().to_string(),
    )
}

fn file_node_info(
    seq: u64,
    path: &Path,
    entry: &PathEntry,
    created_ms: u64,
    href: &str,
) -> NodeInfo {
    NodeInfo {
        href: href.to_string(),
        display: display_name_for(path, "file"),
        is_collection: false,
        size: entry.size,
        mtime_ms: created_ms,
        etag: etag_for(&format!("{seq}:{}:{}", path.to_string_lossy(), entry.size)),
        content_type: content_type_for(path),
    }
}

fn target_info(catalog: &DavCatalog, resolved: &Resolved, href: &str) -> Option<NodeInfo> {
    let latest_created = catalog.latest_created_ms();
    let node = match resolved {
        Resolved::Root => collection_node("limnium", href, latest_created, "root"),
        Resolved::SnapshotsRoot => collection_node("snapshots", href, latest_created, "snapshots"),
        Resolved::VersionsRoot => collection_node("versions", href, latest_created, "versions"),
        Resolved::SnapshotDir { seq, path } => {
            let snap = catalog.snapshot(*seq)?;
            let display = if path.as_os_str().is_empty() {
                format!("{seq:08}")
            } else {
                display_name_for(path, "dir")
            };
            collection_node(
                &display,
                href,
                snap.created_ms,
                &format!("dir:{seq}:{}", path.to_string_lossy()),
            )
        }
        Resolved::SnapshotFile { seq, path } => {
            let snap = catalog.snapshot(*seq)?;
            let entry = snap.paths.get(path)?;
            file_node_info(*seq, path, entry, snap.created_ms, href)
        }
        Resolved::VersionsTreeDir { rel } => collection_node(
            &display_name_for(rel, "versions"),
            href,
            versions_mtime(catalog, rel),
            &format!("vdir:{}", rel.to_string_lossy()),
        ),
        Resolved::VersionsFileDir { rel } => collection_node(
            &display_name_for(rel, "versions"),
            href,
            versions_mtime(catalog, rel),
            &format!("vfile:{}", rel.to_string_lossy()),
        ),
        Resolved::VersionFile { seq, path } => {
            let snap = catalog.snapshot(*seq)?;
            let entry = snap.paths.get(path)?;
            if query::is_directory(entry.mode) {
                return None;
            }
            file_node_info(*seq, path, entry, snap.created_ms, href)
        }
    };
    Some(node)
}

fn collection_node(display: &str, href: &str, mtime_ms: u64, etag_seed: &str) -> NodeInfo {
    NodeInfo {
        href: href.to_string(),
        display: display.to_string(),
        is_collection: true,
        size: 0,
        mtime_ms,
        etag: etag_for(etag_seed),
        content_type: "httpd/unix-directory",
    }
}

fn versions_mtime(catalog: &DavCatalog, rel: &Path) -> u64 {
    catalog
        .ordered_snapshots()
        .iter()
        .filter(|snap| {
            snap.paths
                .keys()
                .any(|path| path == rel || path.starts_with(rel))
        })
        .map(|snap| snap.created_ms)
        .max()
        .unwrap_or_else(|| catalog.latest_created_ms())
}

struct Child {
    name: String,
    is_collection: bool,
    size: u64,
    mtime_ms: u64,
    etag: String,
    content_type: &'static str,
}

fn child_infos(catalog: &DavCatalog, resolved: &Resolved, parent_href: &str) -> Vec<NodeInfo> {
    let children = children_of(catalog, resolved);
    children
        .into_iter()
        .map(|child| {
            let encoded = percent_encode_segment(&child.name);
            let href = if child.is_collection {
                format!("{parent_href}{encoded}/")
            } else {
                format!("{parent_href}{encoded}")
            };
            NodeInfo {
                href,
                display: child.name,
                is_collection: child.is_collection,
                size: child.size,
                mtime_ms: child.mtime_ms,
                etag: child.etag,
                content_type: child.content_type,
            }
        })
        .collect()
}

fn children_of(catalog: &DavCatalog, resolved: &Resolved) -> Vec<Child> {
    match resolved {
        Resolved::Root => {
            let mut out = vec![
                Child {
                    name: "snapshots".to_string(),
                    is_collection: true,
                    size: 0,
                    mtime_ms: catalog.latest_created_ms(),
                    etag: etag_for("root:snapshots"),
                    content_type: "httpd/unix-directory",
                },
                Child {
                    name: "versions".to_string(),
                    is_collection: true,
                    size: 0,
                    mtime_ms: catalog.latest_created_ms(),
                    etag: etag_for("root:versions"),
                    content_type: "httpd/unix-directory",
                },
            ];
            if catalog.latest_seq().is_some() {
                out.push(Child {
                    name: "latest".to_string(),
                    is_collection: true,
                    size: 0,
                    mtime_ms: catalog.latest_created_ms(),
                    etag: etag_for("root:latest"),
                    content_type: "httpd/unix-directory",
                });
            }
            out.sort_by(|a, b| a.name.cmp(&b.name));
            out
        }
        Resolved::SnapshotsRoot => catalog
            .seq_lookup
            .iter()
            .filter_map(|(seq, name)| {
                let cached = catalog.manifests.get(name)?;
                Some(Child {
                    name: format!("{seq:08}"),
                    is_collection: true,
                    size: 0,
                    mtime_ms: cached.snapshot.created_ms,
                    etag: etag_for(&format!("snapshot:{seq}")),
                    content_type: "httpd/unix-directory",
                })
            })
            .collect(),
        Resolved::SnapshotDir { seq, path } => {
            let Some(snap) = catalog.snapshot(*seq) else {
                return Vec::new();
            };
            snapshot_dir_children(&snap, *seq, path)
        }
        Resolved::SnapshotFile { .. } | Resolved::VersionFile { .. } => Vec::new(),
        Resolved::VersionsRoot => version_tree_children(catalog, Path::new("")),
        Resolved::VersionsTreeDir { rel } => version_tree_children(catalog, rel),
        Resolved::VersionsFileDir { rel } => version_file_children(catalog, rel),
    }
}

fn snapshot_dir_children(snap: &DavSnapshot, seq: u64, dir: &Path) -> Vec<Child> {
    // name -> (is_collection, size)
    let mut map: BTreeMap<String, (bool, u64)> = BTreeMap::new();
    for (path, entry) in &snap.paths {
        if path == dir {
            continue;
        }
        let rel = if dir.as_os_str().is_empty() {
            path.clone()
        } else {
            let Ok(stripped) = path.strip_prefix(dir) else {
                continue;
            };
            stripped.to_path_buf()
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let mut components = rel.components();
        let Some(first) = components.next() else {
            continue;
        };
        let name = first.as_os_str().to_string_lossy().to_string();
        let deeper = components.next().is_some();
        let is_collection = deeper || query::is_directory(entry.mode);
        let slot = map.entry(name).or_insert((is_collection, 0));
        slot.0 |= is_collection;
        if !deeper && !query::is_directory(entry.mode) {
            slot.1 = entry.size;
        }
    }
    map.into_iter()
        .map(|(name, (is_collection, size))| {
            let child_path = if dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                dir.join(&name)
            };
            Child {
                etag: etag_for(&format!(
                    "{seq}:{}:{size}:{}",
                    child_path.to_string_lossy(),
                    if is_collection { "d" } else { "f" }
                )),
                name,
                is_collection,
                size,
                mtime_ms: snap.created_ms,
                content_type: if is_collection {
                    "httpd/unix-directory"
                } else {
                    content_type_for(&child_path)
                },
            }
        })
        .collect()
}

fn version_tree_children(catalog: &DavCatalog, rel: &Path) -> Vec<Child> {
    let files = all_file_paths(catalog);
    let mut names: BTreeSet<String> = BTreeSet::new();
    for path in &files {
        let relative = if rel.as_os_str().is_empty() {
            path.clone()
        } else {
            let Ok(stripped) = path.strip_prefix(rel) else {
                continue;
            };
            stripped.to_path_buf()
        };
        let Some(first) = relative.components().next() else {
            continue;
        };
        names.insert(first.as_os_str().to_string_lossy().to_string());
    }
    let mtime_ms = catalog.latest_created_ms();
    names
        .into_iter()
        .map(|name| {
            let child_rel = if rel.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel.join(&name)
            };
            Child {
                etag: etag_for(&format!("vdir:{}", child_rel.to_string_lossy())),
                name,
                is_collection: true,
                size: 0,
                mtime_ms,
                content_type: "httpd/unix-directory",
            }
        })
        .collect()
}

fn version_file_children(catalog: &DavCatalog, rel: &Path) -> Vec<Child> {
    let mut out = Vec::new();
    for snap in catalog.ordered_snapshots() {
        let Some(entry) = snap.paths.get(rel) else {
            continue;
        };
        if query::is_directory(entry.mode) {
            continue;
        }
        out.push(Child {
            name: format!("{:08}", snap.seq),
            is_collection: false,
            size: entry.size,
            mtime_ms: snap.created_ms,
            etag: etag_for(&format!(
                "ver:{}:{}:{}",
                snap.seq,
                rel.to_string_lossy(),
                entry.size
            )),
            content_type: content_type_for(rel),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// PROPFIND XML
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Depth {
    Zero,
    One,
}

fn parse_depth(headers: &BTreeMap<String, String>) -> std::result::Result<Depth, DavResponse> {
    let Some(raw) = headers.get("depth") else {
        // Be friendly to clients that omit Depth: list one level.
        return Ok(Depth::One);
    };
    match raw.trim() {
        "0" => Ok(Depth::Zero),
        "1" => Ok(Depth::One),
        "infinity" => Err(DavResponse::xml(
            403,
            "Forbidden",
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>"
                .to_string(),
        )),
        _ => Err(DavResponse::text(
            400,
            "Bad Request",
            format!("unsupported Depth header: {raw}"),
        )),
    }
}

const KNOWN_PROPS: [&str; 8] = [
    "displayname",
    "resourcetype",
    "getcontentlength",
    "getlastmodified",
    "getcontenttype",
    "getetag",
    "supportedlock",
    "creationdate",
];

/// `None` means `allprop` (or an empty body).
pub(crate) fn requested_props(body: &[u8]) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains("allprop") {
        return None;
    }
    let mut in_prop = false;
    let mut out: Vec<String> = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let Some(open_rel) = text[index..].find('<') else {
            break;
        };
        let open = index + open_rel;
        let Some(close_rel) = text[open..].find('>') else {
            break;
        };
        let close = open + close_rel;
        let tag = text[open + 1..close].trim();
        index = close + 1;
        if tag.starts_with('!') || tag.starts_with('?') {
            continue;
        }
        let closing = tag.starts_with('/');
        let body_tag = tag.trim_start_matches('/');
        let name_end = body_tag
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(body_tag.len());
        let qname = &body_tag[..name_end];
        let local = qname.rsplit(':').next().unwrap_or(qname);
        if local == "prop" {
            in_prop = !closing && !tag.ends_with('/');
            continue;
        }
        if in_prop && !closing && !local.is_empty() && !out.iter().any(|item| item == local) {
            out.push(local.to_string());
        }
    }
    Some(out)
}

fn propfind_response(nodes: &[NodeInfo], requested: Option<&[String]>) -> DavResponse {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    for node in nodes {
        xml.push_str("<D:response>");
        let _ = write!(xml, "<D:href>{}</D:href>", xml_escape(&node.href));
        let mut unknown: Vec<&str> = Vec::new();
        let props: Vec<&str> = match requested {
            None => KNOWN_PROPS.to_vec(),
            Some(list) => {
                let mut known = Vec::new();
                for name in list {
                    if KNOWN_PROPS.contains(&name.as_str()) {
                        known.push(name.as_str());
                    } else if name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    {
                        unknown.push(name.as_str());
                    }
                }
                known
            }
        };
        xml.push_str("<D:propstat><D:prop>");
        for name in &props {
            write_prop(&mut xml, name, node);
        }
        xml.push_str("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>");
        if !unknown.is_empty() {
            xml.push_str("<D:propstat><D:prop>");
            for name in &unknown {
                let _ = write!(xml, "<D:{name}/>");
            }
            xml.push_str("</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>");
        }
        xml.push_str("</D:response>\n");
    }
    xml.push_str("</D:multistatus>\n");
    DavResponse::xml(207, "Multi-Status", xml)
}

fn write_prop(out: &mut String, name: &str, node: &NodeInfo) {
    match name {
        "displayname" => {
            let _ = write!(
                out,
                "<D:displayname>{}</D:displayname>",
                xml_escape(&node.display)
            );
        }
        "resourcetype" => {
            if node.is_collection {
                out.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
            } else {
                out.push_str("<D:resourcetype/>");
            }
        }
        "getcontentlength" => {
            let _ = write!(
                out,
                "<D:getcontentlength>{}</D:getcontentlength>",
                node.size
            );
        }
        "getlastmodified" => {
            let _ = write!(
                out,
                "<D:getlastmodified>{}</D:getlastmodified>",
                http_date(node.mtime_ms)
            );
        }
        "getcontenttype" => {
            let _ = write!(
                out,
                "<D:getcontenttype>{}</D:getcontenttype>",
                xml_escape(node.content_type)
            );
        }
        "getetag" => {
            let _ = write!(out, "<D:getetag>{}</D:getetag>", xml_escape(&node.etag));
        }
        "supportedlock" => out.push_str("<D:supportedlock/>"),
        "creationdate" => {
            let _ = write!(
                out,
                "<D:creationdate>{}</D:creationdate>",
                iso_date(node.mtime_ms)
            );
        }
        _ => {}
    }
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn directory_html(title: &str, children: &[NodeInfo]) -> String {
    let mut html = format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Index of {}</title></head><body>",
        xml_escape(title)
    );
    let _ = write!(html, "<h1>Index of {}</h1>\n<ul>\n", xml_escape(title));
    for child in children {
        let _ = writeln!(
            html,
            "<li><a href=\"{}\">{}{}</a></li>",
            xml_escape(&child.href),
            xml_escape(&child.display),
            if child.is_collection { "/" } else { "" }
        );
    }
    html.push_str("</ul>\n</body></html>\n");
    html
}

// ---------------------------------------------------------------------------
// GET / HEAD with ranges
// ---------------------------------------------------------------------------

enum RangeParse {
    None,
    Unsatisfiable,
    Range(u64, u64),
}

fn parse_range(header: Option<&str>, total: u64) -> RangeParse {
    let Some(header) = header else {
        return RangeParse::None;
    };
    let Some(specs) = header.trim().strip_prefix("bytes=") else {
        return RangeParse::None;
    };
    let spec = specs.split(',').next().unwrap_or("").trim();
    let Some((start_text, end_text)) = spec.split_once('-') else {
        return RangeParse::Unsatisfiable;
    };
    if total == 0 {
        return RangeParse::Unsatisfiable;
    }
    let start_text = start_text.trim();
    let end_text = end_text.trim();
    if start_text.is_empty() {
        let Ok(suffix) = end_text.parse::<u64>() else {
            return RangeParse::Unsatisfiable;
        };
        if suffix == 0 {
            return RangeParse::Unsatisfiable;
        }
        return RangeParse::Range(total.saturating_sub(suffix), total - 1);
    }
    let Ok(start) = start_text.parse::<u64>() else {
        return RangeParse::Unsatisfiable;
    };
    if start >= total {
        return RangeParse::Unsatisfiable;
    }
    let end = if end_text.is_empty() {
        total - 1
    } else {
        let Ok(end_raw) = end_text.parse::<u64>() else {
            return RangeParse::Unsatisfiable;
        };
        if end_raw < start {
            return RangeParse::Unsatisfiable;
        }
        end_raw.min(total - 1)
    };
    RangeParse::Range(start, end)
}

#[allow(clippy::too_many_arguments)]
fn serve_file(
    snap: &DavSnapshot,
    path: &Path,
    entry: &PathEntry,
    node: &NodeInfo,
    source: &Arc<LocatorSlabSource>,
    head: bool,
    range_header: Option<&str>,
) -> DavResponse {
    let total = entry.size;
    let (status, reason, start, len, content_range) = match parse_range(range_header, total) {
        RangeParse::None => (200, "OK", 0, total, None),
        RangeParse::Unsatisfiable => {
            return DavResponse::new(
                416,
                "Range Not Satisfiable",
                "text/plain; charset=utf-8",
                Vec::new(),
            )
            .header("Content-Range", format!("bytes */{total}"))
            .header("Accept-Ranges", "bytes");
        }
        RangeParse::Range(start, end) => (
            206,
            "Partial Content",
            start,
            end - start + 1,
            Some(format!("bytes {start}-{end}/{total}")),
        ),
    };
    let base = |body: Vec<u8>| {
        let mut resp = DavResponse::new(status, reason, node.content_type, body)
            .header("Content-Length", len.to_string())
            .header("Accept-Ranges", "bytes")
            .header("ETag", node.etag.clone())
            .header("Last-Modified", http_date(node.mtime_ms));
        if let Some(range) = &content_range {
            resp = resp.header("Content-Range", range.clone());
        }
        resp
    };
    if head {
        return base(Vec::new());
    }
    if len == 0 {
        return base(Vec::new());
    }
    let Some(inode) = snap.blob.inode_by_number(entry.inode_number) else {
        return DavResponse::text(500, "Internal Server Error", "inode missing from manifest");
    };
    let end_exclusive = start.saturating_add(len);
    match read_inode_range(inode, source.as_ref(), start, end_exclusive, path) {
        Ok(bytes) => base(bytes),
        Err(error) => DavResponse::text(500, "Internal Server Error", error),
    }
}

fn read_inode_range(
    inode: &Inode,
    source: &dyn SlabSource,
    start: u64,
    end_exclusive: u64,
    path: &Path,
) -> std::result::Result<Vec<u8>, String> {
    crate::snapshot_fs::read_inode_range(
        inode,
        source,
        start,
        end_exclusive,
        &path.to_string_lossy(),
    )
}

// ---------------------------------------------------------------------------
// Date formatting (UTC, no external crate)
// ---------------------------------------------------------------------------

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

struct UtcParts {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    weekday: usize,
}

fn utc_parts(ms: u64) -> UtcParts {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was a Thursday (index 4 with Sunday = 0).
    let weekday = usize::try_from((days + 4).rem_euclid(7)).unwrap_or(0);
    UtcParts {
        year,
        month,
        day,
        hour: (rem / 3600) as u32,
        minute: ((rem % 3600) / 60) as u32,
        second: (rem % 60) as u32,
        weekday,
    }
}

fn http_date(ms: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts = utc_parts(ms);
    let month = MONTHS
        .get(parts.month.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("Jan");
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[parts.weekday],
        parts.day,
        month,
        parts.year,
        parts.hour,
        parts.minute,
        parts.second
    )
}

fn iso_date(ms: u64) -> String {
    let parts = utc_parts(ms);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_decode_and_reject_traversal() {
        assert_eq!(
            decode_segments("/snapshots/00000001/a%20b.txt").unwrap(),
            vec!["snapshots", "00000001", "a b.txt"]
        );
        assert_eq!(decode_segments("").unwrap(), Vec::<String>::new());
        assert_eq!(decode_segments("/").unwrap(), Vec::<String>::new());
        assert_eq!(
            decode_segments("/snapshots/00000001/dir/").unwrap(),
            vec!["snapshots", "00000001", "dir"]
        );
        assert_eq!(decode_segments("/a/%2e%2e/b").unwrap_err().status, 400);
        assert_eq!(decode_segments("/a/../b").unwrap_err().status, 400);
        assert_eq!(decode_segments("/a%2fb").unwrap_err().status, 400);
        assert_eq!(decode_segments("/a//b").unwrap_err().status, 400);
        assert_eq!(decode_segments("/a%zz").unwrap_err().status, 400);
        assert_eq!(decode_segments("/a\\b").unwrap_err().status, 400);
    }

    #[test]
    fn href_roundtrip_encodes_specials() {
        let href = canonical_href(
            &[
                "snapshots".to_string(),
                "00000001".to_string(),
                "a b&c.txt".to_string(),
            ],
            false,
        );
        assert_eq!(href, "/dav/snapshots/00000001/a%20b%26c.txt");
        let dir = canonical_href(&["latest".to_string()], true);
        assert_eq!(dir, "/dav/latest/");
    }

    #[test]
    fn range_parsing_cases() {
        match parse_range(Some("bytes=0-9"), 20) {
            RangeParse::Range(0, 9) => {}
            _ => panic!("expected 0-9"),
        }
        match parse_range(Some("bytes=-5"), 20) {
            RangeParse::Range(15, 19) => {}
            _ => panic!("expected suffix 15-19"),
        }
        match parse_range(Some("bytes=25-"), 20) {
            RangeParse::Unsatisfiable => {}
            _ => panic!("expected unsatisfiable"),
        }
        match parse_range(None, 20) {
            RangeParse::None => {}
            _ => panic!("expected none"),
        }
    }

    #[test]
    fn prop_request_parsing() {
        assert!(requested_props(b"").is_none());
        assert!(
            requested_props(b"<D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>").is_none()
        );
        let props = requested_props(
            b"<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getcontentlength/><D:getetag/><D:foo/></D:prop></D:propfind>",
        )
        .unwrap();
        assert_eq!(props, vec!["getcontentlength", "getetag", "foo"]);
    }

    #[test]
    fn dates_format() {
        // 1970-01-01T00:00:00Z was a Thursday.
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        // 2024-02-29T12:34:56Z (leap day).
        let ms = 1_709_210_096_000u64;
        assert_eq!(http_date(ms), "Thu, 29 Feb 2024 12:34:56 GMT");
        assert_eq!(iso_date(ms), "2024-02-29T12:34:56Z");
    }

    #[test]
    fn seq_names() {
        assert_eq!(parse_seq_name("00000001-deadbeef.lim"), Some(1));
        assert_eq!(parse_seq_name("arbitrary.lim"), None);
        assert_eq!(parse_seq_name("00000001-zzzz.lim"), None);
    }
}
