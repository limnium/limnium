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
use crate::serve::{hex_lower, CatalogReply, LocateReply, LocateRequest};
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
        &client,
        &index,
        &manifests,
        &existing,
        &mut report,
    )?;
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
    push_outstanding_manifests(
        vault_dir,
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

fn push_manifest(
    staging: &Path,
    client: &HttpClient,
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
        let slab_route = format!("/slabs/{}", slab.name);
        let resp = retry(|| client.put(&slab_route, &slab.bytes, &[]))?;
        check_put_status(&resp, &slab_route)?;
        report.uploaded_slabs += 1;
        report.uploaded_bytes += slab.bytes.len() as u64;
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
    let (blob, root_inode) = parse_manifest(manifest_bytes)?;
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
                limits: RateLimitConfig::default(),
                tls_cert: None,
                tls_key: None,
                tls_client_ca: None,
                require_client_cert: false,
                tokens: BTreeMap::new(),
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
