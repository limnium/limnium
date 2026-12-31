//! Nextcloud backup source (#219): `WebDAV` listing (`PROPFIND` Depth 1)
//! with per-file `ETag`/size fingerprints and chunked ranged reads, plus
//! share-scoped app passwords resolved only from OS-keychain
//! references (`keychain:SERVICE/ACCOUNT`).
//!
//! Nextcloud has no server-side delta token, so the resumable cursor is
//! the persisted per-path `ETag`/size map in `state.json`: changed or new
//! files are downloaded in `chunk_bytes` ranges, unchanged files are
//! left untouched (snapshot carry-forward), and paths missing from the
//! listing are deleted from the mirror and recorded as tombstones.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::http::{response_error, BasicHttp, RetryPolicy};
use super::{
    sanitize_relative_path, MirrorPlan, SourceEndpoint, SourceError, SourceItemState, SourceState,
    SourceTombstone,
};
use crate::credentials::{CredentialRef, KeychainBackend};

const PROPFIND_BODY: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<d:propfind xmlns:d=\"DAV:\"><d:prop>\
<d:resourcetype/><d:getcontentlength/><d:getetag/><d:getlastmodified/>\
</d:prop></d:propfind>";
const MAX_ENTRIES: usize = 100_000;
const MAX_REQUESTS: usize = 1_000_000;

/// Sync one Nextcloud source; returns the count of rate-limit /
/// retryable-status retries consumed.
pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    backend: &Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = NextcloudClient::new(endpoint, backend.as_ref())?;
    client.sync_files(state, plan, now_ms)?;
    Ok(client.http.retries())
}

struct NextcloudClient {
    endpoint: SourceEndpoint,
    http: BasicHttp,
    /// `WebDAV` base path segments for the configured user + remote folder
    /// (`remote.php/dav/files/<user>/<remote>`), percent-encoded later.
    base_segments: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RemoteFile {
    size: u64,
    etag: Option<String>,
    modified: Option<String>,
}

impl RemoteFile {
    fn fingerprint(&self) -> String {
        if let Some(etag) = self.etag.as_deref().filter(|etag| !etag.is_empty()) {
            return etag.to_string();
        }
        if let Some(modified) = self
            .modified
            .as_deref()
            .filter(|modified| !modified.is_empty())
        {
            return format!("modified:{modified}:size:{}", self.size);
        }
        format!("size:{}", self.size)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NextcloudFileEntry {
    path: String,
    mirror_path: String,
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NextcloudManifest {
    version: u32,
    files: Vec<NextcloudFileEntry>,
}

impl NextcloudClient {
    fn new(endpoint: &SourceEndpoint, backend: &dyn KeychainBackend) -> Result<Self, SourceError> {
        let password = resolve_app_password(endpoint, backend)?;
        let base_url = endpoint.endpoint.as_deref().unwrap_or("");
        let username = endpoint.username.as_deref().unwrap_or("");
        let http = BasicHttp::new(base_url, username, &password, RetryPolicy::new(endpoint))?;
        let mut base_segments: Vec<String> = vec![
            "remote.php".to_string(),
            "dav".to_string(),
            "files".to_string(),
            username.to_string(),
        ];
        let remote = endpoint
            .remote_path
            .as_deref()
            .unwrap_or("")
            .trim_matches('/');
        if !remote.is_empty() {
            base_segments.extend(remote.split('/').map(str::to_string));
        }
        Ok(Self {
            endpoint: endpoint.clone(),
            http,
            base_segments,
        })
    }

    fn encoded_base(&self) -> String {
        format!(
            "/{}",
            crate::sigv4::uri_encode_path(&self.base_segments.join("/"))
        )
    }

    fn collection_path(&self, relative_dir: &str) -> String {
        let base = self.encoded_base();
        if relative_dir.is_empty() {
            format!("{base}/")
        } else {
            format!(
                "{base}/{}/",
                crate::sigv4::uri_encode_path(relative_dir.trim_matches('/'))
            )
        }
    }

    fn file_path(&self, relative: &str) -> String {
        format!(
            "{}/{}",
            self.encoded_base(),
            crate::sigv4::uri_encode_path(relative)
        )
    }

    /// Depth-1 recursive `PROPFIND` listing under the configured remote
    /// folder; deterministic (directories visited in sorted order).
    #[allow(clippy::too_many_lines)]
    fn list_recursive(&self) -> Result<BTreeMap<String, RemoteFile>, SourceError> {
        let headers = vec![
            ("Depth".to_string(), "1".to_string()),
            (
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            ),
        ];
        let mut files: BTreeMap<String, RemoteFile> = BTreeMap::new();
        let mut pending: BTreeSet<String> = BTreeSet::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        pending.insert(String::new());
        visited.insert(String::new());
        let mut requests = 0usize;
        while let Some(dir) = pending.pop_first() {
            requests += 1;
            if requests > MAX_REQUESTS || files.len() > MAX_ENTRIES {
                return Err(SourceError::Protocol(
                    "Nextcloud WebDAV listing exceeded its bound".to_string(),
                ));
            }
            let path = self.collection_path(&dir);
            let response = self
                .http
                .request("PROPFIND", &path, &headers, Some(PROPFIND_BODY))?;
            match response.status {
                200 | 207 => {}
                404 if dir.is_empty() => return Ok(files),
                401 | 403 => {
                    return Err(SourceError::Credentials(
                        "Nextcloud WebDAV authentication failed (check the share-scoped \
                         app password keychain reference)"
                            .to_string(),
                    ));
                }
                404 => continue,
                _ => return Err(response_error("Nextcloud PROPFIND", &response)),
            }
            for entry in parse_propfind(&response.body_text()) {
                let Some(relative) = self.relative_from_href(&entry.href) else {
                    continue;
                };
                if relative.is_empty() {
                    continue;
                }
                if entry.is_collection {
                    if relative != dir
                        && sanitize_relative_path(&relative).is_some()
                        && visited.insert(relative.clone())
                    {
                        pending.insert(relative);
                    }
                } else {
                    files.insert(
                        relative,
                        RemoteFile {
                            size: entry.size,
                            etag: entry.etag,
                            modified: entry.modified,
                        },
                    );
                }
            }
        }
        Ok(files)
    }

    fn relative_from_href(&self, href: &str) -> Option<String> {
        let raw_path = if let Some((_, rest)) = href.split_once("://") {
            rest.find('/').map_or("/", |pos| &rest[pos..])
        } else {
            href
        };
        let path = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
        let segments: Vec<String> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(percent_decode)
            .collect();
        let base: Vec<String> = self
            .base_segments
            .iter()
            .map(|segment| percent_decode(segment))
            .collect();
        if segments.len() < base.len() || segments[..base.len()] != base[..] {
            // Relative child hrefs sometimes carry only the child name.
            if !path.starts_with('/') && segments.len() == 1 {
                return Some(segments[0].clone());
            }
            return None;
        }
        let rest = &segments[base.len()..];
        if rest.is_empty() {
            return None;
        }
        Some(rest.join("/"))
    }

    /// Download a file in `chunk_bytes` ranges, assembling the full
    /// body. A server that ignores `Range` and returns `200` is
    /// accepted once and the rest of the body is sliced from the offset.
    #[allow(clippy::too_many_lines)]
    fn download_chunked(&self, relative: &str, size: u64) -> Result<Vec<u8>, SourceError> {
        let path = self.file_path(relative);
        let chunk = self.endpoint.chunk_bytes.max(1);
        let mut out: Vec<u8> = Vec::new();
        if size == 0 {
            let response = self.http.request("GET", &path, &[], None)?;
            if (200..300).contains(&response.status) || response.status == 416 {
                return Ok(Vec::new());
            }
            return Err(response_error("Nextcloud download", &response));
        }
        let mut offset = 0u64;
        for _ in 0..MAX_REQUESTS {
            if offset >= size {
                break;
            }
            let end = offset.saturating_add(chunk - 1).min(size - 1);
            let headers = vec![("Range".to_string(), format!("bytes={offset}-{end}"))];
            let response = self.http.request("GET", &path, &headers, None)?;
            match response.status {
                206 => {
                    if response.body.is_empty() {
                        return Err(SourceError::Protocol(format!(
                            "Nextcloud `{relative}` returned an empty range at offset {offset}"
                        )));
                    }
                    if u64::try_from(response.body.len()).unwrap_or(u64::MAX) > end - offset + 1 {
                        return Err(SourceError::Protocol(format!(
                            "Nextcloud `{relative}` returned more bytes than the requested range"
                        )));
                    }
                    offset += u64::try_from(response.body.len()).unwrap_or(0);
                    out.extend_from_slice(&response.body);
                }
                200 => {
                    let start = usize::try_from(offset.min(response.body.len() as u64))
                        .unwrap_or(response.body.len());
                    out.extend_from_slice(&response.body[start..]);
                    break;
                }
                404 => {
                    return Err(SourceError::NotFound(format!(
                        "Nextcloud `{relative}` disappeared during download"
                    )));
                }
                416 => break,
                _ => return Err(response_error("Nextcloud download", &response)),
            }
            if out.len() > usize::try_from(size.saturating_add(chunk)).unwrap_or(usize::MAX) {
                return Err(SourceError::Protocol(format!(
                    "Nextcloud `{relative}` download exceeded its listed size"
                )));
            }
        }
        if u64::try_from(out.len()).unwrap_or(u64::MAX) != size {
            return Err(SourceError::Protocol(format!(
                "Nextcloud `{relative}` size changed during download ({} != {size})",
                out.len()
            )));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_lines)]
    fn sync_files(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let remote = self.list_recursive()?;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut next_files: BTreeMap<String, SourceItemState> = BTreeMap::new();
        for (relative, file) in &remote {
            let Some(mirror_path) = sanitize_relative_path(relative) else {
                return Err(SourceError::Protocol(format!(
                    "refusing unsafe Nextcloud remote path `{relative}`"
                )));
            };
            let key = format!("nextcloud:{relative}");
            let fingerprint = file.fingerprint();
            let unchanged = state.nextcloud_files.get(relative).is_some_and(|existing| {
                existing.path == mirror_path
                    && existing.size == file.size
                    && existing.etag.as_deref() == Some(fingerprint.as_str())
            }) && plan.root().join(&mirror_path).is_file();
            if unchanged {
                plan.mark_unchanged();
            } else {
                let bytes = self.download_chunked(relative, file.size)?;
                plan.write(&mirror_path, &bytes)?;
            }
            state.items.insert(
                key.clone(),
                SourceItemState {
                    path: mirror_path.clone(),
                    size: file.size,
                    etag: Some(fingerprint.clone()),
                },
            );
            next_files.insert(
                relative.clone(),
                SourceItemState {
                    path: mirror_path,
                    size: file.size,
                    etag: Some(fingerprint),
                },
            );
            seen.insert(key);
        }

        // Deleted remotely: remove the mirror file and record a tombstone.
        let removed_keys: Vec<String> = state
            .items
            .keys()
            .filter(|key| key.starts_with("nextcloud:") && !seen.contains(*key))
            .cloned()
            .collect();
        for key in removed_keys {
            if let Some(item) = state.items.remove(&key) {
                let relative = key.strip_prefix("nextcloud:").unwrap_or("");
                plan.delete(&item.path)?;
                state.record_tombstone(SourceTombstone {
                    service: "nextcloud".to_string(),
                    item_id: relative.to_string(),
                    path: item.path,
                    deleted_at_ms: now_ms,
                });
            }
        }
        state.nextcloud_files = next_files;

        let manifest = NextcloudManifest {
            version: 1,
            files: state
                .nextcloud_files
                .iter()
                .map(|(path, item)| NextcloudFileEntry {
                    path: path.clone(),
                    mirror_path: item.path.clone(),
                    size: item.size,
                    etag: item.etag.clone(),
                })
                .collect(),
        };
        plan.write_json("_limnium/nextcloud/files.json", &manifest)?;
        Ok(())
    }
}

fn resolve_app_password(
    endpoint: &SourceEndpoint,
    backend: &dyn KeychainBackend,
) -> Result<String, SourceError> {
    let reference = endpoint.app_password_ref.as_deref().unwrap_or("");
    let parsed = CredentialRef::parse(reference)
        .map_err(|error| SourceError::Config(format!("Nextcloud app_password_ref: {error}")))?;
    let (service, account) = parsed.keychain_parts().ok_or_else(|| {
        SourceError::Config(
            "Nextcloud app_password_ref must be a keychain:SERVICE/ACCOUNT reference".to_string(),
        )
    })?;
    let secret = backend
        .get(service, account)
        .map_err(|error| {
            SourceError::Credentials(format!("app password reference {reference}: {error}"))
        })?
        .ok_or_else(|| {
            SourceError::Credentials(format!(
                "app password reference {reference} is not set in the OS keychain"
            ))
        })?;
    let password = secret.expose().trim();
    if password.is_empty() {
        return Err(SourceError::Credentials(format!(
            "app password reference {reference} is empty"
        )));
    }
    Ok(password.to_string())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PropfindEntry {
    href: String,
    is_collection: bool,
    size: u64,
    etag: Option<String>,
    modified: Option<String>,
}

/// Minimal namespace-agnostic `PROPFIND` multistatus scanner capturing
/// `href`, collection flag, `getcontentlength`, `getetag`, and
/// `getlastmodified` per `<response>` element.
#[allow(clippy::too_many_lines)]
fn parse_propfind(xml: &str) -> Vec<PropfindEntry> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Capture {
        None,
        Href,
        Size,
        Etag,
        Modified,
    }
    let mut entries: Vec<PropfindEntry> = Vec::new();
    let mut current: Option<PropfindEntry> = None;
    let mut capture = Capture::None;
    let mut buffer = String::new();
    let mut index = 0usize;
    while index < xml.len() {
        let Some(open_rel) = xml[index..].find('<') else {
            break;
        };
        let open = index + open_rel;
        if capture != Capture::None {
            buffer.push_str(&xml[index..open]);
        }
        let Some(close_rel) = xml[open..].find('>') else {
            break;
        };
        let close = open + close_rel;
        let tag = xml[open + 1..close].trim();
        index = close + 1;
        if tag.is_empty() || tag.starts_with('!') || tag.starts_with('?') {
            continue;
        }
        let closing = tag.starts_with('/');
        let body_tag = tag.trim_start_matches('/');
        let self_closing = body_tag.trim_end().ends_with('/');
        let name_end = body_tag
            .find(|ch: char| ch.is_whitespace() || ch == '/')
            .unwrap_or(body_tag.len());
        let qname = &body_tag[..name_end];
        let local = qname.rsplit(':').next().unwrap_or(qname);
        if local == "response" {
            if closing {
                if let Some(entry) = current.take() {
                    entries.push(entry);
                }
                capture = Capture::None;
            } else {
                current = Some(PropfindEntry::default());
                capture = Capture::None;
            }
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        match local {
            "collection" => {
                entry.is_collection = true;
                capture = Capture::None;
            }
            "href" | "getcontentlength" | "getetag" | "getlastmodified" => {
                if closing {
                    let value = xml_unescape(buffer.trim());
                    match (local, capture) {
                        ("href", Capture::Href) => entry.href = value,
                        ("getcontentlength", Capture::Size) => {
                            entry.size = value.parse::<u64>().unwrap_or(0);
                        }
                        ("getetag", Capture::Etag) => {
                            entry.etag = Some(value.trim_matches('"').to_string());
                        }
                        ("getlastmodified", Capture::Modified) => entry.modified = Some(value),
                        _ => {}
                    }
                    buffer.clear();
                    capture = Capture::None;
                } else if !self_closing {
                    capture = match local {
                        "href" => Capture::Href,
                        "getcontentlength" => Capture::Size,
                        "getetag" => Capture::Etag,
                        _ => Capture::Modified,
                    };
                    buffer.clear();
                }
            }
            _ => {}
        }
    }
    entries
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(
                std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""),
                16,
            ) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propfind_parser_captures_href_size_etag_and_collections() {
        let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Photos/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/Photos/a%20b.jpg</d:href>
    <d:propstat><d:prop>
      <d:resourcetype/>
      <d:getcontentlength>1234</d:getcontentlength>
      <d:getetag>"etag-1"</d:getetag>
      <d:getlastmodified>Mon, 01 Jan 2024 00:00:00 GMT</d:getlastmodified>
    </d:prop></d:propstat>
  </d:response>
</d:multistatus>"#;
        let entries = parse_propfind(xml);
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert!(entries[0].is_collection);
        assert_eq!(
            entries[1].href,
            "/remote.php/dav/files/alice/Photos/a%20b.jpg"
        );
        assert_eq!(entries[1].size, 1234);
        assert_eq!(entries[1].etag.as_deref(), Some("etag-1"));
        assert_eq!(
            entries[1].modified.as_deref(),
            Some("Mon, 01 Jan 2024 00:00:00 GMT")
        );
        assert_eq!(percent_decode("a%20b"), "a b");
    }
}
