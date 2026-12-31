//! GitHub read-only connector (#300): repositories, issues, pull
//! requests, releases, repository files, and Git LFS objects, with
//! `updated_at`/`since` cursors and full-tree deletion tombstones.
//! Authentication is a keychain-only personal access token.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::{json, Value};

use super::super::http::{join_url, TokenHttp};
use super::super::{
    sanitize_component, sanitize_relative_path, MirrorPlan, SourceEndpoint, SourceError,
    SourceState,
};
use super::{
    api_base, base64_decode, cursor_key, enc, get_cursor, seg, service_enabled, set_cursor,
};
use crate::credentials::KeychainBackend;

const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 10_000;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: &Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let http = TokenHttp::from_keychain(endpoint, &endpoint.credential_ref, backend.as_ref())?;
    let client = GitHubClient {
        base: api_base(endpoint)?,
        http,
    };
    let repos = client.repositories(endpoint)?;
    client.prune_removed_repos(&repos, state, plan, now_ms)?;
    for repo in &repos {
        client.sync_repo(repo, endpoint, services, state, plan, now_ms)?;
    }
    Ok(client.http.retries())
}

struct GitHubClient {
    base: String,
    http: TokenHttp,
}

impl GitHubClient {
    fn url(&self, path: &str) -> String {
        join_url(&self.base, path)
    }

    fn repositories(&self, endpoint: &SourceEndpoint) -> Result<Vec<String>, SourceError> {
        if !endpoint.repositories.is_empty() {
            let mut repos = endpoint.repositories.clone();
            repos.sort();
            repos.dedup();
            return Ok(repos);
        }
        let prefix = match &endpoint.organization {
            Some(org) => format!("orgs/{}/repos", seg(org)),
            None => "user/repos".to_string(),
        };
        let mut repos = Vec::new();
        for page in 1..=MAX_PAGES {
            let url = self.url(&format!(
                "{prefix}?per_page={PAGE_SIZE}&page={page}&sort=full_name"
            ));
            let value = self.http.get_json("GitHub repositories", &url)?;
            let page_items = value.as_array().cloned().unwrap_or_default();
            let count = page_items.len();
            for item in &page_items {
                if let Some(full_name) = item.get("full_name").and_then(Value::as_str) {
                    if !full_name.is_empty() {
                        repos.push(full_name.to_string());
                    }
                }
            }
            if count == 0 {
                repos.sort();
                repos.dedup();
                return Ok(repos);
            }
        }
        Err(SourceError::Protocol(
            "GitHub repository pagination did not terminate".to_string(),
        ))
    }

    #[allow(clippy::unused_self)]
    fn prune_removed_repos(
        &self,
        selected: &[String],
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let selected: BTreeSet<&str> = selected.iter().map(String::as_str).collect();
        let keys: Vec<String> = state
            .items
            .keys()
            .filter(|key| {
                key.strip_prefix("github:")
                    .and_then(|rest| rest.split_once(':').map(|(_, rest)| rest))
                    .and_then(|rest| rest.split_once(':').map(|(repo, _)| repo))
                    .is_some_and(|repo| !repo.is_empty() && repo.contains('/'))
                    && key
                        .split(':')
                        .nth(2)
                        .is_some_and(|repo| !selected.contains(repo))
            })
            .cloned()
            .collect();
        for key in keys {
            if let Some(item) = state.items.remove(&key) {
                let item_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(plan, "github", &item_id, &item.path, now_ms)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_repo(
        &self,
        full: &str,
        endpoint: &SourceEndpoint,
        services: &[String],
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let Some((owner, repo)) = full.split_once('/') else {
            return Err(SourceError::Config(format!(
                "invalid GitHub repository `{full}` (expected owner/repo)"
            )));
        };
        let repo_base = format!("repos/{}/{}", seg(owner), seg(repo));
        let repo_json = self
            .http
            .get_json("GitHub repository", &self.url(&repo_base))?;
        let repo_component = format!("{}/{}", sanitize_component(owner), sanitize_component(repo));
        plan.write_json(&format!("github/{repo_component}/repo.json"), &repo_json)?;
        if service_enabled(services, "issues") {
            self.sync_issues(
                full,
                &repo_base,
                &repo_component,
                endpoint,
                state,
                plan,
                now_ms,
            )?;
        }
        if service_enabled(services, "pulls") {
            self.sync_pulls(
                full,
                &repo_base,
                &repo_component,
                endpoint,
                state,
                plan,
                now_ms,
            )?;
        }
        if service_enabled(services, "releases") {
            self.sync_releases(full, &repo_base, &repo_component, state, plan, now_ms)?;
        }
        if service_enabled(services, "files") {
            let default_branch = repo_json
                .get("default_branch")
                .and_then(Value::as_str)
                .filter(|branch| !branch.is_empty())
                .unwrap_or("main");
            self.sync_files(
                full,
                &repo_base,
                &repo_component,
                default_branch,
                service_enabled(services, "lfs"),
                state,
                plan,
                now_ms,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn sync_issues(
        &self,
        full: &str,
        repo_base: &str,
        repo_component: &str,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("github-issues:{full}"));
        let cursor = get_cursor(state, &key);
        let initial = cursor.is_none();
        let mut seen = BTreeSet::new();
        let mut max_updated: Option<String> = cursor.clone();
        for page in 1..=MAX_PAGES {
            let mut url = format!(
                "{}/issues?state=all&per_page={PAGE_SIZE}&page={page}",
                self.url(repo_base)
            );
            if let Some(cursor) = &cursor {
                let _ = write!(url, "&since={}", enc(cursor));
            }
            let value = self.http.get_json("GitHub issues", &url)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                if item.get("pull_request").is_some() {
                    continue;
                }
                let Some(number) = item
                    .get("number")
                    .and_then(Value::as_u64)
                    .filter(|number| *number > 0)
                else {
                    continue;
                };
                let updated = item
                    .get("updated_at")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if let Some(updated) = &updated {
                    if max_updated
                        .as_deref()
                        .is_none_or(|current| updated.as_str() > current)
                    {
                        max_updated = Some(updated.clone());
                    }
                }
                let item_key = format!("github:issue:{full}:{number}");
                let path = format!("github/{repo_component}/issues/{number}.json");
                super::store_json_unchanged_aware(
                    state,
                    plan,
                    "github",
                    &item_key,
                    &number.to_string(),
                    &path,
                    item,
                    updated,
                    now_ms,
                )?;
                seen.insert(item_key);
            }
            if count == 0 {
                break;
            }
        }
        if initial {
            let prefix = format!("github:issue:{full}:");
            super::prune_prefix(state, plan, "github", &prefix, &seen, now_ms)?;
        }
        if let Some(updated) = max_updated {
            set_cursor(state, &key, &updated);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn sync_pulls(
        &self,
        full: &str,
        repo_base: &str,
        repo_component: &str,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("github-pulls:{full}"));
        let cursor = get_cursor(state, &key);
        let initial = cursor.is_none();
        let mut seen = BTreeSet::new();
        let mut max_updated: Option<String> = cursor.clone();
        for page in 1..=MAX_PAGES {
            let url = format!(
                "{}/pulls?state=all&per_page={PAGE_SIZE}&page={page}\
                 &sort=updated&direction=asc",
                self.url(repo_base)
            );
            let value = self.http.get_json("GitHub pulls", &url)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                let Some(number) = item
                    .get("number")
                    .and_then(Value::as_u64)
                    .filter(|number| *number > 0)
                else {
                    continue;
                };
                let updated = item
                    .get("updated_at")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if let (Some(cursor), Some(updated)) = (&cursor, &updated) {
                    if updated.as_str() < cursor.as_str() {
                        continue;
                    }
                }
                if let Some(updated) = &updated {
                    if max_updated
                        .as_deref()
                        .is_none_or(|current| updated.as_str() > current)
                    {
                        max_updated = Some(updated.clone());
                    }
                }
                let item_key = format!("github:pull:{full}:{number}");
                let path = format!("github/{repo_component}/pulls/{number}.json");
                super::store_json_unchanged_aware(
                    state,
                    plan,
                    "github",
                    &item_key,
                    &number.to_string(),
                    &path,
                    item,
                    updated,
                    now_ms,
                )?;
                seen.insert(item_key);
            }
            if count == 0 {
                break;
            }
        }
        if initial {
            let prefix = format!("github:pull:{full}:");
            super::prune_prefix(state, plan, "github", &prefix, &seen, now_ms)?;
        }
        if let Some(updated) = max_updated {
            set_cursor(state, &key, &updated);
        }
        Ok(())
    }

    fn sync_releases(
        &self,
        full: &str,
        repo_base: &str,
        repo_component: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut seen = BTreeSet::new();
        for page in 1..=MAX_PAGES {
            let url = format!(
                "{}/releases?per_page={PAGE_SIZE}&page={page}",
                self.url(repo_base)
            );
            let value = self.http.get_json("GitHub releases", &url)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                let Some(id) = item.get("id").and_then(Value::as_u64).filter(|id| *id > 0) else {
                    continue;
                };
                let key = format!("github:release:{full}:{id}");
                let path = format!("github/{repo_component}/releases/{id}.json");
                super::store_json_unchanged_aware(
                    state,
                    plan,
                    "github",
                    &key,
                    &id.to_string(),
                    &path,
                    item,
                    item.get("updated_at")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    now_ms,
                )?;
                seen.insert(key);
            }
            if count == 0 {
                break;
            }
        }
        let prefix = format!("github:release:{full}:");
        super::prune_prefix(state, plan, "github", &prefix, &seen, now_ms)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn sync_files(
        &self,
        full: &str,
        repo_base: &str,
        repo_component: &str,
        branch: &str,
        lfs_enabled: bool,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let tree_url = self.url(&format!(
            "{repo_base}/git/trees/{}?recursive=1",
            enc(branch)
        ));
        let tree = self.http.get_json("GitHub tree", &tree_url)?;
        if tree.get("truncated").and_then(Value::as_bool) == Some(true) {
            return Err(SourceError::Protocol(format!(
                "GitHub tree for `{full}` is truncated (repository too large)"
            )));
        }
        let entries: Vec<Value> = tree
            .get("tree")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut blobs: BTreeMap<String, (String, String)> = BTreeMap::new();
        for entry in &entries {
            if entry.get("type").and_then(Value::as_str) != Some("blob") {
                continue;
            }
            let Some(path) = entry.get("path").and_then(Value::as_str) else {
                continue;
            };
            let Some(sha) = entry.get("sha").and_then(Value::as_str) else {
                continue;
            };
            let mode = entry
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("100644");
            blobs.insert(path.to_string(), (sha.to_string(), mode.to_string()));
        }
        let mut seen = BTreeSet::new();
        let mut seen_lfs = BTreeSet::new();
        for (path, (sha, _mode)) in &blobs {
            let Some(rel) = sanitize_relative_path(path) else {
                continue;
            };
            let key = format!("github:file:{full}:{rel}");
            let mirror_path = format!("github/{repo_component}/files/{rel}");
            let unchanged = state.items.get(&key).is_some_and(|item| {
                item.path == mirror_path
                    && item.etag.as_deref() == Some(sha.as_str())
                    && plan.root().join(&mirror_path).is_file()
            });
            if unchanged {
                plan.mark_unchanged();
                seen.insert(key);
                continue;
            }
            let blob_url = self.url(&format!("{repo_base}/git/blobs/{}", enc(sha)));
            let blob = self.http.get_json("GitHub blob", &blob_url)?;
            let content = blob.get("content").and_then(Value::as_str).ok_or_else(|| {
                SourceError::Protocol(format!("GitHub blob `{sha}` has no content"))
            })?;
            let decoded = base64_decode(content).ok_or_else(|| {
                SourceError::Protocol(format!("GitHub blob `{sha}` is not base64"))
            })?;
            if let Some((oid, size)) = super::parse_lfs_pointer(&decoded) {
                if lfs_enabled {
                    let bytes = self.download_lfs(repo_base, &oid, size)?;
                    super::store_unchanged_aware(
                        state,
                        plan,
                        "github",
                        &key,
                        sha,
                        &mirror_path,
                        &bytes,
                        Some(sha.clone()),
                        now_ms,
                    )?;
                    let lfs_key = format!("github:lfs:{full}:{oid}");
                    let lfs_path = format!(
                        "github/{repo_component}/lfs/{}.json",
                        sanitize_component(&oid)
                    );
                    super::store_json_unchanged_aware(
                        state,
                        plan,
                        "github",
                        &lfs_key,
                        &oid,
                        &lfs_path,
                        &json!({
                            "oid": oid,
                            "size": size,
                            "path": path,
                            "stored_path": mirror_path,
                        }),
                        Some(oid.clone()),
                        now_ms,
                    )?;
                    seen_lfs.insert(lfs_key);
                } else {
                    super::store_unchanged_aware(
                        state,
                        plan,
                        "github",
                        &key,
                        sha,
                        &mirror_path,
                        &decoded,
                        Some(sha.clone()),
                        now_ms,
                    )?;
                }
            } else {
                super::store_unchanged_aware(
                    state,
                    plan,
                    "github",
                    &key,
                    sha,
                    &mirror_path,
                    &decoded,
                    Some(sha.clone()),
                    now_ms,
                )?;
            }
            seen.insert(key);
        }
        super::prune_prefix(
            state,
            plan,
            "github",
            &format!("github:file:{full}:"),
            &seen,
            now_ms,
        )?;
        if lfs_enabled {
            super::prune_prefix(
                state,
                plan,
                "github",
                &format!("github:lfs:{full}:"),
                &seen_lfs,
                now_ms,
            )?;
        }
        Ok(())
    }

    fn download_lfs(&self, repo_base: &str, oid: &str, size: u64) -> Result<Vec<u8>, SourceError> {
        let batch_url = self.url(&format!("{repo_base}.git/info/lfs/objects/batch"));
        let payload = serde_json::to_vec(&json!({
            "operation": "download",
            "transfers": ["basic"],
            "objects": [{"oid": oid, "size": size}],
        }))
        .map_err(|error| SourceError::Protocol(error.to_string()))?;
        let headers = vec![
            (
                "Accept".to_string(),
                "application/vnd.git-lfs+json".to_string(),
            ),
            (
                "Content-Type".to_string(),
                "application/vnd.git-lfs+json".to_string(),
            ),
        ];
        let response = self.http.request_bytes(
            "GitHub LFS batch",
            "POST",
            &batch_url,
            &headers,
            Some(&payload),
        )?;
        let batch: Value = serde_json::from_slice(&response)
            .map_err(|error| SourceError::Protocol(format!("GitHub LFS batch JSON: {error}")))?;
        let href = batch
            .get("objects")
            .and_then(Value::as_array)
            .and_then(|objects| objects.first())
            .and_then(|object| object.get("actions"))
            .and_then(|actions| actions.get("download"))
            .and_then(|download| download.get("href"))
            .and_then(Value::as_str)
            .filter(|href| !href.is_empty())
            .ok_or_else(|| {
                SourceError::Protocol(format!("GitHub LFS object `{oid}` has no download action"))
            })?;
        let target = super::super::http::resolve_url(&self.base, href);
        self.http
            .get_bytes_following_redirect("GitHub LFS download", &target, &self.base)
    }
}
