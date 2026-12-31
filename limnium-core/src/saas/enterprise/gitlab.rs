//! GitLab read-only connector (#300): projects, issues, merge requests,
//! releases, repository files, and Git LFS objects, with `updated_at`
//! cursors and full-tree deletion tombstones. Authentication is a
//! keychain-only personal access token sent as a bearer token.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::{json, Value};

use super::super::http::{join_url, resolve_url, TokenHttp};
use super::super::{
    sanitize_component, sanitize_relative_path, MirrorPlan, SourceEndpoint, SourceError,
    SourceState,
};
use super::{api_base, cursor_key, enc, get_cursor, seg, service_enabled, set_cursor};
use crate::credentials::KeychainBackend;

const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 10_000;

struct Project {
    id: u64,
    full: String,
}

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: &Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let http = TokenHttp::from_keychain(endpoint, &endpoint.credential_ref, backend.as_ref())?;
    let client = GitLabClient {
        base: api_base(endpoint)?,
        http,
    };
    let projects = client.projects(endpoint)?;
    client.prune_removed_projects(&projects, state, plan, now_ms)?;
    for project in &projects {
        client.sync_project(project, endpoint, services, state, plan, now_ms)?;
    }
    Ok(client.http.retries())
}

struct GitLabClient {
    base: String,
    http: TokenHttp,
}

impl GitLabClient {
    fn url(&self, path: &str) -> String {
        join_url(&self.base, path)
    }

    fn origin(&self) -> String {
        self.base
            .split_once("/api/")
            .map_or_else(|| self.base.clone(), |(origin, _)| origin.to_string())
    }

    fn projects(&self, endpoint: &SourceEndpoint) -> Result<Vec<Project>, SourceError> {
        let mut out = Vec::new();
        if endpoint.repositories.is_empty() {
            let prefix = match &endpoint.organization {
                Some(group) => format!("groups/{}/projects", seg(group)),
                None => "projects?membership=true".to_string(),
            };
            for page in 1..=MAX_PAGES {
                let separator = if prefix.contains('?') { '&' } else { '?' };
                let url = self.url(&format!(
                    "{prefix}{separator}per_page={PAGE_SIZE}&page={page}"
                ));
                let value = self.http.get_json("GitLab projects", &url)?;
                let items = value.as_array().cloned().unwrap_or_default();
                let count = items.len();
                for item in &items {
                    let Some(id) = item.get("id").and_then(Value::as_u64) else {
                        continue;
                    };
                    let Some(full) = item.get("path_with_namespace").and_then(Value::as_str) else {
                        continue;
                    };
                    out.push(Project {
                        id,
                        full: full.to_string(),
                    });
                }
                if count == 0 {
                    break;
                }
            }
        } else {
            for entry in &endpoint.repositories {
                let value = self.http.get_json(
                    "GitLab project",
                    &self.url(&format!("projects/{}", seg(entry))),
                )?;
                let id = value.get("id").and_then(Value::as_u64).ok_or_else(|| {
                    SourceError::Protocol(format!("GitLab project `{entry}` has no id"))
                })?;
                let full = value
                    .get("path_with_namespace")
                    .and_then(Value::as_str)
                    .unwrap_or(entry.as_str())
                    .to_string();
                out.push(Project { id, full });
            }
        }
        out.sort_by(|a, b| a.full.cmp(&b.full).then(a.id.cmp(&b.id)));
        out.dedup_by(|a, b| a.id == b.id);
        Ok(out)
    }

    #[allow(clippy::unused_self)]
    fn prune_removed_projects(
        &self,
        selected: &[Project],
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let selected: BTreeSet<&str> = selected
            .iter()
            .map(|project| project.full.as_str())
            .collect();
        let keys: Vec<String> = state
            .items
            .keys()
            .filter(|key| {
                key.strip_prefix("gitlab:")
                    .and_then(|rest| rest.split_once(':').map(|(_, rest)| rest))
                    .and_then(|rest| rest.rsplit_once(':').map(|(project, _)| project))
                    .is_some_and(|project| !selected.contains(project))
            })
            .cloned()
            .collect();
        for key in keys {
            if let Some(item) = state.items.remove(&key) {
                let item_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(plan, "gitlab", &item_id, &item.path, now_ms)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_project(
        &self,
        project: &Project,
        endpoint: &SourceEndpoint,
        services: &[String],
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let project_json = self.http.get_json(
            "GitLab project",
            &self.url(&format!("projects/{}", project.id)),
        )?;
        let component = project
            .full
            .split('/')
            .map(sanitize_component)
            .collect::<Vec<_>>()
            .join("__");
        plan.write_json(&format!("gitlab/{component}/project.json"), &project_json)?;
        let issues_enabled = service_enabled(services, "issues");
        let mrs_enabled = service_enabled(services, "merge_requests");
        if issues_enabled {
            self.sync_issues(project, &component, endpoint, state, plan, now_ms)?;
        }
        if mrs_enabled {
            self.sync_merge_requests(project, &component, endpoint, state, plan, now_ms)?;
        }
        if service_enabled(services, "releases") {
            self.sync_releases(project, &component, state, plan, now_ms)?;
        }
        if service_enabled(services, "files") {
            let branch = project_json
                .get("default_branch")
                .and_then(Value::as_str)
                .filter(|branch| !branch.is_empty())
                .unwrap_or("main");
            self.sync_files(
                project,
                &component,
                branch,
                service_enabled(services, "lfs"),
                state,
                plan,
                now_ms,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_issues(
        &self,
        project: &Project,
        component: &str,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("gitlab-issues:{}", project.full));
        let cursor = get_cursor(state, &key);
        let initial = cursor.is_none();
        let mut seen = BTreeSet::new();
        let mut max_updated = cursor.clone();
        for page in 1..=MAX_PAGES {
            let mut url = format!(
                "{}/issues?scope=all&state=all&per_page={PAGE_SIZE}&page={page}",
                self.url(&format!("projects/{}/", project.id))
                    .trim_end_matches('/')
            );
            if let Some(cursor) = &cursor {
                let _ = write!(url, "&updated_after={}", enc(cursor));
            }
            let value = self.http.get_json("GitLab issues", &url)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                let Some(iid) = item
                    .get("iid")
                    .and_then(Value::as_u64)
                    .filter(|iid| *iid > 0)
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
                let item_key = format!("gitlab:issue:{}:{iid}", project.full);
                let path = format!(
                    "gitlab/{component}/issues/{}.json",
                    sanitize_component(&iid.to_string())
                );
                super::store_json_unchanged_aware(
                    state,
                    plan,
                    "gitlab",
                    &item_key,
                    &iid.to_string(),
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
            let prefix = format!("gitlab:issue:{}:", project.full);
            super::prune_prefix(state, plan, "gitlab", &prefix, &seen, now_ms)?;
        }
        if let Some(updated) = max_updated {
            set_cursor(state, &key, &updated);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_merge_requests(
        &self,
        project: &Project,
        component: &str,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("gitlab-mrs:{}", project.full));
        let cursor = get_cursor(state, &key);
        let initial = cursor.is_none();
        let mut seen = BTreeSet::new();
        let mut max_updated = cursor.clone();
        for page in 1..=MAX_PAGES {
            let mut url = format!(
                "{}/merge_requests?scope=all&state=all&per_page={PAGE_SIZE}&page={page}\
                 &order_by=updated_at&sort=asc",
                self.url(&format!("projects/{}", project.id))
            );
            if let Some(cursor) = &cursor {
                let _ = write!(url, "&updated_after={}", enc(cursor));
            }
            let value = self.http.get_json("GitLab merge_requests", &url)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                let Some(iid) = item
                    .get("iid")
                    .and_then(Value::as_u64)
                    .filter(|iid| *iid > 0)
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
                let item_key = format!("gitlab:mr:{}:{iid}", project.full);
                let path = format!(
                    "gitlab/{component}/merge_requests/{}.json",
                    sanitize_component(&iid.to_string())
                );
                super::store_json_unchanged_aware(
                    state,
                    plan,
                    "gitlab",
                    &item_key,
                    &iid.to_string(),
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
            let prefix = format!("gitlab:mr:{}:", project.full);
            super::prune_prefix(state, plan, "gitlab", &prefix, &seen, now_ms)?;
        }
        if let Some(updated) = max_updated {
            set_cursor(state, &key, &updated);
        }
        Ok(())
    }

    fn sync_releases(
        &self,
        project: &Project,
        component: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut seen = BTreeSet::new();
        for page in 1..=MAX_PAGES {
            let url = format!(
                "{}/releases?per_page={PAGE_SIZE}&page={page}",
                self.url(&format!("projects/{}", project.id))
            );
            let value = self.http.get_json("GitLab releases", &url)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                let Some(tag) = item
                    .get("tag_name")
                    .and_then(Value::as_str)
                    .filter(|tag| !tag.is_empty())
                else {
                    continue;
                };
                let key = format!("gitlab:release:{}:{tag}", project.full);
                let path = format!(
                    "gitlab/{component}/releases/{}.json",
                    sanitize_component(tag)
                );
                super::store_json_unchanged_aware(
                    state,
                    plan,
                    "gitlab",
                    &key,
                    tag,
                    &path,
                    item,
                    item.get("updated_at")
                        .or_else(|| item.get("released_at"))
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
        let prefix = format!("gitlab:release:{}:", project.full);
        super::prune_prefix(state, plan, "gitlab", &prefix, &seen, now_ms)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn sync_files(
        &self,
        project: &Project,
        component: &str,
        branch: &str,
        lfs_enabled: bool,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut paths = Vec::new();
        for page in 1..=MAX_PAGES {
            let url = format!(
                "{}/repository/tree?ref={}&recursive=true&per_page={PAGE_SIZE}&page={page}",
                self.url(&format!("projects/{}", project.id)),
                enc(branch),
            );
            let value = self.http.get_json("GitLab tree", &url)?;
            let items = value.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for item in &items {
                if item.get("type").and_then(Value::as_str) != Some("blob") {
                    continue;
                }
                if let Some(path) = item.get("path").and_then(Value::as_str) {
                    if !path.is_empty() {
                        paths.push(path.to_string());
                    }
                }
            }
            if count == 0 {
                break;
            }
        }
        paths.sort();
        paths.dedup();
        let mut seen = BTreeSet::new();
        let mut seen_lfs = BTreeSet::new();
        for path in &paths {
            let Some(rel) = sanitize_relative_path(path) else {
                continue;
            };
            let key = format!("gitlab:file:{}:{rel}", project.full);
            let mirror_path = format!("gitlab/{component}/files/{rel}");
            let raw_url = format!(
                "{}/repository/files/{}/raw?ref={}",
                self.url(&format!("projects/{}", project.id)),
                seg(path),
                enc(branch),
            );
            let decoded = self.http.get_bytes("GitLab raw file", &raw_url)?;
            if let Some((oid, size)) = super::parse_lfs_pointer(&decoded) {
                if lfs_enabled {
                    let bytes = self.download_lfs(project, &oid, size)?;
                    super::store_unchanged_aware(
                        state,
                        plan,
                        "gitlab",
                        &key,
                        rel.as_str(),
                        &mirror_path,
                        &bytes,
                        None,
                        now_ms,
                    )?;
                    let lfs_key = format!("gitlab:lfs:{}:{oid}", project.full);
                    let lfs_path =
                        format!("gitlab/{component}/lfs/{}.json", sanitize_component(&oid));
                    super::store_json_unchanged_aware(
                        state,
                        plan,
                        "gitlab",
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
                        "gitlab",
                        &key,
                        rel.as_str(),
                        &mirror_path,
                        &decoded,
                        None,
                        now_ms,
                    )?;
                }
            } else {
                super::store_unchanged_aware(
                    state,
                    plan,
                    "gitlab",
                    &key,
                    rel.as_str(),
                    &mirror_path,
                    &decoded,
                    None,
                    now_ms,
                )?;
            }
            seen.insert(key);
        }
        super::prune_prefix(
            state,
            plan,
            "gitlab",
            &format!("gitlab:file:{}:", project.full),
            &seen,
            now_ms,
        )?;
        if lfs_enabled {
            super::prune_prefix(
                state,
                plan,
                "gitlab",
                &format!("gitlab:lfs:{}:", project.full),
                &seen_lfs,
                now_ms,
            )?;
        }
        Ok(())
    }

    fn download_lfs(
        &self,
        project: &Project,
        oid: &str,
        size: u64,
    ) -> Result<Vec<u8>, SourceError> {
        let origin = self.origin();
        let batch_url = format!(
            "{}/{}.git/info/lfs/objects/batch",
            origin.trim_end_matches('/'),
            seg(&project.full)
        );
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
            "GitLab LFS batch",
            "POST",
            &batch_url,
            &headers,
            Some(&payload),
        )?;
        let batch: Value = serde_json::from_slice(&response)
            .map_err(|error| SourceError::Protocol(format!("GitLab LFS batch JSON: {error}")))?;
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
                SourceError::Protocol(format!("GitLab LFS object `{oid}` has no download action"))
            })?;
        let target = resolve_url(&origin, href);
        self.http
            .get_bytes_following_redirect("GitLab LFS download", &target, &origin)
    }
}
