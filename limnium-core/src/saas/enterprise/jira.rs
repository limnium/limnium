//! Jira Cloud read-only connector (#300): project issue search with
//! `updated` cursors, JSON issue snapshots, and attachment downloads
//! (attachment deletions are reconciled on issue updates).

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;

use super::super::http::{join_url, resolve_url, OAuthHttp};
use super::super::{sanitize_component, MirrorPlan, SourceEndpoint, SourceError, SourceState};
use super::{api_base, cursor_key, enc, get_cursor, oauth_http, service_enabled, set_cursor};
use crate::credentials::KeychainBackend;

const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 10_000;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = JiraClient::new(endpoint, backend)?;
    let write_issues = service_enabled(services, "issues");
    let download_attachments = service_enabled(services, "attachments");
    if write_issues || download_attachments {
        for project in client.projects(endpoint)? {
            client.sync_project(
                endpoint,
                &project,
                write_issues,
                download_attachments,
                state,
                plan,
                now_ms,
            )?;
        }
    }
    Ok(client.http.retries())
}

struct JiraClient {
    base: String,
    http: OAuthHttp,
}

impl JiraClient {
    fn new(
        endpoint: &SourceEndpoint,
        backend: Arc<dyn KeychainBackend>,
    ) -> Result<Self, SourceError> {
        Ok(Self {
            base: api_base(endpoint)?,
            http: oauth_http(endpoint, backend)?,
        })
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.base, path)
    }

    fn projects(&self, endpoint: &SourceEndpoint) -> Result<Vec<String>, SourceError> {
        if !endpoint.projects.is_empty() {
            let mut projects = endpoint.projects.clone();
            projects.sort();
            projects.dedup();
            return Ok(projects);
        }
        let url = self.url("project");
        let value = self.http.get_json("Jira projects", &url)?;
        let mut projects: Vec<String> = value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.get("key")
                            .and_then(Value::as_str)
                            .filter(|key| !key.is_empty())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();
        projects.sort();
        projects.dedup();
        Ok(projects)
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn sync_project(
        &self,
        endpoint: &SourceEndpoint,
        project: &str,
        write_issues: bool,
        download_attachments: bool,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("project:{project}"));
        let cursor = get_cursor(state, &key);
        let jql = match &cursor {
            Some(cursor) => {
                format!("project = {project} AND updated >= \"{cursor}\" ORDER BY updated ASC")
            }
            None => format!("project = {project} ORDER BY updated ASC"),
        };
        let project_component = sanitize_component(project);
        let mut seen_issues = BTreeSet::new();
        let mut max_updated: Option<String> = None;
        let mut start_at = 0usize;
        for _ in 0..MAX_PAGES {
            let url = format!(
                "{}?jql={}&startAt={start_at}&maxResults={PAGE_SIZE}&fields=*all",
                self.url("search"),
                enc(&jql),
            );
            let value = self.http.get_json("Jira search", &url)?;
            let issues = value
                .get("issues")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
            for issue in &issues {
                let Some(issue_key) = issue
                    .get("key")
                    .and_then(Value::as_str)
                    .filter(|key| !key.is_empty())
                else {
                    continue;
                };
                let fields = issue.get("fields").cloned().unwrap_or(Value::Null);
                let updated = fields
                    .get("updated")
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
                let issue_key_id = format!("jira:issue:{project}:{issue_key}");
                if write_issues {
                    let path = format!(
                        "jira/{project_component}/{}.json",
                        sanitize_component(issue_key)
                    );
                    super::store_json_unchanged_aware(
                        state,
                        plan,
                        "jira",
                        &issue_key_id,
                        issue_key,
                        &path,
                        issue,
                        updated.clone(),
                        now_ms,
                    )?;
                    seen_issues.insert(issue_key_id);
                }
                if download_attachments {
                    self.sync_attachments(issue_key, &fields, state, plan, now_ms)?;
                }
            }
            start_at += issues.len();
            if issues.is_empty() || start_at >= total as usize {
                break;
            }
        }
        if cursor.is_none() && write_issues {
            let prefix = format!("jira:issue:{project}:");
            super::prune_prefix(state, plan, "jira", &prefix, &seen_issues, now_ms)?;
        }
        if let Some(updated) = max_updated {
            set_cursor(state, &key, &updated);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_attachments(
        &self,
        issue_key: &str,
        fields: &Value,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let attachments = fields
            .get("attachment")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let prefix = format!("jira:attachment:{issue_key}:");
        let mut seen = BTreeSet::new();
        for attachment in &attachments {
            let Some(att_id) = attachment
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let filename = attachment
                .get("filename")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .unwrap_or(att_id);
            let path = format!(
                "jira/attachments/{}/{}",
                sanitize_component(issue_key),
                sanitize_component(filename)
            );
            let att_key = format!("jira:attachment:{issue_key}:{att_id}");
            let Some(content) = attachment.get("content").and_then(Value::as_str) else {
                continue;
            };
            let url = resolve_url(&self.base, content);
            match self.http.get_bytes("Jira attachment download", &url) {
                Ok(bytes) => {
                    super::store_unchanged_aware(
                        state, plan, "jira", &att_key, att_id, &path, &bytes, None, now_ms,
                    )?;
                    seen.insert(att_key);
                }
                Err(SourceError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        let obsolete: Vec<String> = state
            .items
            .keys()
            .filter(|key| key.starts_with(&prefix) && !seen.contains(*key))
            .cloned()
            .collect();
        for key in obsolete {
            if let Some(item) = state.items.remove(&key) {
                let att_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(plan, "jira", &att_id, &item.path, now_ms)?;
            }
        }
        Ok(())
    }
}
