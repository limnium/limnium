//! `ServiceNow` read-only connector (#300): `Table` API records with
//! `sys_updated_on` cursors, `sys_audit_delete` tombstones, and
//! attachment metadata/downloads.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::Value;

use super::super::http::{join_url, OAuthHttp};
use super::super::{sanitize_component, MirrorPlan, SourceEndpoint, SourceError, SourceState};
use super::{
    api_base, cursor_key, effective_list, enc, get_cursor, oauth_http, service_enabled, set_cursor,
    store_json_unchanged_aware, store_unchanged_aware,
};
use crate::credentials::KeychainBackend;

const DEFAULT_TABLES: &[&str] = &[
    "change_request",
    "incident",
    "kb_knowledge",
    "problem",
    "sys_user",
];
const PAGE_LIMIT: usize = 100;
const MAX_PAGES: usize = 10_000;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = ServiceNowClient::new(endpoint, backend)?;
    let write_records = service_enabled(services, "tables");
    let download_attachments = service_enabled(services, "attachments");
    for table in client.tables(endpoint) {
        client.sync_table(
            endpoint,
            &table,
            write_records,
            download_attachments,
            state,
            plan,
            now_ms,
        )?;
    }
    Ok(client.http.retries())
}

struct ServiceNowClient {
    base: String,
    http: OAuthHttp,
}

impl ServiceNowClient {
    fn new(
        endpoint: &SourceEndpoint,
        backend: Arc<dyn KeychainBackend>,
    ) -> Result<Self, SourceError> {
        Ok(Self {
            base: api_base(endpoint)?,
            http: oauth_http(endpoint, backend)?,
        })
    }

    #[allow(clippy::unused_self)]
    fn tables(&self, endpoint: &SourceEndpoint) -> Vec<String> {
        effective_list(&endpoint.tables, DEFAULT_TABLES)
    }

    /// Paginate a `Table` API query by offset until a short page.
    fn table_query(
        &self,
        context: &str,
        table: &str,
        query: Option<&str>,
    ) -> Result<Vec<Value>, SourceError> {
        let mut rows = Vec::new();
        let mut offset = 0usize;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?sysparm_limit={PAGE_LIMIT}&sysparm_offset={offset}\
                 &sysparm_display_value=false&sysparm_exclude_reference_link=true",
                join_url(&self.base, &format!("api/now/table/{}", enc(table))),
            );
            if let Some(query) = query {
                let _ = write!(url, "&sysparm_query={}", enc(query));
            }
            let value = self.http.get_json(context, &url)?;
            let page: Vec<Value> = value
                .get("result")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = page.len();
            rows.extend(page);
            if count == 0 {
                return Ok(rows);
            }
            offset += count;
        }
        Err(SourceError::Protocol(format!(
            "{context}: pagination did not terminate"
        )))
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn sync_table(
        &self,
        endpoint: &SourceEndpoint,
        table: &str,
        write_records: bool,
        download_attachments: bool,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("table:{table}"));
        let cursor = get_cursor(state, &key);
        let query = match &cursor {
            Some(cursor) => format!("sys_updated_on>={cursor}^ORDERBYsys_updated_on"),
            None => "ORDERBYsys_updated_on".to_string(),
        };
        let rows = self.table_query(&format!("ServiceNow {table}"), table, Some(&query))?;
        let deleted = if let Some(cursor) = &cursor {
            let query = format!("tablename={table}^sys_updated_on>={cursor}^ORDERBYsys_updated_on");
            self.table_query(
                "ServiceNow deleted records",
                "sys_audit_delete",
                Some(&query),
            )?
        } else {
            Vec::new()
        };
        let initial = cursor.is_none();
        let table_component = sanitize_component(table);
        let mut seen_records = BTreeSet::new();
        let mut seen_attachments = BTreeSet::new();
        let mut max_stamp: Option<String> = None;
        for row in &rows {
            let Some(id) = row
                .get("sys_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let stamp = row
                .get("sys_updated_on")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(stamp) = &stamp {
                if max_stamp
                    .as_deref()
                    .is_none_or(|current| stamp.as_str() > current)
                {
                    max_stamp = Some(stamp.clone());
                }
            }
            let record_key = format!("servicenow:{table}:{id}");
            if write_records {
                let path = format!(
                    "servicenow/{table_component}/{}.json",
                    sanitize_component(id)
                );
                store_json_unchanged_aware(
                    state,
                    plan,
                    "servicenow",
                    &record_key,
                    id,
                    &path,
                    row,
                    stamp.clone(),
                    now_ms,
                )?;
                seen_records.insert(record_key);
            }
            if download_attachments {
                self.sync_attachments(table, id, &mut seen_attachments, state, plan, now_ms)?;
            }
        }
        for row in &deleted {
            let Some(id) = row
                .get("documentkey")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            if let Some(stamp) = row.get("sys_updated_on").and_then(Value::as_str) {
                if max_stamp.as_deref().is_none_or(|current| stamp > current) {
                    max_stamp = Some(stamp.to_string());
                }
            }
            self.remove_record(table, id, state, plan, now_ms)?;
        }
        if initial {
            let prefix = format!("servicenow:{table}:");
            super::prune_prefix(state, plan, "servicenow", &prefix, &seen_records, now_ms)?;
            if download_attachments {
                let prefix = format!("servicenow:attachment:{table}:");
                super::prune_prefix(
                    state,
                    plan,
                    "servicenow",
                    &prefix,
                    &seen_attachments,
                    now_ms,
                )?;
            }
        }
        if let Some(stamp) = max_stamp {
            set_cursor(state, &key, &stamp);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_attachments(
        &self,
        table: &str,
        record_id: &str,
        seen_attachments: &mut BTreeSet<String>,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let table_component = sanitize_component(table);
        let record_component = sanitize_component(record_id);
        let query = format!("table_sys_id={record_id}");
        let url = format!(
            "{}?sysparm_limit={PAGE_LIMIT}&sysparm_offset=0&sysparm_display_value=false\
             &sysparm_query={}",
            join_url(&self.base, "api/now/attachment"),
            enc(&query),
        );
        let value = self.http.get_json("ServiceNow attachments", &url)?;
        let attachments = value
            .get("result")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for attachment in &attachments {
            let Some(att_id) = attachment
                .get("sys_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let file_name = attachment
                .get("file_name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .unwrap_or(att_id);
            let att_key = format!("servicenow:attachment:{table}:{record_id}:{att_id}");
            let path = format!(
                "servicenow/attachments/{table_component}/{record_component}/{}",
                sanitize_component(file_name)
            );
            let file_url = join_url(
                &self.base,
                &format!("api/now/attachment/{}/file", enc(att_id)),
            );
            let bytes = self
                .http
                .get_bytes("ServiceNow attachment download", &file_url)?;
            store_unchanged_aware(
                state,
                plan,
                "servicenow",
                &att_key,
                att_id,
                &path,
                &bytes,
                None,
                now_ms,
            )?;
            seen_attachments.insert(att_key);
        }
        // Attachment deletions are detected whenever the parent record
        // is re-read: drop tracked attachments for this record that the
        // listing no longer contains (only if the record was updated;
        // initial sync prunes per table).
        let prefix = format!("servicenow:attachment:{table}:{record_id}:");
        let obsolete: Vec<String> = state
            .items
            .keys()
            .filter(|key| key.starts_with(&prefix) && !seen_attachments.contains(*key))
            .cloned()
            .collect();
        for key in obsolete {
            if let Some(item) = state.items.remove(&key) {
                let att_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(plan, "servicenow", &att_id, &item.path, now_ms)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::unused_self)]
    fn remove_record(
        &self,
        table: &str,
        id: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let table_component = sanitize_component(table);
        let record_key = format!("servicenow:{table}:{id}");
        let fallback = format!(
            "servicenow/{table_component}/{}.json",
            sanitize_component(id)
        );
        super::remove_tracked(
            state,
            plan,
            "servicenow",
            &record_key,
            id,
            &fallback,
            &[],
            now_ms,
        )?;
        let prefix = format!("servicenow:attachment:{table}:{id}:");
        let attachment_keys: Vec<String> = state
            .items
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        for key in attachment_keys {
            if let Some(item) = state.items.remove(&key) {
                let att_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(plan, "servicenow", &att_id, &item.path, now_ms)?;
            }
        }
        Ok(())
    }
}
