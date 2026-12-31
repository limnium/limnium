//! Salesforce read-only connector (#300): `REST` `query`/`queryAll`
//! objects, `ContentVersion` attachment downloads, and `/sobjects`
//! metadata, with resumable `SystemModstamp` cursors and `IsDeleted`
//! tombstones.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::Value;

use super::super::http::{join_url, OAuthHttp};
use super::super::{sanitize_component, MirrorPlan, SourceEndpoint, SourceError, SourceState};
use super::{
    api_base, cursor_key, effective_list, enc, get_cursor, oauth_http, prune_prefix, seg,
    service_enabled, set_cursor, store_json_unchanged_aware, store_unchanged_aware,
};
use crate::credentials::KeychainBackend;

const DEFAULT_OBJECTS: &[&str] = &[
    "Account",
    "Case",
    "Contact",
    "ContentVersion",
    "Opportunity",
];
const MAX_PAGES: usize = 10_000;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = SalesforceClient::new(endpoint, backend)?;
    if service_enabled(services, "metadata") {
        client.sync_metadata(endpoint, plan)?;
    }
    if service_enabled(services, "objects") {
        client.sync_objects(endpoint, services, state, plan, now_ms)?;
    }
    Ok(client.http.retries())
}

struct SalesforceClient {
    base: String,
    http: OAuthHttp,
}

impl SalesforceClient {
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

    /// Execute one SOQL query, following `nextRecordsUrl` pagination.
    fn query(&self, context: &str, path: &str) -> Result<Vec<Value>, SourceError> {
        let mut url = self.url(path);
        let mut records = Vec::new();
        for _ in 0..MAX_PAGES {
            let value = self.http.get_json(context, &url)?;
            if let Some(items) = value.get("records").and_then(Value::as_array) {
                records.extend(items.iter().cloned());
            }
            let done = value.get("done").and_then(Value::as_bool).unwrap_or(true);
            if done {
                return Ok(records);
            }
            let next = value
                .get("nextRecordsUrl")
                .and_then(Value::as_str)
                .filter(|next| !next.is_empty())
                .ok_or_else(|| {
                    SourceError::Protocol(format!("{context}: missing nextRecordsUrl"))
                })?;
            if next.starts_with("http://") || next.starts_with("https://") {
                url = next.to_string();
            } else {
                url = self.url(next.trim_start_matches('/'));
            }
        }
        Err(SourceError::Protocol(format!(
            "{context}: pagination did not terminate"
        )))
    }

    fn sync_metadata(
        &self,
        endpoint: &SourceEndpoint,
        plan: &mut MirrorPlan,
    ) -> Result<(), SourceError> {
        let sobjects_url = self.url("sobjects");
        let value = self.http.get_json("Salesforce sobjects", &sobjects_url)?;
        let mut canonical = value.clone();
        if let Some(items) = canonical.get_mut("sobjects").and_then(Value::as_array_mut) {
            items.sort_by(|a, b| {
                a.get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .cmp(b.get("name").and_then(Value::as_str).unwrap_or(""))
            });
        }
        plan.write_json("salesforce/metadata/sobjects.json", &canonical)?;
        for object in self.objects(endpoint) {
            let describe_url = self.url(&format!("sobjects/{}/describe", seg(&object)));
            let describe = self
                .http
                .get_json(&format!("Salesforce describe {object}"), &describe_url)?;
            plan.write_json(
                &format!(
                    "salesforce/metadata/describe/{}.json",
                    sanitize_component(&object)
                ),
                &describe,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::unused_self)]
    fn objects(&self, endpoint: &SourceEndpoint) -> Vec<String> {
        effective_list(&endpoint.tables, DEFAULT_OBJECTS)
    }

    fn sync_objects(
        &self,
        endpoint: &SourceEndpoint,
        services: &[String],
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let download_attachments = service_enabled(services, "attachments");
        for object in self.objects(endpoint) {
            self.sync_object(&object, download_attachments, endpoint, state, plan, now_ms)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_object(
        &self,
        object: &str,
        download_attachments: bool,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("object:{object}"));
        let cursor = get_cursor(state, &key);
        let object_component = sanitize_component(object);
        let mut soql = format!("SELECT FIELDS(CUSTOM) FROM {object}");
        if let Some(cursor) = &cursor {
            let _ = write!(soql, " WHERE SystemModstamp > {cursor}");
        }
        soql.push_str(" ORDER BY SystemModstamp ASC");
        let path = format!("query?q={}", enc(&soql));
        let records = self.query("Salesforce query", &path)?;

        // Deleted records (queryAll with IsDeleted = true) drive
        // tombstones on delta syncs.
        let deleted = if let Some(cursor) = &cursor {
            let soql = format!(
                "SELECT Id, SystemModstamp FROM {object} \
                 WHERE IsDeleted = true AND SystemModstamp > {cursor}"
            );
            self.query(
                "Salesforce queryAll deleted",
                &format!("queryAll?q={}", enc(&soql)),
            )?
        } else {
            Vec::new()
        };

        let initial = cursor.is_none();
        let mut seen = BTreeSet::new();
        let mut max_stamp: Option<String> = None;
        for record in &records {
            let Some(id) = record
                .get("Id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let stamp = record
                .get("SystemModstamp")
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
            let record_key = format!("salesforce:{object}:{id}");
            if record.get("IsDeleted").and_then(Value::as_bool) == Some(true) {
                self.remove_record(object, id, state, plan, now_ms)?;
                continue;
            }
            let json_path = format!(
                "salesforce/{object_component}/{}.json",
                sanitize_component(id)
            );
            store_json_unchanged_aware(
                state,
                plan,
                "salesforce",
                &record_key,
                id,
                &json_path,
                record,
                stamp.clone(),
                now_ms,
            )?;
            seen.insert(record_key);
            if object == "ContentVersion" && download_attachments {
                let file_key = format!("salesforce:ContentVersionFile:{id}");
                let data_url =
                    self.url(&format!("sobjects/ContentVersion/{}/VersionData", seg(id)));
                match self
                    .http
                    .get_bytes("Salesforce ContentVersion download", &data_url)
                {
                    Ok(bytes) => {
                        let title = record
                            .get("Title")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                            .unwrap_or(id);
                        let extension = record
                            .get("FileExtension")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty());
                        let file_name = match extension {
                            Some(ext) => {
                                format!("{}.{}", sanitize_component(title), sanitize_component(ext))
                            }
                            None => sanitize_component(title),
                        };
                        let file_path = format!(
                            "salesforce/ContentVersion/{}__{file_name}",
                            sanitize_component(id)
                        );
                        store_unchanged_aware(
                            state,
                            plan,
                            "salesforce",
                            &file_key,
                            id,
                            &file_path,
                            &bytes,
                            stamp.clone(),
                            now_ms,
                        )?;
                        seen.insert(file_key);
                    }
                    Err(SourceError::NotFound(_)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        for record in &deleted {
            let Some(id) = record
                .get("Id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            if let Some(stamp) = record.get("SystemModstamp").and_then(Value::as_str) {
                if max_stamp.as_deref().is_none_or(|current| stamp > current) {
                    max_stamp = Some(stamp.to_string());
                }
            }
            self.remove_record(object, id, state, plan, now_ms)?;
        }
        if initial {
            let prefix = format!("salesforce:{object}:");
            prune_prefix(state, plan, "salesforce", &prefix, &seen, now_ms)?;
            if object == "ContentVersion" && download_attachments {
                let prefix = "salesforce:ContentVersionFile:".to_string();
                prune_prefix(state, plan, "salesforce", &prefix, &seen, now_ms)?;
            }
        }
        if let Some(stamp) = max_stamp {
            set_cursor(state, &key, &stamp);
        }
        Ok(())
    }

    #[allow(clippy::unused_self)]
    fn remove_record(
        &self,
        object: &str,
        id: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let object_component = sanitize_component(object);
        let record_key = format!("salesforce:{object}:{id}");
        let fallback = format!(
            "salesforce/{object_component}/{}.json",
            sanitize_component(id)
        );
        super::remove_tracked(
            state,
            plan,
            "salesforce",
            &record_key,
            id,
            &fallback,
            &[],
            now_ms,
        )?;
        if object == "ContentVersion" {
            let file_key = format!("salesforce:ContentVersionFile:{id}");
            if let Some(item) = state.items.get(&file_key).cloned() {
                state.items.remove(&file_key);
                state.delete_path(plan, "salesforce", id, &item.path, now_ms)?;
            }
        }
        Ok(())
    }
}
