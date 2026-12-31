//! Persistent delivery queue for SIEM forwarding, ITSM tickets, and chat
//! notifications: bounded exponential-backoff retries and a dead-letter
//! file after the retry budget is exhausted.
//!
//! Queue items carry only the redacted payload and the target name;
//! endpoints and credentials are resolved from the target configuration
//! at delivery time and are never persisted in the queue.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

use super::{admin_dir, load_json_or, save_json, DELIVERY_DEAD_FILE, DELIVERY_QUEUE_FILE};

/// Maximum delivery attempts before a dead letter.
pub const MAX_DELIVERY_ATTEMPTS: u32 = 5;
/// Base retry backoff (doubles per attempt, capped at 60 s).
pub const BASE_RETRY_BACKOFF_MS: u64 = 1_000;
/// Maximum retry backoff.
pub const MAX_RETRY_BACKOFF_MS: u64 = 60_000;

/// One queued delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryItem {
    pub id: String,
    /// `siem` or `itsm`.
    pub family: String,
    /// Target name in the family's configuration.
    pub target: String,
    /// Already-redacted payload bytes as UTF-8 text.
    pub payload: String,
    pub content_type: String,
    pub created_ms: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub next_attempt_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Request to enqueue a delivery.
#[derive(Clone, Debug)]
pub struct NewDelivery {
    pub family: String,
    pub target: String,
    pub payload: String,
    pub content_type: String,
    pub now_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct QueueFile {
    #[serde(default)]
    items: Vec<DeliveryItem>,
}

/// Result of flushing due deliveries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushReport {
    pub attempted: u32,
    pub delivered: u32,
    pub requeued: u32,
    pub dead_lettered: u32,
    pub pending: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

fn queue_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(DELIVERY_QUEUE_FILE)
}

fn dead_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(DELIVERY_DEAD_FILE)
}

/// Load pending delivery items.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn load_queue(vault_dir: &Path) -> Result<Vec<DeliveryItem>> {
    let file: QueueFile = load_json_or(&queue_path(vault_dir), QueueFile::default())?;
    Ok(file.items)
}

/// Load dead-lettered delivery items.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn load_dead_letters(vault_dir: &Path) -> Result<Vec<DeliveryItem>> {
    let file: QueueFile = load_json_or(&dead_path(vault_dir), QueueFile::default())?;
    Ok(file.items)
}

fn save_queue(vault_dir: &Path, items: &[DeliveryItem]) -> Result<()> {
    super::ensure_admin_dir(vault_dir)?;
    save_json(
        &queue_path(vault_dir),
        &QueueFile {
            items: items.to_vec(),
        },
    )
}

fn save_dead_letters(vault_dir: &Path, items: &[DeliveryItem]) -> Result<()> {
    super::ensure_admin_dir(vault_dir)?;
    save_json(
        &dead_path(vault_dir),
        &QueueFile {
            items: items.to_vec(),
        },
    )
}

/// Backoff delay before attempt `attempts + 1`.
#[must_use]
pub fn retry_backoff_ms(attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(16);
    BASE_RETRY_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_RETRY_BACKOFF_MS)
}

/// Append a new delivery to the queue (attempts = 0, due now).
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn enqueue(vault_dir: &Path, new: NewDelivery) -> Result<DeliveryItem> {
    let mut items = load_queue(vault_dir)?;
    let next = items
        .iter()
        .filter_map(|item| {
            item.id
                .strip_prefix('q')
                .and_then(|n| n.parse::<u64>().ok())
        })
        .max()
        .unwrap_or(0)
        + 1;
    let item = DeliveryItem {
        id: format!("q{next}"),
        family: new.family,
        target: new.target,
        payload: new.payload,
        content_type: new.content_type,
        created_ms: new.now_ms,
        attempts: 0,
        next_attempt_ms: new.now_ms,
        last_error: None,
    };
    items.push(item.clone());
    save_queue(vault_dir, &items)?;
    Ok(item)
}

/// Items whose `next_attempt_ms` is at or before `now_ms`, in FIFO order.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn due_items(vault_dir: &Path, now_ms: u64) -> Result<Vec<DeliveryItem>> {
    Ok(load_queue(vault_dir)?
        .into_iter()
        .filter(|item| item.next_attempt_ms <= now_ms)
        .collect())
}

fn remove_item(vault_dir: &Path, id: &str) -> Result<Option<DeliveryItem>> {
    let mut items = load_queue(vault_dir)?;
    let position = items.iter().position(|item| item.id == id);
    let removed = position.map(|index| items.remove(index));
    if removed.is_some() {
        save_queue(vault_dir, &items)?;
    }
    Ok(removed)
}

/// Record a successful delivery (removes it from the queue).
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn record_success(vault_dir: &Path, id: &str) -> Result<()> {
    let _ = remove_item(vault_dir, id)?;
    Ok(())
}

/// Record a failed attempt: increment attempts, schedule the next
/// attempt with exponential backoff, or move the item to dead letters
/// once [`MAX_DELIVERY_ATTEMPTS`] is reached.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn record_failure(
    vault_dir: &Path,
    id: &str,
    now_ms: u64,
    error: &str,
) -> Result<Option<DeliveryItem>> {
    let mut items = load_queue(vault_dir)?;
    let Some(position) = items.iter().position(|item| item.id == id) else {
        return Ok(None);
    };
    let mut item = items[position].clone();
    item.attempts = item.attempts.saturating_add(1);
    item.last_error = Some(
        crate::diagnostics::redact_text(error)
            .chars()
            .take(400)
            .collect(),
    );
    item.next_attempt_ms = now_ms.saturating_add(retry_backoff_ms(item.attempts));
    if item.attempts >= MAX_DELIVERY_ATTEMPTS {
        items.remove(position);
        save_queue(vault_dir, &items)?;
        let mut dead = load_dead_letters(vault_dir)?;
        dead.push(item.clone());
        save_dead_letters(vault_dir, &dead)?;
        return Ok(Some(item));
    }
    items[position] = item.clone();
    save_queue(vault_dir, &items)?;
    Ok(Some(item))
}

/// Flush every due delivery, dispatching to the SIEM or ITSM sender.
///
/// # Errors
///
/// Propagates I/O and JSON errors from queue bookkeeping.
pub fn flush(vault_dir: &Path, now_ms: u64) -> Result<FlushReport> {
    let mut report = FlushReport {
        pending: load_queue(vault_dir)?.len() as u32,
        ..FlushReport::default()
    };
    let due = due_items(vault_dir, now_ms)?;
    for item in due {
        report.attempted += 1;
        let outcome = match item.family.as_str() {
            "siem" => super::siem::send_queue_item(vault_dir, &item),
            "itsm" => super::itsm::send_queue_item(vault_dir, &item),
            other => Err(VaultError::InvalidInput(format!(
                "unknown delivery family `{other}`"
            ))),
        };
        match outcome {
            Ok(()) => {
                record_success(vault_dir, &item.id)?;
                report.delivered += 1;
            }
            Err(error) => {
                let message = error.to_string();
                let updated = record_failure(vault_dir, &item.id, now_ms, &message)?;
                if updated
                    .as_ref()
                    .is_some_and(|item| item.attempts >= MAX_DELIVERY_ATTEMPTS)
                {
                    report.dead_lettered += 1;
                } else {
                    report.requeued += 1;
                }
                report.errors.push(format!("{}: {message}", item.id));
            }
        }
    }
    report.pending = load_queue(vault_dir)?.len() as u32;
    Ok(report)
}
