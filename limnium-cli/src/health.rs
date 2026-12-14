//! Persisted verify health state (`<vault>/health.json`), shared by
//! `limniumd` (IPC + periodic sampled audits) and offline `limnium verify` (#6).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const HEALTH_FILE: &str = "health.json";

/// Outcome of the most recent BLAKE3 drop verification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthRecord {
    pub last_verify_ms: u64,
    pub verified: usize,
    pub failed: usize,
    pub sampled: bool,
    pub plaintext_bytes: u64,
}

#[must_use]
pub fn path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(HEALTH_FILE)
}

#[must_use]
pub fn load(vault_dir: &Path) -> Option<HealthRecord> {
    let text = std::fs::read_to_string(path(vault_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save(vault_dir: &Path, record: &HealthRecord) {
    let target = path(vault_dir);
    let tmp = target.with_extension("tmp");
    if let Ok(json) = serde_json::to_string_pretty(record) {
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, &target);
        }
    }
}
