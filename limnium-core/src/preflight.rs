//! Read-only backup preflight (#340): capacity and memory estimate,
//! iCloud placeholder/dataless detection, special-file guard, vault
//! containment guard, and batch suggestions for multi-terabyte sources.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::policy::{
    available_space_bytes, default_snapshot_memory_budget_bytes, snapshot_safe_logical_bytes,
    snapshot_worst_case_memory_bytes, system_memory_bytes,
};

/// Default maximum entries walked by one preflight scan.
pub const DEFAULT_PREFLIGHT_MAX_ENTRIES: u64 = 5_000_000;
/// Default batch target size (4 GiB) used to flag oversized top-level
/// source entries. The effective target is further clamped to what the
/// host's single-snapshot memory budget can safely hold.
pub const DEFAULT_PREFLIGHT_TARGET_BATCH_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum number of sample paths retained per finding category.
pub const MAX_PREFLIGHT_SAMPLES: usize = 32;

#[cfg(target_os = "macos")]
const SF_DATALESS_FLAG: u32 = 0x4000_0000;

/// Options for [`backup_preflight`].
#[derive(Clone, Debug)]
pub struct PreflightOptions {
    /// Vault directory to check for source containment and free space.
    pub vault_dir: Option<PathBuf>,
    /// Logical bytes above which a single top-level source entry is
    /// flagged `split_suggested`.
    pub target_batch_bytes: u64,
    /// Hard stop for directory entries walked (the scan is marked
    /// `truncated` beyond this).
    pub max_entries: u64,
    /// Override the single-snapshot memory budget in bytes. `None`
    /// uses the host-derived safe default (a quarter of physical RAM,
    /// clamped to 512 MiB–8 GiB).
    pub memory_budget_bytes: Option<u64>,
}

impl Default for PreflightOptions {
    fn default() -> Self {
        Self {
            vault_dir: None,
            target_batch_bytes: DEFAULT_PREFLIGHT_TARGET_BATCH_BYTES,
            max_entries: DEFAULT_PREFLIGHT_MAX_ENTRIES,
            memory_budget_bytes: None,
        }
    }
}

/// Top-level source entry with size/count totals for batch planning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightBatch {
    pub path: String,
    pub files: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub split_suggested: bool,
}

/// Read-only backup preflight report (#340).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPreflightReport {
    pub source: String,
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub empty_files: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub special_files: u64,
    pub special_samples: Vec<String>,
    pub icloud_placeholders: u64,
    pub icloud_placeholder_samples: Vec<String>,
    pub dataless_files: u64,
    pub dataless_samples: Vec<String>,
    pub dataless_directories: u64,
    pub dataless_directory_samples: Vec<String>,
    pub unreadable_entries: u64,
    pub unreadable_samples: Vec<String>,
    pub truncated: bool,
    pub vault_inside_source: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_free_bytes: Option<u64>,
    /// Worst-case memory footprint for a single snapshot: new
    /// incompressible bytes are retained in memory by the current
    /// engine write path until the snapshot artifact is assembled.
    pub worst_case_memory_bytes: u64,
    /// Host physical RAM in bytes when detectable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_memory_bytes: Option<u64>,
    /// Safe single-snapshot memory budget in bytes (default derived
    /// from host RAM, or the explicit override).
    #[serde(default)]
    pub memory_budget_bytes: u64,
    /// Whether a backup of this source would be refused because its
    /// worst-case memory footprint exceeds the budget.
    #[serde(default)]
    pub memory_budget_exceeded: bool,
    /// `low`, `moderate`, `high`, or `extreme`.
    pub memory_risk: String,
    pub target_batch_bytes: u64,
    pub suggested_batches: Vec<PreflightBatch>,
    pub warnings: Vec<String>,
}

struct PreflightScanner<'a> {
    options: &'a PreflightOptions,
    report: BackupPreflightReport,
    entries_seen: u64,
}

impl<'a> PreflightScanner<'a> {
    fn new(source: &Path, options: &'a PreflightOptions, memory_budget_bytes: u64) -> Self {
        Self {
            options,
            report: BackupPreflightReport {
                source: source.to_string_lossy().to_string(),
                files: 0,
                directories: 0,
                symlinks: 0,
                empty_files: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                special_files: 0,
                special_samples: Vec::new(),
                icloud_placeholders: 0,
                icloud_placeholder_samples: Vec::new(),
                dataless_files: 0,
                dataless_samples: Vec::new(),
                dataless_directories: 0,
                dataless_directory_samples: Vec::new(),
                unreadable_entries: 0,
                unreadable_samples: Vec::new(),
                truncated: false,
                vault_inside_source: false,
                vault_path: None,
                vault_free_bytes: None,
                worst_case_memory_bytes: 0,
                system_memory_bytes: system_memory_bytes(),
                memory_budget_bytes,
                memory_budget_exceeded: false,
                memory_risk: "low".to_string(),
                target_batch_bytes: options.target_batch_bytes,
                suggested_batches: Vec::new(),
                warnings: Vec::new(),
            },
            entries_seen: 0,
        }
    }

    fn push_sample(samples: &mut Vec<String>, rel: &str) {
        if samples.len() < MAX_PREFLIGHT_SAMPLES {
            samples.push(rel.to_string());
        }
    }

    fn record_unreadable(&mut self, rel: &str) {
        self.report.unreadable_entries = self.report.unreadable_entries.saturating_add(1);
        Self::push_sample(&mut self.report.unreadable_samples, rel);
    }

    fn record_special(&mut self, rel: &str) {
        self.report.special_files = self.report.special_files.saturating_add(1);
        Self::push_sample(&mut self.report.special_samples, rel);
    }

    fn walk(&mut self, path: &Path, rel: &str, bucket: &mut PreflightBatch) {
        if self.report.truncated {
            return;
        }
        if self.entries_seen >= self.options.max_entries {
            self.report.truncated = true;
            return;
        }
        self.entries_seen = self.entries_seen.saturating_add(1);
        let Ok(metadata) = fs::symlink_metadata(path) else {
            self.record_unreadable(rel);
            return;
        };
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            self.report.symlinks = self.report.symlinks.saturating_add(1);
            return;
        }
        if file_type.is_dir() {
            self.report.directories = self.report.directories.saturating_add(1);
            let read_dir = match fs::read_dir(path) {
                Ok(read_dir) => read_dir,
                Err(error) => {
                    if is_dataless_io_error(&error) {
                        self.report.dataless_directories =
                            self.report.dataless_directories.saturating_add(1);
                        Self::push_sample(&mut self.report.dataless_directory_samples, rel);
                    } else {
                        self.record_unreadable(rel);
                    }
                    return;
                }
            };
            let mut children: Vec<PathBuf> = Vec::new();
            for entry in read_dir {
                match entry {
                    Ok(entry) => children.push(entry.path()),
                    Err(_) => self.record_unreadable(rel),
                }
            }
            children.sort();
            for child in children {
                if self.report.truncated {
                    break;
                }
                let Some(name) = child.file_name() else {
                    continue;
                };
                let child_rel = format!("{rel}/{}", name.to_string_lossy());
                self.walk(&child, &child_rel, bucket);
            }
            return;
        }
        if file_type.is_file() {
            let name = path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            if name.ends_with(".icloud") {
                self.report.icloud_placeholders = self.report.icloud_placeholders.saturating_add(1);
                Self::push_sample(&mut self.report.icloud_placeholder_samples, rel);
                return;
            }
            let logical = metadata.len();
            let allocated = allocated_bytes(&metadata);
            self.report.files = self.report.files.saturating_add(1);
            self.report.logical_bytes = self.report.logical_bytes.saturating_add(logical);
            self.report.allocated_bytes = self.report.allocated_bytes.saturating_add(allocated);
            bucket.files = bucket.files.saturating_add(1);
            bucket.logical_bytes = bucket.logical_bytes.saturating_add(logical);
            bucket.allocated_bytes = bucket.allocated_bytes.saturating_add(allocated);
            if logical == 0 {
                self.report.empty_files = self.report.empty_files.saturating_add(1);
            }
            if is_dataless(&metadata) {
                self.report.dataless_files = self.report.dataless_files.saturating_add(1);
                Self::push_sample(&mut self.report.dataless_samples, rel);
            }
            return;
        }
        if is_special_file(file_type) {
            self.record_special(rel);
            return;
        }
        // Unknown file type: treat it like a special file so callers
        // know it may not be snapshot-able.
        self.record_special(rel);
    }

    fn finalize(mut self, source: &Path) -> BackupPreflightReport {
        let source_abs = resolve_path(source);
        if let Some(vault_dir) = &self.options.vault_dir {
            let vault_abs = resolve_path(vault_dir);
            self.report.vault_inside_source =
                vault_abs == source_abs || vault_abs.starts_with(&source_abs);
            self.report.vault_path = Some(vault_dir.to_string_lossy().to_string());
            self.report.vault_free_bytes = available_free_space(vault_dir);
        }
        self.report.worst_case_memory_bytes =
            snapshot_worst_case_memory_bytes(self.report.logical_bytes, self.report.files);
        let budget = self.report.memory_budget_bytes;
        self.report.memory_budget_exceeded = self.report.worst_case_memory_bytes > budget;
        let (risk, memory_warning) = memory_risk(self.report.worst_case_memory_bytes, budget);
        self.report.memory_risk = risk.to_string();

        if self.report.vault_inside_source {
            self.report.warnings.push(
                "vault directory is inside the backup source; move the vault outside the source tree before snapshotting".to_string(),
            );
        }
        if self.report.icloud_placeholders > 0 {
            self.report.warnings.push(format!(
                "{} iCloud placeholder file(s) (.icloud) have no local bytes; materialize/download them before backup",
                self.report.icloud_placeholders
            ));
        }
        if self.report.dataless_files > 0 {
            self.report.warnings.push(format!(
                "{} dataless iCloud file(s) are not materialized locally; download originals before backup",
                self.report.dataless_files
            ));
        }
        if self.report.dataless_directories > 0 {
            self.report.warnings.push(format!(
                "{} dataless iCloud directory bundle(s) could not be read (EDEADLK); download/materialize them before backup",
                self.report.dataless_directories
            ));
        }
        if self.report.special_files > 0 {
            self.report.warnings.push(format!(
                "{} special file(s) (sockets/FIFOs/devices) cannot be snapshotted reliably; exclude or remove them first",
                self.report.special_files
            ));
        }
        if self.report.unreadable_entries > 0 {
            self.report.warnings.push(format!(
                "{} unreadable entry/entries; grant Full Disk Access/read permission or the backup may be incomplete",
                self.report.unreadable_entries
            ));
        }
        if self.report.truncated {
            self.report.warnings.push(format!(
                "scan truncated at {} entries; totals are partial (raise max_entries for a full report)",
                self.options.max_entries
            ));
        }
        if let Some(warning) = memory_warning {
            self.report.warnings.push(warning);
        }
        if let Some(free) = self.report.vault_free_bytes {
            if free < self.report.logical_bytes {
                self.report.warnings.push(format!(
                    "vault volume has {free} free bytes, less than source logical bytes {}; compressed unique content may not fit",
                    self.report.logical_bytes
                ));
            }
        }
        self.report.suggested_batches.sort_by(|a, b| {
            b.logical_bytes
                .cmp(&a.logical_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        self.report
    }
}

/// Scan `source` read-only and produce a backup preflight report.
pub fn backup_preflight(
    source: &Path,
    options: &PreflightOptions,
) -> Result<BackupPreflightReport> {
    let metadata = fs::metadata(source)?;
    if !metadata.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "backup source is not a directory: {}",
            source.display()
        )));
    }
    let mut resolved = options.clone();
    let memory_budget_bytes = resolved
        .memory_budget_bytes
        .unwrap_or_else(default_snapshot_memory_budget_bytes);
    let safe_logical = snapshot_safe_logical_bytes(memory_budget_bytes);
    if resolved.target_batch_bytes == 0 || resolved.target_batch_bytes > safe_logical {
        resolved.target_batch_bytes = safe_logical;
    }
    let mut scanner = PreflightScanner::new(source, &resolved, memory_budget_bytes);
    let read_dir = fs::read_dir(source)?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        match entry {
            Ok(entry) => children.push(entry.path()),
            Err(_) => scanner.record_unreadable("."),
        }
    }
    children.sort();
    for child in children {
        if scanner.report.truncated {
            break;
        }
        let Some(name) = child.file_name() else {
            continue;
        };
        let rel = name.to_string_lossy().into_owned();
        let mut bucket = PreflightBatch {
            path: rel.clone(),
            files: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
            split_suggested: false,
        };
        scanner.walk(&child, &rel, &mut bucket);
        bucket.split_suggested = bucket.logical_bytes > resolved.target_batch_bytes;
        scanner.report.suggested_batches.push(bucket);
    }
    Ok(scanner.finalize(source))
}

/// Reject snapshots whose source contains the vault directory: backing
/// up a tree that includes the vault would recursively ingest the
/// vault's own slabs and manifests.
pub fn ensure_vault_outside_source(source: &Path, vault_dir: &Path) -> Result<()> {
    let source_abs = resolve_path(source);
    let vault_abs = resolve_path(vault_dir);
    if vault_abs == source_abs || vault_abs.starts_with(&source_abs) {
        return Err(VaultError::InvalidInput(format!(
            "vault directory {} is inside backup source {}; move the vault outside the source tree",
            vault_dir.display(),
            source.display()
        )));
    }
    Ok(())
}

fn memory_risk(worst_case_bytes: u64, budget_bytes: u64) -> (&'static str, Option<String>) {
    if budget_bytes == 0 {
        return (
            "extreme",
            Some("memory budget is 0 bytes; pass a positive --memory-budget".to_string()),
        );
    }
    if worst_case_bytes <= budget_bytes / 2 {
        ("low", None)
    } else if worst_case_bytes <= budget_bytes {
        let warning = if worst_case_bytes > budget_bytes / 4 * 3 {
            Some(format!(
                "worst-case snapshot memory {} is close to the {} safe budget; split into batches of at most {} logical bytes",
                human_bytes(worst_case_bytes),
                human_bytes(budget_bytes),
                human_bytes(snapshot_safe_logical_bytes(budget_bytes)),
            ))
        } else {
            None
        };
        ("moderate", warning)
    } else if worst_case_bytes <= budget_bytes.saturating_mul(2) {
        (
            "high",
            Some(format!(
                "worst-case snapshot memory {} exceeds the {} safe memory budget for one snapshot; `limnium backup` will split this source into memory-bounded batches automatically (target {} logical bytes per batch) — raise --memory-budget to allow a larger single snapshot",
                human_bytes(worst_case_bytes),
                human_bytes(budget_bytes),
                human_bytes(snapshot_safe_logical_bytes(budget_bytes)),
            )),
        )
    } else {
        (
            "extreme",
            Some(format!(
                "worst-case snapshot memory {} far exceeds the {} safe memory budget for one snapshot; `limnium backup` will split this source into memory-bounded batches automatically (target {} logical bytes per batch) — raise --memory-budget to allow a larger single snapshot",
                human_bytes(worst_case_bytes),
                human_bytes(budget_bytes),
                human_bytes(snapshot_safe_logical_bytes(budget_bytes)),
            )),
        )
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

fn resolve_path(path: &Path) -> PathBuf {
    if let Ok(resolved) = fs::canonicalize(path) {
        return resolved;
    }
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut remainder: Vec<OsString> = Vec::new();
    let mut current = absolute.as_path();
    loop {
        if let Ok(mut resolved) = fs::canonicalize(current) {
            for part in remainder.iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if let Some(name) = current.file_name() {
            remainder.push(name.to_os_string());
        }
        current = parent;
    }
    absolute
}

fn existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut current = path;
    loop {
        if current.exists() {
            return Some(current.to_path_buf());
        }
        current = current.parent()?;
    }
}

fn available_free_space(path: &Path) -> Option<u64> {
    let probe = existing_ancestor(path)?;
    available_space_bytes(&probe).ok()
}

#[cfg(unix)]
fn allocated_bytes(metadata: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    metadata.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn allocated_bytes(metadata: &fs::Metadata) -> u64 {
    metadata.len()
}

#[cfg(unix)]
fn is_special_file(file_type: fs::FileType) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    file_type.is_socket()
        || file_type.is_fifo()
        || file_type.is_block_device()
        || file_type.is_char_device()
}

#[cfg(not(unix))]
fn is_special_file(_file_type: fs::FileType) -> bool {
    false
}

#[cfg(unix)]
fn is_dataless_io_error(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::EDEADLK)
}

#[cfg(not(unix))]
fn is_dataless_io_error(_error: &std::io::Error) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn is_dataless(metadata: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt as _;
    metadata.st_flags() & SF_DATALESS_FLAG != 0
}

#[cfg(not(target_os = "macos"))]
fn is_dataless(_metadata: &fs::Metadata) -> bool {
    false
}

// Keep the unused import warning away on non-Unix targets where only
// tests consult the map type.
#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "limnium-preflight-{}-{name}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reports_sizes_placeholders_and_batches() {
        let temp = TempDir::new("sizes");
        let src = temp.0.join("src");
        fs::create_dir_all(src.join("Documents")).expect("mkdir");
        fs::create_dir_all(src.join("Pictures")).expect("mkdir");
        fs::write(src.join("Documents/a.txt"), b"hello").expect("write");
        fs::write(src.join("Documents/empty.txt"), b"").expect("write");
        fs::write(src.join("Documents/secret.pdf.icloud"), b"placeholder").expect("write");
        fs::write(src.join("Pictures/big.bin"), vec![0u8; 1024]).expect("write");
        let options = PreflightOptions {
            vault_dir: Some(temp.0.join("vault")),
            target_batch_bytes: 512,
            ..PreflightOptions::default()
        };
        let report = backup_preflight(&src, &options).expect("preflight");
        assert_eq!(report.files, 3);
        assert_eq!(report.empty_files, 1);
        assert_eq!(report.icloud_placeholders, 1);
        assert_eq!(report.dataless_files, 0);
        assert_eq!(report.dataless_directories, 0);
        assert_eq!(report.logical_bytes, 5 + 1024);
        assert!(!report.vault_inside_source);
        assert_eq!(report.memory_risk, "low");
        assert!(report.warnings.iter().any(|w| w.contains("placeholder")));
        assert_eq!(report.suggested_batches.len(), 2);
        let pictures = report
            .suggested_batches
            .iter()
            .find(|batch| batch.path == "Pictures")
            .expect("Pictures batch");
        assert!(pictures.split_suggested);
        assert_eq!(pictures.logical_bytes, 1024);
        let documents = report
            .suggested_batches
            .iter()
            .find(|batch| batch.path == "Documents")
            .expect("Documents batch");
        assert!(!documents.split_suggested);
        assert_eq!(documents.files, 2);
        assert!(documents.allocated_bytes >= documents.logical_bytes);
    }

    #[test]
    fn flags_memory_budget_exceeded_and_clamps_batch_target() {
        let temp = TempDir::new("memory-budget");
        let src = temp.0.join("src");
        fs::create_dir_all(src.join("Movies")).expect("mkdir");
        fs::write(src.join("Movies/reel.bin"), vec![3u8; 1024]).expect("write");
        let budget = crate::policy::SNAPSHOT_MEMORY_OVERHEAD_BYTES + 128;
        let options = PreflightOptions {
            memory_budget_bytes: Some(budget),
            target_batch_bytes: 512,
            ..PreflightOptions::default()
        };
        let report = backup_preflight(&src, &options).expect("preflight");
        assert_eq!(report.memory_budget_bytes, budget);
        assert!(report.memory_budget_exceeded);
        assert_eq!(report.memory_risk, "high");
        assert_eq!(
            report.worst_case_memory_bytes,
            2 * 1024 + 8192 + crate::policy::SNAPSHOT_MEMORY_OVERHEAD_BYTES
        );
        assert_eq!(
            report.target_batch_bytes,
            crate::policy::snapshot_safe_logical_bytes(budget)
        );
        assert!(report.suggested_batches[0].split_suggested);
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("memory budget") && warning.contains("automatically")));
        // A later explicit override shows up in the report too.
        let generous = PreflightOptions {
            memory_budget_bytes: Some(crate::policy::MAX_SNAPSHOT_MEMORY_BUDGET_BYTES),
            target_batch_bytes: 512,
            ..PreflightOptions::default()
        };
        let report = backup_preflight(&src, &generous).expect("preflight");
        assert!(!report.memory_budget_exceeded);
        assert_eq!(report.memory_risk, "low");
        assert_eq!(report.target_batch_bytes, 512);
    }

    #[test]
    fn detects_vault_inside_source_and_refuses_backup() {
        let temp = TempDir::new("vault-inside");
        let src = temp.0.join("src");
        fs::create_dir_all(src.join("vault")).expect("mkdir");
        fs::write(src.join("file.txt"), b"x").expect("write");
        let vault = src.join("vault");
        let report = backup_preflight(
            &src,
            &PreflightOptions {
                vault_dir: Some(vault.clone()),
                ..PreflightOptions::default()
            },
        )
        .expect("preflight");
        assert!(report.vault_inside_source);
        assert!(report.warnings.iter().any(|w| w.contains("inside")));
        let error = ensure_vault_outside_source(&src, &vault).expect_err("must refuse");
        assert!(error.to_string().contains("inside backup source"));
        ensure_vault_outside_source(&src, &temp.0.join("outside")).expect("outside vault ok");
    }

    #[cfg(unix)]
    #[test]
    fn classifies_dataless_deadlock_errors() {
        let error = std::io::Error::from_raw_os_error(libc::EDEADLK);
        assert!(is_dataless_io_error(&error));
        let permission = std::io::Error::from_raw_os_error(libc::EACCES);
        assert!(!is_dataless_io_error(&permission));
    }

    #[cfg(unix)]
    #[test]
    fn detects_symlinks_and_special_files() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let temp = TempDir::new("special");
        let src = temp.0.join("src");
        fs::create_dir_all(&src).expect("mkdir");
        fs::write(src.join("file.txt"), b"data").expect("write");
        symlink("file.txt", src.join("link.txt")).expect("symlink");
        let listener = UnixListener::bind(src.join("agent.sock")).expect("bind socket");
        let report = backup_preflight(&src, &PreflightOptions::default()).expect("preflight");
        drop(listener);
        assert_eq!(report.files, 1);
        assert_eq!(report.symlinks, 1);
        assert_eq!(report.special_files, 1);
        assert!(report
            .special_samples
            .iter()
            .any(|sample| sample.ends_with("agent.sock")));
        assert!(report.warnings.iter().any(|w| w.contains("special file")));
    }

    #[test]
    fn truncates_scan_at_entry_cap() {
        let temp = TempDir::new("truncated");
        let src = temp.0.join("src");
        fs::create_dir_all(&src).expect("mkdir");
        for idx in 0..5 {
            fs::write(src.join(format!("f{idx}.txt")), b"x").expect("write");
        }
        let report = backup_preflight(
            &src,
            &PreflightOptions {
                max_entries: 2,
                ..PreflightOptions::default()
            },
        )
        .expect("preflight");
        assert!(report.truncated);
        assert!(report.warnings.iter().any(|w| w.contains("truncated")));
        assert!(report.files < 5);
    }

    #[test]
    fn missing_or_non_directory_source_errors() {
        let temp = TempDir::new("errors");
        let missing = temp.0.join("missing");
        assert!(backup_preflight(&missing, &PreflightOptions::default()).is_err());
        let file = temp.0.join("file");
        fs::write(&file, b"x").expect("write");
        let error = backup_preflight(&file, &PreflightOptions::default()).expect_err("file");
        assert!(error.to_string().contains("not a directory"));
    }
}
