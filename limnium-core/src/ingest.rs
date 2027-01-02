//! Verified camera-card and removable-media ingest (#331).
//!
//! Copies regular files from a source mount/directory into a dated
//! destination library layout, hashing every file while copying and
//! re-reading the copy to verify identical bytes before reporting
//! success. The source is never modified; symlinks and special files are
//! skipped with explicit report entries. Exact duplicates already present
//! in the destination are recorded instead of re-copied, and an optional
//! bounded near/perceptual duplicate scan uses the existing duplicates
//! engine. No subprocesses are spawned and no media is ejected: safe-eject
//! guidance is report text only.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::civil_time::civil_from_ms;
use crate::duplicates::{scan_duplicates, DuplicateOptions};
use crate::error::{Result, VaultError};

/// Schema version stamped on ingest reports.
pub const INGEST_REPORT_VERSION: u32 = 1;
/// Default destination layout template (date folder + source-relative path).
pub const INGEST_LAYOUT: &str = "<YYYY-MM-DD>/<relative source path>";
/// Default bounded file cap for the optional near-duplicate destination scan.
pub const INGEST_DEFAULT_NEAR_SCAN_FILES: usize = 5_000;
/// Hard cap on near-duplicate cluster summaries included in a report.
pub const INGEST_MAX_NEAR_CLUSTERS: usize = 50;

/// Options for [`ingest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestOptions {
    /// Fixed date folder (`YYYY-MM-DD`); `None` derives each file's UTC
    /// date from its source mtime.
    pub date: Option<String>,
    /// Run the bounded duplicates engine over the destination after
    /// copying and summarize clusters involving ingested files.
    pub near_duplicates: bool,
    /// Index existing destination files (by SHA-256) to record exact
    /// duplicates instead of re-copying them. Default: true.
    pub scan_destination: bool,
    /// File cap for the optional near-duplicate destination scan.
    pub max_near_duplicate_files: usize,
}

impl Default for IngestOptions {
    fn default() -> Self {
        Self {
            date: None,
            near_duplicates: false,
            scan_destination: true,
            max_near_duplicate_files: INGEST_DEFAULT_NEAR_SCAN_FILES,
        }
    }
}

/// Per-file ingest outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IngestStatus {
    /// Copied and read-back verified.
    Copied,
    /// Exact duplicate of an existing destination file; not re-copied.
    Duplicate,
    /// Symlink, special file, non-UTF-8 path, or unreadable directory.
    Skipped,
    /// A per-file read, copy, or verification failure.
    Failed,
}

/// One source entry considered by ingest (files, skipped entries, and
/// failures), ordered by source-relative path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestEntry {
    /// Source-relative path (`/` separated).
    pub source: String,
    /// Destination-relative path (`/` separated): the copied target, or
    /// the matched existing destination path for duplicates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// `file`, `symlink`, `special`, or `dir`.
    pub kind: String,
    pub status: IngestStatus,
    /// Deterministic reason for skipped/failed entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Source size in bytes (0 for skipped non-files).
    pub size: u64,
    /// Bytes written to the destination (0 unless copied).
    pub bytes_copied: u64,
    /// SHA-256 of the source bytes (lowercase hex), when hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Source mtime in unix milliseconds, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_ms: Option<u64>,
    /// True when content equality was verified by hashing (copied
    /// entries whose read-back matched, or duplicates matched against an
    /// existing destination file).
    pub verified: bool,
    /// Existing destination path that made this entry an exact duplicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
}

/// One near/perceptual duplicate cluster touching ingested files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestNearCluster {
    pub id: String,
    pub kind: String,
    /// Destination-relative member paths, sorted.
    pub members: Vec<String>,
    pub reclaimable_bytes: u64,
}

/// Optional near/perceptual duplicate summary from the duplicates engine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestNearDuplicates {
    pub scanned_files: usize,
    pub bytes_scanned: u64,
    pub truncated: bool,
    #[serde(default)]
    pub clusters: Vec<IngestNearCluster>,
    pub clusters_truncated: bool,
}

/// Snapshot recorded after ingest (optional; attached by the CLI after a
/// successful vault snapshot).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestSnapshot {
    pub seq: u64,
    pub tag: String,
    pub source: String,
    pub root: String,
    pub regular_files: u64,
    pub logical_bytes: u64,
}

/// Deterministic report of one ingest run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestReport {
    pub version: u32,
    pub source: String,
    pub destination: String,
    pub layout: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// Regular source files encountered.
    pub files_scanned: usize,
    pub files_copied: usize,
    pub files_duplicate: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    /// Sum of source sizes for regular files.
    pub bytes_scanned: u64,
    /// Bytes written by verified copies.
    pub bytes_copied: u64,
    /// Bytes covered by successful read-back verification.
    pub bytes_verified: u64,
    pub entries: Vec<IngestEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_duplicates: Option<IngestNearDuplicates>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<IngestSnapshot>,
    /// Safe-eject guidance (advisory text only; Limnium never runs
    /// `diskutil`/`umount` or ejects media).
    pub guidance: Vec<String>,
}

/// Validate a `YYYY-MM-DD` date override.
fn validate_ingest_date(date: &str) -> Result<String> {
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(VaultError::InvalidInput(format!(
            "ingest --date must be YYYY-MM-DD (got `{}`)",
            date.chars().take(32).collect::<String>()
        )));
    }
    let year: i64 = date[0..4].parse().unwrap_or(0);
    let month: u8 = date[5..7].parse().unwrap_or(0);
    let day: u8 = date[8..10].parse().unwrap_or(0);
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err(VaultError::InvalidInput(format!(
            "ingest --date is not a valid calendar date: `{date}`"
        )));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if day == 0 || day > max_day {
        return Err(VaultError::InvalidInput(format!(
            "ingest --date is not a valid calendar date: `{date}`"
        )));
    }
    Ok(date.to_string())
}

fn date_from_ms(ms: u64) -> String {
    let civil = civil_from_ms(ms);
    format!("{:04}-{:02}-{:02}", civil.year, civil.month, civil.day)
}

fn system_time_ms(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

fn path_display(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Absolute, symlink-aware path for overlap checks; works when the final
/// destination does not exist yet by canonicalizing the nearest existing
/// ancestor and re-appending the missing tail.
fn abs_path(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut existing = joined.as_path();
    let mut tail: Vec<&OsStr> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name);
        match existing.parent() {
            Some(parent) => existing = parent,
            None => break,
        }
    }
    let mut base = fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for part in tail.iter().rev() {
        base.push(part);
    }
    lexical_clean(&base)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HashPair {
    sha256: String,
    bytes: u64,
}

fn hash_file(path: &Path) -> std::io::Result<HashPair> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let read = file.read(&mut buffer[..])?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes += read as u64;
    }
    Ok(HashPair {
        sha256: hex_lower(&hasher.finalize()),
        bytes,
    })
}

fn collision_candidate(rel: &str, attempt: usize) -> String {
    if attempt == 0 {
        return rel.to_string();
    }
    let path = Path::new(rel);
    let parent = path.parent().map(path_display).unwrap_or_default();
    let stem = path
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or("file")
        .to_string();
    let extension = path.extension().and_then(OsStr::to_str);
    let name = match extension {
        Some(extension) if !extension.is_empty() => format!("{stem}-{attempt}.{extension}"),
        _ => format!("{stem}-{attempt}"),
    };
    if parent.is_empty() {
        name
    } else {
        format!("{parent}/{name}")
    }
}

fn path_taken(destination: &Path, rel: &str, reserved: &BTreeSet<String>) -> bool {
    reserved.contains(rel) || fs::symlink_metadata(destination.join(rel)).is_ok()
}

struct DestinationIndex {
    by_hash: BTreeMap<String, Vec<String>>,
    warnings: Vec<String>,
}

fn scan_destination(destination: &Path) -> Result<DestinationIndex> {
    let mut index = DestinationIndex {
        by_hash: BTreeMap::new(),
        warnings: Vec::new(),
    };
    match fs::symlink_metadata(destination) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(VaultError::InvalidInput(format!(
                "ingest destination is not a directory: {}",
                path_display(destination)
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(index),
        Err(error) => return Err(VaultError::Io(error)),
    }
    let mut pending: Vec<(PathBuf, String)> = vec![(destination.to_path_buf(), String::new())];
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    while let Some((dir, prefix)) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            let label = if prefix.is_empty() {
                ".".to_string()
            } else {
                prefix.clone()
            };
            index
                .warnings
                .push(format!("destination directory unreadable: {label}"));
            continue;
        };
        let mut names: Vec<_> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        names.sort();
        for name in names {
            let path = dir.join(&name);
            let Some(name_text) = name.to_str() else {
                index
                    .warnings
                    .push("destination entry with non-UTF-8 name skipped".to_string());
                continue;
            };
            let rel = if prefix.is_empty() {
                name_text.to_string()
            } else {
                format!("{prefix}/{name_text}")
            };
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                index
                    .warnings
                    .push(format!("destination entry unreadable: {rel}"));
                continue;
            };
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                pending.push((path, rel));
            } else if file_type.is_file() {
                files.insert(rel, path);
            }
        }
    }
    for (rel, path) in files {
        match hash_file(&path) {
            Ok(digest) => index.by_hash.entry(digest.sha256).or_default().push(rel),
            Err(_) => index
                .warnings
                .push(format!("destination file unreadable: {rel}")),
        }
    }
    for paths in index.by_hash.values_mut() {
        paths.sort();
    }
    Ok(index)
}

enum SourceItem {
    File {
        rel: String,
        abs: PathBuf,
    },
    Skipped {
        rel: String,
        kind: String,
        reason: String,
    },
}

fn collect_source(source: &Path) -> Result<BTreeMap<String, SourceItem>> {
    let metadata = fs::metadata(source).map_err(|error| {
        VaultError::InvalidInput(format!(
            "cannot read ingest source {}: {error}",
            path_display(source)
        ))
    })?;
    if !metadata.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "ingest source must be a directory: {}",
            path_display(source)
        )));
    }
    let mut items: BTreeMap<String, SourceItem> = BTreeMap::new();
    let mut pending: Vec<(PathBuf, String)> = vec![(source.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                if prefix.is_empty() {
                    return Err(VaultError::InvalidInput(format!(
                        "cannot read ingest source {}: {error}",
                        path_display(source)
                    )));
                }
                items.insert(
                    prefix.clone(),
                    SourceItem::Skipped {
                        rel: prefix,
                        kind: "dir".to_string(),
                        reason: "unreadable directory".to_string(),
                    },
                );
                continue;
            }
        };
        let mut names: Vec<_> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        names.sort();
        for name in names {
            let path = dir.join(&name);
            let rel_path = match path.strip_prefix(source) {
                Ok(rel) => rel.to_path_buf(),
                Err(_) => continue,
            };
            let rel = path_display(&rel_path);
            let Some(_) = name.to_str() else {
                items.insert(
                    rel.clone(),
                    SourceItem::Skipped {
                        rel,
                        kind: "special".to_string(),
                        reason: "non-UTF-8 path".to_string(),
                    },
                );
                continue;
            };
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                items.insert(
                    rel.clone(),
                    SourceItem::Skipped {
                        rel,
                        kind: "special".to_string(),
                        reason: "unreadable metadata".to_string(),
                    },
                );
                continue;
            };
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                items.insert(
                    rel.clone(),
                    SourceItem::Skipped {
                        rel,
                        kind: "symlink".to_string(),
                        reason: "symbolic link not followed".to_string(),
                    },
                );
            } else if file_type.is_dir() {
                pending.push((path, rel));
            } else if file_type.is_file() {
                items.insert(rel.clone(), SourceItem::File { rel, abs: path });
            } else {
                items.insert(
                    rel.clone(),
                    SourceItem::Skipped {
                        rel,
                        kind: "special".to_string(),
                        reason: "special file not read".to_string(),
                    },
                );
            }
        }
    }
    Ok(items)
}

fn relative_destination_path(root: &Path, member: &str) -> Option<String> {
    Path::new(member)
        .strip_prefix(root)
        .ok()
        .and_then(|rel| rel.to_str())
        .map(|rel| rel.replace('\\', "/"))
        .filter(|rel| !rel.is_empty())
}

fn run_near_duplicate_scan(
    destination: &Path,
    destination_abs: &Path,
    copied: &BTreeSet<String>,
    options: &IngestOptions,
    warnings: &mut Vec<String>,
) -> IngestNearDuplicates {
    let max_files = options.max_near_duplicate_files.max(1);
    let duplicate_options = DuplicateOptions {
        max_files: Some(max_files),
        ..DuplicateOptions::default()
    };
    let scan_root = if destination_abs.exists() {
        destination_abs.to_path_buf()
    } else {
        destination.to_path_buf()
    };
    let report = match scan_duplicates(
        None,
        std::slice::from_ref(&scan_root),
        &[],
        &duplicate_options,
    ) {
        Ok(report) => report,
        Err(error) => {
            warnings.push(format!("near-duplicate scan failed: {error}"));
            return IngestNearDuplicates::default();
        }
    };
    let mut clusters: Vec<IngestNearCluster> = Vec::new();
    for cluster in report
        .near_clusters
        .iter()
        .chain(report.perceptual_clusters.iter())
    {
        let mut members: Vec<String> = cluster
            .members
            .iter()
            .filter_map(|member| relative_destination_path(&scan_root, &member.path))
            .collect();
        if !members.iter().any(|member| copied.contains(member)) {
            continue;
        }
        members.sort();
        members.dedup();
        clusters.push(IngestNearCluster {
            id: cluster.id.clone(),
            kind: cluster.kind.as_str().to_string(),
            members,
            reclaimable_bytes: cluster.reclaimable_bytes,
        });
    }
    clusters.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.kind.cmp(&b.kind)));
    let clusters_truncated = clusters.len() > INGEST_MAX_NEAR_CLUSTERS;
    clusters.truncate(INGEST_MAX_NEAR_CLUSTERS);
    IngestNearDuplicates {
        scanned_files: report.files_scanned,
        bytes_scanned: report.bytes_scanned,
        truncated: report.truncated,
        clusters,
        clusters_truncated,
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn process_regular_file(
    source_rel: &str,
    source_abs: &Path,
    destination: &Path,
    date_override: Option<&str>,
    index: &DestinationIndex,
    scan_destination: bool,
    reserved: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> IngestEntry {
    let Ok(metadata) = fs::symlink_metadata(source_abs) else {
        return IngestEntry {
            source: source_rel.to_string(),
            destination: None,
            kind: "file".to_string(),
            status: IngestStatus::Failed,
            reason: Some("cannot read source metadata".to_string()),
            size: 0,
            bytes_copied: 0,
            sha256: None,
            modified_ms: None,
            verified: false,
            duplicate_of: None,
        };
    };
    let size = metadata.len();
    let modified = metadata.modified().ok();
    let modified_ms = modified.and_then(system_time_ms);
    let date = date_override.map_or_else(
        || date_from_ms(modified_ms.unwrap_or(0)),
        ToString::to_string,
    );
    let source_hash = match hash_file(source_abs) {
        Ok(hash) => hash,
        Err(error) => {
            return IngestEntry {
                source: source_rel.to_string(),
                destination: None,
                kind: "file".to_string(),
                status: IngestStatus::Failed,
                reason: Some(format!("cannot read source: {error}")),
                size,
                bytes_copied: 0,
                sha256: None,
                modified_ms,
                verified: false,
                duplicate_of: None,
            };
        }
    };
    if scan_destination {
        if let Some(existing) = index
            .by_hash
            .get(&source_hash.sha256)
            .and_then(|paths| paths.first())
        {
            return IngestEntry {
                source: source_rel.to_string(),
                destination: Some(existing.clone()),
                kind: "file".to_string(),
                status: IngestStatus::Duplicate,
                reason: None,
                size: source_hash.bytes,
                bytes_copied: 0,
                sha256: Some(source_hash.sha256),
                modified_ms,
                verified: true,
                duplicate_of: Some(existing.clone()),
            };
        }
    }
    let base_rel = format!("{date}/{source_rel}");
    let mut attempt = 0usize;
    let (target_rel, target_abs, mut output) = loop {
        let rel = collision_candidate(&base_rel, attempt);
        if path_taken(destination, &rel, reserved) {
            attempt += 1;
            if attempt > 10_000 {
                return IngestEntry {
                    source: source_rel.to_string(),
                    destination: None,
                    kind: "file".to_string(),
                    status: IngestStatus::Failed,
                    reason: Some("too many destination collisions".to_string()),
                    size: source_hash.bytes,
                    bytes_copied: 0,
                    sha256: Some(source_hash.sha256),
                    modified_ms,
                    verified: false,
                    duplicate_of: None,
                };
            }
            continue;
        }
        let target = destination.join(&rel);
        if let Some(parent) = target.parent() {
            if let Err(error) = fs::create_dir_all(parent) {
                return IngestEntry {
                    source: source_rel.to_string(),
                    destination: Some(rel),
                    kind: "file".to_string(),
                    status: IngestStatus::Failed,
                    reason: Some(format!("cannot create destination directory: {error}")),
                    size: source_hash.bytes,
                    bytes_copied: 0,
                    sha256: Some(source_hash.sha256),
                    modified_ms,
                    verified: false,
                    duplicate_of: None,
                };
            }
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(file) => break (rel, target, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                attempt += 1;
            }
            Err(error) => {
                return IngestEntry {
                    source: source_rel.to_string(),
                    destination: Some(rel),
                    kind: "file".to_string(),
                    status: IngestStatus::Failed,
                    reason: Some(format!("cannot create destination file: {error}")),
                    size: source_hash.bytes,
                    bytes_copied: 0,
                    sha256: Some(source_hash.sha256),
                    modified_ms,
                    verified: false,
                    duplicate_of: None,
                };
            }
        }
    };
    reserved.insert(target_rel.clone());
    let copy_result: std::io::Result<HashPair> = (|| {
        let mut input = File::open(source_abs)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut bytes = 0u64;
        loop {
            let read = input.read(&mut buffer[..])?;
            if read == 0 {
                break;
            }
            output.write_all(&buffer[..read])?;
            hasher.update(&buffer[..read]);
            bytes += read as u64;
        }
        output.sync_all()?;
        Ok(HashPair {
            sha256: hex_lower(&hasher.finalize()),
            bytes,
        })
    })();
    drop(output);
    let copied_hash = match copy_result {
        Ok(hash) => hash,
        Err(error) => {
            let _ = fs::remove_file(&target_abs);
            return IngestEntry {
                source: source_rel.to_string(),
                destination: Some(target_rel),
                kind: "file".to_string(),
                status: IngestStatus::Failed,
                reason: Some(format!("copy failed: {error}")),
                size: source_hash.bytes,
                bytes_copied: 0,
                sha256: Some(source_hash.sha256),
                modified_ms,
                verified: false,
                duplicate_of: None,
            };
        }
    };
    if copied_hash != source_hash {
        let _ = fs::remove_file(&target_abs);
        return IngestEntry {
            source: source_rel.to_string(),
            destination: Some(target_rel),
            kind: "file".to_string(),
            status: IngestStatus::Failed,
            reason: Some("source changed during ingest".to_string()),
            size: source_hash.bytes,
            bytes_copied: 0,
            sha256: Some(source_hash.sha256),
            modified_ms,
            verified: false,
            duplicate_of: None,
        };
    }
    if let Some(time) = modified {
        let preserved = OpenOptions::new()
            .write(true)
            .open(&target_abs)
            .and_then(|file| file.set_modified(time));
        if preserved.is_err() {
            warnings.push(format!("modified time not preserved: {target_rel}"));
        }
    }
    match hash_file(&target_abs) {
        Ok(verified) if verified == source_hash => IngestEntry {
            source: source_rel.to_string(),
            destination: Some(target_rel),
            kind: "file".to_string(),
            status: IngestStatus::Copied,
            reason: None,
            size: source_hash.bytes,
            bytes_copied: source_hash.bytes,
            sha256: Some(source_hash.sha256),
            modified_ms,
            verified: true,
            duplicate_of: None,
        },
        Ok(_) | Err(_) => {
            let _ = fs::remove_file(&target_abs);
            IngestEntry {
                source: source_rel.to_string(),
                destination: Some(target_rel),
                kind: "file".to_string(),
                status: IngestStatus::Failed,
                reason: Some("read-back verification mismatch".to_string()),
                size: source_hash.bytes,
                bytes_copied: 0,
                sha256: Some(source_hash.sha256),
                modified_ms,
                verified: false,
                duplicate_of: None,
            }
        }
    }
}

/// Ingest verified files from `source` into `destination` using a dated
/// layout. The source is never modified; existing destination files are
/// never overwritten (collisions get deterministic `-1`, `-2`, … name
/// suffixes and exact duplicates are recorded instead of re-copied).
///
/// # Errors
///
/// Invalid options/date, a non-directory or overlapping source/destination,
/// or an unreadable source root. Per-file failures are recorded in the
/// returned report instead of failing the whole run.
#[allow(clippy::too_many_lines)]
pub fn ingest(source: &Path, destination: &Path, options: &IngestOptions) -> Result<IngestReport> {
    let fixed_date = options
        .date
        .as_deref()
        .map(validate_ingest_date)
        .transpose()?;
    let source_abs = abs_path(source);
    let destination_abs = abs_path(destination);
    if destination_abs.starts_with(&source_abs) || source_abs.starts_with(&destination_abs) {
        return Err(VaultError::InvalidInput(
            "ingest source and destination must not overlap".to_string(),
        ));
    }
    let source_items = collect_source(source)?;
    let index = if options.scan_destination {
        scan_destination(destination).map_err(|error| match error {
            VaultError::Io(io) => VaultError::InvalidInput(format!(
                "cannot scan ingest destination {}: {io}",
                path_display(destination)
            )),
            other => other,
        })?
    } else {
        DestinationIndex {
            by_hash: BTreeMap::new(),
            warnings: Vec::new(),
        }
    };
    let mut warnings = index.warnings.clone();
    let mut entries: Vec<IngestEntry> = Vec::with_capacity(source_items.len());
    let mut reserved: BTreeSet<String> = BTreeSet::new();
    let mut copied_destinations: BTreeSet<String> = BTreeSet::new();
    let mut files_scanned = 0usize;
    let mut files_copied = 0usize;
    let mut files_duplicate = 0usize;
    let mut files_skipped = 0usize;
    let mut files_failed = 0usize;
    let mut bytes_scanned = 0u64;
    let mut bytes_copied = 0u64;
    let mut bytes_verified = 0u64;
    for item in source_items.values() {
        match item {
            SourceItem::Skipped { rel, kind, reason } => {
                files_skipped += 1;
                entries.push(IngestEntry {
                    source: rel.clone(),
                    destination: None,
                    kind: kind.clone(),
                    status: IngestStatus::Skipped,
                    reason: Some(reason.clone()),
                    size: 0,
                    bytes_copied: 0,
                    sha256: None,
                    modified_ms: None,
                    verified: false,
                    duplicate_of: None,
                });
            }
            SourceItem::File { rel, abs } => {
                files_scanned += 1;
                let entry = process_regular_file(
                    rel,
                    abs,
                    destination,
                    fixed_date.as_deref(),
                    &index,
                    options.scan_destination,
                    &mut reserved,
                    &mut warnings,
                );
                bytes_scanned += entry.size;
                match entry.status {
                    IngestStatus::Copied => {
                        files_copied += 1;
                        bytes_copied += entry.bytes_copied;
                        bytes_verified += entry.bytes_copied;
                        if let Some(dest) = &entry.destination {
                            copied_destinations.insert(dest.clone());
                        }
                    }
                    IngestStatus::Duplicate => files_duplicate += 1,
                    IngestStatus::Skipped => files_skipped += 1,
                    IngestStatus::Failed => files_failed += 1,
                }
                entries.push(entry);
            }
        }
    }
    entries.sort_by(|a, b| a.source.cmp(&b.source));
    let near_duplicates = if options.near_duplicates {
        Some(run_near_duplicate_scan(
            destination,
            &destination_abs,
            &copied_destinations,
            options,
            &mut warnings,
        ))
    } else {
        None
    };
    warnings.sort();
    warnings.dedup();
    Ok(IngestReport {
        version: INGEST_REPORT_VERSION,
        source: path_display(source),
        destination: path_display(destination),
        layout: INGEST_LAYOUT.to_string(),
        date: fixed_date,
        files_scanned,
        files_copied,
        files_duplicate,
        files_skipped,
        files_failed,
        bytes_scanned,
        bytes_copied,
        bytes_verified,
        entries,
        warnings,
        near_duplicates,
        snapshot: None,
        guidance: vec![
            "Limnium never unmounts, ejects, or modifies the source, and spawns no external commands."
                .to_string(),
            "After reviewing this report (prefer zero failed entries and read-back verification for every copied file), eject the card with your operating system's eject control."
                .to_string(),
            "Keep the card unchanged until the destination library has a second verified copy or a vault snapshot."
                .to_string(),
        ],
    })
}

/// Format an ingest report as deterministic pretty JSON.
///
/// # Errors
///
/// JSON encoding failures (never expected for this schema).
pub fn render_ingest_report(report: &IngestReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}
