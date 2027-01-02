//! Fresh-machine migration planner and verifier (#342).
//!
//! Produces a reviewable, no-cruft manifest from vault snapshots:
//! user data to restore, cache/build/system-library exclusions,
//! file-based secrets to handle separately, and Apple-bound checklists.
//! The verifier checks a target tree against a plan by kind, size, and
//! optional SHA-256 sampling/full hashing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use limnifs_core::inode::ContentHandle;
use limnifs_core::query::path_map;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::vault::{parse_manifest_at, SnapshotEntry, Vault};

/// Current migration plan schema version.
pub const MIGRATION_PLAN_VERSION: u32 = 1;
/// Default maximum manifest entries scanned for one plan.
pub const DEFAULT_MIGRATION_MAX_ENTRIES: usize = 2_000_000;
const MAX_SAMPLES: usize = 64;
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Options for [`plan_migration`].
#[derive(Clone, Debug)]
pub struct MigrationPlanOptions {
    /// Snapshot sequences to plan from (empty selects every snapshot).
    pub snapshot_seqs: Vec<u64>,
    /// Extra path prefixes to include even when they match default
    /// cache/build exclusions (false positives such as a project folder
    /// named `build`).
    pub include_paths: Vec<String>,
    /// Explicit path prefixes to exclude (applied before defaults).
    pub exclude_paths: Vec<String>,
    /// Maximum manifest entries scanned across selected snapshots.
    pub max_entries: usize,
}

impl Default for MigrationPlanOptions {
    fn default() -> Self {
        Self {
            snapshot_seqs: Vec::new(),
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
            max_entries: DEFAULT_MIGRATION_MAX_ENTRIES,
        }
    }
}

/// One selected snapshot source in a migration plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationSource {
    pub seq: u64,
    pub tag: String,
    pub recovered: bool,
    pub created_ms: u64,
}

/// One path classified for restore or manual secret handling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlanEntry {
    pub snapshot_seq: u64,
    pub path: String,
    /// `file`, `directory`, or `symlink`.
    pub kind: String,
    pub size: u64,
}

/// Summary of excluded source entries (cruft and app-managed data).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationExclusions {
    pub entries: u64,
    pub bytes: u64,
    pub by_reason: BTreeMap<String, u64>,
    pub samples: Vec<String>,
    /// App-managed data paths detected (Mail, Messages, Mobile Documents,
    /// Photos libraries) that need native exports or a narrow MA salvage
    /// account instead of file-by-file restore.
    pub native_data: Vec<String>,
}

/// Static migration checklists embedded in the plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationChecklists {
    pub restore: Vec<String>,
    pub secrets: Vec<String>,
    pub apple_account: Vec<String>,
    pub apps: Vec<String>,
    pub verification: Vec<String>,
}

/// Reviewable no-cruft migration manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    pub version: u32,
    pub sources: Vec<MigrationSource>,
    pub restore: Vec<MigrationPlanEntry>,
    pub secrets: Vec<MigrationPlanEntry>,
    pub secret_categories: BTreeMap<String, u64>,
    pub exclusions: MigrationExclusions,
    pub checklists: MigrationChecklists,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

/// Verifier options.
#[derive(Clone, Debug)]
pub struct MigrationVerifyOptions {
    /// Number of regular files to SHA-256 spot-check (evenly spaced
    /// over restore entries). Ignored when `full_hash` is true.
    pub hash_sample: usize,
    /// Hash every regular restore entry (slow on large trees; no full
    /// hash is required for size/kind checks).
    pub full_hash: bool,
}

impl Default for MigrationVerifyOptions {
    fn default() -> Self {
        Self {
            hash_sample: 8,
            full_hash: false,
        }
    }
}

/// One verification mismatch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationVerifyMismatch {
    pub path: String,
    pub expected: String,
    pub actual: String,
}

/// Result of verifying a target tree against a migration plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationVerifyReport {
    pub plan_version: u32,
    pub target: String,
    pub entries_checked: usize,
    pub files_ok: usize,
    pub directories_ok: usize,
    pub symlinks_ok: usize,
    pub missing: Vec<String>,
    pub mismatches: Vec<MigrationVerifyMismatch>,
    pub hashed_files: usize,
    pub secrets_present: Vec<String>,
    pub ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Restore,
    Secret(&'static str),
    Exclude(&'static str),
}

struct RawEntry {
    snapshot_seq: u64,
    kind: &'static str,
    size: u64,
}

/// Build a reviewable migration plan from selected vault snapshots.
#[allow(clippy::too_many_lines)]
pub fn plan_migration(vault: &Vault, options: &MigrationPlanOptions) -> Result<MigrationPlan> {
    let selected = select_sources(vault, &options.snapshot_seqs)?;
    let mut selected_seqs: Vec<u64> = selected.iter().map(|source| source.seq).collect();
    selected_seqs.sort_unstable();
    selected_seqs.dedup();

    let include_paths: Vec<String> = options
        .include_paths
        .iter()
        .map(|path| normalize_prefix(path))
        .collect();
    let exclude_paths: Vec<String> = options
        .exclude_paths
        .iter()
        .map(|path| normalize_prefix(path))
        .collect();

    let mut chosen: BTreeMap<String, RawEntry> = BTreeMap::new();
    let mut overridden = 0u64;
    let mut truncated = false;
    let mut scanned = 0usize;
    for seq in &selected_seqs {
        let bytes = vault.manifest_bytes(*seq)?;
        let (meta, root_inode) = parse_manifest_at(&bytes, vault.dir())?;
        let pmap = path_map(&meta, root_inode)?;
        for (path, info) in pmap {
            if truncated {
                break;
            }
            if path.as_os_str().is_empty() {
                continue;
            }
            if scanned >= options.max_entries {
                truncated = true;
                break;
            }
            scanned += 1;
            let Some(normalized) = normalize_relative_path(&path) else {
                continue;
            };
            let Some(inode) = meta.inodes.iter().find(|i| i.number == info.inode_number) else {
                continue;
            };
            let kind = match &inode.content_handle {
                ContentHandle::Directory(_) => "directory",
                ContentHandle::Symlink(_) => "symlink",
                ContentHandle::InlineData(_)
                | ContentHandle::SharedInline(_)
                | ContentHandle::SliceMap(_) => "file",
                ContentHandle::Device(_) | ContentHandle::Pipe(_) => "special",
            };
            let replaced = chosen.insert(
                normalized,
                RawEntry {
                    snapshot_seq: *seq,
                    kind,
                    size: info.size,
                },
            );
            if replaced.is_some() {
                overridden = overridden.saturating_add(1);
            }
        }
        if truncated {
            break;
        }
    }

    let mut restore = Vec::new();
    let mut secrets = Vec::new();
    let mut secret_categories: BTreeMap<String, u64> = BTreeMap::new();
    let mut exclusions = MigrationExclusions::default();
    let mut native_data: BTreeSet<String> = BTreeSet::new();
    let mut sampled_exclusions = 0usize;

    for (path, raw) in chosen {
        let category = classify_path(
            &path,
            raw.kind,
            &include_paths,
            &exclude_paths,
            &mut native_data,
        );
        match category {
            Category::Restore => {
                restore.push(MigrationPlanEntry {
                    snapshot_seq: raw.snapshot_seq,
                    path,
                    kind: raw.kind.to_string(),
                    size: raw.size,
                });
            }
            Category::Secret(category) => {
                if raw.kind == "directory" {
                    continue;
                }
                *secret_categories.entry(category.to_string()).or_insert(0) += 1;
                secrets.push(MigrationPlanEntry {
                    snapshot_seq: raw.snapshot_seq,
                    path,
                    kind: raw.kind.to_string(),
                    size: raw.size,
                });
            }
            Category::Exclude(reason) => {
                exclusions.entries = exclusions.entries.saturating_add(1);
                if raw.kind == "file" {
                    exclusions.bytes = exclusions.bytes.saturating_add(raw.size);
                }
                *exclusions.by_reason.entry(reason.to_string()).or_insert(0) += 1;
                if sampled_exclusions < MAX_SAMPLES {
                    exclusions.samples.push(path);
                    sampled_exclusions += 1;
                }
            }
        }
    }
    exclusions.native_data = native_data.into_iter().collect();

    let mut warnings = Vec::new();
    for source in &selected {
        if source.recovered {
            warnings.push(format!(
                "snapshot #{} (tag `{}`) is marked recovered: names/mtimes are untrusted; review target paths before restoring",
                source.seq, source.tag
            ));
        }
    }
    if overridden > 0 {
        warnings.push(format!(
            "{overridden} path(s) appeared in multiple selected snapshots; the highest snapshot sequence was chosen"
        ));
    }
    if truncated {
        warnings.push(format!(
            "scan truncated at {} entries; plan is partial",
            options.max_entries
        ));
    }
    if restore
        .iter()
        .any(|entry| entry.path.starts_with("Users/") || entry.path == "Users")
    {
        warnings.push(
            "plan paths include a `Users/...` prefix (for example from a Time Machine import); map or strip that prefix when restoring into a new home"
                .to_string(),
        );
    }
    if !exclusions.native_data.is_empty() {
        warnings.push(format!(
            "{} native app-managed data path(s) detected (Mail/Messages/Mobile Documents/Photos); use native exports or a narrow Migration Assistant salvage account instead of file-by-file restore",
            exclusions.native_data.len()
        ));
    }
    if !secrets.is_empty() {
        warnings.push(format!(
            "{} secret/credential file(s) classified separately; review `secrets` and the secrets checklist — Limnium does not extract macOS Keychain/passkeys",
            secrets.len()
        ));
    }

    Ok(MigrationPlan {
        version: MIGRATION_PLAN_VERSION,
        sources: selected,
        restore,
        secrets,
        secret_categories,
        exclusions,
        checklists: default_checklists(),
        warnings,
        truncated,
    })
}

fn select_sources(vault: &Vault, seqs: &[u64]) -> Result<Vec<MigrationSource>> {
    let mut selected = Vec::new();
    if seqs.is_empty() {
        for entry in vault.snapshots() {
            selected.push(source_from_entry(entry));
        }
        return Ok(selected);
    }
    let want: BTreeSet<u64> = seqs.iter().copied().collect();
    let known: BTreeSet<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
    for seq in want {
        if !known.contains(&seq) {
            return Err(VaultError::SnapshotNotFound(seq));
        }
    }
    for entry in vault.snapshots() {
        if seqs.contains(&entry.seq)
            && !selected
                .iter()
                .any(|s: &MigrationSource| s.seq == entry.seq)
        {
            selected.push(source_from_entry(entry));
        }
    }
    Ok(selected)
}

fn source_from_entry(entry: &SnapshotEntry) -> MigrationSource {
    MigrationSource {
        seq: entry.seq,
        tag: entry.tag.clone(),
        recovered: entry.recovered,
        created_ms: entry.created_ms,
    }
}

fn normalize_prefix(path: &str) -> String {
    let trimmed = path.trim().replace('\\', "/");
    let trimmed = trimmed.trim_matches('/');
    trimmed.to_string()
}

fn normalize_relative_path(path: &Path) -> Option<String> {
    if path.is_absolute() {
        return None;
    }
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_string_lossy();
                if text.is_empty() {
                    continue;
                }
                segments.push(text.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn prefix_matches(path: &str, prefix: &str) -> bool {
    !prefix.is_empty()
        && (path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/')))
}

fn classify_path(
    path: &str,
    kind: &str,
    include_paths: &[String],
    exclude_paths: &[String],
    native_data: &mut BTreeSet<String>,
) -> Category {
    let components: Vec<&str> = path.split('/').collect();
    let lower_components: Vec<String> = components.iter().map(|c| c.to_ascii_lowercase()).collect();
    let file_name = lower_components.last().map_or("", String::as_str);
    if exclude_paths
        .iter()
        .any(|prefix| prefix_matches(path, prefix))
    {
        return Category::Exclude("explicit");
    }
    if file_name.ends_with(".icloud") {
        return Category::Exclude("icloud-placeholder");
    }
    if kind == "special" {
        return Category::Exclude("special-file");
    }
    record_native_data(path, &lower_components, native_data);
    if let Some(category) = secret_category(&lower_components, file_name) {
        return Category::Secret(category);
    }
    if include_paths
        .iter()
        .any(|prefix| prefix_matches(path, prefix))
    {
        return Category::Restore;
    }
    if file_name == ".ds_store" || file_name == "thumbs.db" || file_name == "desktop.ini" {
        return Category::Exclude("os-metadata");
    }
    if is_library_path(&lower_components) {
        return Category::Exclude("app-library");
    }
    if lower_components.iter().any(|component| {
        matches!(
            component.as_str(),
            ".trash"
                | ".trashes"
                | "caches"
                | "cache"
                | ".cache"
                | "deriveddata"
                | "node_modules"
                | "__pycache__"
                | ".venv"
                | "venv"
                | "target"
                | "build"
                | "dist"
                | "coverage"
                | ".gradle"
                | ".npm"
                | ".cargo"
                | ".rustup"
                | "ios device support"
                | "coresimulator"
        )
    }) {
        return Category::Exclude("cache-build");
    }
    Category::Restore
}

fn record_native_data(path: &str, lower_components: &[String], native_data: &mut BTreeSet<String>) {
    if is_library_path(lower_components) {
        for (idx, component) in lower_components.iter().enumerate() {
            if matches!(
                component.as_str(),
                "mail" | "messages" | "mobile documents" | "mail downloads"
            ) {
                let prefix = path.split('/').take(idx + 1).collect::<Vec<_>>().join("/");
                native_data.insert(prefix);
                break;
            }
        }
    }
    if let Some(idx) = lower_components
        .iter()
        .position(|component| component.ends_with(".photoslibrary"))
    {
        let prefix = path.split('/').take(idx + 1).collect::<Vec<_>>().join("/");
        native_data.insert(prefix);
    }
}

fn is_library_path(lower_components: &[String]) -> bool {
    if lower_components
        .first()
        .is_some_and(|component| component.as_str() == "library")
    {
        return true;
    }
    matches!(
        lower_components,
        [first, second, third, ..]
            if first.as_str() == "users"
                && !second.is_empty()
                && third.as_str() == "library"
    )
}

fn secret_category(lower_components: &[String], file_name: &str) -> Option<&'static str> {
    for component in lower_components {
        match component.as_str() {
            ".ssh" => return Some("ssh"),
            ".gnupg" => return Some("gnupg"),
            ".aws" | ".kube" | ".docker" => return Some("cloud-cli"),
            ".config" => return Some("config-secrets"),
            "keychains" => return Some("keychains"),
            _ => {}
        }
    }
    if file_name == ".netrc"
        || file_name == ".npmrc"
        || file_name == ".pypirc"
        || file_name == ".git-credentials"
        || file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name == "credentials"
    {
        return Some("credentials");
    }
    if file_name == "id_rsa"
        || file_name.starts_with("id_rsa.")
        || file_name == "id_ed25519"
        || file_name.starts_with("id_ed25519.")
        || file_name == "id_ecdsa"
        || file_name.starts_with("id_ecdsa.")
        || file_name == "id_dsa"
        || file_name.starts_with("id_dsa.")
    {
        return Some("ssh");
    }
    if [
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".mobileprovision",
        ".ovpn",
        ".ppk",
    ]
    .iter()
    .any(|suffix| file_name.ends_with(suffix))
    {
        return Some("certificate-key");
    }
    None
}

fn default_checklists() -> MigrationChecklists {
    MigrationChecklists {
        restore: vec![
            "Review `restore` entries; restore them to a staging folder first (limnium restore <seq> --to <staging> --fidelity report) and inspect the fidelity report.".to_string(),
            "Do not restore `Library` app state, caches, build folders, old launch agents or old security/VPN/backup extensions wholesale.".to_string(),
            "Use a fresh macOS install; keep iCloud Desktop & Documents, Optimize Mac Storage and iCloud Photos off until local data is staged.".to_string(),
            "Expect uid/gid losses when restoring as a non-root new account; there is no UID/GID remap.".to_string(),
        ],
        secrets: vec![
            "Sign into iCloud Keychain/password manager and verify saved passwords and passkeys; do not reset end-to-end encrypted data.".to_string(),
            "Review the `secrets` list manually; export certificates/private keys and SSH/GPG materials to a separate offline location, and re-authenticate cloud/CLI tokens where possible.".to_string(),
            "Do NOT copy login.keychain-db manually on macOS 26.4+/27 and do not disable SIP or read /var/db/SystemKeys; use Apple-supported migration, iCloud Keychain or re-authentication.".to_string(),
            "If local-only Messages/Mail or login-keychain items are unavoidable, consider a separate narrow Migration Assistant salvage account, extract what is needed, then remove it — never replace the setup admin.".to_string(),
        ],
        apple_account: vec![
            "Sign into the Apple Account only after local data is staged; approve the new Mac from a trusted device.".to_string(),
            "Capture the new FileVault/Apple Account recovery keys offline; do not wipe old trusted devices until the new Mac is verified.".to_string(),
            "Keep iCloud Desktop & Documents disabled on the target; a separate iCloud Drive folder can be used for a small mobile subset if needed.".to_string(),
        ],
        apps: vec![
            "Install apps fresh (App Store, Homebrew/vendor installers); deactivate machine-bound licenses on old machines first.".to_string(),
            "Re-enroll Touch ID, Apple Pay, printers, Bluetooth, VPN and hardware-bound keys; re-grant Full Disk Access/Accessibility/Screen Recording as needed.".to_string(),
        ],
        verification: vec![
            "Run `limnium migrate verify --plan <plan.json> --target <home>` after restoring; review missing/mismatched entries.".to_string(),
            "Spot-check documents, photos, developer projects, passwords/passkeys, SSH/GPG, signing certificates and app licenses.".to_string(),
            "Keep old machines, the vault and an independent offsite copy until the new Mac has been verified for 2–4 weeks.".to_string(),
        ],
    }
}

/// Verify a target directory against a migration plan.
#[allow(clippy::too_many_lines)]
pub fn verify_migration_plan(
    vault: &mut Vault,
    plan: &MigrationPlan,
    target: &Path,
    options: &MigrationVerifyOptions,
) -> Result<MigrationVerifyReport> {
    let target_metadata = fs::metadata(target)?;
    if !target_metadata.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "migration target is not a directory: {}",
            target.display()
        )));
    }
    if plan.version != MIGRATION_PLAN_VERSION {
        return Err(VaultError::InvalidInput(format!(
            "unsupported migration plan version {} (expected {})",
            plan.version, MIGRATION_PLAN_VERSION
        )));
    }

    let symlink_targets = load_symlink_targets(vault, plan)?;

    let regular_indices: Vec<usize> = plan
        .restore
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.kind == "file")
        .map(|(idx, _)| idx)
        .collect();
    let hash_indices: BTreeSet<usize> = if options.full_hash {
        regular_indices.iter().copied().collect()
    } else if options.hash_sample > 0 && !regular_indices.is_empty() {
        let step = regular_indices.len().div_ceil(options.hash_sample).max(1);
        let mut set = BTreeSet::new();
        for idx in regular_indices
            .iter()
            .step_by(step)
            .take(options.hash_sample)
        {
            set.insert(*idx);
        }
        set
    } else {
        BTreeSet::new()
    };

    let mut report = MigrationVerifyReport {
        plan_version: plan.version,
        target: target.display().to_string(),
        entries_checked: 0,
        files_ok: 0,
        directories_ok: 0,
        symlinks_ok: 0,
        missing: Vec::new(),
        mismatches: Vec::new(),
        hashed_files: 0,
        secrets_present: Vec::new(),
        ok: true,
    };

    for (idx, entry) in plan.restore.iter().enumerate() {
        report.entries_checked += 1;
        let Some(relative) = normalize_plan_path(&entry.path) else {
            report.mismatches.push(MigrationVerifyMismatch {
                path: entry.path.clone(),
                expected: "safe relative path".to_string(),
                actual: "unsafe plan path".to_string(),
            });
            continue;
        };
        let path = target.join(&relative);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                report.missing.push(entry.path.clone());
                continue;
            }
            Err(error) => {
                report.mismatches.push(MigrationVerifyMismatch {
                    path: entry.path.clone(),
                    expected: entry.kind.clone(),
                    actual: format!("stat error: {error}"),
                });
                continue;
            }
        };
        let kind_ok = match entry.kind.as_str() {
            "file" => metadata.is_file() && !metadata.file_type().is_symlink(),
            "directory" => metadata.is_dir(),
            "symlink" => metadata.file_type().is_symlink(),
            _ => false,
        };
        if !kind_ok {
            report.mismatches.push(MigrationVerifyMismatch {
                path: entry.path.clone(),
                expected: entry.kind.clone(),
                actual: describe_kind(&metadata),
            });
            continue;
        }
        if entry.kind == "file" && metadata.len() != entry.size {
            report.mismatches.push(MigrationVerifyMismatch {
                path: entry.path.clone(),
                expected: format!("size {}", entry.size),
                actual: format!("size {}", metadata.len()),
            });
            continue;
        }
        if entry.kind == "symlink" {
            if let Some(expected_target) =
                symlink_targets.get(&(entry.snapshot_seq, entry.path.clone()))
            {
                match fs::read_link(&path) {
                    Ok(actual_target) if actual_target == Path::new(expected_target) => {}
                    Ok(actual_target) => {
                        report.mismatches.push(MigrationVerifyMismatch {
                            path: entry.path.clone(),
                            expected: format!("symlink -> {expected_target}"),
                            actual: format!("symlink -> {}", actual_target.display()),
                        });
                        continue;
                    }
                    Err(error) => {
                        report.mismatches.push(MigrationVerifyMismatch {
                            path: entry.path.clone(),
                            expected: format!("symlink -> {expected_target}"),
                            actual: format!("read_link error: {error}"),
                        });
                        continue;
                    }
                }
            }
        }
        if hash_indices.contains(&idx) {
            let snapshot_hash = hash_snapshot_file(vault, entry.snapshot_seq, &entry.path)?;
            let target_hash = hash_disk_file(&path)?;
            report.hashed_files += 1;
            if snapshot_hash != target_hash {
                report.mismatches.push(MigrationVerifyMismatch {
                    path: entry.path.clone(),
                    expected: format!("sha256 {snapshot_hash}"),
                    actual: format!("sha256 {target_hash}"),
                });
                continue;
            }
        }
        match entry.kind.as_str() {
            "file" => report.files_ok += 1,
            "directory" => report.directories_ok += 1,
            "symlink" => report.symlinks_ok += 1,
            _ => {}
        }
    }

    for entry in &plan.secrets {
        let Some(relative) = normalize_plan_path(&entry.path) else {
            continue;
        };
        if target.join(&relative).exists() {
            report.secrets_present.push(entry.path.clone());
        }
    }
    report.ok = report.missing.is_empty() && report.mismatches.is_empty();
    Ok(report)
}

fn normalize_plan_path(path: &str) -> Option<PathBuf> {
    normalize_relative_path(Path::new(path)).map(PathBuf::from)
}

fn describe_kind(metadata: &fs::Metadata) -> String {
    if metadata.file_type().is_symlink() {
        "symlink".to_string()
    } else if metadata.is_dir() {
        "directory".to_string()
    } else if metadata.is_file() {
        "file".to_string()
    } else {
        "special".to_string()
    }
}

fn load_symlink_targets(
    vault: &Vault,
    plan: &MigrationPlan,
) -> Result<BTreeMap<(u64, String), String>> {
    let needed: BTreeSet<u64> = plan
        .restore
        .iter()
        .filter(|entry| entry.kind == "symlink")
        .map(|entry| entry.snapshot_seq)
        .collect();
    let mut out = BTreeMap::new();
    for seq in needed {
        let bytes = vault.manifest_bytes(seq)?;
        let (meta, root_inode) = parse_manifest_at(&bytes, vault.dir())?;
        let pmap = path_map(&meta, root_inode)?;
        for entry in plan
            .restore
            .iter()
            .filter(|entry| entry.kind == "symlink" && entry.snapshot_seq == seq)
        {
            let Some(path) = normalize_plan_path(&entry.path) else {
                continue;
            };
            let Some(info) = pmap.get(&path) else {
                continue;
            };
            let Some(inode) = meta.inodes.iter().find(|i| i.number == info.inode_number) else {
                continue;
            };
            if let ContentHandle::Symlink(target) = &inode.content_handle {
                out.insert((seq, entry.path.clone()), target.clone());
            }
        }
    }
    Ok(out)
}

struct HashingWriter {
    hasher: Sha256,
}

impl Write for HashingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hash_snapshot_file(vault: &mut Vault, seq: u64, path: &str) -> Result<String> {
    let mut writer = HashingWriter {
        hasher: Sha256::new(),
    };
    vault.cat(seq, path, &mut writer)?;
    Ok(hex_digest(&writer.hasher.finalize()))
}

fn hash_disk_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_digest(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_separates_cruft_secrets_and_data() {
        let mut native = BTreeSet::new();
        let includes = Vec::new();
        let excludes = Vec::new();
        assert_eq!(
            classify_path(
                "Documents/tax.pdf",
                "file",
                &includes,
                &excludes,
                &mut native
            ),
            Category::Restore
        );
        assert_eq!(
            classify_path(
                "Library/Caches/foo",
                "file",
                &includes,
                &excludes,
                &mut native
            ),
            Category::Exclude("app-library")
        );
        assert_eq!(
            classify_path(
                "project/node_modules/x.js",
                "file",
                &includes,
                &excludes,
                &mut native
            ),
            Category::Exclude("cache-build")
        );
        assert_eq!(
            classify_path(".ssh/id_ed25519", "file", &includes, &excludes, &mut native),
            Category::Secret("ssh")
        );
        assert_eq!(
            classify_path("Documents/.env", "file", &includes, &excludes, &mut native),
            Category::Secret("credentials")
        );
        assert_eq!(
            classify_path(
                "Documents/report.pdf.icloud",
                "file",
                &includes,
                &excludes,
                &mut native
            ),
            Category::Exclude("icloud-placeholder")
        );
        let _ = classify_path(
            "Library/Mail/Inbox",
            "file",
            &includes,
            &excludes,
            &mut native,
        );
        assert!(native
            .iter()
            .any(|prefix| prefix.as_str() == "Library/Mail"));
        let allowed = vec!["project/build".to_string()];
        assert_eq!(
            classify_path(
                "project/build/out.txt",
                "file",
                &allowed,
                &excludes,
                &mut native
            ),
            Category::Restore
        );
        let denied = vec!["Documents/private".to_string()];
        assert_eq!(
            classify_path(
                "Documents/private/a.txt",
                "file",
                &includes,
                &denied,
                &mut native
            ),
            Category::Exclude("explicit")
        );
    }

    #[test]
    fn plan_paths_reject_traversal() {
        assert_eq!(
            normalize_relative_path(Path::new("Documents/a.txt")),
            Some("Documents/a.txt".to_string())
        );
        assert!(normalize_relative_path(Path::new("../escape")).is_none());
        assert!(normalize_relative_path(Path::new("/absolute")).is_none());
        assert!(prefix_matches("Documents/a", "Documents"));
        assert!(!prefix_matches("Documents2/a", "Documents"));
    }
}
