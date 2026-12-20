//! AI-proposed folder organization: bounded metadata inventory, strict
//! plan validation, canonical plan ids, journaled apply, and journaled
//! undo.
//!
//! Safety model:
//!
//! * Inventory and plan building never touch files (a pure read).
//! * The plan is validated against the scanned inventory and on-disk
//!   state; only relative paths inside the canonical root are allowed,
//!   and no destination may already exist or collide with a source.
//! * Each move records the source file's SHA-256 content fingerprint
//!   at plan time (the source contents are never sent to the model).
//!   Apply re-hashes each source and refuses if it changed; older
//!   plans without fingerprints keep the metadata checks only.
//! * `plan_id` is a SHA-256 prefix over the canonical serialized plan
//!   content (schema + canonical root + sorted moves, hashes included);
//!   `apply` requires an exact `--confirm <plan_id>` match and
//!   revalidates the plan and filesystem before any move.
//! * A pre-organize vault snapshot is taken by default before the first
//!   move. A journal at `<vault>/organize-<plan_id>.json` records
//!   completed moves and created directories as they proceed.
//! * Moves are same-root `fs::rename` of regular files only; existing
//!   destinations are never overwritten and no user file is deleted.
//!   Undo reverses the journal in reverse order without clobbering and
//!   removes only empty directories the plan itself created.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ai::{self, AiClient, AiConfig, AiRequestPreview, AiUsage};
use crate::error::{Result, VaultError};
use crate::vault::Vault;

/// Schema version stamped on organize plan JSON.
pub const ORGANIZE_PLAN_SCHEMA: u32 = 1;
/// Schema version stamped on organize journal JSON.
pub const ORGANIZE_JOURNAL_SCHEMA: u32 = 1;
/// Schema version stamped on organize report JSON.
pub const ORGANIZE_REPORT_SCHEMA: u32 = 1;
/// Default inventory cap for `ai organize plan --max-files`.
pub const DEFAULT_ORGANIZE_MAX_FILES: usize = 500;
/// Hard upper bound accepted for `--max-files`.
pub const MAX_ORGANIZE_MAX_FILES: usize = 5_000;
/// Maximum moves accepted in one plan.
pub const MAX_ORGANIZE_MOVES: usize = 500;
/// Number of plan-id hex characters (SHA-256 prefix).
pub const ORGANIZE_PLAN_ID_HEX: usize = 16;
/// Default backup snapshot tag for `organize apply`.
pub const ORGANIZE_BACKUP_TAG: &str = "pre-organize";
/// Journal file prefix inside the vault directory.
pub const ORGANIZE_JOURNAL_PREFIX: &str = "organize-";
/// Maximum serialized inventory prompt size in bytes.
pub const MAX_ORGANIZE_PROMPT_BYTES: usize = 256 * 1024;
/// Maximum accepted relative path length in characters.
pub const MAX_ORGANIZE_PATH_CHARS: usize = 4096;

/// System prompt for folder organization proposals: strict JSON, only
/// inventoried files, relative paths, no deletions.
pub const ORGANIZE_SYSTEM_PROMPT: &str = "\
You are Limnium's folder-organization assistant. You receive a deterministic inventory of regular files under one root directory: relative paths, sizes, and extensions. File contents are never sent and must not be assumed.

Propose renames and moves into new or existing folders within the same root. Reply with strict JSON only, no prose and no markdown fences, matching exactly this shape:
{\"moves\":[{\"from\":\"relative/path\",\"to\":\"relative/path\",\"reason\":\"<short reason>\"}]}

Rules:
- Every from must be an exact path from the provided inventory; never invent files.
- Use relative forward-slash paths only; never use absolute paths, backslashes, leading slashes, drive letters, colons, or . or .. path segments.
- to must differ from from, must not equal any other from path, must not collide with another to path, and must not already exist in the inventory or nest under another proposed file destination.
- Only move files; do not propose deleting, truncating, or overwriting anything.
- reason is a short non-empty explanation.
- Return the smallest useful set of moves; return {\"moves\":[]} if no reorganization is warranted.
- Do not include any other keys.";

// ---------------------------------------------------------------------------
// Relative path and root validation
// ---------------------------------------------------------------------------

/// Validate a model- or plan-supplied relative path: non-empty, no NUL,
/// no backslash, no colon (drive/stream), not absolute, and every
/// `/`-separated segment is a normal name (no empty, `.`, or `..`).
pub fn validate_relative_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(VaultError::InvalidInput(
            "organize path is empty".to_string(),
        ));
    }
    if path.chars().count() > MAX_ORGANIZE_PATH_CHARS {
        return Err(VaultError::InvalidInput(format!(
            "organize path is too long (over {MAX_ORGANIZE_PATH_CHARS} characters)"
        )));
    }
    if path.contains('\0') {
        return Err(VaultError::InvalidInput(format!(
            "organize path contains a NUL byte: {}",
            path.escape_debug()
        )));
    }
    if path.contains('\\') {
        return Err(VaultError::InvalidInput(format!(
            "organize path must use `/` separators: {path}"
        )));
    }
    if path.contains(':') {
        return Err(VaultError::InvalidInput(format!(
            "organize path must not contain `:`: {path}"
        )));
    }
    if path.starts_with('/') || Path::new(path).is_absolute() {
        return Err(VaultError::InvalidInput(format!(
            "organize path must be relative: {path}"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(VaultError::InvalidInput(format!(
                "unsafe relative organize path: {path}"
            )));
        }
    }
    Ok(())
}

fn validate_organize_root(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(VaultError::InvalidInput(
            "organize root path is empty".to_string(),
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|error| {
        VaultError::InvalidInput(format!("organize root {}: {error}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::InvalidInput(format!(
            "refusing symlink organize root {}",
            path.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "organize root must be a directory: {}",
            path.display()
        )));
    }
    let canonical = fs::canonicalize(path)?;
    if canonical.to_str().is_none() {
        return Err(VaultError::InvalidInput(format!(
            "organize root path is not valid UTF-8: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Ensure every ancestor directory of `rel` (excluding `rel` itself)
/// under `root` exists as a real directory (never a symlink). When
/// `missing_ok` is true a missing ancestor ends the check successfully
/// (deeper ancestors cannot exist either).
fn ensure_ancestors_are_real_dirs(
    root: &Path,
    rel: &str,
    missing_ok: bool,
    context: &str,
) -> std::result::Result<(), String> {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    let mut prefix = String::new();
    for part in &parts[..parts.len() - 1] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        match fs::symlink_metadata(root.join(&prefix)) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "{context}: path component `{prefix}` is a symlink — refusing"
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "{context}: path component `{prefix}` is not a directory"
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if missing_ok {
                    return Ok(());
                }
                return Err(format!("{context}: parent directory `{prefix}` is missing"));
            }
            Err(error) => return Err(format!("{context}: path component `{prefix}`: {error}")),
        }
    }
    Ok(())
}

fn check_source_path(root: &Path, rel: &str) -> Result<()> {
    validate_relative_path(rel)?;
    let context = format!("organize move source `{rel}`");
    ensure_ancestors_are_real_dirs(root, rel, false, &context).map_err(VaultError::InvalidInput)?;
    match fs::symlink_metadata(root.join(rel)) {
        Ok(meta) if meta.file_type().is_symlink() => Err(VaultError::InvalidInput(format!(
            "{context} is a symlink — refusing"
        ))),
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(_) => Err(VaultError::InvalidInput(format!(
            "{context} is not a regular file"
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(VaultError::InvalidInput(
            format!("{context} is missing — rebuild the plan"),
        )),
        Err(error) => Err(VaultError::Io(error)),
    }
}

fn check_destination_path(root: &Path, rel: &str) -> Result<()> {
    validate_relative_path(rel)?;
    let context = format!("organize move destination `{rel}`");
    ensure_ancestors_are_real_dirs(root, rel, true, &context).map_err(VaultError::InvalidInput)?;
    match fs::symlink_metadata(root.join(rel)) {
        Ok(_) => Err(VaultError::InvalidInput(format!(
            "{context} already exists — refusing to overwrite"
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(VaultError::Io(error)),
    }
}

// ---------------------------------------------------------------------------
// Bounded metadata inventory
// ---------------------------------------------------------------------------

/// One regular file in the inventory (metadata only, never contents).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryFile {
    /// `/`-joined path relative to the root.
    pub path: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// Optional SHA-256 content fingerprint. `inventory_directory` leaves
    /// this unset (the inventory scan reads metadata only and never file
    /// contents); organize plans record a per-move fingerprint on
    /// [`OrganizeMove::source_sha256`] at plan time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
}

/// SHA-256 hex digest of one file's bytes (streamed with bounded
/// memory). Used to record organize source content fingerprints at plan
/// time and to revalidate them before apply.
pub fn file_sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Deterministic bounded inventory of regular files under a root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryInventory {
    /// Canonical root path.
    pub root: String,
    /// Regular files found (sorted by relative path).
    pub files: Vec<InventoryFile>,
    /// True when the walk stopped at `max_files` before visiting every entry.
    pub truncated: bool,
    pub skipped_symlinks: u64,
    pub skipped_special: u64,
    pub skipped_non_utf8: u64,
    #[serde(default)]
    pub errors: Vec<String>,
    pub max_files: usize,
}

/// Build a bounded, deterministic inventory of regular files under
/// `root`. Symlinks are never followed (counted and skipped); special
/// files are counted and skipped; only metadata is read.
#[allow(clippy::too_many_lines)]
pub fn inventory_directory(root: &Path, max_files: usize) -> Result<DirectoryInventory> {
    if max_files == 0 || max_files > MAX_ORGANIZE_MAX_FILES {
        return Err(VaultError::InvalidInput(format!(
            "max_files must be between 1 and {MAX_ORGANIZE_MAX_FILES} (got {max_files})"
        )));
    }
    let root_canon = validate_organize_root(root)?;
    let mut files: Vec<InventoryFile> = Vec::new();
    let mut skipped_symlinks = 0u64;
    let mut skipped_special = 0u64;
    let mut skipped_non_utf8 = 0u64;
    let mut errors: Vec<String> = Vec::new();
    let mut truncated = false;
    let mut stopped = false;
    let mut stack: Vec<(String, PathBuf)> = vec![(String::new(), root_canon.clone())];
    while let Some((prefix, dir)) = stack.pop() {
        if stopped {
            break;
        }
        let read = match fs::read_dir(&dir) {
            Ok(read) => read,
            Err(error) => {
                let label = if prefix.is_empty() {
                    ".".to_string()
                } else {
                    prefix.clone()
                };
                errors.push(format!("{label}: {error}"));
                continue;
            }
        };
        let mut entries: Vec<(String, PathBuf, fs::FileType)> = Vec::new();
        for entry in read {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    let label = if prefix.is_empty() {
                        ".".to_string()
                    } else {
                        prefix.clone()
                    };
                    errors.push(format!("{label}: {error}"));
                    continue;
                }
            };
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                skipped_non_utf8 += 1;
                continue;
            };
            match entry.file_type() {
                Ok(file_type) => entries.push((name, entry.path(), file_type)),
                Err(error) => {
                    let rel = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    errors.push(format!("{rel}: {error}"));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut subdirs: Vec<(String, PathBuf)> = Vec::new();
        for (name, path, file_type) in entries {
            if stopped {
                break;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if file_type.is_symlink() {
                skipped_symlinks += 1;
                continue;
            }
            if file_type.is_dir() {
                subdirs.push((rel, path));
                continue;
            }
            if file_type.is_file() {
                if files.len() >= max_files {
                    truncated = true;
                    stopped = true;
                    break;
                }
                let size = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta.len(),
                    Err(error) => {
                        errors.push(format!("{rel}: {error}"));
                        continue;
                    }
                };
                let extension = Path::new(&name)
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(str::to_ascii_lowercase)
                    .filter(|ext| !ext.is_empty());
                files.push(InventoryFile {
                    path: rel,
                    size,
                    extension,
                    source_sha256: None,
                });
                continue;
            }
            skipped_special += 1;
        }
        // Push subdirectories reversed so the stack pops them in sorted order.
        for item in subdirs.into_iter().rev() {
            stack.push(item);
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    errors.sort();
    Ok(DirectoryInventory {
        root: root_canon.display().to_string(),
        files,
        truncated,
        skipped_symlinks,
        skipped_special,
        skipped_non_utf8,
        errors,
        max_files,
    })
}

// ---------------------------------------------------------------------------
// Plan types, validation, and canonical plan id
// ---------------------------------------------------------------------------

/// One proposed file move (relative to the plan root).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizeMove {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub reason: String,
    /// SHA-256 hex of the source file's bytes recorded at plan time
    /// (never sent to the model). Apply re-hashes the source and refuses
    /// if it changed. `None` for older plans, which keep the
    /// existence/type/absence checks only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
}

/// A validated, canonical organize plan. Building it never touches
/// files; `plan_id` is the confirmation token required by
/// [`apply_organize_plan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizePlan {
    pub schema: u32,
    pub plan_id: String,
    /// Canonical absolute root path.
    pub root: String,
    /// Moves sorted by `from`.
    pub moves: Vec<OrganizeMove>,
    /// Inventory file count when the plan was built.
    pub total_files: usize,
    #[serde(default)]
    pub notes: Vec<String>,
}

fn invalid_message(error: VaultError) -> String {
    match error {
        VaultError::InvalidInput(message) => message,
        other => other.to_string(),
    }
}

fn organize_error(message: impl Into<String>) -> VaultError {
    VaultError::Unavailable(format!("AI organize: {}", message.into()))
}

/// Validate the static move set: path safety, `from` != `to`, unique
/// `from`/`to`, destination colliding with any source path, and no
/// destination nested under another destination.
pub fn validate_move_set(moves: &[OrganizeMove]) -> Result<()> {
    if moves.len() > MAX_ORGANIZE_MOVES {
        return Err(VaultError::InvalidInput(format!(
            "organize plan lists {} moves (max {MAX_ORGANIZE_MOVES})",
            moves.len()
        )));
    }
    let mut froms: BTreeSet<&str> = BTreeSet::new();
    let mut tos: BTreeSet<&str> = BTreeSet::new();
    for (index, item) in moves.iter().enumerate() {
        validate_relative_path(&item.from)?;
        validate_relative_path(&item.to)?;
        if item.from == item.to {
            return Err(VaultError::InvalidInput(format!(
                "moves[{index}] source and destination are identical: {}",
                item.from
            )));
        }
        if !froms.insert(item.from.as_str()) {
            return Err(VaultError::InvalidInput(format!(
                "organize plan lists source `{}` more than once",
                item.from
            )));
        }
        if !tos.insert(item.to.as_str()) {
            return Err(VaultError::InvalidInput(format!(
                "organize plan targets destination `{}` more than once",
                item.to
            )));
        }
    }
    for item in moves {
        if froms.contains(item.to.as_str()) {
            return Err(VaultError::InvalidInput(format!(
                "destination `{}` collides with a move source path",
                item.to
            )));
        }
    }
    for item in moves {
        let mut search_from = 0usize;
        while let Some(pos) = item.to[search_from..].find('/') {
            let end = search_from + pos;
            let prefix = &item.to[..end];
            if tos.contains(prefix) {
                return Err(VaultError::InvalidInput(format!(
                    "destination `{}` is nested under another move destination `{prefix}`",
                    item.to
                )));
            }
            search_from = end + 1;
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct OrganizePlanDigestInput<'a> {
    schema: u32,
    root: &'a str,
    moves: &'a [OrganizeMove],
}

/// Canonical plan digest: the first [`ORGANIZE_PLAN_ID_HEX`] hex
/// characters of SHA-256 over the serialized schema, canonical root
/// path, and sorted moves (including recorded source content
/// fingerprints when present; `None` fingerprints serialize omitted so
/// older plans keep their digest).
pub fn organize_plan_digest(plan: &OrganizePlan) -> Result<String> {
    let input = OrganizePlanDigestInput {
        schema: plan.schema,
        root: &plan.root,
        moves: &plan.moves,
    };
    let bytes = serde_json::to_vec(&input)
        .map_err(|error| VaultError::Unavailable(format!("organize plan digest: {error}")))?;
    let full = ai::sha256_hex(&bytes);
    Ok(full
        .get(..ORGANIZE_PLAN_ID_HEX)
        .unwrap_or(full.as_str())
        .to_string())
}

/// Verify a loaded plan: schema, canonical plan id, static move rules,
/// sorted order, canonical root, and that the root still exists as a
/// real directory. Returns the canonical root path.
pub fn verify_organize_plan(plan: &OrganizePlan) -> Result<PathBuf> {
    if plan.schema != ORGANIZE_PLAN_SCHEMA {
        return Err(VaultError::InvalidInput(format!(
            "unsupported organize plan schema {} (expected {ORGANIZE_PLAN_SCHEMA})",
            plan.schema
        )));
    }
    let expected = organize_plan_digest(plan)?;
    if plan.plan_id != expected {
        return Err(VaultError::InvalidInput(format!(
            "organize plan integrity check failed: plan_id {} does not match contents (expected {expected})",
            plan.plan_id
        )));
    }
    validate_move_set(&plan.moves)?;
    if plan
        .moves
        .windows(2)
        .any(|pair| pair[0].from > pair[1].from)
    {
        return Err(VaultError::InvalidInput(
            "organize plan moves are not in the canonical sorted order (by `from`)".to_string(),
        ));
    }
    let root = validate_organize_root(Path::new(&plan.root))?;
    if root.to_string_lossy() != plan.root {
        return Err(VaultError::InvalidInput(format!(
            "organize plan root is not a canonical directory path: {}",
            plan.root
        )));
    }
    Ok(root)
}

/// Validate the on-disk state for applying `plan`: every source is a
/// regular non-symlink file under real directories, every recorded
/// source content fingerprint still matches (plans without one are
/// accepted with the metadata checks only), every destination is
/// absent, and every existing destination ancestor is a real directory
/// (never a symlink).
pub fn validate_organize_filesystem(root: &Path, plan: &OrganizePlan) -> Result<()> {
    for item in &plan.moves {
        check_source_path(root, &item.from)?;
        if let Some(expected) = &item.source_sha256 {
            let actual = file_sha256(&root.join(&item.from))?;
            if actual != *expected {
                return Err(VaultError::InvalidInput(format!(
                    "organize move source `{}` content changed since the plan was built (SHA-256 fingerprint mismatch; expected {expected}, found {actual}) — rebuild the plan",
                    item.from
                )));
            }
        }
        check_destination_path(root, &item.to)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Prompt and plan building
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct OrganizeInventoryDigest<'a> {
    root: &'a str,
    file_count: usize,
    truncated: bool,
    max_files: usize,
    files: &'a [InventoryFile],
}

/// Deterministic organize prompt for one inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizePrompt {
    pub system: String,
    pub user: String,
}

/// Render the organize prompt for an inventory and enforce the prompt
/// byte bound.
pub fn build_organize_prompt(inventory: &DirectoryInventory) -> Result<OrganizePrompt> {
    let digest = OrganizeInventoryDigest {
        root: &inventory.root,
        file_count: inventory.files.len(),
        truncated: inventory.truncated,
        max_files: inventory.max_files,
        files: &inventory.files,
    };
    let json = serde_json::to_string_pretty(&digest)
        .map_err(|error| VaultError::Unavailable(format!("organize prompt encoding: {error}")))?;
    let user = format!(
        "Propose file moves for this folder inventory and return the strict JSON object described in the system message.\n\n{json}"
    );
    if user.len() > MAX_ORGANIZE_PROMPT_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "organize inventory prompt is {} bytes (max {MAX_ORGANIZE_PROMPT_BYTES}); lower --max-files",
            user.len()
        )));
    }
    Ok(OrganizePrompt {
        system: ORGANIZE_SYSTEM_PROMPT.to_string(),
        user,
    })
}

/// Parse and strictly validate a model response into a canonical
/// [`OrganizePlan`]. Rejects unknown keys, non-inventoried sources,
/// unsafe paths, duplicate/colliding destinations, and on-disk drift;
/// never partially applies anything.
#[allow(clippy::too_many_lines)]
pub fn build_organize_plan(
    root: &Path,
    inventory: &DirectoryInventory,
    response: &serde_json::Value,
) -> Result<OrganizePlan> {
    const KEYS: [&str; 3] = ["from", "to", "reason"];
    let object = response
        .as_object()
        .ok_or_else(|| organize_error("response must be a JSON object"))?;
    for key in object.keys() {
        if key != "moves" {
            return Err(organize_error(format!("unexpected top-level key `{key}`")));
        }
    }
    let raw_moves = object
        .get("moves")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| organize_error("response must carry a `moves` array"))?;
    let mut moves: Vec<OrganizeMove> = Vec::with_capacity(raw_moves.len());
    for (index, item) in raw_moves.iter().enumerate() {
        let entry = item
            .as_object()
            .ok_or_else(|| organize_error(format!("moves[{index}] must be an object")))?;
        for key in entry.keys() {
            if !KEYS.contains(&key.as_str()) {
                return Err(organize_error(format!(
                    "moves[{index}] has unexpected key `{key}`"
                )));
            }
        }
        for key in KEYS {
            if !entry.contains_key(key) {
                return Err(organize_error(format!("moves[{index}] is missing `{key}`")));
            }
        }
        let from = entry
            .get("from")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| organize_error(format!("moves[{index}].from must be a string")))?
            .to_string();
        let to = entry
            .get("to")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| organize_error(format!("moves[{index}].to must be a string")))?
            .to_string();
        let reason = entry
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| organize_error(format!("moves[{index}].reason must be a string")))?
            .trim()
            .to_string();
        if reason.is_empty() {
            return Err(organize_error(format!(
                "moves[{index}].reason must not be empty"
            )));
        }
        moves.push(OrganizeMove {
            from,
            to,
            reason,
            source_sha256: None,
        });
    }
    validate_move_set(&moves).map_err(|error| organize_error(invalid_message(error)))?;
    let inventory_paths: BTreeSet<&str> = inventory.files.iter().map(|f| f.path.as_str()).collect();
    for (index, item) in moves.iter().enumerate() {
        if !inventory_paths.contains(item.from.as_str()) {
            return Err(organize_error(format!(
                "moves[{index}].from `{}` is not in the scanned inventory",
                item.from
            )));
        }
        if inventory_paths.contains(item.to.as_str()) {
            return Err(organize_error(format!(
                "moves[{index}].to `{}` already exists in the inventory",
                item.to
            )));
        }
    }
    moves.sort_by(|a, b| a.from.cmp(&b.from));
    let root_canon = validate_organize_root(root)?;
    for item in &mut moves {
        check_source_path(&root_canon, &item.from)?;
        check_destination_path(&root_canon, &item.to)?;
        let digest = file_sha256(&root_canon.join(&item.from)).map_err(|error| {
            organize_error(format!("hashing source `{}` failed: {error}", item.from))
        })?;
        item.source_sha256 = Some(digest);
    }
    let mut plan = OrganizePlan {
        schema: ORGANIZE_PLAN_SCHEMA,
        plan_id: String::new(),
        root: root_canon.display().to_string(),
        moves,
        total_files: inventory.files.len(),
        notes: vec![
            "plan only — no files were moved; review it, then run `limnium ai organize apply --plan <file> --confirm <plan_id>`"
                .to_string(),
            "model-proposed moves are advisory; every move was validated against the scanned inventory (metadata only — file contents are never sent)"
                .to_string(),
            "source content fingerprints (SHA-256) were recorded per move and are re-checked at apply"
                .to_string(),
        ],
    };
    plan.plan_id = organize_plan_digest(&plan)?;
    Ok(plan)
}

/// Result of `limnium ai organize plan` (or its dry run).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrganizePlanReport {
    pub schema: u32,
    pub dry_run: bool,
    pub sent: bool,
    pub endpoint: String,
    pub model: String,
    pub prompt_digest: String,
    pub root: String,
    pub files_in_inventory: usize,
    pub inventory_truncated: bool,
    pub skipped_symlinks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<AiRequestPreview>,
    pub usage: AiUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<OrganizePlan>,
    pub moves_proposed: usize,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Inventory `root`, ask the configured model for move proposals, and
/// validate them into a canonical plan. Nothing is moved; `dry_run`
/// returns only the redacted request preview and sends nothing.
pub fn plan_organize(
    config: &AiConfig,
    root: &Path,
    max_files: usize,
    dry_run: bool,
) -> Result<OrganizePlanReport> {
    let inventory = inventory_directory(root, max_files)?;
    let prompt = build_organize_prompt(&inventory)?;
    let mut report = OrganizePlanReport {
        schema: ORGANIZE_REPORT_SCHEMA,
        dry_run,
        sent: false,
        endpoint: ai::redact_endpoint(&config.endpoint),
        model: config.model.clone(),
        prompt_digest: ai::prompt_digest(&prompt.system, &prompt.user),
        root: inventory.root.clone(),
        files_in_inventory: inventory.files.len(),
        inventory_truncated: inventory.truncated,
        skipped_symlinks: inventory.skipped_symlinks,
        preview: None,
        usage: AiUsage::default(),
        estimated_cost_usd: None,
        plan: None,
        moves_proposed: 0,
        notes: Vec::new(),
    };
    if inventory.files.is_empty() {
        report.notes.push(
            "no regular files in the scanned inventory; nothing was sent to the model".to_string(),
        );
        return Ok(report);
    }
    let preview = ai::preview_request(config, "organize", &prompt.system, &prompt.user, true)?;
    if dry_run {
        report.preview = Some(preview);
        report.notes.push(
            "dry run: no request was sent; file paths and metadata are the full prompt scope (file contents are never included)"
                .to_string(),
        );
        return Ok(report);
    }
    let mut client = AiClient::new(config)?;
    let completion = client.complete_json(&prompt.system, &prompt.user)?;
    let value = completion
        .json
        .as_ref()
        .ok_or_else(|| organize_error("completion did not carry parsed JSON"))?;
    let plan = build_organize_plan(root, &inventory, value)?;
    report.sent = true;
    report.endpoint = preview.endpoint;
    report.usage = completion.usage;
    report.estimated_cost_usd = completion.estimated_cost_usd;
    report.moves_proposed = plan.moves.len();
    report.plan = Some(plan);
    report.notes.push(
        "review the plan, then run `limnium ai organize apply --plan <file> --confirm <plan_id>`; apply takes a pre-organize vault backup snapshot by default and records a journal for `limnium ai organize undo`"
            .to_string(),
    );
    Ok(report)
}

// ---------------------------------------------------------------------------
// Journal, apply, and undo
// ---------------------------------------------------------------------------

/// One move recorded as applied in the journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizeAppliedMove {
    pub from: String,
    pub to: String,
}

/// Journal at `<vault>/organize-<plan_id>.json`: planned moves,
/// completed moves, and directories created by the plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizeJournal {
    pub schema: u32,
    pub plan_id: String,
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_tag: Option<String>,
    pub status: String,
    pub planned_moves: Vec<OrganizeMove>,
    #[serde(default)]
    pub applied: Vec<OrganizeAppliedMove>,
    #[serde(default)]
    pub created_dirs: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Path of the journal for `plan_id` inside the vault directory.
#[must_use]
pub fn organize_journal_path(journal_dir: &Path, plan_id: &str) -> PathBuf {
    journal_dir.join(format!("{ORGANIZE_JOURNAL_PREFIX}{plan_id}.json"))
}

fn save_journal(path: &Path, journal: &OrganizeJournal) -> Result<()> {
    let text = serde_json::to_string_pretty(journal)?;
    crate::vault::atomic_write(path, text.as_bytes())
}

fn load_journal(path: &Path) -> Result<OrganizeJournal> {
    let text = fs::read_to_string(path).map_err(|error| {
        VaultError::InvalidInput(format!("organize journal {}: {error}", path.display()))
    })?;
    serde_json::from_str(&text).map_err(|error| {
        VaultError::InvalidInput(format!(
            "organize journal {} is not valid JSON: {error}",
            path.display()
        ))
    })
}

fn validate_journal(journal: &OrganizeJournal, plan: &OrganizePlan) -> Result<()> {
    if journal.schema != ORGANIZE_JOURNAL_SCHEMA {
        return Err(VaultError::InvalidInput(format!(
            "unsupported organize journal schema {} (expected {ORGANIZE_JOURNAL_SCHEMA})",
            journal.schema
        )));
    }
    if journal.plan_id != plan.plan_id {
        return Err(VaultError::InvalidInput(format!(
            "organize journal plan_id {} does not match plan plan_id {}",
            journal.plan_id, plan.plan_id
        )));
    }
    if journal.root != plan.root {
        return Err(VaultError::InvalidInput(
            "organize journal root does not match the plan root".to_string(),
        ));
    }
    if journal.planned_moves != plan.moves {
        return Err(VaultError::InvalidInput(
            "organize journal planned moves do not match the plan".to_string(),
        ));
    }
    let plan_moves: BTreeSet<(&str, &str)> = plan
        .moves
        .iter()
        .map(|item| (item.from.as_str(), item.to.as_str()))
        .collect();
    let mut seen = BTreeSet::new();
    for item in &journal.applied {
        if !plan_moves.contains(&(item.from.as_str(), item.to.as_str())) {
            return Err(VaultError::InvalidInput(format!(
                "organize journal records a move not in the plan: {} -> {}",
                item.from, item.to
            )));
        }
        if !seen.insert((item.from.as_str(), item.to.as_str())) {
            return Err(VaultError::InvalidInput(format!(
                "organize journal lists move {} -> {} more than once",
                item.from, item.to
            )));
        }
    }
    let mut dirs = BTreeSet::new();
    for dir in &journal.created_dirs {
        validate_relative_path(dir)?;
        if !dirs.insert(dir.as_str()) {
            return Err(VaultError::InvalidInput(format!(
                "organize journal lists created directory `{dir}` more than once"
            )));
        }
    }
    Ok(())
}

/// Options for [`apply_organize_plan`].
pub struct OrganizeApplyOptions<'a> {
    /// Must match `plan.plan_id` exactly.
    pub confirm: Option<&'a str>,
    /// Directory that receives `organize-<plan_id>.json` (the vault dir).
    pub journal_dir: &'a Path,
    /// Tag for the pre-organize backup snapshot.
    pub backup_tag: &'a str,
    /// Skip the vault backup snapshot (journal-only undo).
    pub no_backup: bool,
    /// Display path of the plan file, used in the undo instruction.
    pub plan_file: Option<&'a Path>,
}

/// Outcome of an organize apply attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrganizeApplyStatus {
    Applied,
    Failed,
}

/// Report of [`apply_organize_plan`]. A mid-flight failure is reported
/// with `status: "failed"`, the applied moves so far, the journal path,
/// and the undo instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizeApplyReport {
    pub schema: u32,
    pub plan_id: String,
    pub root: String,
    pub status: OrganizeApplyStatus,
    pub applied: Vec<OrganizeAppliedMove>,
    pub created_dirs: Vec<String>,
    pub journal_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub undo_command: String,
    #[serde(default)]
    pub notes: Vec<String>,
}

fn execute_moves(
    root: &Path,
    journal: &mut OrganizeJournal,
    journal_path: &Path,
    rename: &mut dyn FnMut(&Path, &Path) -> io::Result<()>,
) -> Option<String> {
    let mut created: BTreeSet<String> = journal.created_dirs.iter().cloned().collect();
    let planned = journal.planned_moves.clone();
    for item in planned {
        let from_abs = root.join(&item.from);
        let to_abs = root.join(&item.to);
        let step = (|| -> std::result::Result<(), String> {
            match fs::symlink_metadata(&from_abs) {
                Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(format!(
                        "source `{}` is no longer a regular file",
                        item.from
                    ));
                }
                Err(error) => return Err(format!("source `{}` is missing: {error}", item.from)),
            }
            if let Some(expected) = &item.source_sha256 {
                match file_sha256(&from_abs) {
                    Ok(actual) if actual == *expected => {}
                    Ok(actual) => {
                        return Err(format!(
                            "source `{}` content changed since the plan was built (SHA-256 fingerprint mismatch; expected {expected}, found {actual}) — rebuild the plan",
                            item.from
                        ));
                    }
                    Err(error) => {
                        return Err(format!("hashing source `{}` failed: {error}", item.from));
                    }
                }
            }
            match fs::symlink_metadata(&to_abs) {
                Ok(_) => {
                    return Err(format!(
                        "destination `{}` already exists — refusing to overwrite",
                        item.to
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("destination `{}`: {error}", item.to)),
            }
            let parts: Vec<&str> = item.to.split('/').collect();
            let mut prefix = String::new();
            for part in &parts[..parts.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                let abs = root.join(&prefix);
                match fs::symlink_metadata(&abs) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!("destination parent `{prefix}` is a symlink"));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "destination parent `{prefix}` is not a directory"
                            ));
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&abs).map_err(|error| {
                            format!("creating directory `{prefix}` failed: {error}")
                        })?;
                        if created.insert(prefix.clone()) {
                            journal.created_dirs.push(prefix.clone());
                        }
                        save_journal(journal_path, journal)
                            .map_err(|error| format!("writing organize journal failed: {error}"))?;
                    }
                    Err(error) => {
                        return Err(format!("destination parent `{prefix}`: {error}"));
                    }
                }
            }
            rename(&from_abs, &to_abs)
                .map_err(|error| format!("moving `{}` to `{}` failed: {error}", item.from, item.to))
        })();
        match step {
            Ok(()) => {
                journal.applied.push(OrganizeAppliedMove {
                    from: item.from.clone(),
                    to: item.to.clone(),
                });
                if let Err(error) = save_journal(journal_path, journal) {
                    return Some(format!(
                        "move `{}` -> `{}` applied but writing the organize journal failed: {error}",
                        item.from, item.to
                    ));
                }
            }
            Err(message) => return Some(message),
        }
    }
    None
}

/// Apply a confirmed organize plan: verify the plan digest and exact
/// `--confirm <plan_id>`, revalidate the filesystem, take a
/// pre-organize vault backup snapshot (unless `no_backup`), write a
/// journal, and perform same-root renames of regular files.
///
/// A mid-flight failure stops immediately and returns an
/// `Ok(report)` with `status: "failed"`, the moves applied so far, the
/// journal path, and the undo instruction. Validation failures return
/// `Err` before anything is touched.
#[allow(clippy::too_many_lines)]
pub fn apply_organize_plan(
    plan: &OrganizePlan,
    vault: Option<&mut Vault>,
    opts: &OrganizeApplyOptions<'_>,
) -> Result<OrganizeApplyReport> {
    let root = verify_organize_plan(plan)?;
    match opts.confirm {
        Some(confirm) if confirm == plan.plan_id => {}
        Some(_) => {
            return Err(VaultError::InvalidInput(format!(
                "confirmation does not match organize plan_id {}",
                plan.plan_id
            )));
        }
        None => {
            return Err(VaultError::InvalidInput(format!(
                "refusing to apply organize plan without confirmation: pass --confirm {}",
                plan.plan_id
            )));
        }
    }
    let journal_path = organize_journal_path(opts.journal_dir, &plan.plan_id);
    if journal_path.exists() {
        let existing = load_journal(&journal_path)?;
        if existing.status != "undone" {
            return Err(VaultError::InvalidInput(format!(
                "organize journal already exists for plan {} at {} (status: {}); run `limnium ai organize undo --plan <file>` or inspect it before re-applying",
                plan.plan_id,
                journal_path.display(),
                existing.status
            )));
        }
    }
    validate_organize_filesystem(&root, plan)?;
    if !opts.no_backup && vault.is_none() {
        return Err(VaultError::InvalidInput(
            "organize apply needs an open vault for the pre-organize backup snapshot; initialize/open the vault or pass --no-backup (not recommended)"
                .to_string(),
        ));
    }
    fs::create_dir_all(opts.journal_dir)?;
    let (backup_seq, backup_tag) = if opts.no_backup {
        (None, None)
    } else {
        let vault = vault.ok_or_else(|| {
            VaultError::InvalidInput(
                "organize apply needs an open vault for the pre-organize backup snapshot"
                    .to_string(),
            )
        })?;
        let tag = if opts.backup_tag.trim().is_empty() {
            ORGANIZE_BACKUP_TAG
        } else {
            opts.backup_tag
        };
        let entry = vault.snapshot(&root, tag, &crate::vault::SnapshotOptions::default())?;
        (Some(entry.seq), Some(tag.to_string()))
    };
    let mut journal = OrganizeJournal {
        schema: ORGANIZE_JOURNAL_SCHEMA,
        plan_id: plan.plan_id.clone(),
        root: plan.root.clone(),
        backup_seq,
        backup_tag: backup_tag.clone(),
        status: "in_progress".to_string(),
        planned_moves: plan.moves.clone(),
        applied: Vec::new(),
        created_dirs: Vec::new(),
        notes: Vec::new(),
    };
    save_journal(&journal_path, &journal)?;
    let mut move_error = execute_moves(&root, &mut journal, &journal_path, &mut |from, to| {
        fs::rename(from, to)
    });
    if move_error.is_none() {
        journal.status = "completed".to_string();
    } else {
        journal.status = "failed".to_string();
        if let Some(message) = &move_error {
            journal.notes.push(format!("apply stopped: {message}"));
        }
    }
    if let Err(error) = save_journal(&journal_path, &journal) {
        let message = format!(
            "writing organize journal {} failed: {error}",
            journal_path.display()
        );
        journal.status = "failed".to_string();
        if move_error.is_none() {
            move_error = Some(message);
        }
    }
    let status = if move_error.is_some() {
        OrganizeApplyStatus::Failed
    } else {
        OrganizeApplyStatus::Applied
    };
    let plan_file = opts.plan_file.map_or_else(
        || "<plan-file>".to_string(),
        |path| path.display().to_string(),
    );
    let undo_command = format!("limnium ai organize undo --plan {plan_file}");
    let mut notes = Vec::new();
    match (&backup_seq, status) {
        (Some(seq), OrganizeApplyStatus::Applied) => notes.push(format!(
            "applied {} move(s); pre-organize vault snapshot #{seq} recorded; undo with `{undo_command}`",
            journal.applied.len()
        )),
        (None, OrganizeApplyStatus::Applied) => notes.push(format!(
            "applied {} move(s) without a vault backup snapshot (--no-backup); undo relies on the journal at {}",
            journal.applied.len(),
            journal_path.display()
        )),
        (_, OrganizeApplyStatus::Failed) => notes.push(format!(
            "stopped after {} of {} move(s); journal at {} records completed moves; undo with `{undo_command}`",
            journal.applied.len(),
            plan.moves.len(),
            journal_path.display()
        )),
    }
    if opts.no_backup {
        notes.push(
            "warning: --no-backup skipped the pre-organize vault backup snapshot; the journal is the only undo record"
                .to_string(),
        );
    }
    Ok(OrganizeApplyReport {
        schema: ORGANIZE_REPORT_SCHEMA,
        plan_id: plan.plan_id.clone(),
        root: plan.root.clone(),
        status,
        applied: journal.applied.clone(),
        created_dirs: journal.created_dirs.clone(),
        journal_path: journal_path.display().to_string(),
        backup_seq,
        backup_tag,
        error: move_error,
        undo_command,
        notes,
    })
}

/// Outcome of an organize undo attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrganizeUndoStatus {
    Undone,
    Conflict,
}

/// Report of [`undo_organize_plan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizeUndoReport {
    pub schema: u32,
    pub plan_id: String,
    pub root: String,
    pub status: OrganizeUndoStatus,
    /// Moves reversed in this run, in reverse application order.
    #[serde(default)]
    pub reversed: Vec<OrganizeAppliedMove>,
    /// Created directories removed (only when empty).
    #[serde(default)]
    pub removed_dirs: Vec<String>,
    /// Moves still applied (empty on success; non-empty on conflict).
    #[serde(default)]
    pub remaining: Vec<OrganizeAppliedMove>,
    pub journal_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Reverse the moves recorded in the plan's journal in reverse order
/// (`to` → `from`), ensuring `from` is absent and `to` is present
/// without ever overwriting or deleting user data; then remove only
/// empty directories the plan created. A conflict stops the undo and
/// returns `status: "conflict"` with the moves reversed so far.
#[allow(clippy::too_many_lines)]
pub fn undo_organize_plan(plan: &OrganizePlan, journal_dir: &Path) -> Result<OrganizeUndoReport> {
    let root = verify_organize_plan(plan)?;
    let journal_path = organize_journal_path(journal_dir, &plan.plan_id);
    let mut journal = load_journal(&journal_path)?;
    validate_journal(&journal, plan)?;
    let mut report = OrganizeUndoReport {
        schema: ORGANIZE_REPORT_SCHEMA,
        plan_id: plan.plan_id.clone(),
        root: plan.root.clone(),
        status: OrganizeUndoStatus::Undone,
        reversed: Vec::new(),
        removed_dirs: Vec::new(),
        remaining: Vec::new(),
        journal_path: journal_path.display().to_string(),
        error: None,
        notes: Vec::new(),
    };
    if journal.status == "undone" && journal.applied.is_empty() {
        report
            .notes
            .push("organize journal is already marked undone; nothing to reverse".to_string());
        return Ok(report);
    }
    let mut conflict: Option<String> = None;
    while let Some(item) = journal.applied.last().cloned() {
        let to_abs = root.join(&item.to);
        let from_abs = root.join(&item.from);
        let checked = (|| -> std::result::Result<(), String> {
            ensure_ancestors_are_real_dirs(
                &root,
                &item.to,
                false,
                &format!("moved path `{}`", item.to),
            )?;
            ensure_ancestors_are_real_dirs(
                &root,
                &item.from,
                false,
                &format!("original path `{}`", item.from),
            )?;
            match fs::symlink_metadata(&to_abs) {
                Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(format!("moved path `{}` is not a regular file", item.to));
                }
                Err(error) => {
                    return Err(format!("moved path `{}` is missing: {error}", item.to));
                }
            }
            match fs::symlink_metadata(&from_abs) {
                Ok(_) => {
                    return Err(format!(
                        "original path `{}` is occupied; refusing to overwrite",
                        item.from
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("original path `{}`: {error}", item.from)),
            }
            Ok(())
        })();
        if let Err(message) = checked {
            conflict = Some(format!(
                "cannot reverse {} -> {}: {message}",
                item.to, item.from
            ));
            break;
        }
        match fs::rename(&to_abs, &from_abs) {
            Ok(()) => {
                journal.applied.pop();
                journal.status = "in_progress".to_string();
                if let Err(error) = save_journal(&journal_path, &journal) {
                    return Err(VaultError::Unavailable(format!(
                        "reversed {} -> {} but writing the journal {} failed: {error}; inspect it before rerunning undo",
                        item.to,
                        item.from,
                        journal_path.display()
                    )));
                }
                report.reversed.push(item);
            }
            Err(error) => {
                conflict = Some(format!(
                    "reversing {} -> {} failed: {error}",
                    item.to, item.from
                ));
                break;
            }
        }
    }
    if let Some(message) = conflict {
        journal.status = "conflict".to_string();
        journal.notes.push(format!("undo conflict: {message}"));
        let _ = save_journal(&journal_path, &journal);
        report.status = OrganizeUndoStatus::Conflict;
        report.remaining.clone_from(&journal.applied);
        report.error = Some(message);
        report.notes.push(
            "no files were overwritten or deleted; resolve the conflict and rerun `limnium ai organize undo --plan <file>`"
                .to_string(),
        );
        return Ok(report);
    }
    let created = journal.created_dirs.clone();
    for dir in created.into_iter().rev() {
        let abs = root.join(&dir);
        match fs::remove_dir(&abs) {
            Ok(()) => {
                report.removed_dirs.push(dir.clone());
                journal.created_dirs.retain(|entry| entry != &dir);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                journal.created_dirs.retain(|entry| entry != &dir);
            }
            Err(_) => {
                report.notes.push(format!(
                    "directory `{dir}` was not removed (not empty or not removable)"
                ));
            }
        }
    }
    journal.status = "undone".to_string();
    save_journal(&journal_path, &journal)?;
    report.notes.push(format!(
        "reversed {} move(s) and removed {} created director(y/ies)",
        report.reversed.len(),
        report.removed_dirs.len()
    ));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workdir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-organize-unit-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    fn plan_with_moves(root: &Path, moves: Vec<(&str, &str)>) -> OrganizePlan {
        let mut plan = OrganizePlan {
            schema: ORGANIZE_PLAN_SCHEMA,
            plan_id: String::new(),
            root: root.display().to_string(),
            moves: moves
                .into_iter()
                .map(|(from, to)| OrganizeMove {
                    from: from.to_string(),
                    to: to.to_string(),
                    reason: "unit test".to_string(),
                    source_sha256: None,
                })
                .collect(),
            total_files: 0,
            notes: Vec::new(),
        };
        plan.moves.sort_by(|a, b| a.from.cmp(&b.from));
        plan.plan_id = organize_plan_digest(&plan).expect("digest");
        plan
    }

    #[test]
    fn execute_moves_records_journal_then_reports_mid_flight_failure() {
        let work = workdir("midflight");
        let root = work.join("root");
        fs::create_dir_all(root.join("docs")).expect("mkdir");
        fs::write(root.join("a.txt"), b"alpha").expect("write a");
        fs::write(root.join("docs/b.txt"), b"beta").expect("write b");
        let root_canon = fs::canonicalize(&root).expect("canon");
        let plan = plan_with_moves(
            &root_canon,
            vec![("a.txt", "archive/a.txt"), ("docs/b.txt", "notes/b.txt")],
        );
        let journal_path = work.join("organize-journal.json");
        let mut journal = OrganizeJournal {
            schema: ORGANIZE_JOURNAL_SCHEMA,
            plan_id: plan.plan_id.clone(),
            root: plan.root.clone(),
            backup_seq: None,
            backup_tag: None,
            status: "in_progress".to_string(),
            planned_moves: plan.moves.clone(),
            applied: Vec::new(),
            created_dirs: Vec::new(),
            notes: Vec::new(),
        };
        let mut calls = 0u32;
        let failure = execute_moves(&root_canon, &mut journal, &journal_path, &mut |from, to| {
            calls += 1;
            if calls == 2 {
                return Err(io::Error::other("simulated rename failure"));
            }
            fs::rename(from, to)
        });
        assert!(
            failure
                .as_deref()
                .is_some_and(|message| message.contains("simulated rename failure")),
            "expected mid-flight failure: {failure:?}"
        );
        assert_eq!(journal.applied.len(), 1, "first move recorded in journal");
        assert_eq!(journal.applied[0].from, "a.txt");
        assert!(
            !root.join("a.txt").exists() && root.join("archive/a.txt").exists(),
            "first move applied"
        );
        assert!(
            root.join("docs/b.txt").exists() && !root.join("notes/b.txt").exists(),
            "second move not applied"
        );
        assert!(
            journal.created_dirs.iter().any(|dir| dir == "archive"),
            "created directory recorded: {:?}",
            journal.created_dirs
        );
        let persisted = load_journal(&journal_path).expect("journal written as moves proceed");
        assert_eq!(
            persisted.applied.len(),
            1,
            "journal on disk records the completed move"
        );
        assert!(
            persisted.created_dirs.iter().any(|dir| dir == "archive"),
            "journal on disk records the created directory"
        );
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn relative_path_validation_rejects_escapes() {
        for bad in [
            "", "/abs", "../up", "a/../b", "a/./b", "a//b", "a\\b", "C:/x", "a\0b", "a/",
        ] {
            assert!(
                validate_relative_path(bad).is_err(),
                "path should be rejected: {bad:?}"
            );
        }
        for good in ["a", "a/b.txt", "archive/2024/report.pdf", "..hidden"] {
            validate_relative_path(good).unwrap_or_else(|error| {
                panic!("path should be accepted: {good:?}: {error}");
            });
        }
    }
}
