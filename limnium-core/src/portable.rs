//! Self-contained portable vault-on-stick kit (#332).
//!
//! `create_portable` packages selected `limnium`/`limniumd` binaries, a
//! credential-safe vault copy (or a reference to an air-gap export set),
//! restore and read-only server launcher scripts, a static `index.html`,
//! `PORTABLE.md`, a deterministic `portable.json` manifest, and
//! `SHA256SUMS`. `verify_portable` re-checks every checksum, the layout,
//! the scripts, the binaries, and the vault/export consistency without
//! executing anything or opening the vault copy.
//!
//! No subprocesses are spawned, no secrets or private keys are embedded,
//! and media is never automatically executed or mounted.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::airgap::{
    skipped_by_design, ExportManifest, EXPORT_CHECKSUMS_FILE, EXPORT_MANIFEST_FILE, EXPORT_VERSION,
};
use crate::error::{Result, VaultError};
use crate::vault::Vault;

/// Portable kit format version.
pub const PORTABLE_VERSION: u32 = 1;
/// Manifest written inside the kit.
pub const PORTABLE_MANIFEST_FILE: &str = "portable.json";
/// `sha256sum`-compatible checksum list covering kits files (except itself).
pub const PORTABLE_CHECKSUMS_FILE: &str = "SHA256SUMS";
/// Plain-language kit runbook.
pub const PORTABLE_README_FILE: &str = "PORTABLE.md";
/// Static HTML guide explaining how to verify, open, and restore.
pub const PORTABLE_INDEX_FILE: &str = "index.html";
/// Sub-directory holding copied platform binaries.
pub const PORTABLE_BIN_DIR: &str = "bin";
/// Sub-directory holding the copied vault (absent for air-gap reference kits).
pub const PORTABLE_VAULT_DIR: &str = "vault";
/// Sub-directory holding restore and local server scripts.
pub const PORTABLE_SCRIPTS_DIR: &str = "scripts";
/// Embedded projection of an air-gap export set's `export.json`.
pub const PORTABLE_AIRGAP_REF_FILE: &str = "airgap-reference.json";
/// Default loopback port used by the read-only local server launchers.
pub const PORTABLE_SERVE_PORT: u16 = 7878;

const REQUIRED_SCRIPTS: [&str; 4] = [
    "scripts/restore.sh",
    "scripts/restore.ps1",
    "scripts/serve-readonly.sh",
    "scripts/serve-readonly.ps1",
];

/// One target platform to package: a label and a directory containing
/// `limnium`/`limniumd` (or `limnium.exe`/`limniumd.exe`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortablePlatform {
    pub label: String,
    pub bin_dir: PathBuf,
}

/// Inputs for [`create_portable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortableOptions {
    /// Destination kit directory (USB mount or folder).
    pub out: PathBuf,
    /// Explicit platform list; empty = current platform.
    pub platforms: Vec<PortablePlatform>,
    /// Binary directory for the default current platform (ignored when
    /// `platforms` is non-empty).
    pub bin_dir: Option<PathBuf>,
    /// Vault directory to copy into `vault/` (mutually exclusive with
    /// `airgap_set`).
    pub vault_dir: Option<PathBuf>,
    /// Air-gap export set directory to reference instead of copying the
    /// vault (mutually exclusive with `vault_dir`).
    pub airgap_set: Option<PathBuf>,
    /// Refresh a previous kit / allow a non-empty destination without
    /// deleting unrelated files.
    pub force: bool,
}

/// One file hash row in the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableFileEntry {
    /// Kit-relative, `/`-separated path.
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Binaries packaged for one platform label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortablePlatformEntry {
    pub label: String,
    pub binaries: Vec<PortableFileEntry>,
}

/// Summary of the copied vault inside the kit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableVaultEntry {
    pub root: String,
    pub files: u64,
    pub bytes: u64,
    /// SHA-256 of `vault/catalog.json`.
    pub catalog_sha256: String,
    /// Plaintext catalog snapshot count when the catalog is readable
    /// without keys (omitted for sealed catalogs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_snapshots: Option<u64>,
    /// Highest catalog snapshot seq when readable without keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_max_seq: Option<u64>,
}

/// Projection of the referenced air-gap export set manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableAirgapReference {
    pub file: String,
    pub set: String,
    pub version: u32,
    pub limnium_version: String,
    pub media_id: String,
    pub created_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_digest: Option<String>,
    pub snapshots: u64,
    pub max_seq: u64,
    pub encrypted: bool,
    pub files: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_ok: Option<bool>,
    /// SHA-256 of `airgap-reference.json`.
    pub sha256: String,
}

/// Deterministic `portable.json` manifest (relocatable: no absolute
/// paths, no wall-clock values except those inherited from an air-gap
/// export manifest).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableManifest {
    pub version: u32,
    pub platforms: Vec<PortablePlatformEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<PortableVaultEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub airgap_reference: Option<PortableAirgapReference>,
    pub scripts: Vec<PortableFileEntry>,
    /// Number of payload files listed in `SHA256SUMS` (excluding
    /// `portable.json` itself and `SHA256SUMS`).
    pub files: u64,
    /// Total bytes of those payload files.
    pub bytes: u64,
    pub checksums: String,
    pub readme: String,
    pub index: String,
}

/// Result of [`create_portable`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableCreateReport {
    pub version: u32,
    /// Destination directory as provided.
    pub out: String,
    pub manifest: PortableManifest,
    /// Total files listed in `SHA256SUMS` (including `portable.json`).
    pub files_listed: u64,
    /// Total bytes of all listed files.
    pub bytes_listed: u64,
}

/// Result of [`verify_portable`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct PortableVerification {
    pub ok: bool,
    pub dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    pub files_checked: usize,
    pub bytes_checked: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatched: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<String>,
    pub manifest_ok: bool,
    #[serde(default)]
    pub platforms: usize,
    pub scripts_ok: bool,
    pub vault_ok: bool,
    pub airgap_ok: bool,
    pub binaries_ok: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Default current platform label (`macos-aarch64`, `linux-x86_64`, …).
#[must_use]
pub fn current_platform_label() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn path_display(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn validate_label(label: &str) -> std::result::Result<(), String> {
    if label.is_empty() || label.len() > 64 {
        return Err(format!(
            "platform label must be 1..=64 characters (got `{}`)",
            label.chars().take(64).collect::<String>()
        ));
    }
    if label
        .chars()
        .any(|ch| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')))
    {
        return Err(format!(
            "platform label `{}` may contain only ASCII letters, digits, `-`, `_`, and `.`",
            label.chars().take(64).collect::<String>()
        ));
    }
    if label == "." || label == ".." {
        return Err("platform label must not be `.` or `..`".to_string());
    }
    Ok(())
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

fn abs_path(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut existing = joined.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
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

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let a = abs_path(a);
    let b = abs_path(b);
    a.starts_with(&b) || b.starts_with(&a)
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

fn sha256_bytes(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hash_file(path: &Path) -> Result<(String, u64)> {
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
    Ok((hex_lower(&hasher.finalize()), bytes))
}

#[allow(clippy::unnecessary_wraps)]
fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn safe_relative(path: &str) -> Option<PathBuf> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') {
        return None;
    }
    let candidate = Path::new(path);
    let mut out = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn write_kit_file(
    out: &Path,
    relative: &str,
    bytes: &[u8],
    executable: bool,
    written: &mut BTreeSet<String>,
) -> Result<()> {
    let Some(rel) = safe_relative(relative) else {
        return Err(VaultError::InvalidInput(format!(
            "unsafe kit path: {relative}"
        )));
    };
    let target = out.join(&rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if target.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err(VaultError::InvalidInput(format!(
            "portable kit path is a directory: {}",
            path_display(&target)
        )));
    }
    fs::write(&target, bytes)?;
    if executable {
        set_executable(&target)?;
    }
    written.insert(relative.to_string());
    Ok(())
}

fn copy_binary(
    source: &Path,
    out: &Path,
    relative: &str,
    written: &mut BTreeSet<String>,
) -> Result<PortableFileEntry> {
    if !source.is_file() {
        return Err(VaultError::InvalidInput(format!(
            "portable kit binary not found: {}",
            source.display()
        )));
    }
    let Some(rel) = safe_relative(relative) else {
        return Err(VaultError::InvalidInput(format!(
            "unsafe kit path: {relative}"
        )));
    };
    let target = out.join(&rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if target.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err(VaultError::InvalidInput(format!(
            "portable kit path is a directory: {}",
            path_display(&target)
        )));
    }
    let mut input = File::open(source)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&target)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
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
    output.flush()?;
    drop(output);
    set_executable(&target)?;
    written.insert(relative.to_string());
    Ok(PortableFileEntry {
        path: relative.to_string(),
        sha256: hex_lower(&hasher.finalize()),
        bytes,
    })
}

#[derive(Deserialize)]
struct CatalogSummary {
    #[serde(default)]
    snapshots: Vec<CatalogSnapshot>,
}

#[derive(Deserialize)]
struct CatalogSnapshot {
    #[serde(default)]
    seq: u64,
}

fn read_catalog_summary(path: &Path) -> Option<(u64, u64)> {
    let bytes = fs::read(path).ok()?;
    let summary: CatalogSummary = serde_json::from_slice(&bytes).ok()?;
    let count = summary.snapshots.len() as u64;
    let max_seq = summary
        .snapshots
        .iter()
        .map(|snapshot| snapshot.seq)
        .max()
        .unwrap_or(0);
    Some((count, max_seq))
}

fn collect_vault_files(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        let entries = fs::read_dir(&dir)?;
        let mut names: Vec<_> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        names.sort();
        for name in names {
            let Some(name_text) = name.to_str() else {
                continue;
            };
            let relative = if prefix.is_empty() {
                name_text.to_string()
            } else {
                format!("{prefix}/{name_text}")
            };
            let path = dir.join(&name);
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                if skipped_by_design(&relative) {
                    continue;
                }
                pending.push((path, relative));
            } else if metadata.is_file() {
                if skipped_by_design(&relative) {
                    continue;
                }
                files.push(relative);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn copy_vault(
    vault_dir: &Path,
    out: &Path,
    written: &mut BTreeSet<String>,
) -> Result<PortableVaultEntry> {
    if !vault_dir.join("catalog.json").is_file() {
        return Err(VaultError::NotAVault(format!(
            "{} (portable kits need a vault with catalog.json)",
            path_display(vault_dir)
        )));
    }
    // Hold the vault's exclusive single-writer lock while copying so a
    // concurrent writer cannot produce a torn copy. Opening also runs the
    // normal crash-recovery path, matching every other CLI vault command.
    let _lock = Vault::open(vault_dir)?;
    let files = collect_vault_files(vault_dir)?;
    let mut bytes = 0u64;
    for relative in &files {
        let source = vault_dir.join(relative);
        let target_rel = format!("{PORTABLE_VAULT_DIR}/{relative}");
        let target = out.join(&target_rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut input = File::open(&source)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&target)?;
        let copied = std::io::copy(&mut input, &mut output)?;
        output.flush()?;
        bytes += copied;
        written.insert(target_rel);
    }
    let catalog = out.join(PORTABLE_VAULT_DIR).join("catalog.json");
    let (catalog_sha256, _) = hash_file(&catalog)?;
    let (catalog_snapshots, catalog_max_seq) = match read_catalog_summary(&catalog) {
        Some((count, max_seq)) => (Some(count), Some(max_seq)),
        None => (None, None),
    };
    Ok(PortableVaultEntry {
        root: PORTABLE_VAULT_DIR.to_string(),
        files: files.len() as u64,
        bytes,
        catalog_sha256,
        catalog_snapshots,
        catalog_max_seq,
    })
}

fn load_airgap_manifest(set_dir: &Path) -> Result<(Vec<u8>, ExportManifest)> {
    let manifest_path = set_dir.join(EXPORT_MANIFEST_FILE);
    let bytes = fs::read(&manifest_path).map_err(|error| {
        VaultError::InvalidInput(format!(
            "air-gap export set manifest unreadable ({}): {error}",
            path_display(&manifest_path)
        ))
    })?;
    let manifest: ExportManifest = serde_json::from_slice(&bytes).map_err(|error| {
        VaultError::InvalidInput(format!(
            "air-gap export set manifest is not valid JSON ({}): {error}",
            path_display(&manifest_path)
        ))
    })?;
    if manifest.version != EXPORT_VERSION {
        return Err(VaultError::InvalidInput(format!(
            "unsupported air-gap export manifest version {} (expected {EXPORT_VERSION})",
            manifest.version
        )));
    }
    if manifest.set.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "air-gap export manifest has an empty `set` name".to_string(),
        ));
    }
    if manifest.verify_ok == Some(false) {
        return Err(VaultError::InvalidInput(format!(
            "air-gap export set {} reports verify_ok=false; refusing to package it",
            manifest.set
        )));
    }
    if !set_dir.join(EXPORT_CHECKSUMS_FILE).is_file() {
        return Err(VaultError::InvalidInput(format!(
            "air-gap export set {} has no {EXPORT_CHECKSUMS_FILE}",
            path_display(set_dir)
        )));
    }
    Ok((bytes, manifest))
}

fn write_airgap_reference(
    set_dir: &Path,
    out: &Path,
    written: &mut BTreeSet<String>,
) -> Result<PortableAirgapReference> {
    let (bytes, manifest) = load_airgap_manifest(set_dir)?;
    write_kit_file(out, PORTABLE_AIRGAP_REF_FILE, &bytes, false, written)?;
    Ok(PortableAirgapReference {
        file: PORTABLE_AIRGAP_REF_FILE.to_string(),
        set: manifest.set,
        version: manifest.version,
        limnium_version: manifest.limnium_version,
        media_id: manifest.media_id,
        created_ms: manifest.created_ms,
        catalog_digest: manifest.catalog_digest,
        snapshots: manifest.snapshots,
        max_seq: manifest.max_seq,
        encrypted: manifest.encrypted,
        files: manifest.files,
        bytes: manifest.bytes,
        verify_ok: manifest.verify_ok,
        sha256: sha256_bytes(&bytes),
    })
}

const RESTORE_SH: &str = r#"#!/bin/sh
# Limnium portable kit restore helper. No secrets are embedded.
# Usage: scripts/restore.sh <SNAPSHOT> <DEST_DIR> [PATH]
# Set LIMNIUM_PLATFORM to pick a platform directory under bin/ explicitly.
set -eu
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: $0 <SNAPSHOT> <DEST_DIR> [PATH]" >&2
  exit 2
fi
KIT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in
  arm64|aarch64) ARCH=aarch64 ;;
  x86_64|amd64) ARCH=x86_64 ;;
esac
case "$OS" in
  darwin) OS=macos ;;
  linux) OS=linux ;;
  msys*|cygwin*|mingw*) OS=windows ;;
esac
pick_binary() {
  name=$1
  if [ -n "${LIMNIUM_PLATFORM:-}" ]; then
    printf '%s\n' "$KIT_DIR/bin/$LIMNIUM_PLATFORM/$name"
    return 0
  fi
  for dir in "$KIT_DIR"/bin/*; do
    [ -d "$dir" ] || continue
    label=$(basename "$dir")
    case "$label" in
      *"$OS"*"$ARCH"*|*"$ARCH"*"$OS"*) printf '%s\n' "$dir/$name"; return 0 ;;
    esac
  done
  count=$(ls -1 "$KIT_DIR/bin" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$count" = "1" ]; then
    only=$(ls -1 "$KIT_DIR/bin" 2>/dev/null | head -n 1)
    printf '%s\n' "$KIT_DIR/bin/$only/$name"
    return 0
  fi
  echo "no $name binary for $OS/$ARCH in this kit; set LIMNIUM_PLATFORM to one of: $(ls -1 "$KIT_DIR/bin" 2>/dev/null | tr '\n' ' ')" >&2
  return 1
}
BIN=$(pick_binary limnium)
VAULT="${LIMNIUM_VAULT:-$KIT_DIR/vault}"
if [ ! -f "$VAULT/catalog.json" ]; then
  echo "no vault copy in this kit at $VAULT (use an air-gap export set's vault/ or set LIMNIUM_VAULT)" >&2
  exit 1
fi
if [ "$#" -eq 3 ]; then
  exec "$BIN" --vault "$VAULT" restore "$1" --path "$3" --to "$2"
fi
exec "$BIN" --vault "$VAULT" restore "$1" --to "$2"
"#;

const SERVE_READONLY_SH: &str = r#"#!/bin/sh
# Limnium portable kit read-only local server launcher. No secrets are embedded.
# Usage: scripts/serve-readonly.sh [PORT]
# Serves a loopback-only, read-only WebDAV view; no daemon is required.
set -eu
KIT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PORT="${1:-7878}"
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in
  arm64|aarch64) ARCH=aarch64 ;;
  x86_64|amd64) ARCH=x86_64 ;;
esac
case "$OS" in
  darwin) OS=macos ;;
  linux) OS=linux ;;
  msys*|cygwin*|mingw*) OS=windows ;;
esac
pick_binary() {
  name=$1
  if [ -n "${LIMNIUM_PLATFORM:-}" ]; then
    printf '%s\n' "$KIT_DIR/bin/$LIMNIUM_PLATFORM/$name"
    return 0
  fi
  for dir in "$KIT_DIR"/bin/*; do
    [ -d "$dir" ] || continue
    label=$(basename "$dir")
    case "$label" in
      *"$OS"*"$ARCH"*|*"$ARCH"*"$OS"*) printf '%s\n' "$dir/$name"; return 0 ;;
    esac
  done
  count=$(ls -1 "$KIT_DIR/bin" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$count" = "1" ]; then
    only=$(ls -1 "$KIT_DIR/bin" 2>/dev/null | head -n 1)
    printf '%s\n' "$KIT_DIR/bin/$only/$name"
    return 0
  fi
  echo "no $name binary for $OS/$ARCH in this kit; set LIMNIUM_PLATFORM to one of: $(ls -1 "$KIT_DIR/bin" 2>/dev/null | tr '\n' ' ')" >&2
  return 1
}
BIN=$(pick_binary limnium)
VAULT="${LIMNIUM_VAULT:-$KIT_DIR/vault}"
if [ ! -f "$VAULT/catalog.json" ]; then
  echo "no vault copy in this kit at $VAULT (use an air-gap export set's vault/ or set LIMNIUM_VAULT)" >&2
  exit 1
fi
echo "Read-only WebDAV endpoint (loopback only): http://127.0.0.1:$PORT/dav/ (Ctrl+C to stop)"
exec "$BIN" --vault "$VAULT" serve --bind "127.0.0.1:$PORT" --webdav
"#;

const RESTORE_PS1: &str = r#"# Limnium portable kit restore helper. No secrets are embedded.
# Usage: scripts\restore.ps1 -Snapshot <SEQ> -Dest <DIR> [-Path <PATH>]
param(
    [Parameter(Mandatory=$true)][string]$Snapshot,
    [Parameter(Mandatory=$true)][string]$Dest,
    [string]$Path = ""
)
$ErrorActionPreference = "Stop"
$KitDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$platform = $env:LIMNIUM_PLATFORM
if (-not $platform) {
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        "ARM64" { "aarch64" }
        "AMD64" { "x86_64" }
        default { $env:PROCESSOR_ARCHITECTURE.ToLower() }
    }
    $dirs = @(Get-ChildItem -Directory -Path (Join-Path $KitDir "bin") -ErrorAction SilentlyContinue)
    foreach ($dir in $dirs) {
        if ($dir.Name -like "*windows*$arch*" -or $dir.Name -like "*$arch*windows*") { $platform = $dir.Name; break }
    }
    if (-not $platform -and $dirs.Count -eq 1) { $platform = $dirs[0].Name }
}
if (-not $platform) { throw "no limnium binary for this platform in the kit; set LIMNIUM_PLATFORM" }
$Bin = Join-Path $KitDir "bin\$platform\limnium.exe"
if (-not (Test-Path $Bin)) { throw "missing binary: $Bin" }
$Vault = $env:LIMNIUM_VAULT
if (-not $Vault) { $Vault = Join-Path $KitDir "vault" }
if (-not (Test-Path (Join-Path $Vault "catalog.json"))) {
    throw "no vault copy in this kit at $Vault (use an air-gap export set's vault folder or set LIMNIUM_VAULT)"
}
$arguments = @("--vault", $Vault, "restore", $Snapshot, "--to", $Dest)
if ($Path) { $arguments += @("--path", $Path) }
& $Bin @arguments
exit $LASTEXITCODE
"#;

const SERVE_READONLY_PS1: &str = r#"# Limnium portable kit read-only local server launcher. No secrets are embedded.
# Usage: scripts\serve-readonly.ps1 [-Port 7878]
param([int]$Port = 7878)
$ErrorActionPreference = "Stop"
$KitDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$platform = $env:LIMNIUM_PLATFORM
if (-not $platform) {
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        "ARM64" { "aarch64" }
        "AMD64" { "x86_64" }
        default { $env:PROCESSOR_ARCHITECTURE.ToLower() }
    }
    $dirs = @(Get-ChildItem -Directory -Path (Join-Path $KitDir "bin") -ErrorAction SilentlyContinue)
    foreach ($dir in $dirs) {
        if ($dir.Name -like "*windows*$arch*" -or $dir.Name -like "*$arch*windows*") { $platform = $dir.Name; break }
    }
    if (-not $platform -and $dirs.Count -eq 1) { $platform = $dirs[0].Name }
}
if (-not $platform) { throw "no limnium binary for this platform in the kit; set LIMNIUM_PLATFORM" }
$Bin = Join-Path $KitDir "bin\$platform\limnium.exe"
if (-not (Test-Path $Bin)) { throw "missing binary: $Bin" }
$Vault = $env:LIMNIUM_VAULT
if (-not $Vault) { $Vault = Join-Path $KitDir "vault" }
if (-not (Test-Path (Join-Path $Vault "catalog.json"))) {
    throw "no vault copy in this kit at $Vault (use an air-gap export set's vault folder or set LIMNIUM_VAULT)"
}
Write-Host "Read-only WebDAV endpoint (loopback only): http://127.0.0.1:$Port/dav/ (Ctrl+C to stop)"
& $Bin --vault $Vault serve --bind "127.0.0.1:$Port" --webdav
exit $LASTEXITCODE
"#;

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn render_readme(manifest: &PortableManifest) -> String {
    let mut out = String::new();
    out.push_str("# Limnium portable vault kit\n\n");
    out.push_str("This folder is a self-contained portable Limnium kit. Keep it intact and copy the whole folder to a USB stick if needed; no installation is required to verify or restore.\n\n");
    out.push_str("## Contents\n\n");
    out.push_str(
        "- `bin/<platform>/` — `limnium` and `limniumd` binaries for the packaged platforms.\n",
    );
    match (&manifest.vault, &manifest.airgap_reference) {
        (Some(vault), _) => {
            let _ = writeln!(
                out,
                "- `vault/` — credential-safe vault copy ({} file(s), {} bytes, catalog SHA-256 `{}`). Locks, caches, logs, and key material are deliberately not copied.",
                vault.files, vault.bytes, vault.catalog_sha256
            );
        }
        (None, Some(airgap)) => {
            let _ = writeln!(
                out,
                "- `airgap-reference.json` — reference to air-gap export set `{}` ({} snapshot(s), max seq {}, {} file(s), {} bytes). The vault itself stays on the air-gap export set; point `LIMNIUM_VAULT` at its `vault/` folder to restore.",
                airgap.set, airgap.snapshots, airgap.max_seq, airgap.files, airgap.bytes
            );
        }
        (None, None) => {
            out.push_str("- No vault copy or air-gap export reference is present.\n");
        }
    }
    out.push_str("- `scripts/restore.sh` / `scripts/restore.ps1` — restore helpers (POSIX sh / PowerShell).\n");
    out.push_str("- `scripts/serve-readonly.sh` / `scripts/serve-readonly.ps1` — optional loopback-only read-only WebDAV server launchers (no daemon required, no tokens embedded).\n");
    out.push_str("- `index.html` — static guide you can open in any browser (no scripts, no network resources).\n");
    out.push_str("- `portable.json` — deterministic manifest; `SHA256SUMS` — SHA-256 digests of every file except `SHA256SUMS`.\n\n");
    out.push_str("Packaged platforms:\n\n");
    for platform in &manifest.platforms {
        let _ = write!(out, "- `{}`", platform.label);
        let names: Vec<&str> = platform
            .binaries
            .iter()
            .filter_map(|binary| binary.path.rsplit('/').next())
            .collect();
        let _ = writeln!(out, " — {}", names.join(", "));
    }
    out.push_str("\n## Verify before you rely on it\n\n");
    out.push_str("```sh\n# On macOS/Linux (no Limnium needed):\nshasum -a 256 -c SHA256SUMS\n# or: sha256sum -c SHA256SUMS\n\n# With Limnium from this kit (any platform):\nbin/<platform>/limnium portable verify --dir <KIT_DIR>\n```\n\n");
    out.push_str("## Restore\n\n");
    out.push_str("```sh\n# Pick a snapshot sequence from the vault catalog (for example 3) and a destination folder.\nscripts/restore.sh 3 /path/to/restore-dir\nscripts/restore.sh 3 /path/to/restore-dir path/in/snapshot\n```\n\n");
    out.push_str("```powershell\n# Windows PowerShell\n.\\scripts\\restore.ps1 -Snapshot 3 -Dest C:\\Restore -Path path/in/snapshot\n```\n\n");
    out.push_str("Override `LIMNIUM_PLATFORM` to choose a `bin/<label>` directory when the kit carries several platforms, and set `LIMNIUM_VAULT` to point at an external vault copy (for example the `vault/` folder inside an air-gap export set referenced by `airgap-reference.json`).\n\n");
    out.push_str("## Optional read-only local server\n\n");
    out.push_str("```sh\nscripts/serve-readonly.sh 7878\n# prints http://127.0.0.1:7878/dav/ (loopback only, read-only WebDAV; Ctrl+C stops it)\n```\n\n");
    out.push_str("The launcher requires no daemon, embeds no tokens or keys, never auto-starts, and never exposes a network listener: `--bind 127.0.0.1:<port> --webdav` refuses anonymous non-loopback binds.\n\n");
    out.push_str("## Honest limits\n\n");
    out.push_str("- This kit contains **no encryption keys, identity files, or secrets**. An encrypted vault copy still needs your recipient identity file to decrypt or unlock metadata; restore the identity from your own offline backup first. Limnium never embeds private keys in a kit.\n");
    out.push_str("- Binaries are not code-signed or notarized by this command. macOS Gatekeeper may quarantine a copied binary; on Linux/Unix the executable bit may be lost on filesystems that do not store permissions (FAT/exFAT) — run `chmod +x bin/<platform>/limnium bin/<platform>/limniumd scripts/*.sh` or invoke `sh scripts/restore.sh`.\n");
    out.push_str("- Windows SmartScreen may warn about unsigned executables; verify `SHA256SUMS` first and allow only if the digests match what you created.\n");
    out.push_str("- A vault copy is a point-in-time copy taken under the vault's exclusive lock; stop `limniumd` before refreshing the kit. The air-gap reference records the export set manifest only; keep that export set with its `SHA256SUMS` and `vault/` folder to restore.\n");
    out.push_str("- `portable verify` checks checksums, layout, scripts, binaries, and vault/export consistency without executing anything and without opening the vault copy; it does not perform a full cryptographic restore test (use `limnium verify` after mounting a copy).\n\n");
    out.push_str("Generated deterministically by `limnium portable create`; no timestamps or secrets are recorded.\n");
    out
}

fn render_index(manifest: &PortableManifest) -> String {
    let mut platforms = String::new();
    for platform in &manifest.platforms {
        let _ = write!(
            platforms,
            "<li><code>{}</code></li>",
            html_escape(&platform.label)
        );
    }
    let vault_block = match (&manifest.vault, &manifest.airgap_reference) {
        (Some(vault), _) => format!(
            "<p>This kit includes a credential-safe vault copy (<strong>{}</strong> file(s), <strong>{}</strong> bytes, catalog SHA-256 <code>{}</code>). Locks, caches, logs, and key material are not copied.</p>",
            vault.files,
            vault.bytes,
            html_escape(&vault.catalog_sha256)
        ),
        (None, Some(airgap)) => format!(
            "<p>This kit references air-gap export set <code>{}</code> ({} snapshot(s), max seq {}, {} file(s), {} bytes). Restore from that set's <code>vault/</code> folder with <code>LIMNIUM_VAULT</code>.</p>",
            html_escape(&airgap.set),
            airgap.snapshots,
            airgap.max_seq,
            airgap.files,
            airgap.bytes
        ),
        (None, None) => "<p class=\"warn\">No vault copy or air-gap export reference is present.</p>".to_string(),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Limnium portable vault kit</title>
<style>
body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0 auto; max-width: 46rem; padding: 2rem 1.25rem; line-height: 1.55; color: #17202a; background: #f7f9fb; }}
h1 {{ font-size: 1.6rem; margin-top: 0; }}
h2 {{ font-size: 1.15rem; margin-top: 2rem; }}
code, pre {{ background: #e8eef4; border-radius: 4px; }}
code {{ padding: 0.1rem 0.3rem; }}
pre {{ padding: 0.9rem 1rem; overflow-x: auto; }}
.warn {{ color: #8a4b00; }}
.card {{ background: #fff; border: 1px solid #d7dee6; border-radius: 10px; padding: 1.25rem 1.5rem; }}
li {{ margin: 0.2rem 0; }}
footer {{ margin-top: 2rem; font-size: 0.85rem; color: #52616e; }}
</style>
</head>
<body>
<div class="card">
<h1>Limnium portable vault kit</h1>
<p>This is a self-contained, read-only-friendly kit. Nothing on this page runs automatically and it loads no external resources.</p>
{vault_block}
<h2>Packaged platforms</h2>
<ul>{platforms}</ul>
<h2>1. Verify the kit</h2>
<pre>shasum -a 256 -c SHA256SUMS
# or: sha256sum -c SHA256SUMS
# or with a kit binary:
bin/&lt;platform&gt;/limnium portable verify --dir &lt;KIT_DIR&gt;</pre>
<h2>2. Restore a snapshot</h2>
<pre>scripts/restore.sh &lt;SNAPSHOT_SEQ&gt; &lt;DEST_DIR&gt; [PATH]
scripts/restore.ps1 -Snapshot &lt;SNAPSHOT_SEQ&gt; -Dest &lt;DEST_DIR&gt; [-Path &lt;PATH&gt;]</pre>
<p>Set <code>LIMNIUM_PLATFORM</code> to choose a platform folder and <code>LIMNIUM_VAULT</code> to point at an external vault copy (such as an air-gap export set's <code>vault/</code> folder).</p>
<h2>3. Optional read-only local server</h2>
<pre>scripts/serve-readonly.sh 7878
# opens loopback-only read-only WebDAV at http://127.0.0.1:7878/dav/
scripts/serve-readonly.ps1 -Port 7878</pre>
<p>No daemon is required, no tokens or keys are embedded, and the launcher refuses anonymous non-loopback binds.</p>
<h2>Limits</h2>
<ul>
<li>No encryption keys, identity files, or secrets are included; encrypted vaults need your own recipient identity file.</li>
<li>Binaries are not signed or notarized by this kit. Gatekeeper/SmartScreen may warn; verify SHA256SUMS first. Executable bits may be lost on FAT/exFAT media (run <code>chmod +x</code> or invoke <code>sh</code>).</li>
<li>The vault copy is a point-in-time copy taken under the vault lock; stop limniumd before refreshing the kit. An air-gap reference records the export manifest only; keep that export set.</li>
<li>Verification checks checksums, layout, scripts, binaries, and vault/export consistency without executing anything; run <code>limnium verify</code> on a working copy for a full restore check.</li>
</ul>
</div>
<footer>Generated deterministically by <code>limnium portable create</code>.</footer>
</body>
</html>
"#,
    )
}

fn remove_previous_kit(out: &Path) -> Result<()> {
    // Only a recognizable previous portable kit is cleaned up; a random
    // SHA256SUMS in an unrelated directory must never drive deletions.
    let manifest_path = out.join(PORTABLE_MANIFEST_FILE);
    let previous_is_kit = fs::read(&manifest_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<PortableManifest>(&bytes).ok())
        .is_some_and(|manifest| manifest.version == PORTABLE_VERSION);
    let sums_path = out.join(PORTABLE_CHECKSUMS_FILE);
    if !previous_is_kit || !sums_path.is_file() {
        // Not an obvious previous kit: never delete unrelated files.
        return Ok(());
    }
    let text = fs::read_to_string(&sums_path)?;
    let mut targets: BTreeSet<String> = BTreeSet::new();
    for line in text.lines() {
        let Some((_, path)) = line.split_once("  ") else {
            continue;
        };
        if safe_relative(path).is_some() {
            targets.insert(path.to_string());
        }
    }
    for known in [
        PORTABLE_MANIFEST_FILE,
        PORTABLE_CHECKSUMS_FILE,
        PORTABLE_README_FILE,
        PORTABLE_INDEX_FILE,
        PORTABLE_AIRGAP_REF_FILE,
    ] {
        targets.insert(known.to_string());
    }
    for script in REQUIRED_SCRIPTS {
        targets.insert(script.to_string());
    }
    for relative in targets {
        let Some(rel) = safe_relative(&relative) else {
            continue;
        };
        let target = out.join(rel);
        if target.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
            fs::remove_file(&target)?;
        }
    }
    prune_empty_dirs(out, out);
    Ok(())
}

/// Prune only empty directories below `root`; never remove `root` itself
/// and never touch non-empty/unrelated directories.
fn prune_empty_dirs(dir: &Path, root: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && !path
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            children.push(path);
        }
    }
    for child in children {
        prune_empty_dirs(&child, root);
        if child != root && fs::read_dir(&child).is_ok_and(|mut it| it.next().is_none()) {
            let _ = fs::remove_dir(&child);
        }
    }
}

fn resolve_platforms(options: &PortableOptions) -> Result<Vec<PortablePlatform>> {
    if options.platforms.is_empty() {
        let bin_dir = if let Some(dir) = &options.bin_dir {
            dir.clone()
        } else {
            let exe = std::env::current_exe().map_err(|error| {
                VaultError::InvalidInput(format!(
                    "cannot locate the current executable for default platform binaries: {error}"
                ))
            })?;
            exe.parent().map(Path::to_path_buf).ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "current executable has no parent directory: {}",
                    exe.display()
                ))
            })?
        };
        return Ok(vec![PortablePlatform {
            label: current_platform_label(),
            bin_dir,
        }]);
    }
    if options.bin_dir.is_some() {
        return Err(VaultError::InvalidInput(
            "--bin-dir cannot be combined with --platform; put the directory in --platform LABEL=DIR"
                .to_string(),
        ));
    }
    let mut labels = BTreeSet::new();
    for platform in &options.platforms {
        validate_label(&platform.label).map_err(VaultError::InvalidInput)?;
        if !labels.insert(platform.label.clone()) {
            return Err(VaultError::InvalidInput(format!(
                "duplicate platform label `{}`",
                platform.label
            )));
        }
    }
    let mut platforms = options.platforms.clone();
    platforms.sort_by(|a, b| a.label.cmp(&b.label));
    Ok(platforms)
}

fn binary_names_for(bin_dir: &Path, label: &str) -> Result<[String; 2]> {
    if bin_dir.join("limnium").is_file() && bin_dir.join("limniumd").is_file() {
        return Ok(["limnium".to_string(), "limniumd".to_string()]);
    }
    if bin_dir.join("limnium.exe").is_file() && bin_dir.join("limniumd.exe").is_file() {
        return Ok(["limnium.exe".to_string(), "limniumd.exe".to_string()]);
    }
    Err(VaultError::InvalidInput(format!(
        "platform `{label}` binaries not found in {} (expected limnium + limniumd or limnium.exe + limniumd.exe)",
        path_display(bin_dir)
    )))
}

/// Create a portable kit. Never spawns subprocesses, never embeds keys or
/// secrets, refuses a non-empty destination without `force`, and never
/// deletes unrelated files when refreshing.
///
/// # Errors
///
/// Invalid options/platforms, missing binaries, unreadable vault or
/// air-gap manifest, a locked vault, overlapping paths, or I/O errors.
#[allow(clippy::too_many_lines)]
pub fn create_portable(options: &PortableOptions) -> Result<PortableCreateReport> {
    if options.vault_dir.is_some() && options.airgap_set.is_some() {
        return Err(VaultError::InvalidInput(
            "pass either a vault copy or an air-gap export reference, not both".to_string(),
        ));
    }
    if options.vault_dir.is_none() && options.airgap_set.is_none() {
        return Err(VaultError::InvalidInput(
            "portable create needs a vault copy (--vault <DIR>) or --airgap-ref <EXPORT_SET_DIR>"
                .to_string(),
        ));
    }
    let platforms = resolve_platforms(options)?;
    if let Some(vault_dir) = &options.vault_dir {
        if paths_overlap(&options.out, vault_dir) {
            return Err(VaultError::InvalidInput(
                "portable kit destination must not overlap the vault directory".to_string(),
            ));
        }
    }
    if let Some(set_dir) = &options.airgap_set {
        if paths_overlap(&options.out, set_dir) {
            return Err(VaultError::InvalidInput(
                "portable kit destination must not overlap the air-gap export set".to_string(),
            ));
        }
    }
    // Validate the inputs before touching the destination directory.
    let mut binary_sources: Vec<(String, PathBuf, String)> = Vec::new();
    for platform in &platforms {
        let names = binary_names_for(&platform.bin_dir, &platform.label)?;
        for name in names {
            let source = platform.bin_dir.join(&name);
            let relative = format!("{PORTABLE_BIN_DIR}/{}/{name}", platform.label);
            binary_sources.push((platform.label.clone(), source, relative));
        }
    }
    if let Some(set_dir) = &options.airgap_set {
        load_airgap_manifest(set_dir)?;
    }
    if let Some(vault_dir) = &options.vault_dir {
        if !vault_dir.join("catalog.json").is_file() {
            return Err(VaultError::NotAVault(format!(
                "{} (portable kits need a vault with catalog.json)",
                path_display(vault_dir)
            )));
        }
        // Fail fast if the vault is locked/unreadable before touching `out`.
        drop(Vault::open(vault_dir)?);
    }

    if let Ok(meta) = options.out.symlink_metadata() {
        if !meta.is_dir() {
            return Err(VaultError::NotADirectory(options.out.display().to_string()));
        }
        let non_empty = fs::read_dir(&options.out)?.next().is_some();
        if non_empty && !options.force {
            return Err(VaultError::InvalidInput(format!(
                "portable kit destination is not empty: {} (choose an empty directory, or pass --force to refresh a previous kit)",
                path_display(&options.out)
            )));
        }
    } else {
        fs::create_dir_all(&options.out)?;
    }
    if options.force {
        remove_previous_kit(&options.out)?;
    }

    let mut written: BTreeSet<String> = BTreeSet::new();
    let mut platform_entries: BTreeMap<String, Vec<PortableFileEntry>> = BTreeMap::new();
    for (label, source, relative) in &binary_sources {
        let entry = copy_binary(source, &options.out, relative, &mut written)?;
        platform_entries
            .entry(label.clone())
            .or_default()
            .push(entry);
    }
    let platforms_manifest: Vec<PortablePlatformEntry> = platform_entries
        .into_iter()
        .map(|(label, mut binaries)| {
            binaries.sort_by(|a, b| a.path.cmp(&b.path));
            PortablePlatformEntry { label, binaries }
        })
        .collect();

    let vault = match (&options.vault_dir, &options.airgap_set) {
        (Some(vault_dir), _) => Some(copy_vault(vault_dir, &options.out, &mut written)?),
        _ => None,
    };
    let airgap_reference = match &options.airgap_set {
        Some(set_dir) => Some(write_airgap_reference(set_dir, &options.out, &mut written)?),
        None => None,
    };

    for (relative, content, executable) in [
        ("scripts/restore.sh", RESTORE_SH, true),
        ("scripts/restore.ps1", RESTORE_PS1, false),
        ("scripts/serve-readonly.sh", SERVE_READONLY_SH, true),
        ("scripts/serve-readonly.ps1", SERVE_READONLY_PS1, false),
    ] {
        write_kit_file(
            &options.out,
            relative,
            content.as_bytes(),
            executable,
            &mut written,
        )?;
    }
    let mut scripts: Vec<PortableFileEntry> = Vec::new();
    for relative in REQUIRED_SCRIPTS {
        let (sha256, bytes) = hash_file(&options.out.join(relative))?;
        scripts.push(PortableFileEntry {
            path: relative.to_string(),
            sha256,
            bytes,
        });
    }

    let mut manifest = PortableManifest {
        version: PORTABLE_VERSION,
        platforms: platforms_manifest,
        vault,
        airgap_reference,
        scripts,
        files: 0,
        bytes: 0,
        checksums: PORTABLE_CHECKSUMS_FILE.to_string(),
        readme: PORTABLE_README_FILE.to_string(),
        index: PORTABLE_INDEX_FILE.to_string(),
    };
    // PORTABLE.md and index.html are generated from the manifest skeleton;
    // their own sizes are folded into the payload totals afterwards.
    let readme = render_readme(&manifest);
    write_kit_file(
        &options.out,
        PORTABLE_README_FILE,
        readme.as_bytes(),
        false,
        &mut written,
    )?;
    let index = render_index(&manifest);
    write_kit_file(
        &options.out,
        PORTABLE_INDEX_FILE,
        index.as_bytes(),
        false,
        &mut written,
    )?;
    let mut payload_bytes_final = 0u64;
    for relative in &written {
        if relative == PORTABLE_MANIFEST_FILE || relative == PORTABLE_CHECKSUMS_FILE {
            continue;
        }
        let (_, bytes) = hash_file(&options.out.join(relative))?;
        payload_bytes_final += bytes;
    }
    manifest.files = written.len() as u64;
    manifest.bytes = payload_bytes_final;
    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|error| VaultError::Corrupt(error.to_string()))?;
    write_kit_file(
        &options.out,
        PORTABLE_MANIFEST_FILE,
        manifest_json.as_bytes(),
        false,
        &mut written,
    )?;

    let mut sums = String::new();
    let mut files_listed = 0u64;
    let mut bytes_listed = 0u64;
    let mut listed_paths: Vec<&String> = written.iter().collect();
    listed_paths.sort();
    for relative in listed_paths {
        let (sha256, bytes) = hash_file(&options.out.join(relative))?;
        let _ = writeln!(sums, "{sha256}  {relative}");
        files_listed += 1;
        bytes_listed += bytes;
    }
    write_kit_file(
        &options.out,
        PORTABLE_CHECKSUMS_FILE,
        sums.as_bytes(),
        false,
        &mut written,
    )?;
    Ok(PortableCreateReport {
        version: PORTABLE_VERSION,
        out: path_display(&options.out),
        manifest,
        files_listed,
        bytes_listed,
    })
}

fn parse_checksums(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((digest, path)) = line.split_once("  ") else {
            errors.push(format!("malformed SHA256SUMS line {}", index + 1));
            continue;
        };
        if digest.len() != 64 || !digest.chars().all(|ch| ch.is_ascii_hexdigit()) {
            errors.push(format!("malformed SHA256SUMS digest on line {}", index + 1));
            continue;
        }
        if safe_relative(path).is_none() {
            errors.push(format!("unsafe SHA256SUMS path on line {}", index + 1));
            continue;
        }
        entries.push((digest.to_ascii_lowercase(), path.to_string()));
    }
    (entries, errors)
}

fn is_ignored_extra(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    matches!(
        name,
        ".DS_Store" | "Thumbs.db" | "desktop.ini" | ".Spotlight-V100" | ".fseventsd" | ".Trashes"
    ) || relative.starts_with("System Volume Information/")
}

fn walk_regular_files(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        let entries = fs::read_dir(&dir)?;
        let mut names: Vec<_> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        names.sort();
        for name in names {
            let Some(name_text) = name.to_str() else {
                continue;
            };
            let relative = if prefix.is_empty() {
                name_text.to_string()
            } else {
                format!("{prefix}/{name_text}")
            };
            let path = dir.join(&name);
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                pending.push((path, relative));
            } else if metadata.is_file() {
                files.push(relative);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn check_script_markers(relative: &str, content: &str, errors: &mut Vec<String>) -> bool {
    let markers: &[&str] = match relative {
        "scripts/restore.sh" => &["#!/bin/sh", "restore", "limnium", "--vault"],
        "scripts/restore.ps1" => &["param(", "restore", "limnium", "--vault"],
        "scripts/serve-readonly.sh" => &["#!/bin/sh", "serve", "--webdav", "127.0.0.1"],
        "scripts/serve-readonly.ps1" => &["serve", "--webdav", "127.0.0.1"],
        _ => return true,
    };
    let mut ok = true;
    for marker in markers {
        if !content.contains(marker) {
            errors.push(format!(
                "script {relative} is missing expected marker `{marker}`"
            ));
            ok = false;
        }
    }
    if content.to_ascii_lowercase().contains("token=") {
        errors.push(format!("script {relative} must not embed tokens"));
        ok = false;
    }
    ok
}

fn verify_manifest_platforms(
    root: &Path,
    manifest: &PortableManifest,
    listed: &BTreeMap<String, String>,
    errors: &mut Vec<String>,
) -> bool {
    let mut ok = true;
    if manifest.platforms.is_empty() {
        errors.push("portable.json lists no platforms".to_string());
        ok = false;
    }
    let mut labels = BTreeSet::new();
    for platform in &manifest.platforms {
        if platform.label.is_empty() || !labels.insert(platform.label.clone()) {
            errors.push(format!(
                "invalid or duplicate platform label `{}`",
                platform.label
            ));
            ok = false;
        }
        for binary in &platform.binaries {
            if !binary
                .path
                .starts_with(&format!("{PORTABLE_BIN_DIR}/{}/", platform.label))
            {
                errors.push(format!(
                    "binary path `{}` is outside platform `{}`",
                    binary.path, platform.label
                ));
                ok = false;
            }
            if !listed.contains_key(&binary.path) {
                errors.push(format!(
                    "binary {} is not listed in SHA256SUMS",
                    binary.path
                ));
                ok = false;
                continue;
            }
            match hash_file(&root.join(&binary.path)) {
                Ok((sha256, bytes)) if sha256 == binary.sha256 && bytes == binary.bytes => {}
                Ok(_) => {
                    errors.push(format!(
                        "binary {} does not match portable.json",
                        binary.path
                    ));
                    ok = false;
                }
                Err(_) => {
                    errors.push(format!("binary {} is unreadable", binary.path));
                    ok = false;
                }
            }
        }
    }
    ok
}

fn verify_manifest_scripts(
    root: &Path,
    manifest: &PortableManifest,
    listed: &BTreeMap<String, String>,
    errors: &mut Vec<String>,
) -> bool {
    let mut ok = true;
    let mut seen = BTreeSet::new();
    for script in &manifest.scripts {
        seen.insert(script.path.clone());
        if !listed.contains_key(&script.path) {
            errors.push(format!(
                "script {} is not listed in SHA256SUMS",
                script.path
            ));
            ok = false;
            continue;
        }
        let Ok(content) = fs::read_to_string(root.join(&script.path)) else {
            errors.push(format!("script {} is unreadable", script.path));
            ok = false;
            continue;
        };
        let Ok((sha256, bytes)) = hash_file(&root.join(&script.path)) else {
            errors.push(format!("script {} is unreadable", script.path));
            ok = false;
            continue;
        };
        if sha256 != script.sha256 || bytes != script.bytes {
            errors.push(format!(
                "script {} does not match portable.json",
                script.path
            ));
            ok = false;
        }
        if !check_script_markers(&script.path, &content, errors) {
            ok = false;
        }
    }
    for required in REQUIRED_SCRIPTS {
        if !seen.contains(required) {
            errors.push(format!(
                "portable.json is missing required script {required}"
            ));
            ok = false;
        }
    }
    ok
}

fn verify_vault(
    root: &Path,
    manifest: &PortableManifest,
    listed: &BTreeMap<String, String>,
    errors: &mut Vec<String>,
) -> bool {
    let Some(vault) = &manifest.vault else {
        if root.join(PORTABLE_VAULT_DIR).exists() {
            errors
                .push("vault/ directory present but portable.json has no vault entry".to_string());
            return false;
        }
        return true;
    };
    let vault_dir = root.join(PORTABLE_VAULT_DIR);
    if !vault_dir.is_dir() {
        errors.push("vault/ directory is missing".to_string());
        return false;
    }
    let mut ok = true;
    let mut files = 0u64;
    let mut bytes = 0u64;
    // Reuse the air-gap skip rules: transient locks/logs/caches created by
    // opening the copy are not part of the vault payload. Count only listed
    // vault files so unrelated files left by a forced refresh are warnings
    // rather than count mismatches.
    let vault_relative: Vec<String> = listed
        .keys()
        .filter_map(|kit_relative| kit_relative.strip_prefix("vault/"))
        .filter(|relative| !skipped_by_design(relative) && !is_ignored_extra(relative))
        .map(ToString::to_string)
        .collect();
    for relative in &vault_relative {
        let kit_relative = format!("{PORTABLE_VAULT_DIR}/{relative}");
        if let Ok((_, size)) = hash_file(&vault_dir.join(relative)) {
            files += 1;
            bytes += size;
        } else {
            errors.push(format!(
                "vault file {kit_relative} is missing or unreadable"
            ));
            ok = false;
        }
    }
    if files != vault.files {
        errors.push(format!(
            "vault file count mismatch: manifest {} vs kit {}",
            vault.files, files
        ));
        ok = false;
    }
    if bytes != vault.bytes {
        errors.push(format!(
            "vault byte count mismatch: manifest {} vs kit {}",
            vault.bytes, bytes
        ));
        ok = false;
    }
    let catalog = vault_dir.join("catalog.json");
    match hash_file(&catalog) {
        Ok((sha256, _)) if sha256 == vault.catalog_sha256 => {}
        Ok(_) => {
            errors.push("vault/catalog.json SHA-256 does not match portable.json".to_string());
            ok = false;
        }
        Err(_) => {
            errors.push("vault/catalog.json is missing or unreadable".to_string());
            ok = false;
        }
    }
    if let Some(expected) = vault.catalog_snapshots {
        match read_catalog_summary(&catalog) {
            Some((snapshots, _)) if snapshots == expected => {}
            Some(_) => {
                errors.push(
                    "vault/catalog.json snapshot count does not match portable.json".to_string(),
                );
                ok = false;
            }
            None => {
                errors.push(
                    "vault/catalog.json is not plaintext but manifest records snapshots"
                        .to_string(),
                );
                ok = false;
            }
        }
    }
    if let Some(expected) = vault.catalog_max_seq {
        match read_catalog_summary(&catalog) {
            Some((_, max_seq)) if max_seq == expected => {}
            Some(_) => {
                errors.push("vault/catalog.json max seq does not match portable.json".to_string());
                ok = false;
            }
            None => {
                errors.push(
                    "vault/catalog.json is not plaintext but manifest records max seq".to_string(),
                );
                ok = false;
            }
        }
    }
    ok
}

fn verify_airgap(
    root: &Path,
    manifest: &PortableManifest,
    listed: &BTreeMap<String, String>,
    errors: &mut Vec<String>,
) -> bool {
    let Some(reference) = &manifest.airgap_reference else {
        if root.join(PORTABLE_AIRGAP_REF_FILE).exists() {
            errors.push(
                "airgap-reference.json present but portable.json has no airgap_reference"
                    .to_string(),
            );
            return false;
        }
        return true;
    };
    let path = root.join(&reference.file);
    if !listed.contains_key(&reference.file) {
        errors.push(format!("{} is not listed in SHA256SUMS", reference.file));
        return false;
    }
    let Ok(bytes) = fs::read(&path) else {
        errors.push(format!("{} is missing or unreadable", reference.file));
        return false;
    };
    let mut ok = true;
    if sha256_bytes(&bytes) != reference.sha256 {
        errors.push(format!(
            "{} SHA-256 does not match portable.json",
            reference.file
        ));
        ok = false;
    }
    if let Ok(embedded) = serde_json::from_slice::<ExportManifest>(&bytes) {
        if embedded.version != reference.version
            || embedded.version != EXPORT_VERSION
            || embedded.set != reference.set
            || embedded.limnium_version != reference.limnium_version
            || embedded.media_id != reference.media_id
            || embedded.created_ms != reference.created_ms
            || embedded.catalog_digest != reference.catalog_digest
            || embedded.snapshots != reference.snapshots
            || embedded.max_seq != reference.max_seq
            || embedded.encrypted != reference.encrypted
            || embedded.files != reference.files
            || embedded.bytes != reference.bytes
            || embedded.verify_ok != reference.verify_ok
        {
            errors.push(format!(
                "{} does not match the portable.json airgap_reference projection",
                reference.file
            ));
            ok = false;
        }
        if embedded.verify_ok == Some(false) {
            errors.push(format!("{} records verify_ok=false", reference.file));
            ok = false;
        }
    } else {
        errors.push(format!("{} is not a valid export manifest", reference.file));
        ok = false;
    }
    ok
}

/// Verify a portable kit without executing anything or opening the vault
/// copy. Checks every SHA256SUMS entry (missing/mismatch), lists unlisted
/// files as warnings, and re-checks the manifest, scripts (hashes and
/// expected markers), binaries, and vault/air-gap consistency.
///
/// # Errors
///
/// Only when `dir` is missing or not a directory; kit defects are reported
/// in the returned [`PortableVerification`] with `ok == false`.
#[allow(clippy::too_many_lines)]
pub fn verify_portable(dir: &Path) -> Result<PortableVerification> {
    let metadata = fs::metadata(dir).map_err(|error| {
        VaultError::InvalidInput(format!(
            "portable kit directory not found: {} ({error})",
            path_display(dir)
        ))
    })?;
    if !metadata.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "portable kit path is not a directory: {}",
            path_display(dir)
        )));
    }
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut mismatched: Vec<String> = Vec::new();
    let mut extra: Vec<String> = Vec::new();
    let mut files_checked = 0usize;
    let mut bytes_checked = 0u64;

    let sums_path = dir.join(PORTABLE_CHECKSUMS_FILE);
    let mut listed: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(text) = fs::read_to_string(&sums_path) {
        let (entries, parse_errors) = parse_checksums(&text);
        errors.extend(parse_errors);
        for (digest, path) in entries {
            listed.insert(path, digest);
        }
    } else {
        errors.push(format!(
            "{PORTABLE_CHECKSUMS_FILE} is missing or unreadable"
        ));
    }
    if !listed.contains_key(PORTABLE_MANIFEST_FILE) && !listed.is_empty() {
        errors.push(format!(
            "{PORTABLE_MANIFEST_FILE} is not listed in {PORTABLE_CHECKSUMS_FILE}"
        ));
    }
    for (path, expected) in &listed {
        let target = dir.join(path);
        let is_file = target.symlink_metadata().is_ok_and(|meta| meta.is_file());
        if !is_file {
            missing.push(path.clone());
            errors.push(format!("missing file: {path}"));
            continue;
        }
        if let Ok((actual, bytes)) = hash_file(&target) {
            files_checked += 1;
            bytes_checked += bytes;
            if &actual != expected {
                mismatched.push(path.clone());
                errors.push(format!("digest mismatch: {path}"));
            }
        } else {
            missing.push(path.clone());
            errors.push(format!("unreadable file: {path}"));
        }
    }
    // Extra regular files are reported as warnings (unrelated files on a
    // refreshed destination or OS metadata must not fail verification).
    if let Ok(actual_files) = walk_regular_files(dir) {
        for relative in actual_files {
            if relative == PORTABLE_CHECKSUMS_FILE
                || listed.contains_key(&relative)
                || is_ignored_extra(&relative)
            {
                continue;
            }
            extra.push(relative.clone());
            warnings.push(format!("unlisted file: {relative}"));
        }
    }

    let manifest_path = dir.join(PORTABLE_MANIFEST_FILE);
    let manifest = if let Some(manifest) = fs::read(&manifest_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<PortableManifest>(&bytes).ok())
    {
        Some(manifest)
    } else {
        errors.push(format!(
            "{PORTABLE_MANIFEST_FILE} is missing or not a valid portable manifest"
        ));
        None
    };
    let mut version = None;
    let mut manifest_ok = false;
    let mut scripts_ok = false;
    let mut vault_ok = false;
    let mut airgap_ok = false;
    let mut binaries_ok = false;
    if let Some(manifest) = &manifest {
        version = Some(manifest.version);
        if manifest.version == PORTABLE_VERSION {
            manifest_ok = true;
        } else {
            errors.push(format!(
                "unsupported portable manifest version {} (expected {PORTABLE_VERSION})",
                manifest.version
            ));
        }
        if manifest.checksums != PORTABLE_CHECKSUMS_FILE
            || manifest.readme != PORTABLE_README_FILE
            || manifest.index != PORTABLE_INDEX_FILE
        {
            errors.push("portable.json file-name fields are not canonical".to_string());
            manifest_ok = false;
        }
        for required in [
            PORTABLE_README_FILE,
            PORTABLE_INDEX_FILE,
            PORTABLE_MANIFEST_FILE,
        ] {
            if !listed.contains_key(required) {
                errors.push(format!(
                    "required kit file {required} is not listed in SHA256SUMS"
                ));
                manifest_ok = false;
            }
        }
        let readme = dir.join(PORTABLE_README_FILE);
        let index = dir.join(PORTABLE_INDEX_FILE);
        if !readme.is_file() || fs::metadata(&readme).map_or(0, |meta| meta.len()) == 0 {
            errors.push("PORTABLE.md is missing or empty".to_string());
            manifest_ok = false;
        }
        match fs::read_to_string(&index) {
            Ok(html)
                if html.contains("<html")
                    && html.contains("portable")
                    && !html.to_ascii_lowercase().contains("<script") => {}
            Ok(_) => {
                errors.push("index.html does not look like a static portable guide".to_string());
                manifest_ok = false;
            }
            Err(_) => {
                errors.push("index.html is missing or unreadable".to_string());
                manifest_ok = false;
            }
        }
        binaries_ok = verify_manifest_platforms(dir, manifest, &listed, &mut errors);
        scripts_ok = verify_manifest_scripts(dir, manifest, &listed, &mut errors);
        vault_ok = verify_vault(dir, manifest, &listed, &mut errors);
        airgap_ok = verify_airgap(dir, manifest, &listed, &mut errors);
        if manifest.vault.is_none() && manifest.airgap_reference.is_none() {
            errors.push("kit has neither a vault copy nor an air-gap export reference".to_string());
            vault_ok = false;
            airgap_ok = false;
        }
        // Payload counts: every SHA256SUMS entry except portable.json.
        let payload_entries: Vec<(&String, &String)> = listed
            .iter()
            .filter(|(path, _)| *path != PORTABLE_MANIFEST_FILE)
            .collect();
        if payload_entries.len() as u64 != manifest.files {
            errors.push(format!(
                "payload file count mismatch: manifest {} vs checksums {}",
                manifest.files,
                payload_entries.len()
            ));
            manifest_ok = false;
        }
        let mut payload_bytes = 0u64;
        for (path, _) in &payload_entries {
            payload_bytes += fs::metadata(dir.join(path)).map_or(0, |meta| meta.len());
        }
        if payload_bytes != manifest.bytes {
            errors.push(format!(
                "payload byte count mismatch: manifest {} vs files {}",
                manifest.bytes, payload_bytes
            ));
            manifest_ok = false;
        }
    }
    let ok = errors.is_empty()
        && missing.is_empty()
        && mismatched.is_empty()
        && manifest_ok
        && scripts_ok
        && vault_ok
        && airgap_ok
        && binaries_ok;
    Ok(PortableVerification {
        ok,
        dir: path_display(dir),
        version,
        files_checked,
        bytes_checked,
        missing,
        mismatched,
        extra,
        manifest_ok,
        platforms: manifest.as_ref().map_or(0, |m| m.platforms.len()),
        scripts_ok,
        vault_ok,
        airgap_ok,
        binaries_ok,
        warnings,
        errors,
    })
}
