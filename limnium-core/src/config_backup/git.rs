//! Pure-Rust Git repository snapshotting, ref/LFS inspection, and
//! byte-identical restore (#298).
//!
//! Limnium does not shell out to `git`: a repository (working tree with
//! `.git/`, or a bare repository) is copied verbatim into the config
//! mirror, including `.git/objects`, `refs`, `packed-refs`, and
//! `.git/lfs/objects` when present. A deterministic `git-manifest.json`
//! records HEAD, every loose and packed ref (tags included), loose and
//! packed object counts, and Git LFS pointer files (`oid sha256:…`,
//! `size …`). Restore copies the mirror's `files/` subtree back byte for
//! byte and verifies the tree digest against the manifest.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::resilience::immutable::{tree_digest, TreeDigest};

/// Git snapshot manifest version.
pub const GIT_MANIFEST_VERSION: u32 = 1;
/// Maximum size of a file that can be an LFS pointer.
const LFS_POINTER_MAX_BYTES: u64 = 1024;
/// Git LFS pointer spec marker.
const LFS_SPEC_PREFIX: &str = "version https://git-lfs.github.com/spec/v1";

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("git snapshot: {}", message.into()))
}

/// One Git LFS pointer file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LfsPointer {
    pub path: String,
    pub oid: String,
    pub size: u64,
}

/// Deterministic manifest of a snapshotted Git repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitManifest {
    #[serde(default = "default_version")]
    pub version: u32,
    pub repo_path: String,
    pub bare: bool,
    /// Symbolic HEAD ref (`refs/heads/main`), when HEAD is symbolic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
    /// Commit SHA HEAD resolves to, when resolvable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// All refs sorted by name (loose refs override `packed-refs`).
    #[serde(default)]
    pub refs: BTreeMap<String, String>,
    /// Tags only (`refs/tags/*`).
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub lfs_pointers: Vec<LfsPointer>,
    /// Files under `.git/lfs/objects` (or `<bare>/lfs/objects`).
    #[serde(default)]
    pub lfs_objects: usize,
    #[serde(default)]
    pub lfs_objects_bytes: u64,
    /// Loose object files under `objects/??/`.
    #[serde(default)]
    pub loose_objects: usize,
    /// Pack files under `objects/pack/`.
    #[serde(default)]
    pub pack_files: usize,
    pub files: usize,
    pub bytes: u64,
    pub tree_digest: String,
}

fn default_version() -> u32 {
    GIT_MANIFEST_VERSION
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn is_hex_sha(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// Locate the Git directory and whether the repository is bare.
fn locate_repo(source: &Path) -> Result<(PathBuf, bool)> {
    let dot_git = source.join(".git");
    if dot_git.is_dir() {
        return Ok((dot_git, false));
    }
    if source.join("HEAD").is_file() && source.join("objects").is_dir() {
        return Ok((source.to_path_buf(), true));
    }
    // A `.git` file (worktree/submodule gitdir pointer) is read-only
    // supported via its `gitdir:` line.
    if dot_git.is_file() {
        if let Some(line) = read_trimmed(&dot_git) {
            if let Some(rest) = line.strip_prefix("gitdir:") {
                let target = PathBuf::from(rest.trim());
                let target = if target.is_absolute() {
                    target
                } else {
                    source.join(target)
                };
                if target.is_dir() {
                    return Ok((target, false));
                }
            }
        }
    }
    Err(VaultError::InvalidInput(format!(
        "{} is not a Git repository (no .git directory or bare repository layout)",
        source.display()
    )))
}

fn read_refs(git_dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut refs = BTreeMap::new();
    let packed = git_dir.join("packed-refs");
    if packed.is_file() {
        for line in fs::read_to_string(&packed)?.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                continue;
            }
            if let Some((sha, name)) = trimmed.split_once(' ') {
                if is_hex_sha(sha) && name.starts_with("refs/") {
                    refs.insert(name.to_string(), sha.to_string());
                }
            }
        }
    }
    let refs_dir = git_dir.join("refs");
    if refs_dir.is_dir() {
        let mut stack = vec![refs_dir.clone()];
        while let Some(dir) = stack.pop() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(text) = fs::read_to_string(&path) {
                    let sha = text.trim().to_string();
                    if is_hex_sha(&sha) {
                        let rel = path
                            .strip_prefix(&refs_dir)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        refs.insert(format!("refs/{rel}"), sha);
                    }
                }
            }
        }
    }
    Ok(refs)
}

fn head_info(git_dir: &Path, refs: &BTreeMap<String, String>) -> (Option<String>, Option<String>) {
    let Some(head) = read_trimmed(&git_dir.join("HEAD")) else {
        return (None, None);
    };
    if let Some(reference) = head.strip_prefix("ref:") {
        let reference = reference.trim().to_string();
        let sha = refs.get(&reference).cloned();
        (Some(reference), sha)
    } else if is_hex_sha(&head) {
        (None, Some(head))
    } else {
        (None, None)
    }
}

fn parse_lfs_pointer(rel: &str, bytes: &[u8]) -> Option<LfsPointer> {
    if bytes.len() as u64 > LFS_POINTER_MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.starts_with(LFS_SPEC_PREFIX) {
        return None;
    }
    let mut oid = None;
    let mut size = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("oid sha256:") {
            oid = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("size ") {
            size = rest.trim().parse::<u64>().ok();
        }
    }
    Some(LfsPointer {
        path: rel.to_string(),
        oid: oid?,
        size: size?,
    })
}

fn walk_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn count_loose_and_packs(git_dir: &Path) -> Result<(usize, usize)> {
    let objects = git_dir.join("objects");
    let mut loose = 0usize;
    let mut packs = 0usize;
    if !objects.is_dir() {
        return Ok((0, 0));
    }
    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name == "pack" && path.is_dir() {
            for pack in fs::read_dir(&path)? {
                let pack = pack?;
                if pack.path().extension().is_some_and(|ext| ext == "pack") {
                    packs += 1;
                }
            }
        } else if name.len() == 2 && name.chars().all(|c| c.is_ascii_hexdigit()) && path.is_dir() {
            loose += fs::read_dir(&path)?.count();
        }
    }
    Ok((loose, packs))
}

fn lfs_object_stats(git_dir: &Path) -> Result<(usize, u64)> {
    let lfs = git_dir.join("lfs").join("objects");
    if !lfs.is_dir() {
        return Ok((0, 0));
    }
    let files = walk_files(&lfs)?;
    let bytes = files
        .iter()
        .filter_map(|path| fs::metadata(path).ok().map(|meta| meta.len()))
        .sum();
    Ok((files.len(), bytes))
}

/// Inspect a Git repository (without copying it): HEAD, refs, tags,
/// LFS pointers, object counts, and tree digest.
///
/// # Errors
///
/// Returns an error when the path is not a Git repository or cannot be
/// read.
pub fn inspect_git_repo(source: &Path) -> Result<GitManifest> {
    let (git_dir, bare) = locate_repo(source)?;
    let refs = read_refs(&git_dir)?;
    let (head_ref, head_sha) = head_info(&git_dir, &refs);
    let tags: BTreeMap<String, String> = refs
        .iter()
        .filter(|(name, _)| name.starts_with("refs/tags/"))
        .map(|(name, sha)| (name.clone(), sha.clone()))
        .collect();
    let (loose_objects, pack_files) = count_loose_and_packs(&git_dir)?;
    let (lfs_objects, lfs_objects_bytes) = lfs_object_stats(&git_dir)?;
    let files = walk_files(source)?;
    let mut bytes = 0u64;
    let mut lfs_pointers = Vec::new();
    for path in &files {
        let meta = fs::metadata(path)?;
        bytes = bytes.saturating_add(meta.len());
        let rel = path
            .strip_prefix(source)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == ".git" || rel.starts_with(".git/") {
            continue;
        }
        if meta.len() <= LFS_POINTER_MAX_BYTES {
            if let Ok(content) = fs::read(path) {
                if let Some(pointer) = parse_lfs_pointer(&rel, &content) {
                    lfs_pointers.push(pointer);
                }
            }
        }
    }
    lfs_pointers.sort_by(|a, b| a.path.cmp(&b.path));
    let digest = tree_digest(source)?;
    Ok(GitManifest {
        version: GIT_MANIFEST_VERSION,
        repo_path: source.to_string_lossy().to_string(),
        bare,
        head_ref,
        head_sha,
        refs,
        tags,
        lfs_pointers,
        lfs_objects,
        lfs_objects_bytes,
        loose_objects,
        pack_files,
        files: digest.files,
        bytes: digest.bytes,
        tree_digest: digest.blake3,
    })
}

fn copy_entry(source: &Path, dest: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(source)?;
    if meta.is_dir() {
        fs::create_dir_all(dest)?;
        let mut entries: Vec<PathBuf> = fs::read_dir(source)?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for entry in entries {
            let name = entry
                .file_name()
                .ok_or_else(|| corrupt("source entry has no file name"))?;
            copy_entry(&entry, &dest.join(name))?;
        }
    } else if meta.file_type().is_symlink() {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        {
            let target = fs::read_link(source)?;
            std::os::unix::fs::symlink(&target, dest)?;
        }
        #[cfg(not(unix))]
        {
            let resolved = fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
            fs::copy(&resolved, dest)?;
        }
    } else if meta.is_file() {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, dest)?;
    }
    Ok(())
}

/// Copy a Git repository tree verbatim into `dest` and return its
/// manifest (with the tree digest recomputed over the copied tree).
///
/// # Errors
///
/// Returns an error when the source is not a Git repository or a copy
/// fails.
pub fn snapshot_repo(source: &Path, dest: &Path) -> Result<GitManifest> {
    let mut manifest = inspect_git_repo(source)?;
    if dest.exists() {
        fs::remove_dir_all(dest)?;
    }
    copy_entry(source, dest)?;
    let digest: TreeDigest = tree_digest(dest)?;
    if digest.blake3 != manifest.tree_digest {
        return Err(corrupt(format!(
            "copied tree digest {} differs from source {}",
            digest.blake3, manifest.tree_digest
        )));
    }
    manifest.files = digest.files;
    manifest.bytes = digest.bytes;
    manifest.tree_digest = digest.blake3;
    Ok(manifest)
}

/// Restore a copied Git repository from `files_root` into `dest` and
/// verify the digest against `expected`.
///
/// # Errors
///
/// Returns an error when the copy fails or the restored tree digest does
/// not match.
pub fn restore_repo(files_root: &Path, dest: &Path, expected: &GitManifest) -> Result<TreeDigest> {
    if !files_root.is_dir() {
        return Err(corrupt(format!(
            "{} is not a directory",
            files_root.display()
        )));
    }
    copy_entry(files_root, dest)?;
    let digest = tree_digest(dest)?;
    if digest.blake3 != expected.tree_digest || digest.files != expected.files {
        return Err(corrupt(format!(
            "restored Git tree digest {} ({} files) differs from manifest {} ({} files)",
            digest.blake3, digest.files, expected.tree_digest, expected.files
        )));
    }
    Ok(digest)
}

/// Verify a copied repository tree against its manifest.
///
/// # Errors
///
/// Returns an error when the tree digest does not match.
pub fn verify_repo_copy(files_root: &Path, expected: &GitManifest) -> Result<TreeDigest> {
    let digest = tree_digest(files_root)?;
    if digest.blake3 != expected.tree_digest || digest.files != expected.files {
        return Err(corrupt(format!(
            "Git tree digest {} ({} files) differs from manifest {} ({} files)",
            digest.blake3, digest.files, expected.tree_digest, expected.files
        )));
    }
    Ok(digest)
}
