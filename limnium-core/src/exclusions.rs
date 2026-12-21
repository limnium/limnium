//! Snapshot exclusions (#157): skip paths, globs, and file sizes when
//! snapshotting a source.
//!
//! ## Matching semantics
//!
//! Patterns are matched against paths **relative to the snapshot source
//! root**, `/`-separated, with the same prefix/glob syntax as retention
//! rules ([`crate::retention::path_matches`]):
//!
//! * A pattern without glob metacharacters is a literal path prefix on
//!   component boundaries: `node_modules` (or `node_modules/`) matches
//!   the directory and everything under it. `cache/data` matches that
//!   path and its subtree.
//! * A pattern containing `*` (any sequence, including `/`) or `?` (one
//!   character) is a glob: `*.iso` matches any `.iso` file at any
//!   depth, `build/*.tmp` matches under any `build/` directory.
//! * Without a leading `/` a pattern matches at any component boundary
//!   (so `node_modules/` excludes `node_modules` anywhere in the tree).
//!   A leading `/` anchors the pattern at the source root
//!   (`/node_modules` excludes only the top-level one).
//! * A directory that matches is pruned together with its whole
//!   subtree.
//!
//! Optional size bounds exclude regular files below `min_size` or above
//! `max_size` bytes (inclusive bounds: a file is kept when
//! `min_size <= size <= max_size` when a bound is set). Size bounds do
//! not apply to directories or symlinks.
//!
//! ## How exclusions reach the snapshot
//!
//! The engine writer walks a real directory tree and has no filter hook,
//! so [`Vault::snapshot`](crate::vault::Vault::snapshot) stages a
//! filtered mirror of the source when exclusions are configured
//! ([`StagedTree`]): included regular files are hard-linked (zero copy,
//! metadata preserved bit-for-bit), excluded entries are never linked,
//! and directories are recreated with their source permissions and
//! timestamps restored. The staging directory lives in the OS temp
//! directory and is removed when the snapshot finishes. When hard links
//! are unavailable (vault and temp directory on different filesystems,
//! or a filesystem without hard links) files are copied with their mtime
//! and permissions preserved.
//!
//! Staged snapshots disable the engine's extended-metadata capture
//! (`capture_extended_metadata`): a staged directory is a fresh inode
//! whose birthtime cannot be reproduced, so capturing it would make the
//! manifest root differ between two snapshots of the same unchanged
//! source (and leak staging-run timestamps into restored metadata).
//!
//! Existing snapshots are never rewritten: exclusions only filter new
//! snapshots.

use std::ffi::OsString;
use std::fs::{self, FileTimes};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::retention::path_matches;

/// Serde-defaulted exclusion rules for one source (per-source) or for
/// every source (global) in the daemon config (#157).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExclusionRules {
    /// Path prefixes or globs relative to the source root (see the
    /// module docs for the matching semantics).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patterns: Vec<String>,
    /// Exclude regular files smaller than this many bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_size: Option<u64>,
    /// Exclude regular files larger than this many bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size: Option<u64>,
}

impl ExclusionRules {
    /// Build rules from path patterns (trimmed, order preserved).
    #[must_use]
    pub fn from_patterns<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self {
            patterns: patterns
                .into_iter()
                .map(|pattern| pattern.as_ref().trim().to_string())
                .collect(),
            ..Self::default()
        }
    }

    /// True when no path pattern and no size bound is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty() && self.min_size.is_none() && self.max_size.is_none()
    }

    /// Reject empty patterns, a root-matching pattern, and an inverted
    /// size range.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an invalid rule set.
    pub fn validate(&self) -> Result<()> {
        for (index, pattern) in self.patterns.iter().enumerate() {
            let trimmed = pattern.trim();
            if trimmed.is_empty() {
                return Err(VaultError::InvalidInput(format!(
                    "exclusions: pattern #{} is empty",
                    index + 1
                )));
            }
            if trimmed.chars().all(|ch| ch == '/' || ch == '\\') {
                return Err(VaultError::InvalidInput(format!(
                    "exclusions: pattern `{trimmed}` would exclude the whole source"
                )));
            }
            if trimmed.contains('\0') {
                return Err(VaultError::InvalidInput(
                    "exclusions: pattern must not contain a NUL byte".to_string(),
                ));
            }
        }
        if let (Some(min), Some(max)) = (self.min_size, self.max_size) {
            if min > max {
                return Err(VaultError::InvalidInput(format!(
                    "exclusions: min_size {min} is greater than max_size {max}"
                )));
            }
        }
        Ok(())
    }

    /// True when `rel` (source-root-relative, `/`-separated) matches
    /// one of the path patterns.
    #[must_use]
    pub fn matches_path(&self, rel: &str) -> bool {
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        let normalized = rel.replace('\\', "/");
        let anchored = format!("/{normalized}");
        self.patterns
            .iter()
            .any(|pattern| path_matches(pattern, &anchored))
    }

    /// True when a regular file of `size` bytes exceeds a configured
    /// size bound.
    #[must_use]
    pub fn size_excludes(&self, size: u64) -> bool {
        self.min_size.is_some_and(|min| size < min) || self.max_size.is_some_and(|max| size > max)
    }

    /// True when a regular file at `rel` with `size` bytes is excluded
    /// by a path pattern or a size bound.
    #[must_use]
    pub fn excludes_file(&self, rel: &str, size: u64) -> bool {
        self.matches_path(rel) || self.size_excludes(size)
    }

    /// Union of two rule sets: a path is excluded when either rule set
    /// excludes it (patterns are concatenated and deduplicated; size
    /// bounds combine to their tightest range).
    #[must_use]
    pub fn combined(&self, other: &Self) -> Self {
        let mut patterns = self.patterns.clone();
        for pattern in &other.patterns {
            if !patterns.contains(pattern) {
                patterns.push(pattern.clone());
            }
        }
        let min_size = match (self.min_size, other.min_size) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let max_size = match (self.max_size, other.max_size) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self {
            patterns,
            min_size,
            max_size,
        }
    }
}

/// Counts of source entries skipped by exclusions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedCounts {
    /// Regular files skipped.
    pub files: u64,
    /// Logical bytes of the skipped regular files.
    pub bytes: u64,
}

impl ExcludedCounts {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files == 0 && self.bytes == 0
    }

    fn add_file(&mut self, size: u64) {
        self.files = self.files.saturating_add(1);
        self.bytes = self.bytes.saturating_add(size);
    }
}

/// Parse an exclude file: one pattern per line; blank lines and lines
/// starting with `#` are ignored; surrounding whitespace is trimmed.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] when the file contains a
/// non-empty pattern that fails [`ExclusionRules::validate`].
pub fn parse_exclude_file(text: &str) -> Result<Vec<String>> {
    let patterns: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    let rules = ExclusionRules::from_patterns(&patterns);
    rules.validate()?;
    Ok(rules.patterns)
}

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A filtered hard-link mirror of a source tree, prepared for one
/// snapshot. Removed when dropped.
#[derive(Debug)]
pub struct StagedTree {
    root: PathBuf,
    counts: ExcludedCounts,
}

impl StagedTree {
    /// Mirror `source` into a fresh temp directory, skipping entries
    /// matched by `rules`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for invalid rules or a
    /// non-directory source, and [`VaultError::Io`] for filesystem
    /// failures while mirroring included entries.
    pub fn prepare(source: &Path, rules: &ExclusionRules) -> Result<Self> {
        rules.validate()?;
        let root_meta = fs::symlink_metadata(source)?;
        if !root_meta.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "exclusions apply to directory sources only: {}",
                source.display()
            )));
        }
        let root = create_stage_dir()?;
        let mut staged = Self {
            root,
            counts: ExcludedCounts::default(),
        };
        mirror_dir(source, &staged.root, rules, "", &mut staged.counts)?;
        apply_dir_metadata(&staged.root, &root_meta)?;
        Ok(staged)
    }

    /// Root of the staging mirror (a real directory the engine writer
    /// can walk).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Counts of entries excluded from the mirror.
    #[must_use]
    pub fn counts(&self) -> ExcludedCounts {
        self.counts
    }
}

impl Drop for StagedTree {
    fn drop(&mut self) {
        // Hard links / copies only: removing the mirror never touches
        // the source tree.
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn create_stage_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..64 {
        let counter = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = base.join(format!(
            "limnium-stage-{}-{counter}-{nanos}",
            std::process::id()
        ));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(VaultError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not create a unique snapshot staging directory",
    )))
}

fn mirror_dir(
    src_dir: &Path,
    dst_dir: &Path,
    rules: &ExclusionRules,
    rel_dir: &str,
    counts: &mut ExcludedCounts,
) -> Result<()> {
    let mut entries: Vec<(OsString, PathBuf)> = Vec::new();
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        entries.push((entry.file_name(), entry.path()));
    }
    // Deterministic order: same input tree, same mirror, same snapshot.
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, src_path) in entries {
        let display_name = name.to_string_lossy();
        let rel = if rel_dir.is_empty() {
            display_name.to_string()
        } else {
            format!("{rel_dir}/{display_name}")
        };
        let meta = fs::symlink_metadata(&src_path)?;
        if rules.matches_path(&rel) {
            count_excluded(&src_path, &meta, counts);
            continue;
        }
        let dst_path = dst_dir.join(&name);
        if meta.is_dir() {
            fs::create_dir(&dst_path)?;
            mirror_dir(&src_path, &dst_path, rules, &rel, counts)?;
            apply_dir_metadata(&dst_path, &meta)?;
        } else if meta.file_type().is_symlink() {
            copy_symlink(&src_path, &dst_path)?;
        } else if meta.is_file() {
            if rules.size_excludes(meta.len()) {
                counts.add_file(meta.len());
                continue;
            }
            mirror_file(&src_path, &dst_path, &meta)?;
        } else {
            // Special files: mirror the link/copy attempt so the engine
            // reports the same unsupported-file-type error it would
            // have produced on the real source.
            mirror_file(&src_path, &dst_path, &meta)?;
        }
    }
    Ok(())
}

fn mirror_file(src: &Path, dst: &Path, meta: &fs::Metadata) -> Result<()> {
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    // Fallback for cross-device or hard-link-less filesystems: copy the
    // bytes and restore mtime + access time (permissions are copied by
    // `fs::copy`).
    fs::copy(src, dst)?;
    let mut times = FileTimes::new();
    if let Ok(modified) = meta.modified() {
        times = times.set_modified(modified);
    }
    if let Ok(accessed) = meta.accessed() {
        times = times.set_accessed(accessed);
    }
    if let Ok(file) = fs::OpenOptions::new().write(true).open(dst) {
        let _ = file.set_times(times);
    }
    Ok(())
}

#[cfg(unix)]
fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    let target = fs::read_link(src)?;
    std::os::unix::fs::symlink(target, dst)?;
    Ok(())
}

#[cfg(windows)]
fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    let target = fs::read_link(src)?;
    let is_dir = fs::metadata(src).is_ok_and(|meta| meta.is_dir());
    if is_dir {
        std::os::windows::fs::symlink_dir(target, dst)?;
    } else {
        std::os::windows::fs::symlink_file(target, dst)?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    let _ = (src, dst);
    Err(VaultError::Unavailable(
        "symlinks are not supported on this platform".to_string(),
    ))
}

fn apply_dir_metadata(dst: &Path, meta: &fs::Metadata) -> Result<()> {
    // Permissions after the children exist: a read-only source dir must
    // not block staging writes.
    fs::set_permissions(dst, meta.permissions())?;
    restore_dir_times(dst, meta);
    Ok(())
}

#[cfg(any(unix, windows))]
fn dir_times(meta: &fs::Metadata) -> FileTimes {
    let mut times = FileTimes::new();
    if let Ok(modified) = meta.modified() {
        times = times.set_modified(modified);
    }
    if let Ok(accessed) = meta.accessed() {
        times = times.set_accessed(accessed);
    }
    times
}

#[cfg(unix)]
fn restore_dir_times(dst: &Path, meta: &fs::Metadata) {
    // Directory mtimes are part of the snapshot metadata; `File::open`
    // can open a directory read-only on unix.
    if let Ok(dir) = fs::File::open(dst) {
        let _ = dir.set_times(dir_times(meta));
    }
}

#[cfg(windows)]
fn restore_dir_times(dst: &Path, meta: &fs::Metadata) {
    // Windows `File::open` cannot open a directory; a handle with
    // `FILE_FLAG_BACKUP_SEMANTICS` and attribute access can carry
    // `SetFileTime` (the same technique as `fidelity.rs`).
    use std::os::windows::fs::{FileTimesExt as _, OpenOptionsExt as _};
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
    };
    let access = FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0;
    let Ok(dir) = fs::OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(dst)
    else {
        return;
    };
    let mut times = dir_times(meta);
    if let Ok(created) = meta.created() {
        times = times.set_created(created);
    }
    let _ = dir.set_times(times);
}

#[cfg(not(any(unix, windows)))]
fn restore_dir_times(_dst: &Path, _meta: &fs::Metadata) {}

fn count_excluded(path: &Path, meta: &fs::Metadata, counts: &mut ExcludedCounts) {
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                if let Ok(child) = fs::symlink_metadata(entry.path()) {
                    count_excluded(&entry.path(), &child, counts);
                }
            }
        }
    } else if meta.is_file() {
        counts.add_file(meta.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_and_prefix_matching() {
        let rules = ExclusionRules::from_patterns([
            "*.iso",
            "node_modules/",
            "*.tmp",
            "/build",
            "docs/drafts",
            "cache/*.bin",
        ]);
        // Globs match at any depth.
        assert!(rules.matches_path("disk.iso"));
        assert!(rules.matches_path("vm/base/ubuntu.iso"));
        assert!(rules.matches_path("a/b/scratch.tmp"));
        // Directory prefixes match the dir and its subtree anywhere.
        assert!(rules.matches_path("node_modules"));
        assert!(rules.matches_path("node_modules/left-pad/index.js"));
        assert!(rules.matches_path("app/node_modules/pkg/readme.md"));
        assert!(!rules.matches_path("my_node_modules/x.js"));
        assert!(!rules.matches_path("node_modules_backup/x.js"));
        // Anchored prefix only matches at the source root.
        assert!(rules.matches_path("build"));
        assert!(rules.matches_path("build/out.o"));
        assert!(!rules.matches_path("src/build/out.o"));
        // Literal relative path matches on component boundaries.
        assert!(rules.matches_path("docs/drafts"));
        assert!(rules.matches_path("docs/drafts/a.md"));
        assert!(rules.matches_path("proj/docs/drafts/a.md"));
        assert!(!rules.matches_path("docs/drafts_archive/a.md"));
        // Relative globs are tried at every component boundary.
        assert!(rules.matches_path("cache/obj.bin"));
        assert!(rules.matches_path("x/cache/obj.bin"));
        // `*` crosses `/` (shared retention glob semantics).
        assert!(rules.matches_path("cache/nested/obj.bin"));
        // Nothing matches the source root itself.
        assert!(!rules.matches_path(""));
        assert!(!rules.matches_path("/"));
    }

    #[test]
    fn glob_star_crosses_slashes() {
        let rules = ExclusionRules::from_patterns(["*.log"]);
        assert!(rules.matches_path("logs/app.log"));
        assert!(rules.matches_path("deep/dir/trace.log"));
        let nested = ExclusionRules::from_patterns(["build/*"]);
        assert!(nested.matches_path("build/a.o"));
        assert!(nested.matches_path("build/sub/a.o"));
    }

    #[test]
    fn size_bounds_exclude_inclusive_range() {
        let rules = ExclusionRules {
            patterns: Vec::new(),
            min_size: Some(10),
            max_size: Some(100),
        };
        assert!(rules.excludes_file("a", 9));
        assert!(!rules.excludes_file("a", 10));
        assert!(!rules.excludes_file("a", 100));
        assert!(rules.excludes_file("a", 101));
        let max_only = ExclusionRules {
            patterns: Vec::new(),
            min_size: None,
            max_size: Some(0),
        };
        assert!(max_only.excludes_file("nonempty", 1));
        assert!(!max_only.excludes_file("empty", 0));
    }

    #[test]
    fn path_match_excludes_regardless_of_size() {
        let rules = ExclusionRules::from_patterns(["*.iso"]);
        assert!(rules.excludes_file("disk.iso", 10));
        assert!(!rules.excludes_file("keep.txt", 10));
    }

    #[test]
    fn validate_rejects_bad_rules() {
        assert!(ExclusionRules::from_patterns(["ok", "*.tmp"])
            .validate()
            .is_ok());
        assert!(ExclusionRules::from_patterns([""]).validate().is_err());
        assert!(ExclusionRules::from_patterns(["  "]).validate().is_err());
        assert!(ExclusionRules::from_patterns(["/"]).validate().is_err());
        let inverted = ExclusionRules {
            patterns: Vec::new(),
            min_size: Some(20),
            max_size: Some(10),
        };
        assert!(inverted.validate().is_err());
    }

    #[test]
    fn combined_is_union_with_tightest_size_bounds() {
        let global = ExclusionRules {
            patterns: vec!["*.iso".into(), "node_modules".into()],
            min_size: Some(10),
            max_size: Some(1_000),
        };
        let local = ExclusionRules {
            patterns: vec!["node_modules".into(), "*.tmp".into()],
            min_size: Some(50),
            max_size: None,
        };
        let combined = global.combined(&local);
        assert_eq!(
            combined.patterns,
            vec!["*.iso", "node_modules", "*.tmp"],
            "patterns concatenate deterministically without duplicates"
        );
        assert_eq!(combined.min_size, Some(50));
        assert_eq!(combined.max_size, Some(1_000));
        assert!(combined.matches_path("a/node_modules/x"));
        assert!(combined.matches_path("a.tmp"));
        assert!(!global.combined(&ExclusionRules::default()).is_empty());
        assert!(ExclusionRules::default()
            .combined(&ExclusionRules::default())
            .is_empty());
    }

    #[test]
    fn exclude_file_parsing_skips_comments_and_blanks() {
        let patterns = parse_exclude_file("# build junk\n\n*.iso\n  node_modules/  \n\n*.tmp\n")
            .expect("parse");
        assert_eq!(patterns, vec!["*.iso", "node_modules/", "*.tmp"]);
        assert_eq!(parse_exclude_file("").expect("empty"), Vec::<String>::new());
        assert!(parse_exclude_file("/\n").is_err());
    }

    #[test]
    fn empty_rules_are_empty() {
        assert!(ExclusionRules::default().is_empty());
        assert!(!ExclusionRules::from_patterns(["x"]).is_empty());
        assert!(!ExclusionRules {
            patterns: Vec::new(),
            min_size: Some(1),
            max_size: None,
        }
        .is_empty());
    }
}
