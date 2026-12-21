//! Pure restore-selection, destination, and path-input math for the
//! GPUI app — no GPUI types, so it is unit-testable without a window.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use crate::model::{NodeKind, RestoreListing, RestoreRow};

/// One effective restore target derived from the restore-browser
/// selection: a file row, or a directory row covering its whole
/// subtree (discovered by the vault on `Request::Restore`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreTarget {
    pub path: String,
    pub kind: NodeKind,
    pub bytes: u64,
    pub cold_bytes: u64,
}

impl RestoreTarget {
    /// Destination passed to `Request::Restore { path: Some(path), to }`.
    /// The vault strips the requested prefix, so the target's own
    /// directory is the destination: `root/<dir>` for a directory and
    /// `root/<parent>` for a file — every restored file lands at
    /// `root/<snapshot path>`.
    pub fn destination(&self, root: &Path) -> PathBuf {
        let path = Path::new(&self.path);
        match self.kind {
            NodeKind::Dir => root.join(path),
            _ => path
                .parent()
                .map_or_else(|| root.to_path_buf(), |parent| root.join(parent)),
        }
    }
}

/// Effective restore targets with the deduplicated byte totals used by
/// the restore cost preview.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreSelection {
    pub targets: Vec<RestoreTarget>,
    pub bytes: u64,
    pub cold_bytes: u64,
}

impl RestoreSelection {
    /// Effective per-target destination paths under `root`
    /// (`root/<snapshot path>`), in the same deterministic order as
    /// [`Self::targets`]. The restore cost preview and `execute_restore`
    /// both use these destinations.
    #[must_use]
    pub fn destinations(&self, root: &Path) -> Vec<PathBuf> {
        self.targets
            .iter()
            .map(|target| target.destination(root))
            .collect()
    }
}

/// Fold selected listing rows into effective targets. Selections
/// covered by a selected directory are dropped (the directory restore
/// already brings them), and a directory's bytes are the sum of its
/// file descendants. Deterministic: targets follow listing-path order.
pub fn restore_selection(listing: &RestoreListing, selected: &BTreeSet<usize>) -> RestoreSelection {
    let mut chosen: Vec<(usize, &RestoreRow)> = selected
        .iter()
        .filter_map(|&index| listing.rows.get(index).map(|row| (index, row)))
        .collect();
    chosen.sort_by(|a, b| a.1.name.cmp(&b.1.name).then(a.0.cmp(&b.0)));

    let mut dir_targets: Vec<String> = Vec::new();
    let mut targets = Vec::new();
    for (_, row) in chosen {
        if dir_targets
            .iter()
            .any(|dir| row.name == *dir || row.name.starts_with(&format!("{dir}/")))
        {
            continue;
        }
        let (bytes, cold_bytes) = if row.kind == NodeKind::Dir {
            dir_targets.push(row.name.clone());
            sum_under(listing, &row.name)
        } else {
            (row.size, row.cold_bytes)
        };
        targets.push(RestoreTarget {
            path: row.name.clone(),
            kind: row.kind,
            bytes,
            cold_bytes,
        });
    }
    RestoreSelection {
        bytes: targets.iter().map(|t| t.bytes).sum(),
        cold_bytes: targets.iter().map(|t| t.cold_bytes).sum(),
        targets,
    }
}

fn sum_under(listing: &RestoreListing, dir: &str) -> (u64, u64) {
    let prefix = format!("{dir}/");
    listing
        .rows
        .iter()
        .filter(|row| row.kind != NodeKind::Dir && row.name.starts_with(&prefix))
        .fold((0, 0), |(bytes, cold), row| {
            (bytes + row.size, cold + row.cold_bytes)
        })
}

/// The GUI's deterministic restore destination for snapshot `seq`:
/// `<home>/Limnium Restore/snapshot-<seq>`.
pub fn restore_root(home: &Path, seq: u64) -> PathBuf {
    home.join("Limnium Restore").join(format!("snapshot-{seq}"))
}

/// [`restore_root`] against `$HOME` (temp dir when HOME is unset).
pub fn default_restore_root(seq: u64) -> PathBuf {
    let home = crate::model::home_dir().unwrap_or_else(std::env::temp_dir);
    restore_root(&home, seq)
}

/// What a restore does when a file already exists at the destination —
/// the `overwrite` flag of `VaultClient::restore` / `Request::Restore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestoreConflict {
    /// Leave existing destination files untouched (`overwrite: false`).
    #[default]
    Skip,
    /// Replace existing destination files with the snapshot copy
    /// (`overwrite: true`).
    Overwrite,
}

impl RestoreConflict {
    /// Every option in display order (safe default first).
    pub const ALL: [RestoreConflict; 2] = [RestoreConflict::Skip, RestoreConflict::Overwrite];

    /// The flag forwarded to `VaultClient::restore`.
    #[must_use]
    pub fn overwrite(self) -> bool {
        matches!(self, RestoreConflict::Overwrite)
    }

    /// Pill label in the restore cost sheet.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            RestoreConflict::Skip => "Skip existing files",
            RestoreConflict::Overwrite => "Overwrite existing files",
        }
    }

    /// One-line explanation shown under the conflict choice.
    #[must_use]
    pub fn detail(self) -> &'static str {
        match self {
            RestoreConflict::Skip => "Existing files at the destination are left untouched.",
            RestoreConflict::Overwrite => {
                "Existing files at the destination are replaced by the snapshot copy."
            }
        }
    }
}

/// Effective restore root for snapshot `seq`: the user's chosen
/// destination folder when set, otherwise the deterministic
/// [`restore_root`] default (`<home>/Limnium Restore/snapshot-<seq>`).
#[must_use]
pub fn resolve_restore_root(chosen: Option<&Path>, home: &Path, seq: u64) -> PathBuf {
    chosen.map_or_else(|| restore_root(home, seq), Path::to_path_buf)
}

/// Parse a manually typed restore destination. Blank input yields
/// `None`; `~/` is expanded against `home` like source paths.
#[must_use]
pub fn normalize_restore_destination(input: &str, home: Option<&Path>) -> Option<PathBuf> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(crate::model::expand_home(trimmed, home)))
}

/// Why a snapshot's recorded source cannot be used as its original
/// restore location (#162).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginalLocationError {
    /// The recorded `source` is empty or not an absolute path.
    NotAbsolute(String),
    /// The recorded `source` contains a `..` component.
    SourceTraversal(String),
    /// A selected target path is absolute, empty, or contains `..`, so
    /// its destination would leave the original source root.
    UnsafeTarget(String),
}

impl std::fmt::Display for OriginalLocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAbsolute(source) => {
                write!(f, "snapshot source is not an absolute path: {source}")
            }
            Self::SourceTraversal(source) => {
                write!(
                    f,
                    "snapshot source contains a traversal component: {source}"
                )
            }
            Self::UnsafeTarget(target) => {
                write!(
                    f,
                    "restore target escapes the original source root: {target}"
                )
            }
        }
    }
}

impl std::error::Error for OriginalLocationError {}

/// Validate a snapshot's recorded `source` as its original restore root:
/// absolute only, no `..` components.
pub fn original_source_root(source: &str) -> Result<PathBuf, OriginalLocationError> {
    if source.trim().is_empty() {
        return Err(OriginalLocationError::NotAbsolute(source.to_string()));
    }
    let path = Path::new(source);
    if !path.is_absolute() {
        return Err(OriginalLocationError::NotAbsolute(source.to_string()));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(OriginalLocationError::SourceTraversal(source.to_string()));
    }
    Ok(path.to_path_buf())
}

/// Resolve one snapshot-relative target path under `root`, refusing
/// absolute paths, empty paths, and `..` traversal. The returned path is
/// guaranteed to stay inside `root`.
pub fn safe_target_path(root: &Path, target: &str) -> Option<PathBuf> {
    if target.trim().is_empty() {
        return None;
    }
    let mut out = root.to_path_buf();
    let mut saw_component = false;
    for component in Path::new(target).components() {
        match component {
            Component::Normal(part) => {
                out.push(part);
                saw_component = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (saw_component && out.starts_with(root)).then_some(out)
}

/// Validate that restoring `target` under `root` stays inside `root`;
/// returns the `to` directory passed to `Request::Restore` when safe.
pub fn safe_restore_destination(root: &Path, target: &RestoreTarget) -> Option<PathBuf> {
    let full = safe_target_path(root, &target.path)?;
    let dest = target.destination(root);
    (full.starts_with(root) && dest.starts_with(root)).then_some(dest)
}

/// Resolve the restore root for "Restore to original location" (#162):
/// the snapshot's absolute, traversal-free `source`, validated so every
/// selected target lands inside it.
pub fn original_restore_root(
    source: &str,
    selection: &RestoreSelection,
) -> Result<PathBuf, OriginalLocationError> {
    let root = original_source_root(source)?;
    for target in &selection.targets {
        if safe_restore_destination(&root, target).is_none() {
            return Err(OriginalLocationError::UnsafeTarget(target.path.clone()));
        }
    }
    Ok(root)
}

/// Warning shown when the original source folder no longer exists on
/// disk. The vault restore creates directories as needed, so the restore
/// still succeeds — the warning keeps the user from being surprised.
pub fn original_location_warning(root: &Path, exists: bool) -> Option<String> {
    if exists {
        None
    } else {
        Some(format!(
            "original folder {} no longer exists — the restore recreates it",
            root.display()
        ))
    }
}

/// One edit step of the minimal path text field (Settings → Add
/// source). `modified` means a non-shift modifier is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathInputEdit {
    Text(String),
    Submit,
    Ignore,
}

pub fn edit_path_input(
    current: &str,
    key: &str,
    key_char: Option<&str>,
    modified: bool,
) -> PathInputEdit {
    if modified {
        return PathInputEdit::Ignore;
    }
    match key {
        "enter" => PathInputEdit::Submit,
        "backspace" => {
            let mut next = current.to_string();
            next.pop();
            PathInputEdit::Text(next)
        }
        "space" => {
            let mut next = current.to_string();
            next.push(' ');
            PathInputEdit::Text(next)
        }
        _ => match key_char {
            Some(ch) if !ch.is_empty() && !ch.chars().any(char::is_control) => {
                let mut next = current.to_string();
                next.push_str(ch);
                PathInputEdit::Text(next)
            }
            _ => PathInputEdit::Ignore,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    const TEST_ROOT: &str = r"C:\Users\lake\Documents";
    #[cfg(not(windows))]
    const TEST_ROOT: &str = "/Users/lake/Documents";
    #[cfg(windows)]
    const TEST_HOME: &str = r"C:\Users\lake";
    #[cfg(not(windows))]
    const TEST_HOME: &str = "/Users/lake";

    fn row(name: &str, kind: NodeKind, size: u64, cold: u64) -> RestoreRow {
        RestoreRow {
            name: name.to_string(),
            kind,
            size,
            versions: 1,
            last_change: "1 h ago".into(),
            cold_bytes: cold,
        }
    }

    fn listing() -> RestoreListing {
        RestoreListing {
            snapshot_id: 7,
            rows: vec![
                row("Documents", NodeKind::Dir, 0, 0),
                row("Documents/a.txt", NodeKind::File, 100, 10),
                row("Documents/b.txt", NodeKind::File, 200, 0),
                row("Photos", NodeKind::Dir, 0, 0),
                row("Photos/c.jpg", NodeKind::File, 300, 50),
                row("data.bin", NodeKind::File, 50, 0),
            ],
        }
    }

    fn select(indices: &[usize]) -> BTreeSet<usize> {
        indices.iter().copied().collect()
    }

    #[test]
    fn directory_selection_sums_descendants_and_drops_covered_rows() {
        let listing = listing();
        let plan = restore_selection(&listing, &select(&[0, 1, 2]));
        assert_eq!(plan.targets.len(), 1, "child rows covered by Documents");
        assert_eq!(plan.targets[0].path, "Documents");
        assert_eq!(plan.targets[0].bytes, 300);
        assert_eq!(plan.targets[0].cold_bytes, 10);
        assert_eq!(plan.bytes, 300);
        assert_eq!(plan.cold_bytes, 10);
    }

    #[test]
    fn file_selection_sums_rows_and_cold_bytes() {
        let listing = listing();
        let plan = restore_selection(&listing, &select(&[1, 2, 5]));
        let paths: Vec<&str> = plan.targets.iter().map(|t| t.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["Documents/a.txt", "Documents/b.txt", "data.bin"]
        );
        assert_eq!(plan.bytes, 350);
        assert_eq!(plan.cold_bytes, 10);
    }

    #[test]
    fn mixed_and_empty_selections() {
        let listing = listing();
        let plan = restore_selection(&listing, &select(&[3, 5]));
        assert_eq!(plan.bytes, 350);
        assert_eq!(plan.cold_bytes, 50);
        let empty = restore_selection(&listing, &select(&[]));
        assert_eq!(empty, RestoreSelection::default());
        // Stale/out-of-range indices are ignored, never a panic.
        let stale = restore_selection(&listing, &select(&[99, 3]));
        assert_eq!(stale.targets.len(), 1);
        assert_eq!(stale.bytes, 300);
    }

    #[test]
    fn destinations_preserve_snapshot_paths() {
        let root = Path::new("/restore/snapshot-7");
        let listing = listing();
        let plan = restore_selection(&listing, &select(&[0, 4, 5]));
        let dests: Vec<PathBuf> = plan
            .targets
            .iter()
            .map(|target| target.destination(root))
            .collect();
        assert_eq!(
            dests,
            vec![
                root.join("Documents"),
                root.join("Photos"),
                root.to_path_buf(),
            ],
            "dirs target their own folder; root-level files target the root"
        );
        let nested = RestoreTarget {
            path: "Photos/c.jpg".into(),
            kind: NodeKind::File,
            bytes: 300,
            cold_bytes: 50,
        };
        assert_eq!(nested.destination(root), root.join("Photos"));
    }

    #[test]
    fn restore_root_is_deterministic() {
        let home = Path::new("/Users/lake");
        assert_eq!(
            restore_root(home, 7),
            PathBuf::from("/Users/lake/Limnium Restore/snapshot-7")
        );
        assert_eq!(restore_root(home, 7), restore_root(home, 7));
    }

    #[test]
    fn path_input_edits() {
        assert_eq!(
            edit_path_input("", "slash", Some("/"), false),
            PathInputEdit::Text("/".into())
        );
        assert_eq!(
            edit_path_input("/Users/l", "a", Some("a"), false),
            PathInputEdit::Text("/Users/la".into())
        );
        assert_eq!(
            edit_path_input("/Users ", "space", Some(" "), false),
            PathInputEdit::Text("/Users  ".into())
        );
        assert_eq!(
            edit_path_input("/Users", "backspace", None, false),
            PathInputEdit::Text("/User".into())
        );
        assert_eq!(
            edit_path_input("", "backspace", None, false),
            PathInputEdit::Text(String::new())
        );
        assert_eq!(
            edit_path_input("abc", "enter", None, false),
            PathInputEdit::Submit
        );
        assert_eq!(
            edit_path_input("abc", "v", Some("v"), true),
            PathInputEdit::Ignore,
            "cmd/ctrl chords must not type"
        );
        assert_eq!(
            edit_path_input("abc", "tab", None, false),
            PathInputEdit::Ignore
        );
    }

    #[test]
    fn conflict_mode_defaults_to_skip_and_maps_to_the_overwrite_flag() {
        assert_eq!(RestoreConflict::default(), RestoreConflict::Skip);
        assert!(!RestoreConflict::Skip.overwrite());
        assert!(RestoreConflict::Overwrite.overwrite());
        assert_eq!(
            RestoreConflict::ALL,
            [RestoreConflict::Skip, RestoreConflict::Overwrite]
        );
        for mode in RestoreConflict::ALL {
            assert!(!mode.label().is_empty(), "expected empty");
            assert!(!mode.detail().is_empty(), "expected empty");
        }
        assert_ne!(
            RestoreConflict::Skip.label(),
            RestoreConflict::Overwrite.label()
        );
    }

    #[test]
    fn chosen_restore_root_wins_over_the_snapshot_default() {
        let home = Path::new("/Users/lake");
        assert_eq!(resolve_restore_root(None, home, 7), restore_root(home, 7));
        let custom = Path::new("/Volumes/Scratch/restore-here");
        assert_eq!(
            resolve_restore_root(Some(custom), home, 7),
            custom.to_path_buf()
        );
        // The chosen root is stable across snapshots.
        assert_eq!(
            resolve_restore_root(Some(custom), home, 99),
            custom.to_path_buf()
        );
    }

    #[test]
    fn chosen_destination_rebases_every_target() {
        let listing = listing();
        let plan = restore_selection(&listing, &select(&[0, 5]));
        let custom = PathBuf::from("/Volumes/Scratch/restore-here");
        let root = resolve_restore_root(Some(&custom), Path::new("/Users/lake"), 7);
        let dests = plan.destinations(&root);
        assert_eq!(
            dests,
            vec![custom.join("Documents"), custom.clone(),],
            "dirs land in <chosen>/Documents; root-level files land directly in the chosen folder"
        );
        // The deterministic default root keeps the same snapshot paths.
        let default_dests = plan.destinations(&restore_root(Path::new("/Users/lake"), 7));
        assert_eq!(
            default_dests,
            vec![
                PathBuf::from("/Users/lake/Limnium Restore/snapshot-7/Documents"),
                PathBuf::from("/Users/lake/Limnium Restore/snapshot-7"),
            ]
        );
    }

    #[test]
    fn manual_restore_destination_input_is_normalized() {
        let home = Path::new("/Users/lake");
        assert_eq!(
            normalize_restore_destination("  ~/Restore here ", Some(home)),
            Some(PathBuf::from("/Users/lake/Restore here"))
        );
        assert_eq!(
            normalize_restore_destination("/Volumes/Scratch", Some(home)),
            Some(PathBuf::from("/Volumes/Scratch"))
        );
        assert_eq!(
            normalize_restore_destination("~/X", None),
            Some(PathBuf::from("~/X"))
        );
        assert_eq!(normalize_restore_destination("", Some(home)), None);
        assert_eq!(normalize_restore_destination("   \t ", Some(home)), None);
    }

    #[test]
    fn original_source_root_requires_absolute_traversal_free_paths() {
        assert_eq!(
            original_source_root(TEST_ROOT),
            Ok(PathBuf::from(TEST_ROOT))
        );
        let trailing = format!("{TEST_ROOT}/");
        assert_eq!(
            original_source_root(&trailing),
            Ok(PathBuf::from(&trailing))
        );
        for bad in ["", "   ", "~/Documents", "Documents", "./Documents"] {
            assert_eq!(
                original_source_root(bad),
                Err(OriginalLocationError::NotAbsolute(bad.to_string())),
                "relative or empty sources are refused: {bad:?}"
            );
        }
        let traversal = format!("{TEST_ROOT}/../etc");
        assert_eq!(
            original_source_root(&traversal),
            Err(OriginalLocationError::SourceTraversal(traversal.clone()))
        );
        let dotted = format!("{TEST_ROOT}/./Documents");
        assert_eq!(original_source_root(&dotted), Ok(PathBuf::from(&dotted)));
    }

    #[test]
    fn safe_target_path_rejects_absolute_and_traversal_targets() {
        let root = Path::new("/Users/lake/Documents");
        assert_eq!(safe_target_path(root, "a.txt"), Some(root.join("a.txt")));
        assert_eq!(
            safe_target_path(root, "Work/thesis.ch"),
            Some(root.join("Work/thesis.ch"))
        );
        assert_eq!(
            safe_target_path(root, "./Work/./thesis.ch"),
            Some(root.join("Work/thesis.ch"))
        );
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../outside.txt",
            "Work/../../outside.txt",
            "/etc/passwd",
            "/Users/lake/Documents/a.txt",
        ] {
            assert_eq!(
                safe_target_path(root, bad),
                None,
                "unsafe target path is refused: {bad:?}"
            );
        }
    }

    #[test]
    fn original_restore_root_validates_source_and_every_selected_target() {
        let listing = listing();
        let selection = restore_selection(&listing, &select(&[0, 5]));
        let root =
            original_restore_root(TEST_ROOT, &selection).expect("valid original source root");
        assert_eq!(root, PathBuf::from(TEST_ROOT));
        assert_eq!(
            selection.destinations(&root),
            vec![root.join("Documents"), root.clone()],
            "selected targets keep their snapshot-relative layout under the source root"
        );
        // An empty selection still validates the source itself.
        assert_eq!(
            original_restore_root(TEST_ROOT, &RestoreSelection::default()),
            Ok(PathBuf::from(TEST_ROOT))
        );
        assert_eq!(
            original_restore_root("~/Documents", &selection),
            Err(OriginalLocationError::NotAbsolute(
                "~/Documents".to_string()
            ))
        );
        let traversal = format!("{TEST_ROOT}/../lake/Documents");
        assert_eq!(
            original_restore_root(&traversal, &selection),
            Err(OriginalLocationError::SourceTraversal(traversal.clone()))
        );
        let escaping = RestoreSelection {
            targets: vec![RestoreTarget {
                path: "../outside.txt".into(),
                kind: NodeKind::File,
                bytes: 10,
                cold_bytes: 0,
            }],
            bytes: 10,
            cold_bytes: 0,
        };
        assert_eq!(
            original_restore_root(TEST_ROOT, &escaping),
            Err(OriginalLocationError::UnsafeTarget(
                "../outside.txt".to_string()
            ))
        );
    }

    #[test]
    fn safe_restore_destination_rejects_escaping_targets() {
        let root = Path::new("/Users/lake/Documents");
        let target = RestoreTarget {
            path: "Work/thesis.ch".into(),
            kind: NodeKind::File,
            bytes: 1,
            cold_bytes: 0,
        };
        assert_eq!(
            safe_restore_destination(root, &target),
            Some(root.join("Work"))
        );
        let escaping = RestoreTarget {
            path: "../outside.txt".into(),
            kind: NodeKind::File,
            bytes: 1,
            cold_bytes: 0,
        };
        assert_eq!(safe_restore_destination(root, &escaping), None);
        let absolute = RestoreTarget {
            path: "/etc/passwd".into(),
            kind: NodeKind::File,
            bytes: 1,
            cold_bytes: 0,
        };
        assert_eq!(safe_restore_destination(root, &absolute), None);
    }

    #[test]
    fn original_location_warning_flags_missing_source_folder() {
        let root = Path::new(TEST_ROOT);
        assert_eq!(original_location_warning(root, true), None);
        let warning = original_location_warning(root, false).expect("missing source warning");
        assert!(warning.contains(TEST_ROOT), "{warning}");
        assert!(warning.contains("recreates"), "{warning}");
    }

    #[test]
    fn unsafe_original_location_falls_back_to_the_default_restore_root() {
        let home = Path::new(TEST_HOME);
        let selection = restore_selection(&listing(), &select(&[0]));
        let refused = original_restore_root("~/Documents", &selection);
        assert!(refused.is_err());
        let chosen = refused.ok();
        assert_eq!(
            resolve_restore_root(chosen.as_deref(), home, 7),
            restore_root(home, 7),
            "no validated source means the deterministic default root"
        );
        let error = OriginalLocationError::UnsafeTarget("../outside.txt".to_string());
        assert!(error.to_string().contains("../outside.txt"), "{error}");
        // A safe source is adopted verbatim and still goes through the
        // same skip/overwrite confirmation sheet.
        let chosen = original_restore_root(TEST_ROOT, &selection).ok();
        assert_eq!(
            resolve_restore_root(chosen.as_deref(), home, 7),
            PathBuf::from(TEST_ROOT)
        );
    }
}
