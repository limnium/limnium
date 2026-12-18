//! Local media library discovery (#95, #110): deterministic, read-only
//! detection of well-known local Photos/Music library directories under
//! a home directory.
//!
//! The helper never reads the process home directory itself — callers
//! pass the directory to probe, so tests use synthetic homes. No SQLite
//! parsing or C dependencies: only directory existence is checked.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Kind of a well-known local media library.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaLibraryKind {
    Photos,
    Music,
}

/// One existing media library discovered under a home directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaLibrary {
    pub kind: MediaLibraryKind,
    /// Human-readable label (deterministic, not localized).
    pub label: String,
    /// Path under the probed home directory as a display string.
    pub path: String,
    /// Always `true`: missing paths are never returned.
    pub exists: bool,
}

/// Serializable discovery report: the probed home plus the libraries
/// that exist there. Shared by the direct CLI and the daemon IPC reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaLibraryReport {
    pub home: String,
    pub libraries: Vec<MediaLibrary>,
}

/// Well-known library candidates under a home directory: `(relative
/// path, kind, label)`. Bounded and fixed so the probe is deterministic.
const CANDIDATES: [(&str, MediaLibraryKind, &str); 4] = [
    (
        "Pictures/Photos Library.photoslibrary",
        MediaLibraryKind::Photos,
        "Photos Library",
    ),
    ("Pictures", MediaLibraryKind::Photos, "Pictures"),
    (
        "Music/Music/Media",
        MediaLibraryKind::Music,
        "Music app media",
    ),
    ("Music", MediaLibraryKind::Music, "Music"),
];

/// Deterministically discover existing well-known local media libraries
/// under `home`. Only existing directories are returned; entries are
/// sorted by `path` (ascending) so repeated calls yield the same order.
#[must_use]
pub fn discover_media_libraries(home: &Path) -> Vec<MediaLibrary> {
    let mut found: Vec<MediaLibrary> = CANDIDATES
        .iter()
        .filter_map(|(relative, kind, label)| {
            let path = home.join(relative);
            path.is_dir().then(|| MediaLibrary {
                kind: *kind,
                label: (*label).to_string(),
                path: path.display().to_string(),
                exists: true,
            })
        })
        .collect();
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// Discover media libraries and wrap them in the report shape used by
/// `limnium space libraries` (direct and `--daemon`).
#[must_use]
pub fn discover_media_libraries_report(home: &Path) -> MediaLibraryReport {
    MediaLibraryReport {
        home: home.display().to_string(),
        libraries: discover_media_libraries(home),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Work(PathBuf);

    impl Work {
        fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "limnium-core-libraries-{}-{name}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("workdir");
            Self(dir)
        }
    }

    impl Drop for Work {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn discovers_existing_libraries_in_path_order() {
        let work = Work::new("full");
        let home = &work.0;
        fs::create_dir_all(home.join("Pictures/Photos Library.photoslibrary")).expect("photos");
        fs::create_dir_all(home.join("Pictures")).expect("pictures");
        fs::create_dir_all(home.join("Music/Music/Media")).expect("media");
        fs::create_dir_all(home.join("Music")).expect("music");

        let found = discover_media_libraries(home);
        let expected_paths: Vec<String> = [
            home.join("Music"),
            home.join("Music/Music/Media"),
            home.join("Pictures"),
            home.join("Pictures/Photos Library.photoslibrary"),
        ]
        .iter()
        .map(|path| path.display().to_string())
        .collect();
        let paths: Vec<String> = found.iter().map(|library| library.path.clone()).collect();
        assert_eq!(paths, expected_paths, "found: {found:?}");
        assert_eq!(
            found.iter().map(|library| library.kind).collect::<Vec<_>>(),
            vec![
                MediaLibraryKind::Music,
                MediaLibraryKind::Music,
                MediaLibraryKind::Photos,
                MediaLibraryKind::Photos,
            ]
        );
        assert_eq!(found[0].label, "Music");
        assert_eq!(found[1].label, "Music app media");
        assert_eq!(found[2].label, "Pictures");
        assert_eq!(found[3].label, "Photos Library");
        assert!(
            found.iter().all(|library| library.exists),
            "only existing libraries are returned: {found:?}"
        );
        // Deterministic across repeated calls.
        assert_eq!(found, discover_media_libraries(home));
    }

    #[test]
    fn ignores_missing_paths_and_non_directories() {
        let work = Work::new("partial");
        let home = &work.0;
        fs::create_dir_all(home.join("Music")).expect("music");
        fs::write(home.join("Pictures"), b"not a directory").expect("file");

        let found = discover_media_libraries(home);
        assert_eq!(found.len(), 1, "found: {found:?}");
        assert_eq!(found[0].kind, MediaLibraryKind::Music);
        assert_eq!(found[0].label, "Music");
        assert_eq!(found[0].path, home.join("Music").display().to_string());

        let empty = Work::new("empty");
        let none = discover_media_libraries(&empty.0);
        assert!(none.is_empty(), "expected no libraries: {none:?}");
        let report = discover_media_libraries_report(&empty.0);
        assert_eq!(report.home, empty.0.display().to_string());
        assert!(report.libraries.is_empty(), "expected none: {report:?}");
    }
}
