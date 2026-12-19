//! OS-native move-to-Trash support for the safe cleanup flow (#137).
//!
//! `execute_cleanup_plan` prefers the platform's native Trash so moved
//! files remain restorable by the OS:
//!
//! * **macOS** — `packaging/macos/trash/LimniumTrash.m` wraps
//!   `NSFileManager trashItemAtURL:resultingItemURL:error:` behind a small
//!   C ABI, compiled into `Contents/Frameworks/LimniumTrash.dylib` and
//!   loaded with `dlopen()` (so dev builds and tests fall back cleanly).
//! * **Linux / Unix (freedesktop.org Trash specification)** — pure-Rust
//!   implementation: `$XDG_DATA_HOME/Trash` (or `$HOME/.local/share/Trash`)
//!   when on the same filesystem, otherwise `$topdir/.Trash/$uid` or
//!   `$topdir/.Trash-$uid`; writes an escaped `info/<name>.trashinfo` before
//!   moving into `files/<name>` with deterministic collision suffixes.
//! * **Windows** — `SHFileOperationW` with `FO_DELETE` and
//!   `FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI` moves
//!   a file into the Recycle Bin from a dedicated STA thread. The shell does
//!   not report the generated `$R…` name inside `$Recycle.Bin`, so
//!   [`WINDOWS_RECYCLE_BIN_DESTINATION`] is recorded as the destination.
//!   Windows has no programmatic un-recycle step, so a failed batch leaves
//!   earlier items in the Recycle Bin (restorable from Explorer or the
//!   vault backup) instead of claiming a rollback.
//! * **Other platforms** — unavailable; the caller keeps the legacy
//!   rename-into-Trash path (or an explicit `--trash-dir`).
//!
//! All raw FFI lives in the macOS `ffi` module and the Windows
//! `recycle_bin` module below (the core crate's audited-allow `unsafe`
//! boundaries).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// File name of the native Trash shim embedded in `Contents/Frameworks/`.
pub const TRASH_SHIM_FILE: &str = "LimniumTrash.dylib";

/// Deterministic destination recorded for Windows Recycle Bin moves.
///
/// `SHFileOperationW` does not return the shell-generated `$R…` file name
/// inside `$Recycle.Bin`, so cleanup reports keep the original path in
/// `from`/`path` and record this stable marker as the destination.
pub const WINDOWS_RECYCLE_BIN_DESTINATION: &str = "$Recycle.Bin";

/// One planned or completed move into the OS Trash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashMove {
    /// Destination path inside the Trash (`files/` for freedesktop).
    pub destination: PathBuf,
    /// freedesktop `.trashinfo` metadata to remove on rollback.
    pub info_file: Option<PathBuf>,
}

pub(crate) fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Deterministic unique destination name in `trash_dir`: `name`, then
/// `name.1`, `name.2`, ... skipping names in `used` or already on disk.
pub(crate) fn unique_path_in(
    trash_dir: &Path,
    file_name: &str,
    used: &mut BTreeSet<String>,
) -> PathBuf {
    let mut candidate = file_name.to_string();
    let mut suffix = 0u64;
    loop {
        if !used.contains(&candidate) && !trash_dir.join(&candidate).exists() {
            used.insert(candidate.clone());
            return trash_dir.join(candidate);
        }
        suffix = suffix.saturating_add(1);
        candidate = format!("{file_name}.{suffix}");
    }
}

/// Plan Windows Recycle Bin moves without touching the filesystem.
///
/// Every path must be absolute and exist (validated with
/// `symlink_metadata`), and the deterministic destination marker is
/// [`WINDOWS_RECYCLE_BIN_DESTINATION`]. Shared by the Windows native
/// implementation and the platform-independent cleanup tests.
///
/// # Errors
///
/// Returns a human-readable error for a relative, missing, or unreadable
/// path.
#[cfg(any(windows, test))]
pub(crate) fn plan_windows_recycle_bin_batch(paths: &[PathBuf]) -> Result<Vec<TrashMove>, String> {
    let mut moves = Vec::with_capacity(paths.len());
    for path in paths {
        if !path.is_absolute() {
            return Err(format!(
                "Recycle Bin move requires an absolute path: {}",
                path.display()
            ));
        }
        if let Err(error) = std::fs::symlink_metadata(path) {
            return Err(format!(
                "cannot move {} to the Recycle Bin: {error}",
                path.display()
            ));
        }
        moves.push(TrashMove {
            destination: PathBuf::from(WINDOWS_RECYCLE_BIN_DESTINATION),
            info_file: None,
        });
    }
    Ok(moves)
}

/// Human-readable description of an `SHFileOperationW` return code.
///
/// `SHFileOperationW` returns shell error codes (the `DE_*` family) or
/// Win32 error codes rather than setting `GetLastError`.
#[cfg(any(windows, test))]
pub(crate) fn describe_windows_file_operation_error(code: i32, aborted: bool) -> String {
    let detail = match code {
        2 => "file not found".to_string(),
        5 => "access denied".to_string(),
        32 => "file is in use".to_string(),
        0x0075 | 1223 => "operation cancelled".to_string(),
        0x0078 => "access denied on the source".to_string(),
        0x0079 => "path is too deep".to_string(),
        0x007c => "invalid file path".to_string(),
        other => {
            let suffix = if aborted { " (aborted)" } else { "" };
            return format!("SHFileOperationW failed (code {other}, 0x{other:08X}){suffix}");
        }
    };
    format!("{detail} (SHFileOperationW code {code})")
}

/// freedesktop.org Trash specification implementation (pure Rust, no
/// platform calls beyond device ids and the effective uid). Environment
/// inputs are passed explicitly via [`TrashEnv`] so tests can inject
/// temporary HOME/XDG directories.
pub mod freedesktop {
    use std::collections::BTreeSet;
    use std::ffi::{OsStr, OsString};
    use std::fmt::Write as _;
    use std::fs::{self, OpenOptions};
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    use super::TrashMove;

    /// Environment inputs for the freedesktop Trash lookup.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TrashEnv {
        /// `$XDG_DATA_HOME` when set and non-empty.
        pub xdg_data_home: Option<PathBuf>,
        /// `$HOME`.
        pub home: Option<PathBuf>,
        /// Effective uid (`geteuid` on Unix).
        pub uid: u32,
    }

    impl TrashEnv {
        /// Read the process environment (`XDG_DATA_HOME`, `HOME`, effective
        /// uid).
        ///
        /// # Errors
        ///
        /// Returns a human-readable error when neither `$XDG_DATA_HOME` nor
        /// `$HOME` is set, or when the effective uid cannot be determined.
        pub fn from_env() -> Result<Self, String> {
            let home = std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from);
            let xdg_data_home = std::env::var_os("XDG_DATA_HOME")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from);
            if home.is_none() && xdg_data_home.is_none() {
                return Err("cannot locate Trash ($HOME unset); pass --trash-dir".to_string());
            }
            let uid = current_uid()
                .ok_or_else(|| "cannot determine effective uid for Trash".to_string())?;
            Ok(Self {
                xdg_data_home,
                home,
                uid,
            })
        }

        /// `$XDG_DATA_HOME/Trash` or `$HOME/.local/share/Trash`.
        #[must_use]
        pub fn home_trash_root(&self) -> Option<PathBuf> {
            if let Some(data_home) = &self.xdg_data_home {
                if !data_home.as_os_str().is_empty() {
                    return Some(data_home.join("Trash"));
                }
            }
            self.home
                .as_ref()
                .filter(|home| !home.as_os_str().is_empty())
                .map(|home| home.join(".local").join("share").join("Trash"))
        }
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_wraps)]
    fn current_uid() -> Option<u32> {
        // SAFETY: geteuid(2) takes no arguments and has no preconditions;
        // it returns the caller's effective uid.
        #[allow(unsafe_code)]
        Some(unsafe { libc::geteuid() })
    }

    #[cfg(not(unix))]
    fn current_uid() -> Option<u32> {
        None
    }

    #[allow(clippy::unnecessary_wraps)]
    fn device_id(meta: &fs::Metadata) -> Option<u64> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(meta.dev())
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            None
        }
    }

    fn existing_ancestor_dev(path: &Path) -> Option<u64> {
        let mut current = Some(path);
        while let Some(candidate) = current {
            if candidate.as_os_str().is_empty() {
                break;
            }
            if let Ok(meta) = fs::symlink_metadata(candidate) {
                return device_id(&meta);
            }
            current = candidate.parent();
        }
        None
    }

    fn uses_home_trash(path: &Path, home_trash_root: &Path) -> bool {
        let Some(file_dev) = fs::metadata(path).ok().and_then(|meta| device_id(&meta)) else {
            return true;
        };
        let Some(trash_dev) = existing_ancestor_dev(home_trash_root) else {
            return true;
        };
        file_dev == trash_dev
    }

    fn mount_point_for(path: &Path) -> Result<PathBuf, String> {
        let canonical = fs::canonicalize(path)
            .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
        let file_dev = fs::metadata(&canonical)
            .ok()
            .and_then(|meta| device_id(&meta));
        let mut current = canonical
            .parent()
            .ok_or_else(|| format!("path has no parent: {}", path.display()))?
            .to_path_buf();
        if let Some(file_dev) = file_dev {
            while let Some(parent) = current.parent() {
                match fs::metadata(parent).ok().and_then(|meta| device_id(&meta)) {
                    Some(parent_dev) if parent_dev == file_dev => {
                        current = parent.to_path_buf();
                    }
                    _ => break,
                }
            }
        }
        Ok(current)
    }

    #[cfg(unix)]
    fn is_sticky(meta: &fs::Metadata) -> bool {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o1000 != 0
    }

    #[cfg(not(unix))]
    fn is_sticky(_meta: &fs::Metadata) -> bool {
        false
    }

    /// `$topdir/.Trash/<uid>` when `$topdir/.Trash` is a sticky real
    /// directory, otherwise `$topdir/.Trash-<uid>` (freedesktop spec).
    #[must_use]
    pub fn topdir_trash_root(topdir: &Path, uid: u32) -> PathBuf {
        let dot_trash = topdir.join(".Trash");
        let sticky = fs::symlink_metadata(&dot_trash)
            .is_ok_and(|meta| meta.file_type().is_dir() && is_sticky(&meta));
        if sticky {
            dot_trash.join(uid.to_string())
        } else {
            topdir.join(format!(".Trash-{uid}"))
        }
    }

    /// Trash root (containing `files/` and `info/`) for `path`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error when no Trash location can be derived.
    pub fn trash_root_for(path: &Path, env: &TrashEnv) -> Result<PathBuf, String> {
        let home_trash = env.home_trash_root().ok_or_else(|| {
            "cannot locate Trash ($HOME unset and $XDG_DATA_HOME unset)".to_string()
        })?;
        if uses_home_trash(path, &home_trash) {
            return Ok(home_trash);
        }
        let topdir = mount_point_for(path)?;
        Ok(topdir_trash_root(&topdir, env.uid))
    }

    fn escape_bytes(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len());
        for &byte in bytes {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/') {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
        }
        out
    }

    /// Percent-encode an absolute path for a `.trashinfo` `Path=` line.
    /// Keeps `A-Za-z0-9-_.~/`; every other byte becomes `%XX` (uppercase).
    #[must_use]
    pub fn escape_trashinfo_path(path: &Path) -> String {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            escape_bytes(path.as_os_str().as_bytes())
        }
        #[cfg(not(unix))]
        {
            escape_bytes(path.to_string_lossy().as_bytes())
        }
    }

    /// UTC `YYYY-MM-DDThh:mm:ss` for the `.trashinfo` `DeletionDate=` line.
    #[must_use]
    pub fn format_deletion_date(now_ms: u64) -> String {
        let total_seconds = now_ms / 1000;
        let days = (total_seconds / 86_400) as i64;
        let seconds_of_day = total_seconds % 86_400;
        let hour = seconds_of_day / 3600;
        let minute = (seconds_of_day % 3600) / 60;
        let second = seconds_of_day % 60;
        // Howard Hinnant's civil_from_days (proleptic Gregorian, UTC).
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let year = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = year + i64::from(month <= 2);
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
    }

    fn absolute_path(path: &Path) -> Result<PathBuf, String> {
        if path.is_absolute() {
            return Ok(path.to_path_buf());
        }
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|error| format!("cannot resolve current directory: {error}"))
    }

    /// Complete `.trashinfo` file contents for `original`.
    #[must_use]
    pub fn trashinfo_text(original: &Path, now_ms: u64) -> String {
        format!(
            "[Trash Info]\nPath={}\nDeletionDate={}\n",
            escape_trashinfo_path(original),
            format_deletion_date(now_ms)
        )
    }

    fn candidate_name(base: &OsStr, suffix: u64) -> OsString {
        if suffix == 0 {
            return base.to_os_string();
        }
        let mut out = base.to_os_string();
        out.push(format!(".{suffix}"));
        out
    }

    fn info_file_name(candidate: &OsStr) -> OsString {
        let mut out = candidate.to_os_string();
        out.push(".trashinfo");
        out
    }

    /// Plan one destination without touching the filesystem. `reserved`
    /// tracks destinations already claimed in this batch.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error when the Trash location cannot be
    /// determined or the path has no file name.
    pub fn plan_move(
        path: &Path,
        env: &TrashEnv,
        reserved: &mut BTreeSet<PathBuf>,
    ) -> Result<TrashMove, String> {
        let root = trash_root_for(path, env)?;
        let file_name = path
            .file_name()
            .ok_or_else(|| format!("path has no file name: {}", path.display()))?;
        let files_dir = root.join("files");
        let info_dir = root.join("info");
        let mut suffix = 0u64;
        loop {
            let candidate = candidate_name(file_name, suffix);
            let destination = files_dir.join(&candidate);
            let info_file = info_dir.join(info_file_name(&candidate));
            if !reserved.contains(&destination) && !destination.exists() && !info_file.exists() {
                reserved.insert(destination.clone());
                return Ok(TrashMove {
                    destination,
                    info_file: Some(info_file),
                });
            }
            suffix = suffix.saturating_add(1);
            if suffix > 100_000 {
                return Err("could not find a free Trash name".to_string());
            }
        }
    }

    /// Plan destinations for a batch of paths (dry-run view).
    ///
    /// # Errors
    ///
    /// Returns the first planning error.
    pub fn plan_batch(paths: &[PathBuf], env: &TrashEnv) -> Result<Vec<TrashMove>, String> {
        let mut reserved = BTreeSet::new();
        let mut moves = Vec::with_capacity(paths.len());
        for path in paths {
            moves.push(plan_move(path, env, &mut reserved)?);
        }
        Ok(moves)
    }

    fn write_trashinfo(path: &Path, contents: &str) -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
        file.write_all(contents.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|error| {
                let _ = fs::remove_file(path);
                format!("cannot write {}: {error}", path.display())
            })
    }

    /// Move `path` into the freedesktop Trash, writing its `.trashinfo`
    /// first (atomic `O_EXCL` creation drives deterministic collision
    /// suffixes). A failed rename removes the `.trashinfo` and leaves the
    /// original file untouched.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error when the Trash location cannot be
    /// determined, created, written, or the file cannot be renamed.
    pub fn move_to_trash(path: &Path, env: &TrashEnv, now_ms: u64) -> Result<TrashMove, String> {
        let root = trash_root_for(path, env)?;
        let files_dir = root.join("files");
        let info_dir = root.join("info");
        fs::create_dir_all(&files_dir)
            .map_err(|error| format!("cannot create {}: {error}", files_dir.display()))?;
        fs::create_dir_all(&info_dir)
            .map_err(|error| format!("cannot create {}: {error}", info_dir.display()))?;
        let file_name = path
            .file_name()
            .ok_or_else(|| format!("path has no file name: {}", path.display()))?;
        let original = absolute_path(path)?;
        let contents = trashinfo_text(&original, now_ms);
        let mut suffix = 0u64;
        loop {
            let candidate = candidate_name(file_name, suffix);
            let destination = files_dir.join(&candidate);
            let info_file = info_dir.join(info_file_name(&candidate));
            if destination.exists() {
                suffix = suffix.saturating_add(1);
                if suffix > 100_000 {
                    return Err("could not find a free Trash name".to_string());
                }
                continue;
            }
            match write_trashinfo(&info_file, &contents) {
                Ok(()) => {
                    if let Err(error) = fs::rename(path, &destination) {
                        let _ = fs::remove_file(&info_file);
                        return Err(format!(
                            "moving {} to Trash failed: {error}",
                            path.display()
                        ));
                    }
                    return Ok(TrashMove {
                        destination,
                        info_file: Some(info_file),
                    });
                }
                Err(error) => {
                    if fs::symlink_metadata(&info_file).is_ok() {
                        // AlreadyExists: try the next deterministic suffix.
                        suffix = suffix.saturating_add(1);
                        if suffix > 100_000 {
                            return Err("could not find a free Trash name".to_string());
                        }
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Undo a completed move: rename back to `original`, then remove the
    /// `.trashinfo` metadata (leaving it in place if the rename failed).
    pub fn rollback(mv: &TrashMove, original: &Path) {
        if fs::rename(&mv.destination, original).is_ok() {
            if let Some(info_file) = &mv.info_file {
                let _ = fs::remove_file(info_file);
            }
        }
    }
}

/// Top-level native Trash routing.
#[cfg(target_os = "macos")]
mod native {
    use std::collections::BTreeSet;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    use super::{ffi, unique_path_in, TrashMove};

    static SHIM: OnceLock<Result<ffi::Symbols, String>> = OnceLock::new();

    fn shim_path() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let candidate = exe
            .parent()?
            .join("..")
            .join("Frameworks")
            .join(super::TRASH_SHIM_FILE);
        candidate.is_file().then_some(candidate)
    }

    fn symbols() -> Result<&'static ffi::Symbols, String> {
        SHIM.get_or_init(|| {
            let Some(path) = shim_path() else {
                return Err(format!(
                    "{} is not embedded in this build",
                    super::TRASH_SHIM_FILE
                ));
            };
            let text = path
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 shim path {}", path.display()))?;
            let c_path =
                CString::new(text).map_err(|_| format!("invalid shim path {}", path.display()))?;
            ffi::load(&c_path)
        })
        .as_ref()
        .map_err(Clone::clone)
    }

    pub(super) fn available() -> bool {
        match symbols() {
            Ok(symbols) => (symbols.available)() == 1,
            Err(_) => false,
        }
    }

    pub(super) fn plan_batch(paths: &[PathBuf]) -> Result<Vec<TrashMove>, String> {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| "cannot locate Trash ($HOME unset); pass --trash-dir".to_string())?;
        let trash_dir = PathBuf::from(home).join(".Trash");
        let mut used = BTreeSet::new();
        let mut moves = Vec::with_capacity(paths.len());
        for path in paths {
            let name = path.file_name().map_or_else(
                || "unnamed".to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            moves.push(TrashMove {
                destination: unique_path_in(&trash_dir, &name, &mut used),
                info_file: None,
            });
        }
        Ok(moves)
    }

    pub(super) fn move_path(path: &Path) -> Result<TrashMove, String> {
        let symbols = symbols()?;
        let text = path
            .to_str()
            .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))?;
        let c_path = CString::new(text).map_err(|_| "path contains a NUL byte".to_string())?;
        let code = (symbols.move_file)(c_path.as_ptr());
        if code != 0 {
            let detail = ffi::c_string((symbols.last_error)());
            return Err(if detail.is_empty() {
                format!("native Trash move failed (code {code})")
            } else {
                format!("native Trash move failed: {detail} (code {code})")
            });
        }
        let result = ffi::c_string((symbols.last_result)());
        let destination = if result.is_empty() {
            let name = path.file_name().map_or_else(
                || "unnamed".to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            std::env::var_os("HOME").map_or_else(
                || path.to_path_buf(),
                |home| PathBuf::from(home).join(".Trash").join(name),
            )
        } else {
            PathBuf::from(result)
        };
        Ok(TrashMove {
            destination,
            info_file: None,
        })
    }

    pub(super) fn rollback(mv: &TrashMove, original: &Path) {
        let _ = std::fs::rename(&mv.destination, original);
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod native {
    use std::path::{Path, PathBuf};

    use super::{freedesktop, TrashMove};

    pub(super) fn available() -> bool {
        freedesktop::TrashEnv::from_env().is_ok()
    }

    pub(super) fn plan_batch(paths: &[PathBuf]) -> Result<Vec<TrashMove>, String> {
        let env = freedesktop::TrashEnv::from_env()?;
        freedesktop::plan_batch(paths, &env)
    }

    pub(super) fn move_path(path: &Path) -> Result<TrashMove, String> {
        let env = freedesktop::TrashEnv::from_env()?;
        freedesktop::move_to_trash(path, &env, super::unix_now_ms())
    }

    pub(super) fn rollback(mv: &TrashMove, original: &Path) {
        freedesktop::rollback(mv, original);
    }
}

#[cfg(windows)]
mod native {
    use std::path::{Path, PathBuf};

    use super::{
        plan_windows_recycle_bin_batch, recycle_bin, TrashMove, WINDOWS_RECYCLE_BIN_DESTINATION,
    };

    pub(super) fn available() -> bool {
        recycle_bin::available()
    }

    pub(super) fn plan_batch(paths: &[PathBuf]) -> Result<Vec<TrashMove>, String> {
        plan_windows_recycle_bin_batch(paths)
    }

    pub(super) fn move_path(path: &Path) -> Result<TrashMove, String> {
        recycle_bin::move_to_recycle_bin(path)?;
        Ok(TrashMove {
            destination: PathBuf::from(WINDOWS_RECYCLE_BIN_DESTINATION),
            info_file: None,
        })
    }

    pub(super) fn rollback(_mv: &TrashMove, _original: &Path) {
        // The shell Recycle Bin API has no programmatic restore; callers
        // keep the item recoverable from Windows Explorer or the vault
        // backup instead of renaming it back.
    }
}

/// Windows Recycle Bin implementation via `SHFileOperationW` (#137).
///
/// SAFETY-REVIEWED: this module is the core crate's single boundary to
/// the Windows shell for Trash. The only `unsafe` operations are
/// `CoInitializeEx` / `CoUninitialize` on a thread this module owns and
/// `SHFileOperationW` on a fully initialized `SHFILEOPSTRUCTW` whose
/// `pFrom` points at a live double-NUL-terminated UTF-16 buffer.
#[cfg(windows)]
#[allow(unsafe_code)]
mod recycle_bin {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
        SHFILEOPSTRUCTW,
    };

    use super::describe_windows_file_operation_error;

    /// The Windows shell's file-operation entry point is always present.
    pub(super) fn available() -> bool {
        true
    }

    fn encode_path(path: &Path) -> Result<Vec<u16>, String> {
        let mut wide: Vec<u16> = Vec::new();
        for unit in path.as_os_str().encode_wide() {
            if unit == 0 {
                return Err(format!("path contains a NUL character: {}", path.display()));
            }
            wide.push(unit);
        }
        wide.push(0);
        wide.push(0);
        Ok(wide)
    }

    pub(super) fn move_to_recycle_bin(path: &Path) -> Result<(), String> {
        if !path.is_absolute() {
            return Err(format!(
                "Recycle Bin move requires an absolute path: {}",
                path.display()
            ));
        }
        let wide = encode_path(path)?;
        let joined = std::thread::Builder::new()
            .name("limnium-trash".to_string())
            .spawn(move || move_wide(&wide))
            .map_err(|error| format!("cannot start Trash thread: {error}"))?
            .join();
        match joined {
            Ok(result) => result,
            Err(_) => Err("the Windows Trash thread panicked".to_string()),
        }
    }

    /// Run the shell call on a dedicated STA thread: COM is initialized
    /// here and released before returning, so the caller's apartment model
    /// is untouched.
    fn move_wide(wide: &[u16]) -> Result<(), String> {
        // SAFETY: CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) has no
        // pointer preconditions; it initializes COM for this thread.
        let initialized = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if initialized == RPC_E_CHANGED_MODE {
            return Err("COM is already initialized with a different threading model".to_string());
        }
        if initialized.is_err() {
            return Err(format!(
                "CoInitializeEx failed (0x{:08X})",
                initialized.0 as u32
            ));
        }
        let result = run_file_operation(wide);
        // SAFETY: CoInitializeEx succeeded on this thread above, so this
        // balances the successful initialization.
        unsafe { CoUninitialize() };
        result
    }

    fn run_file_operation(wide: &[u16]) -> Result<(), String> {
        let flags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
        let mut operation = SHFILEOPSTRUCTW {
            wFunc: FO_DELETE,
            pFrom: PCWSTR(wide.as_ptr()),
            fFlags: flags.0 as u16,
            ..Default::default()
        };
        // SAFETY: `operation` is a fully initialized SHFILEOPSTRUCTW;
        // `pFrom` points at `wide`, a double-NUL-terminated UTF-16 path
        // buffer that outlives this call, and `pTo` is null (FO_DELETE
        // ignores it). SHFileOperationW only reads the structure and the
        // buffer for the duration of the call.
        let code = unsafe { SHFileOperationW(&raw mut operation) };
        if code != 0 {
            return Err(describe_windows_file_operation_error(
                code,
                operation.fAnyOperationsAborted.as_bool(),
            ));
        }
        if operation.fAnyOperationsAborted.as_bool() {
            return Err("Windows Recycle Bin operation was aborted".to_string());
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
mod native {
    use std::path::{Path, PathBuf};

    use super::TrashMove;

    pub(super) fn available() -> bool {
        false
    }

    pub(super) fn plan_batch(_paths: &[PathBuf]) -> Result<Vec<TrashMove>, String> {
        Err("no native Trash API on this platform; pass --trash-dir".to_string())
    }

    pub(super) fn move_path(_path: &Path) -> Result<TrashMove, String> {
        Err("no native Trash API on this platform".to_string())
    }

    pub(super) fn rollback(_mv: &TrashMove, _original: &Path) {}
}

/// True when a platform-native Trash implementation is available at runtime.
#[must_use]
pub fn native_available() -> bool {
    native::available()
}

/// Plan destinations for a native-Trash dry run without touching the
/// filesystem.
///
/// # Errors
///
/// Returns a human-readable error when no native Trash is available or the
/// destination cannot be planned.
pub fn plan_native_batch(paths: &[PathBuf]) -> Result<Vec<TrashMove>, String> {
    native::plan_batch(paths)
}

/// Move one file with the platform-native Trash API.
///
/// # Errors
///
/// Returns a human-readable error when the native API is unavailable or the
/// move fails.
pub fn move_native(path: &Path) -> Result<TrashMove, String> {
    native::move_path(path)
}

/// Best-effort rollback of one native move (restores the original path and
/// removes freedesktop `.trashinfo` metadata).
pub fn rollback_native(mv: &TrashMove, original: &Path) {
    native::rollback(mv, original);
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod ffi {
    // SAFETY-REVIEWED: this module is the core crate's single boundary to
    // macOS's dynamic loader for the Trash shim. Every `unsafe` block below
    // is a thin wrapper around `dlopen(3)` / `dlsym(3)` / `CStr` with
    // pointer validity documented at each call site. The resolved function
    // pointers target the fixed C ABI declared by
    // `packaging/macos/trash/LimniumTrash.m`; the shim itself catches
    // Objective-C exceptions and uses thread-local result buffers.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;

    type FnAbi = extern "C" fn() -> c_int;
    type FnAvailable = extern "C" fn() -> c_int;
    type FnMoveFile = extern "C" fn(*const c_char) -> c_int;
    type FnLastResult = extern "C" fn() -> *const c_char;
    type FnLastError = extern "C" fn() -> *const c_char;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        pub(super) available: FnAvailable,
        pub(super) move_file: FnMoveFile,
        pub(super) last_result: FnLastResult,
        pub(super) last_error: FnLastError,
    }

    /// Load the shim and resolve its C entry points. The `dlopen` handle is
    /// deliberately leaked: the shim must stay loaded for the process
    /// lifetime so the returned function pointers remain valid.
    pub(super) fn load(path: &CString) -> Result<Symbols, String> {
        // SAFETY: `path` is a valid NUL-terminated C string. `dlopen`
        // returns a handle or null; on null we read the thread-local loader
        // error before returning.
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() {
            return Err(match last_loader_error() {
                Some(message) => format!("dlopen failed: {message}"),
                None => "dlopen failed".to_string(),
            });
        }

        let abi: FnAbi = resolve(handle, "limnium_trash_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumTrash ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }

        Ok(Symbols {
            available: resolve(handle, "limnium_trash_available")?,
            move_file: resolve(handle, "limnium_trash_move")?,
            last_result: resolve(handle, "limnium_trash_last_result")?,
            last_error: resolve(handle, "limnium_trash_last_error")?,
        })
    }

    fn resolve<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
        let c_name = CString::new(name).map_err(|_| format!("invalid symbol name {name}"))?;
        // SAFETY: `handle` is a live handle returned by `dlopen`; `c_name`
        // is NUL-terminated. `dlsym` returns the symbol address or null.
        let pointer = unsafe { dlsym(handle, c_name.as_ptr()) };
        if pointer.is_null() {
            return Err(match last_loader_error() {
                Some(message) => format!("missing symbol {name}: {message}"),
                None => format!("missing symbol {name}"),
            });
        }
        // SAFETY: the requested symbol is one of the fixed
        // `limnium_trash_*` C functions from the shim, whose signature
        // matches `T` at each call site in `native` (same ABI; pointers and
        // function pointers are pointer-sized on macOS).
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&pointer) })
    }

    fn last_loader_error() -> Option<String> {
        // SAFETY: `dlerror` returns a thread-local NUL-terminated string or
        // null; the pointer is only read immediately here.
        let pointer = unsafe { dlerror() };
        if pointer.is_null() {
            None
        } else {
            Some(c_string(pointer))
        }
    }

    /// Copy a NUL-terminated string returned by the shim.
    pub(super) fn c_string(pointer: *const c_char) -> String {
        if pointer.is_null() {
            return String::new();
        }
        // SAFETY: the shim returns a NUL-terminated string that stays valid
        // until the next shim call on this thread; it is copied immediately.
        unsafe { CStr::from_ptr(pointer).to_string_lossy().into_owned() }
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Unique temp directory owned by one test; never touches user files.
    pub(crate) fn workdir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-trash-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("workdir");
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::freedesktop::{
        escape_trashinfo_path, format_deletion_date, move_to_trash, plan_batch, plan_move,
        rollback, topdir_trash_root, trash_root_for, trashinfo_text, TrashEnv,
    };
    use super::tests_support::workdir;
    use super::*;
    use std::fs;

    fn test_env(work: &Path) -> TrashEnv {
        TrashEnv {
            xdg_data_home: Some(work.join("xdg")),
            home: Some(work.join("home")),
            uid: 1000,
        }
    }

    #[test]
    fn escape_trashinfo_path_is_deterministic_and_percent_encoded() {
        assert_eq!(
            escape_trashinfo_path(Path::new("/tmp/a b/%#.txt")),
            "/tmp/a%20b/%25%23.txt"
        );
        assert_eq!(
            escape_trashinfo_path(Path::new("/tmp/line\nfeed")),
            "/tmp/line%0Afeed"
        );
        assert_eq!(
            escape_trashinfo_path(Path::new("/tmp/caf\u{e9}.bin")),
            "/tmp/caf%C3%A9.bin"
        );
        assert_eq!(
            escape_trashinfo_path(Path::new("/keep/A-z_0.~9")),
            "/keep/A-z_0.~9"
        );
    }

    #[test]
    fn deletion_date_is_utc_and_handles_epoch_and_leap_day() {
        assert_eq!(format_deletion_date(0), "1970-01-01T00:00:00");
        assert_eq!(
            format_deletion_date(1_700_000_000_000),
            "2023-11-14T22:13:20"
        );
        assert_eq!(format_deletion_date(951_782_400_000), "2000-02-29T00:00:00");
        assert_eq!(format_deletion_date(951_868_800_000), "2000-03-01T00:00:00");
    }

    #[test]
    fn trashinfo_text_formats_path_and_date_lines() {
        let text = trashinfo_text(Path::new("/tmp/my file.txt"), 1_700_000_000_000);
        assert_eq!(
            text,
            "[Trash Info]\nPath=/tmp/my%20file.txt\nDeletionDate=2023-11-14T22:13:20\n"
        );
    }

    #[test]
    fn home_trash_root_prefers_xdg_then_home() {
        let env = TrashEnv {
            xdg_data_home: Some(PathBuf::from("/xdg")),
            home: Some(PathBuf::from("/home/lake")),
            uid: 1000,
        };
        assert_eq!(env.home_trash_root(), Some(PathBuf::from("/xdg/Trash")));
        let env = TrashEnv {
            xdg_data_home: None,
            home: Some(PathBuf::from("/home/lake")),
            uid: 1000,
        };
        assert_eq!(
            env.home_trash_root(),
            Some(PathBuf::from("/home/lake/.local/share/Trash"))
        );
        let env = TrashEnv {
            xdg_data_home: Some(PathBuf::new()),
            home: None,
            uid: 1000,
        };
        assert_eq!(env.home_trash_root(), None);
    }

    #[test]
    fn topdir_root_uses_sticky_dot_trash_else_uid_folder() {
        let work = workdir("topdir");
        let plain = work.join("plain");
        fs::create_dir_all(plain.join(".Trash")).expect("plain .Trash");
        assert_eq!(
            topdir_trash_root(&plain, 42),
            plain.join(".Trash-42"),
            "non-sticky .Trash falls back to .Trash-<uid>"
        );

        let sticky = work.join("sticky");
        let dot_trash = sticky.join(".Trash");
        fs::create_dir_all(&dot_trash).expect("sticky .Trash");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dot_trash, fs::Permissions::from_mode(0o1755))
                .expect("chmod sticky");
        }
        #[cfg(unix)]
        assert_eq!(
            topdir_trash_root(&sticky, 42),
            dot_trash.join("42"),
            "sticky .Trash uses .Trash/<uid>"
        );
        #[cfg(not(unix))]
        assert_eq!(topdir_trash_root(&sticky, 42), sticky.join(".Trash-42"));
    }

    #[test]
    fn trash_root_for_uses_home_trash_when_same_filesystem() {
        let work = workdir("root");
        let source = work.join("source.txt");
        fs::write(&source, b"bytes").expect("source");
        let env = test_env(&work);
        assert_eq!(
            trash_root_for(&source, &env).expect("root"),
            work.join("xdg").join("Trash")
        );
    }

    #[test]
    fn plan_avoids_existing_and_reserved_names_without_touching_disk() {
        let work = workdir("plan");
        let source_dir = work.join("src");
        fs::create_dir_all(&source_dir).expect("src");
        let a = source_dir.join("report.txt");
        let nested_b = source_dir.join("nested/report.txt");
        fs::create_dir_all(nested_b.parent().expect("parent")).expect("nested");
        fs::write(&a, b"a").expect("a");
        fs::write(&nested_b, b"b").expect("b");
        let env = test_env(&work);
        let trash_files = work.join("xdg/Trash/files");
        fs::create_dir_all(&trash_files).expect("trash files");
        fs::write(trash_files.join("report.txt"), b"already there").expect("existing");
        let moves = plan_batch(&[a.clone(), nested_b.clone()], &env).expect("plan");
        assert_eq!(
            moves[0].destination,
            trash_files.join("report.txt.1"),
            "existing file is skipped"
        );
        assert_eq!(
            moves[1].destination,
            trash_files.join("report.txt.2"),
            "reserved batch destination is skipped"
        );
        assert_eq!(
            moves[0].info_file,
            Some(work.join("xdg/Trash/info/report.txt.1.trashinfo"))
        );
        assert!(
            !work.join("xdg/Trash/info").exists(),
            "plan must not create the info directory"
        );
        assert_eq!(
            fs::read(&a).expect("still present"),
            b"a",
            "plan must not move files"
        );
    }

    #[test]
    fn move_to_trash_writes_info_moves_file_and_rolls_back() {
        let work = workdir("move");
        let source_dir = work.join("src");
        fs::create_dir_all(&source_dir).expect("src");
        let victim = source_dir.join("my report.txt");
        fs::write(&victim, b"victim bytes").expect("victim");
        let env = test_env(&work);
        let now_ms = 1_700_000_000_000;
        let mv = move_to_trash(&victim, &env, now_ms).expect("trash");
        assert!(!victim.exists(), "original is moved away");
        assert_eq!(mv.destination, work.join("xdg/Trash/files/my report.txt"));
        assert_eq!(
            fs::read(&mv.destination).expect("trashed bytes"),
            b"victim bytes"
        );
        let info = mv.info_file.clone().expect("info file");
        assert_eq!(info, work.join("xdg/Trash/info/my report.txt.trashinfo"));
        let text = fs::read_to_string(&info).expect("info text");
        assert_eq!(
            text,
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=2023-11-14T22:13:20\n",
                escape_trashinfo_path(&victim)
            ),
            "trashinfo records the absolute original path"
        );
        assert!(
            text.contains("my%20report.txt"),
            "spaces are escaped in trashinfo: {text}"
        );

        rollback(&mv, &victim);
        assert_eq!(fs::read(&victim).expect("restored"), b"victim bytes");
        assert!(!info.exists(), "rollback removes the trashinfo file");
        assert!(!mv.destination.exists(), "rollback moves the file back");
    }

    #[test]
    fn move_to_trash_handles_collisions_deterministically() {
        let work = workdir("collision");
        let source_dir = work.join("src");
        fs::create_dir_all(&source_dir).expect("src");
        let first = source_dir.join("dup.txt");
        let second = source_dir.join("dup.txt");
        fs::write(&first, b"one").expect("first");
        let env = test_env(&work);
        let trash_files = work.join("xdg/Trash/files");
        fs::create_dir_all(&trash_files).expect("files dir");
        fs::write(trash_files.join("dup.txt"), b"preexisting").expect("preexisting");
        let mv = move_to_trash(&first, &env, 0).expect("move");
        assert_eq!(mv.destination, trash_files.join("dup.txt.1"));
        assert_eq!(
            fs::read(trash_files.join("dup.txt")).expect("preexisting untouched"),
            b"preexisting"
        );
        // A second distinct source with the same basename gets the next suffix.
        fs::write(&second, b"two").expect("second");
        let mv2 = move_to_trash(&second, &env, 0).expect("move second");
        assert_eq!(mv2.destination, trash_files.join("dup.txt.2"));
        assert_eq!(fs::read(&mv2.destination).expect("two bytes"), b"two");
        assert_eq!(
            fs::read(trash_files.join("dup.txt.1")).expect("first bytes"),
            b"one"
        );
    }

    #[test]
    fn failed_move_removes_info_file_and_keeps_original() {
        let work = workdir("fail");
        let source_dir = work.join("src");
        fs::create_dir_all(&source_dir).expect("src");
        let victim = source_dir.join("victim.txt");
        fs::write(&victim, b"victim").expect("victim");
        let env = test_env(&work);
        // Fail the rename after the info file is created by making the
        // destination files directory read-only.
        let trash_files = work.join("xdg/Trash/files");
        fs::create_dir_all(&trash_files).expect("files dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&trash_files, fs::Permissions::from_mode(0o555))
                .expect("read-only files dir");
            let error = move_to_trash(&victim, &env, 0).expect_err("rename should fail");
            assert!(error.contains("Trash"), "unexpected error: {error}");
            assert!(victim.is_file(), "original must stay in place");
            let info = work.join("xdg/Trash/info/victim.txt.trashinfo");
            assert!(
                !info.exists(),
                "failed move removes the partial trashinfo file"
            );
            fs::set_permissions(&trash_files, fs::Permissions::from_mode(0o755))
                .expect("restore permissions");
        }
        #[cfg(not(unix))]
        {
            let _ = (victim, trash_files, env);
        }
    }

    #[test]
    fn plan_move_rejects_path_without_file_name() {
        let work = workdir("noname");
        let env = test_env(&work);
        let mut reserved = BTreeSet::new();
        let error = plan_move(Path::new("/"), &env, &mut reserved).expect_err("no file name");
        assert!(error.contains("file name"), "unexpected error: {error}");
    }

    #[test]
    fn windows_recycle_bin_plan_is_deterministic_and_validates_paths() {
        let work = workdir("win-plan");
        let victim = work.join("victim.txt");
        fs::write(&victim, b"bytes").expect("victim");
        let other = work.join("other.bin");
        fs::write(&other, b"other").expect("other");
        let moves = plan_windows_recycle_bin_batch(&[victim.clone(), other.clone()])
            .expect("plan windows recycle bin");
        assert_eq!(moves.len(), 2, "one move per input path");
        for mv in &moves {
            assert_eq!(
                mv.destination,
                PathBuf::from(WINDOWS_RECYCLE_BIN_DESTINATION),
                "deterministic destination marker"
            );
            assert!(mv.info_file.is_none(), "no trashinfo metadata on Windows");
        }
        assert_eq!(fs::read(&victim).expect("plan leaves the file"), b"bytes");
        assert_eq!(
            fs::read(&other).expect("plan leaves the other file"),
            b"other",
            "plan must not touch any file"
        );

        let relative = PathBuf::from("relative/victim.txt");
        let error = plan_windows_recycle_bin_batch(&[relative]).expect_err("relative path");
        assert!(error.contains("absolute path"), "unexpected error: {error}");
        let missing = work.join("missing.txt");
        let error = plan_windows_recycle_bin_batch(&[missing]).expect_err("missing path");
        assert!(error.contains("Recycle Bin"), "unexpected error: {error}");
    }

    #[test]
    fn windows_file_operation_errors_are_described_deterministically() {
        assert!(
            describe_windows_file_operation_error(0x78, false)
                .contains("access denied on the source"),
            "known shell code maps to a description"
        );
        assert!(
            describe_windows_file_operation_error(5, false).contains("access denied"),
            "Win32 access denied maps to a description"
        );
        let unknown = describe_windows_file_operation_error(0x1234, true);
        assert!(
            unknown.contains("0x00001234") && unknown.contains("aborted"),
            "unknown codes keep the numeric value and abort flag: {unknown}"
        );
    }
}
