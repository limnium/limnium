//! Native macOS Quick Look preview for the GPUI app.
//!
//! On macOS `scripts/package-macos-app.sh` compiles
//! `packaging/macos/quicklook/LimniumQuickLook.m` into
//! `Contents/Frameworks/LimniumQuickLook.dylib`. The shim hosts one
//! `QLPreviewView` in a reusable `NSPanel` behind a small C ABI;
//! [`start_runtime`] probes for it, loads it with `dlopen()` and verifies
//! availability. Every entry point degrades to an `Err` when the shim is
//! absent or broken, so dev builds and `cargo test` never need it (and
//! tests never open a real preview panel).
//!
//! All raw FFI lives in the `ffi` module below (the app's audited-allow
//! `unsafe` boundary, mirroring `notify.rs`, `statusbar.rs` and
//! `updater/sparkle.rs`).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// File name of the Quick Look shim embedded in `Contents/Frameworks/`.
pub const QUICKLOOK_SHIM_FILE: &str = "LimniumQuickLook.dylib";

/// Visible button/action label for Quick Look.
pub const QUICKLOOK_LABEL: &str = "Quick Look";

/// Reject empty, non-UTF-8, or NUL-containing paths before they reach the
/// C string boundary. Quick Look previews files and folders; path
/// resolution/existence is checked by the caller and the shim.
///
/// # Errors
///
/// Returns a human-readable error for an empty path, a non-UTF-8 path, or
/// a path containing a NUL byte.
pub fn validate_preview_path(path: &Path) -> Result<&str, String> {
    if path.as_os_str().is_empty() {
        return Err("path is empty".to_string());
    }
    let text = path
        .to_str()
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))?;
    if text.contains('\0') {
        return Err("path contains a NUL byte".to_string());
    }
    Ok(text)
}

/// Live state of the Quick Look runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeStatus {
    /// No Quick Look shim is bundled (dev build) or the probe has not run.
    Unavailable,
    /// The shim was found but is unusable (failed to load or unavailable).
    Failed(String),
    /// The shim is loaded and Quick Look is available.
    Active,
}

impl RuntimeStatus {
    /// True when Quick Look previews can be opened.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    /// One-line human-readable status for Settings → Help & diagnostics.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Unavailable => {
                if cfg!(target_os = "macos") {
                    "Quick Look preview is not embedded in this build — it needs the packaged Limnium.app on macOS; Open still uses the system default app"
                        .to_string()
                } else {
                    "Quick Look preview is macOS-only in this build — Open uses the system default app"
                        .to_string()
                }
            }
            Self::Failed(error) => format!("Quick Look preview unavailable — {error}"),
            Self::Active => {
                "Quick Look preview active — live-disk rows and live duplicate members open the macOS Quick Look panel"
                    .to_string()
            }
        }
    }
}

enum State {
    Unavailable,
    Failed(String),
    Active(QuickLookRuntime),
}

static STATE: OnceLock<State> = OnceLock::new();

/// Probe for the bundled shim, load it, and verify availability. Safe to
/// call more than once; the first result wins. Never panics: a missing or
/// broken shim leaves the app fully usable.
pub fn start_runtime() {
    let state = match shim_path() {
        Some(path) => match QuickLookRuntime::load(&path) {
            Ok(runtime) => match runtime.available() {
                Ok(true) => State::Active(runtime),
                Ok(false) => {
                    let detail = runtime.last_error();
                    State::Failed(if detail.is_empty() {
                        "Quick Look shim reported unavailable".to_string()
                    } else {
                        format!("Quick Look shim unavailable: {detail}")
                    })
                }
                Err(error) => State::Failed(error),
            },
            Err(error) => State::Failed(format!("cannot load {QUICKLOOK_SHIM_FILE}: {error}")),
        },
        None => State::Unavailable,
    };
    let _ = STATE.set(state);
}

fn shim_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe
        .parent()?
        .join("..")
        .join("Frameworks")
        .join(QUICKLOOK_SHIM_FILE);
    candidate.is_file().then_some(candidate)
}

/// Current runtime status; `Unavailable` before [`start_runtime`] has run.
#[must_use]
pub fn runtime_status() -> RuntimeStatus {
    match STATE.get() {
        Some(State::Active(_)) => RuntimeStatus::Active,
        Some(State::Failed(error)) => RuntimeStatus::Failed(error.clone()),
        Some(State::Unavailable) | None => RuntimeStatus::Unavailable,
    }
}

fn unavailable_error() -> String {
    "Quick Look preview is not embedded in this build (macOS only)".to_string()
}

/// Ask whether Quick Look can preview `path` (non-empty UTF-8 path that
/// exists and is readable).
///
/// # Errors
///
/// Returns a human-readable error when the runtime is unavailable, the
/// path is invalid, or the shim reports a failure.
pub fn can_preview(path: &Path) -> Result<bool, String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.can_preview(path),
        Some(State::Failed(error)) => Err(format!("Quick Look runtime failed: {error}")),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

/// Open the Quick Look panel for `path` (or update the existing panel to
/// show it). Repeated calls reuse one panel.
///
/// # Errors
///
/// Returns a human-readable error when the runtime is unavailable, the
/// path is invalid or missing, or the shim reports a failure.
pub fn preview(path: &Path) -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.preview(path),
        Some(State::Failed(error)) => Err(format!("Quick Look runtime failed: {error}")),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

/// Close the Quick Look panel (if one is open).
///
/// # Errors
///
/// Returns a human-readable error when the runtime is unavailable or the
/// shim reports a failure.
pub fn close() -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.close(),
        Some(State::Failed(error)) => Err(format!("Quick Look runtime failed: {error}")),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::unused_self, clippy::unnecessary_wraps)]
mod imp {
    use std::path::Path;

    /// Stub for non-macOS builds: Quick Look preview is macOS-only; other
    /// platforms keep Reveal/Open.
    pub(crate) struct QuickLookRuntime;

    impl QuickLookRuntime {
        pub(crate) fn load(_shim_path: &Path) -> Result<Self, String> {
            Err("Quick Look preview is only supported on macOS".to_string())
        }

        pub(crate) fn available(&self) -> Result<bool, String> {
            Ok(false)
        }

        pub(crate) fn can_preview(&self, _path: &Path) -> Result<bool, String> {
            Ok(false)
        }

        pub(crate) fn preview(&self, _path: &Path) -> Result<(), String> {
            Err("Quick Look preview is only supported on macOS".to_string())
        }

        pub(crate) fn close(&self) -> Result<(), String> {
            Ok(())
        }

        pub(crate) fn last_error(&self) -> String {
            String::new()
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::path::Path;

    use super::{ffi, validate_preview_path};

    /// Handle to the loaded Quick Look shim. Cheap to hold for the process
    /// lifetime; the underlying `dlopen` handle is intentionally never
    /// closed.
    pub(crate) struct QuickLookRuntime {
        symbols: ffi::Symbols,
    }

    impl QuickLookRuntime {
        /// Load the shim from `shim_path` and resolve every entry point.
        ///
        /// # Errors
        ///
        /// Returns a human-readable error when `dlopen` fails, the shim ABI
        /// version is not supported, or a required symbol is missing.
        pub(crate) fn load(shim_path: &Path) -> Result<Self, String> {
            let bytes = shim_path
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 shim path {}", shim_path.display()))?;
            let c_path = CString::new(bytes)
                .map_err(|_| format!("invalid shim path {}", shim_path.display()))?;
            let symbols = ffi::load(&c_path)?;
            Ok(Self { symbols })
        }

        pub(crate) fn available(&self) -> Result<bool, String> {
            match (self.symbols.available)() {
                0 => Ok(false),
                1 => Ok(true),
                code => Err(self.error_for("Quick Look availability probe failed", code)),
            }
        }

        pub(crate) fn can_preview(&self, path: &Path) -> Result<bool, String> {
            let text = validate_preview_path(path)?;
            let c_path = CString::new(text)
                .map_err(|_| "Quick Look path contains a NUL byte".to_string())?;
            match (self.symbols.can_preview)(c_path.as_ptr()) {
                0 => Ok(false),
                1 => Ok(true),
                code => Err(self.error_for("Quick Look availability check failed", code)),
            }
        }

        pub(crate) fn preview(&self, path: &Path) -> Result<(), String> {
            let text = validate_preview_path(path)?;
            let c_path = CString::new(text)
                .map_err(|_| "Quick Look path contains a NUL byte".to_string())?;
            let code = (self.symbols.preview)(c_path.as_ptr());
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("Quick Look preview failed", code))
            }
        }

        pub(crate) fn close(&self) -> Result<(), String> {
            let code = (self.symbols.close)();
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("Quick Look close failed", code))
            }
        }

        pub(crate) fn last_error(&self) -> String {
            ffi::c_string((self.symbols.last_error)())
        }

        fn error_for(&self, context: &str, code: i32) -> String {
            let detail = ffi::c_string((self.symbols.last_error)());
            if detail.is_empty() {
                format!("{context} (code {code})")
            } else {
                format!("{context}: {detail} (code {code})")
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod ffi {
    // SAFETY-REVIEWED: this module is the app's single boundary to macOS's
    // dynamic loader for the Quick Look shim. Every `unsafe` block below is
    // a thin wrapper around `dlopen(3)` / `dlsym(3)` / `CStr` with pointer
    // validity documented at each call site. The resolved function pointers
    // target the fixed C ABI declared by
    // `packaging/macos/quicklook/LimniumQuickLook.m`; the shim itself
    // marshals AppKit work to the main thread and catches exceptions.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;

    type FnAbi = extern "C" fn() -> c_int;
    type FnAvailable = extern "C" fn() -> c_int;
    type FnCanPreview = extern "C" fn(*const c_char) -> c_int;
    type FnPreview = extern "C" fn(*const c_char) -> c_int;
    type FnClose = extern "C" fn() -> c_int;
    type FnLastError = extern "C" fn() -> *const c_char;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        pub(super) available: FnAvailable,
        pub(super) can_preview: FnCanPreview,
        pub(super) preview: FnPreview,
        pub(super) close: FnClose,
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

        let abi: FnAbi = resolve(handle, "limnium_quicklook_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumQuickLook ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }

        Ok(Symbols {
            available: resolve(handle, "limnium_quicklook_available")?,
            can_preview: resolve(handle, "limnium_quicklook_can_preview")?,
            preview: resolve(handle, "limnium_quicklook_preview")?,
            close: resolve(handle, "limnium_quicklook_close")?,
            last_error: resolve(handle, "limnium_quicklook_last_error")?,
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
        // `limnium_quicklook_*` C functions from the shim, whose signature
        // matches `T` at each call site in `imp` (same ABI; pointers and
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

pub(crate) use imp::QuickLookRuntime;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_preview_path_rejects_empty_nul_and_non_utf8() {
        assert!(
            validate_preview_path(Path::new("")).is_err(),
            "empty path must be rejected"
        );
        assert!(
            validate_preview_path(Path::new("/tmp/a\0b")).is_err(),
            "NUL byte must be rejected"
        );
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = PathBuf::from(OsString::from_vec(b"/tmp/\xff".to_vec()));
            let error = validate_preview_path(&non_utf8).expect_err("non-UTF-8 must fail");
            assert!(
                error.contains("UTF-8"),
                "unexpected non-UTF-8 error: {error}"
            );
        }
    }

    #[test]
    fn validate_preview_path_accepts_utf8_files_and_folders() {
        assert_eq!(
            validate_preview_path(Path::new("/tmp/Docs/big.iso")).expect("file path"),
            "/tmp/Docs/big.iso"
        );
        assert_eq!(
            validate_preview_path(Path::new("/tmp/Docs")).expect("folder path"),
            "/tmp/Docs"
        );
    }

    #[test]
    fn runtime_is_a_graceful_noop_without_bundled_shim() {
        start_runtime();
        assert_eq!(runtime_status(), RuntimeStatus::Unavailable);
        assert!(!runtime_status().is_active());
        let error = preview(Path::new("/tmp/limnium-quicklook-test")).expect_err("shim is absent");
        assert!(
            error.contains("not embedded"),
            "unexpected preview error: {error}"
        );
        let error =
            can_preview(Path::new("/tmp/limnium-quicklook-test")).expect_err("shim is absent");
        assert!(
            error.contains("not embedded"),
            "unexpected can_preview error: {error}"
        );
        let error = close().expect_err("shim is absent");
        assert!(
            error.contains("not embedded"),
            "unexpected close error: {error}"
        );
    }

    #[test]
    fn status_summaries_describe_fallback_and_active_states() {
        assert!(RuntimeStatus::Unavailable.summary().contains("Quick Look"));
        assert!(RuntimeStatus::Failed("boom".to_string())
            .summary()
            .contains("boom"));
        assert!(RuntimeStatus::Active
            .summary()
            .contains("Quick Look preview active"));
    }
}
