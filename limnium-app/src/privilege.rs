//! Opt-in privileged (elevated) live-directory space scan for the GPUI app
//! (#160).
//!
//! On macOS `scripts/package-macos-app.sh` compiles
//! `packaging/macos/privilege/LimniumPrivilege.m` into
//! `Contents/Frameworks/LimniumPrivilege.dylib`. The shim asks macOS
//! Authorization Services for `kAuthorizationRightExecute` (the standard
//! administrator prompt), runs the bundled `Contents/Helpers/limnium` helper
//! as `limnium space scan ... --json-out <temp file>` with an explicit argv
//! vector (no shell), and returns status/cancellation. Nothing escalates
//! silently: the flow starts only from an explicit "Scan as administrator…"
//! button click, the scan stays read-only, and credentials are never logged
//! or persisted (the shim destroys the rights after each call).
//!
//! Every entry point degrades to a typed [`PrivilegeError`] when the shim is
//! absent (dev builds), the platform is not macOS, or the user declines the
//! prompt; callers keep their previous scan results.
//!
//! All raw FFI lives in the `ffi` module below (the app's audited-allow
//! `unsafe` boundary, mirroring `quicklook.rs`, `notify.rs` and
//! `statusbar.rs`).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use limnium_core::space::SpaceScanReport;

use crate::model::SpaceScanRequest;

/// File name of the privilege shim embedded in `Contents/Frameworks/`.
pub const PRIVILEGE_SHIM_FILE: &str = "LimniumPrivilege.dylib";

/// Visible button label for the opt-in elevated scan.
pub const ELEVATE_SCAN_LABEL: &str = "Scan as administrator…";

/// One-line explanation shown next to the elevated-scan button.
pub const ELEVATE_SCAN_HINT: &str =
    "Asks for administrator authorization with the standard macOS dialog, runs the bundled \
     read-only limnium helper, and keeps nothing afterward. Credentials are never stored.";

/// Shim result code for a user-cancelled authorization prompt.
#[cfg(target_os = "macos")]
const PRIVILEGE_CANCELLED_CODE: i32 = -2;

/// Live state of the privilege runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeStatus {
    /// No privilege shim is bundled (dev build) or the probe has not run.
    Unavailable,
    /// The shim was found but is unusable (failed to load or unavailable).
    Failed(String),
    /// The shim is loaded and the administrator prompt is available.
    Active,
}

impl RuntimeStatus {
    /// True when an elevated scan can be requested.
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
                    "Elevated scan is not embedded in this build — it needs the packaged Limnium.app on macOS; on Linux run `sudo limnium space scan <path>` and on Windows use an Administrator terminal"
                        .to_string()
                } else {
                    "Elevated scan is available from a terminal — Linux: `sudo limnium space scan <path>`; Windows: run `limnium space scan <path>` from an Administrator terminal"
                        .to_string()
                }
            }
            Self::Failed(error) => format!("Elevated scan unavailable — {error}"),
            Self::Active => {
                "Elevated scan active — the macOS administrator prompt runs the bundled read-only limnium helper"
                    .to_string()
            }
        }
    }
}

enum State {
    Unavailable,
    Failed(String),
    Active(PrivilegeRuntime),
}

static STATE: OnceLock<State> = OnceLock::new();

/// Probe for the bundled shim, load it, and verify availability. Safe to
/// call more than once; the first result wins. Never panics: a missing or
/// broken shim leaves the app fully usable (the elevated button is hidden
/// and the existing `privilege_hint` remains).
pub fn start_runtime() {
    let state = match shim_path() {
        Some(path) => match PrivilegeRuntime::load(&path) {
            Ok(runtime) => match runtime.available() {
                Ok(true) => State::Active(runtime),
                Ok(false) => {
                    let detail = runtime.last_error();
                    State::Failed(if detail.is_empty() {
                        "privilege shim reported unavailable".to_string()
                    } else {
                        format!("privilege shim unavailable: {detail}")
                    })
                }
                Err(error) => State::Failed(error),
            },
            Err(error) => State::Failed(format!("cannot load {PRIVILEGE_SHIM_FILE}: {error}")),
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
        .join(PRIVILEGE_SHIM_FILE);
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
    if cfg!(target_os = "macos") {
        "elevated scan is not embedded in this build (macOS packaged app only); run `sudo limnium space scan <path>` in a terminal instead"
            .to_string()
    } else {
        "elevated scan is only available in the packaged macOS app; on Linux run `sudo limnium space scan <path>` and on Windows use an Administrator terminal"
            .to_string()
    }
}

/// Outcome of requesting an opt-in elevated scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivilegeError {
    /// The shim/helper/administrator prompt is not available on this build.
    Unavailable(String),
    /// The user dismissed the administrator authorization prompt.
    Cancelled,
    /// The requested scan path or arguments are invalid.
    Invalid(String),
    /// Authorization, helper execution, or report parsing failed.
    Failed(String),
}

impl PrivilegeError {
    /// Toast line for the UI; keeps the previous results on screen.
    #[must_use]
    pub fn toast_message(&self) -> String {
        match self {
            Self::Cancelled => "Elevated scan cancelled — previous results kept".to_string(),
            Self::Unavailable(reason) => {
                format!("Elevated scan unavailable: {reason} — previous results kept")
            }
            Self::Invalid(reason) => format!("Elevated scan: {reason}"),
            Self::Failed(reason) => {
                format!("Elevated scan failed: {reason} — previous results kept")
            }
        }
    }

    /// True when the user cancelled the administrator prompt.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }
}

impl fmt::Display for PrivilegeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(reason) => write!(f, "elevated scan unavailable: {reason}"),
            Self::Cancelled => write!(f, "elevated scan cancelled"),
            Self::Invalid(reason) => write!(f, "{reason}"),
            Self::Failed(reason) => write!(f, "elevated scan failed: {reason}"),
        }
    }
}

impl std::error::Error for PrivilegeError {}

/// Validate a scan path before it crosses the C string boundary.
pub fn validate_scan_path(path: &str) -> Result<(), PrivilegeError> {
    if path.trim().is_empty() {
        return Err(PrivilegeError::Invalid(
            "enter a folder or volume path first".to_string(),
        ));
    }
    if path.contains('\0') {
        return Err(PrivilegeError::Invalid(
            "scan path contains a NUL byte".to_string(),
        ));
    }
    Ok(())
}

/// Resolve the bundled `limnium` CLI helper for the app at `exe`.
///
/// Inside a macOS `Limnium.app` bundle the helper lives only at
/// `Contents/Helpers/limnium` (next to `Contents/MacOS/Limnium` — APFS is
/// case-insensitive, so a `limnium` sibling in `Contents/MacOS` would
/// collide with the app binary); elsewhere a sibling `limnium`
/// (`limnium.exe` on Windows) next to the app executable is used, as long as
/// it is not the app executable itself. `None` when no helper file is
/// present.
#[must_use]
pub fn helper_path_for(exe: &Path) -> Option<PathBuf> {
    let bin = if cfg!(windows) {
        "limnium.exe"
    } else {
        "limnium"
    };
    let dir = exe.parent()?;
    if dir.file_name().is_some_and(|name| name == "MacOS") {
        let bundled = dir.parent()?.join("Helpers").join(bin);
        return bundled.is_file().then_some(bundled);
    }
    let sibling = dir.join(bin);
    if sibling == exe {
        return None;
    }
    let same_file = match (sibling.canonicalize(), exe.canonicalize()) {
        (Ok(sibling), Ok(exe)) => sibling == exe,
        _ => false,
    };
    if same_file {
        return None;
    }
    sibling.is_file().then_some(sibling)
}

/// The bundled `limnium` helper for the currently running app executable.
#[must_use]
pub fn current_helper_path() -> Option<PathBuf> {
    helper_path_for(&std::env::current_exe().ok()?)
}

/// Build the argument vector passed to the bundled `limnium` helper for an
/// elevated live scan: `space scan --json-out <FILE> [bounds] -- <path>`.
/// The target path is placed after `--` so names beginning with `-` cannot be
/// parsed as flags. No shell is involved anywhere in this flow.
#[must_use]
pub fn elevated_scan_args(request: &SpaceScanRequest, out_file: &Path) -> Vec<String> {
    let mut args = vec![
        "space".to_string(),
        "scan".to_string(),
        "--json-out".to_string(),
        out_file.to_string_lossy().into_owned(),
    ];
    if let Some(depth) = request.summary_depth {
        args.push("--summary-depth".to_string());
        args.push(depth.to_string());
    }
    args.push("--top".to_string());
    args.push(request.top.to_string());
    if let Some(depth) = request.max_depth {
        args.push("--max-depth".to_string());
        args.push(depth.to_string());
    }
    if let Some(entries) = request.max_entries {
        args.push("--max-entries".to_string());
        args.push(entries.to_string());
    }
    args.push("--".to_string());
    args.push(request.path.clone());
    args
}

/// Deterministic temp directory path for one elevated scan report. The
/// directory is created user-only (`0700`) and removed after the report is
/// read; the report itself is written by the elevated helper via its atomic
/// `--json-out` writer.
#[must_use]
pub fn elevated_report_dir(base: &Path, pid: u32, nonce: u128) -> PathBuf {
    base.join(format!("limnium-elevated-scan-{pid}-{nonce}"))
}

fn create_report_dir(base: &Path) -> Result<PathBuf, PrivilegeError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    for _ in 0..8 {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let nonce = nanos.wrapping_add(u128::from(step));
        let dir = elevated_report_dir(base, std::process::id(), nonce);
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                }
                return Ok(dir);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(PrivilegeError::Failed(format!(
                    "cannot create elevated scan temp directory: {error}"
                )))
            }
        }
    }
    Err(PrivilegeError::Failed(
        "cannot create a unique elevated scan temp directory".to_string(),
    ))
}

/// Request an opt-in elevated scan of `request.path` using the bundled
/// `limnium` helper through the macOS Authorization Services shim.
///
/// The scan is read-only. On success the helper's JSON report is parsed into
/// a [`SpaceScanReport`] and the temporary report file is always removed;
/// callers mark the result as elevated in state. A declined prompt returns
/// [`PrivilegeError::Cancelled`]; every error leaves the caller's previous
/// scan results untouched.
///
/// # Errors
///
/// Returns [`PrivilegeError::Unavailable`] when the shim, helper, or platform
/// cannot run an elevated scan, [`PrivilegeError::Invalid`] for an empty or
/// NUL-containing path, [`PrivilegeError::Cancelled`] when the user dismisses
/// the administrator prompt, and [`PrivilegeError::Failed`] for authorization
/// failures, a missing/malformed report, or a helper launch failure.
pub fn elevated_scan(request: &SpaceScanRequest) -> Result<SpaceScanReport, PrivilegeError> {
    let runtime = match STATE.get() {
        Some(State::Active(runtime)) => runtime,
        Some(State::Failed(error)) => {
            return Err(PrivilegeError::Unavailable(format!(
                "elevated scan runtime failed: {error}"
            )))
        }
        Some(State::Unavailable) | None => {
            return Err(PrivilegeError::Unavailable(unavailable_error()))
        }
    };
    validate_scan_path(&request.path)?;
    let helper = current_helper_path().ok_or_else(|| {
        PrivilegeError::Unavailable(
            "bundled limnium helper not found (packaged app: Contents/Helpers/limnium)".to_string(),
        )
    })?;
    let dir = create_report_dir(&std::env::temp_dir())?;
    let out_file = dir.join("report.json");
    let outcome = (|| -> Result<SpaceScanReport, PrivilegeError> {
        let args = elevated_scan_args(request, &out_file);
        runtime.run(&helper, &args)?;
        let bytes = std::fs::read(&out_file).map_err(|error| {
            let output = runtime.last_output();
            if output.trim().is_empty() {
                PrivilegeError::Failed(format!(
                    "the elevated helper did not produce a scan report ({error})"
                ))
            } else {
                PrivilegeError::Failed(format!(
                    "the elevated helper did not produce a scan report ({error}): {}",
                    output.trim()
                ))
            }
        })?;
        serde_json::from_slice::<SpaceScanReport>(&bytes).map_err(|error| {
            PrivilegeError::Failed(format!("malformed elevated scan report: {error}"))
        })
    })();
    let _ = std::fs::remove_dir_all(&dir);
    outcome
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::unused_self, clippy::unnecessary_wraps)]
mod imp {
    use std::path::Path;

    use super::PrivilegeError;

    /// Stub for non-macOS builds: elevated scans use the documented terminal
    /// flow (`sudo limnium space scan <path>` on Linux, an Administrator
    /// terminal on Windows).
    pub(crate) struct PrivilegeRuntime;

    impl PrivilegeRuntime {
        pub(crate) fn load(_shim_path: &Path) -> Result<Self, String> {
            Err("elevated scan is only supported on macOS".to_string())
        }

        pub(crate) fn available(&self) -> Result<bool, String> {
            Ok(false)
        }

        pub(crate) fn run(&self, _tool: &Path, _args: &[String]) -> Result<(), PrivilegeError> {
            Err(PrivilegeError::Unavailable(super::unavailable_error()))
        }

        pub(crate) fn last_error(&self) -> String {
            String::new()
        }

        pub(crate) fn last_output(&self) -> String {
            String::new()
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::path::Path;

    use super::{ffi, PrivilegeError, PRIVILEGE_CANCELLED_CODE};

    /// Handle to the loaded privilege shim. Cheap to hold for the process
    /// lifetime; the underlying `dlopen` handle is intentionally never
    /// closed.
    pub(crate) struct PrivilegeRuntime {
        symbols: ffi::Symbols,
    }

    impl PrivilegeRuntime {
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
                code => Err(self.error_for("privilege availability probe failed", code)),
            }
        }

        pub(crate) fn run(&self, tool: &Path, args: &[String]) -> Result<(), PrivilegeError> {
            let tool_text = tool
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 helper path {}", tool.display()))
                .map_err(PrivilegeError::Failed)?;
            let c_tool = CString::new(tool_text)
                .map_err(|_| PrivilegeError::Failed("helper path contains a NUL byte".into()))?;
            let mut c_args = Vec::with_capacity(args.len());
            for arg in args {
                c_args.push(CString::new(arg.as_str()).map_err(|_| {
                    PrivilegeError::Failed("helper argument contains a NUL byte".into())
                })?);
            }
            let pointers: Vec<*const std::ffi::c_char> =
                c_args.iter().map(|arg| arg.as_ptr()).collect();
            let count = i32::try_from(pointers.len())
                .map_err(|_| PrivilegeError::Failed("too many helper arguments".into()))?;
            let argument_pointer = if pointers.is_empty() {
                std::ptr::null()
            } else {
                pointers.as_ptr()
            };
            let code = (self.symbols.run)(c_tool.as_ptr(), argument_pointer, count);
            if code == 0 {
                Ok(())
            } else if code == PRIVILEGE_CANCELLED_CODE {
                Err(PrivilegeError::Cancelled)
            } else {
                Err(PrivilegeError::Failed(
                    self.error_for("elevated scan helper failed", code),
                ))
            }
        }

        pub(crate) fn last_error(&self) -> String {
            ffi::c_string((self.symbols.last_error)())
        }

        pub(crate) fn last_output(&self) -> String {
            ffi::c_string((self.symbols.last_output)())
        }

        fn error_for(&self, context: &str, code: i32) -> String {
            let detail = self.last_error();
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
    // dynamic loader for the privilege shim. Every `unsafe` block below is
    // a thin wrapper around `dlopen(3)` / `dlsym(3)` / `CStr` with pointer
    // validity documented at each call site. The resolved function pointers
    // target the fixed C ABI declared by
    // `packaging/macos/privilege/LimniumPrivilege.m`; the shim itself
    // marshals Authorization Services work to the main thread, never invokes
    // a shell, and catches exceptions.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;

    type FnAbi = extern "C" fn() -> c_int;
    type FnAvailable = extern "C" fn() -> c_int;
    type FnRun = extern "C" fn(*const c_char, *const *const c_char, c_int) -> c_int;
    type FnLastError = extern "C" fn() -> *const c_char;
    type FnLastOutput = extern "C" fn() -> *const c_char;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        pub(super) available: FnAvailable,
        pub(super) run: FnRun,
        pub(super) last_error: FnLastError,
        pub(super) last_output: FnLastOutput,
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

        let abi: FnAbi = resolve(handle, "limnium_privilege_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumPrivilege ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }

        Ok(Symbols {
            available: resolve(handle, "limnium_privilege_available")?,
            run: resolve(handle, "limnium_privilege_run")?,
            last_error: resolve(handle, "limnium_privilege_last_error")?,
            last_output: resolve(handle, "limnium_privilege_last_output")?,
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
        // `limnium_privilege_*` C functions from the shim, whose signature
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

pub(crate) use imp::PrivilegeRuntime;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(path: &str) -> SpaceScanRequest {
        SpaceScanRequest {
            path: path.to_string(),
            summary_depth: Some(2),
            top: 20,
            max_depth: Some(4),
            max_entries: Some(1000),
        }
    }

    #[test]
    fn runtime_is_a_graceful_noop_without_bundled_shim() {
        start_runtime();
        assert_eq!(runtime_status(), RuntimeStatus::Unavailable);
        assert!(!runtime_status().is_active());
        let error = elevated_scan(&sample_request("/tmp/limnium-privilege-test"))
            .expect_err("shim is absent");
        assert!(
            matches!(error, PrivilegeError::Unavailable(_)),
            "unexpected error: {error:?}"
        );
        assert!(
            error.toast_message().contains("previous results kept"),
            "unexpected toast: {}",
            error.toast_message()
        );
    }

    #[test]
    fn status_summaries_describe_fallback_and_active_states() {
        assert!(RuntimeStatus::Unavailable
            .summary()
            .contains("Elevated scan"));
        assert!(RuntimeStatus::Failed("boom".to_string())
            .summary()
            .contains("boom"));
        assert!(RuntimeStatus::Active
            .summary()
            .contains("administrator prompt"));
    }

    #[test]
    fn elevated_scan_args_include_json_out_bounds_and_path_terminator() {
        let out = Path::new("/tmp/limnium-elevated/report.json");
        let args = elevated_scan_args(&sample_request("-weird-path"), out);
        assert_eq!(
            args,
            vec![
                "space".to_string(),
                "scan".to_string(),
                "--json-out".to_string(),
                "/tmp/limnium-elevated/report.json".to_string(),
                "--summary-depth".to_string(),
                "2".to_string(),
                "--top".to_string(),
                "20".to_string(),
                "--max-depth".to_string(),
                "4".to_string(),
                "--max-entries".to_string(),
                "1000".to_string(),
                "--".to_string(),
                "-weird-path".to_string(),
            ]
        );
        let minimal = SpaceScanRequest {
            path: "/Volumes/Lake".to_string(),
            ..SpaceScanRequest::default()
        };
        let minimal_args = elevated_scan_args(&minimal, out);
        assert_eq!(
            minimal_args[0..4],
            [
                "space",
                "scan",
                "--json-out",
                "/tmp/limnium-elevated/report.json"
            ]
        );
        assert!(minimal_args.contains(&"--top".to_string()));
        assert_eq!(
            minimal_args.last().map(String::as_str),
            Some("/Volumes/Lake")
        );
    }

    #[test]
    fn validate_scan_path_rejects_empty_and_nul() {
        assert!(matches!(
            validate_scan_path("   "),
            Err(PrivilegeError::Invalid(_))
        ));
        assert!(matches!(
            validate_scan_path("/tmp/a\0b"),
            Err(PrivilegeError::Invalid(_))
        ));
        assert!(validate_scan_path("/Users/lake/Library").is_ok());
    }

    #[test]
    fn elevated_report_dir_is_prefixed_and_unique() {
        let base = Path::new("/tmp");
        let a = elevated_report_dir(base, 42, 7);
        let b = elevated_report_dir(base, 42, 8);
        assert_ne!(a, b);
        assert_eq!(a, Path::new("/tmp/limnium-elevated-scan-42-7"));
    }

    #[test]
    fn helper_path_prefers_contents_helpers_inside_a_bundle() {
        let root = std::env::temp_dir().join(format!(
            "limnium-privilege-helper-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        let macos = root.join("Contents").join("MacOS");
        let helpers = root.join("Contents").join("Helpers");
        std::fs::create_dir_all(&macos).expect("macos dir");
        std::fs::create_dir_all(&helpers).expect("helpers dir");
        let exe = macos.join("Limnium");
        std::fs::write(&exe, b"exe").expect("exe");
        assert_eq!(helper_path_for(&exe), None, "no helper yet");
        let bin = if cfg!(windows) {
            "limnium.exe"
        } else {
            "limnium"
        };
        let helper = helpers.join(bin);
        std::fs::write(&helper, b"helper").expect("helper");
        assert_eq!(helper_path_for(&exe), Some(helper));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn error_toast_messages_keep_previous_results() {
        assert!(PrivilegeError::Cancelled.is_cancelled());
        assert_eq!(
            PrivilegeError::Cancelled.toast_message(),
            "Elevated scan cancelled — previous results kept"
        );
        assert!(PrivilegeError::Unavailable("missing".to_string())
            .toast_message()
            .contains("previous results kept"));
        assert!(PrivilegeError::Failed("denied".to_string())
            .toast_message()
            .contains("previous results kept"));
        assert!(!PrivilegeError::Failed("x".to_string()).is_cancelled());
    }
}
