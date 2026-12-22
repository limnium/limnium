//! Finder integration via the embedded File Provider extension (#161).
//!
//! On macOS `scripts/package-macos-app.sh` compiles
//! `packaging/macos/fileprovider/LimniumFileProviderDomain.m` into
//! `Contents/Frameworks/LimniumFileProviderDomain.dylib`. The shim wraps
//! `NSFileProviderManager` (`addDomain:completionHandler:`,
//! `removeDomain:completionHandler:`, `getDomainsWithCompletionHandler:`)
//! behind a small blocking C ABI; this module probes for it, loads it with
//! `dlopen()` once, and exposes [`status`], [`add_domain`] and
//! [`remove_domain`] for Settings → Finder integration.
//!
//! Registering the `com.limnium.Limnium.FileProvider` domain lets a signed,
//! notarized Limnium.app surface Limnium snapshots in Finder through the
//! read-only `LimniumFileProvider.appex` extension. Every entry point
//! degrades gracefully when the shim is absent (dev builds, non-macOS): the
//! status reports [`DomainStatus::Unavailable`] and the actions return a
//! human-readable error. Tests never call the real File Provider APIs.
//!
//! All raw FFI lives in the `ffi` module below (the app's audited-allow
//! `unsafe` boundary, mirroring `quicklook.rs`, `privilege.rs` and
//! `notify.rs`).

use std::sync::OnceLock;

/// File name of the File Provider domain shim embedded in
/// `Contents/Frameworks/`.
pub const SHIM_FILE: &str = "LimniumFileProviderDomain.dylib";

/// File Provider domain identifier registered with the system (matches the
/// extension's `CFBundleIdentifier`).
pub const DOMAIN_ID: &str = "com.limnium.Limnium.FileProvider";

/// Display name shown by the system for the Limnium File Provider domain.
pub const DOMAIN_DISPLAY_NAME: &str = "Limnium Snapshots";

/// Registration state of the Limnium File Provider domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainStatus {
    /// The domain is registered with the system.
    Registered,
    /// The shim is loaded and no domain with the identifier is registered.
    NotRegistered,
    /// No File Provider shim is bundled (dev build) or the platform is
    /// not macOS.
    Unavailable(String),
    /// The shim is loaded but the status query failed.
    Failed(String),
}

impl DomainStatus {
    /// True when the domain is registered.
    #[must_use]
    pub fn is_registered(&self) -> bool {
        matches!(self, Self::Registered)
    }

    /// One-line human-readable status for Settings → Finder integration.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Registered => {
                "Finder browsing enabled — the read-only Limnium snapshots File Provider domain is registered"
                    .to_string()
            }
            Self::NotRegistered => {
                "Finder browsing not enabled — use Enable Finder browsing to register the read-only Limnium snapshots File Provider domain"
                    .to_string()
            }
            Self::Unavailable(reason) => format!("Finder browsing unavailable — {reason}"),
            Self::Failed(error) => format!("Finder browsing failed — {error}"),
        }
    }
}

enum State {
    Unavailable(String),
    Failed(String),
    Loaded(DomainRuntime),
}

static STATE: OnceLock<State> = OnceLock::new();

fn unavailable_reason() -> String {
    if cfg!(target_os = "macos") {
        "the File Provider domain shim is not embedded in this build — it needs the packaged Limnium.app on macOS"
            .to_string()
    } else {
        "Finder integration is macOS-only".to_string()
    }
}

fn shim_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join("..").join("Frameworks").join(SHIM_FILE);
    candidate.is_file().then_some(candidate)
}

fn load_state() -> State {
    if cfg!(target_os = "macos") {
        match shim_path() {
            Some(path) => match DomainRuntime::load(&path) {
                Ok(runtime) => State::Loaded(runtime),
                Err(error) => State::Failed(format!("cannot load {SHIM_FILE}: {error}")),
            },
            None => State::Unavailable(unavailable_reason()),
        }
    } else {
        State::Unavailable(unavailable_reason())
    }
}

fn state() -> &'static State {
    STATE.get_or_init(load_state)
}

fn interpret_status(result: Result<bool, String>) -> DomainStatus {
    match result {
        Ok(true) => DomainStatus::Registered,
        Ok(false) => DomainStatus::NotRegistered,
        Err(error) => DomainStatus::Failed(error),
    }
}

/// Format a shim call's NUL-terminated error buffer plus its negative
/// return code into a one-line message.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn format_shim_error(buffer: &[u8], code: i32) -> String {
    let end = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    let text = String::from_utf8_lossy(&buffer[..end]);
    let text = text.trim();
    if text.is_empty() {
        format!("File Provider shim failed (code {code})")
    } else {
        format!("{text} (code {code})")
    }
}

/// Current File Provider domain registration status.
#[must_use]
pub fn status() -> DomainStatus {
    match state() {
        State::Loaded(runtime) => interpret_status(runtime.status()),
        State::Unavailable(reason) => DomainStatus::Unavailable(reason.clone()),
        State::Failed(error) => DomainStatus::Failed(error.clone()),
    }
}

/// Register the Limnium File Provider domain (idempotent — an existing
/// domain with the same identifier is a success).
///
/// # Errors
///
/// Returns a human-readable error when the shim is unavailable (dev build
/// or non-macOS) or the shim reports a File Provider failure.
pub fn add_domain() -> Result<(), String> {
    match state() {
        State::Loaded(runtime) => runtime.add(),
        State::Unavailable(reason) => Err(format!("Finder integration is unavailable: {reason}")),
        State::Failed(error) => Err(format!("Finder integration failed: {error}")),
    }
}

/// Remove the Limnium File Provider domain. Removing an absent domain is a
/// success.
///
/// # Errors
///
/// Returns a human-readable error when the shim is unavailable (dev build
/// or non-macOS) or the shim reports a File Provider failure.
pub fn remove_domain() -> Result<(), String> {
    match state() {
        State::Loaded(runtime) => runtime.remove(),
        State::Unavailable(reason) => Err(format!("Finder integration is unavailable: {reason}")),
        State::Failed(error) => Err(format!("Finder integration failed: {error}")),
    }
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::unused_self, clippy::unnecessary_wraps)]
mod imp {
    use std::path::Path;

    /// Stub for non-macOS builds: Finder integration is macOS-only.
    pub(crate) struct DomainRuntime;

    impl DomainRuntime {
        pub(crate) fn load(_shim_path: &Path) -> Result<Self, String> {
            Err("Finder integration is only supported on macOS".to_string())
        }

        pub(crate) fn status(&self) -> Result<bool, String> {
            Err("Finder integration is only supported on macOS".to_string())
        }

        pub(crate) fn add(&self) -> Result<(), String> {
            Err("Finder integration is only supported on macOS".to_string())
        }

        pub(crate) fn remove(&self) -> Result<(), String> {
            Err("Finder integration is only supported on macOS".to_string())
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{c_char, CString};
    use std::path::Path;

    use super::{ffi, DOMAIN_DISPLAY_NAME, DOMAIN_ID};

    /// Handle to the loaded File Provider domain shim. Cheap to hold for the
    /// process lifetime; the underlying `dlopen` handle is intentionally
    /// never closed.
    pub(crate) struct DomainRuntime {
        symbols: ffi::Symbols,
    }

    impl DomainRuntime {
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

        pub(crate) fn status(&self) -> Result<bool, String> {
            let identifier = c_string_literal(DOMAIN_ID, "domain identifier")?;
            let mut buffer = [0u8; ffi::ERROR_BUFFER_SIZE];
            let code = (self.symbols.status)(
                identifier.as_ptr(),
                buffer.as_mut_ptr().cast::<c_char>(),
                buffer.len(),
            );
            match code {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(super::format_shim_error(&buffer, code)),
            }
        }

        pub(crate) fn add(&self) -> Result<(), String> {
            let identifier = c_string_literal(DOMAIN_ID, "domain identifier")?;
            let display_name = c_string_literal(DOMAIN_DISPLAY_NAME, "display name")?;
            let mut buffer = [0u8; ffi::ERROR_BUFFER_SIZE];
            let code = (self.symbols.add)(
                identifier.as_ptr(),
                display_name.as_ptr(),
                buffer.as_mut_ptr().cast::<c_char>(),
                buffer.len(),
            );
            if code == 0 {
                Ok(())
            } else {
                Err(super::format_shim_error(&buffer, code))
            }
        }

        pub(crate) fn remove(&self) -> Result<(), String> {
            let identifier = c_string_literal(DOMAIN_ID, "domain identifier")?;
            let mut buffer = [0u8; ffi::ERROR_BUFFER_SIZE];
            let code = (self.symbols.remove)(
                identifier.as_ptr(),
                buffer.as_mut_ptr().cast::<c_char>(),
                buffer.len(),
            );
            if code == 0 {
                Ok(())
            } else {
                Err(super::format_shim_error(&buffer, code))
            }
        }
    }

    fn c_string_literal(text: &str, what: &str) -> Result<CString, String> {
        CString::new(text).map_err(|_| format!("{what} contains a NUL byte"))
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod ffi {
    // SAFETY-REVIEWED: this module is the app's single boundary to macOS's
    // dynamic loader for the File Provider domain shim. Every `unsafe`
    // block below is a thin wrapper around `dlopen(3)` / `dlsym(3)` /
    // `CStr` with pointer validity documented at each call site. The
    // resolved function pointers target the fixed C ABI declared by
    // `packaging/macos/fileprovider/LimniumFileProviderDomain.h`; the
    // shim blocks on FileProvider completion handlers with a bounded
    // timeout and never touches the vault or the daemon.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;

    /// Size of the error buffer passed to the shim's C entry points.
    pub(super) const ERROR_BUFFER_SIZE: usize = 1024;

    type FnAbi = extern "C" fn() -> c_int;
    type FnStatus = extern "C" fn(*const c_char, *mut c_char, usize) -> c_int;
    type FnAdd = extern "C" fn(*const c_char, *const c_char, *mut c_char, usize) -> c_int;
    type FnRemove = extern "C" fn(*const c_char, *mut c_char, usize) -> c_int;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        pub(super) status: FnStatus,
        pub(super) add: FnAdd,
        pub(super) remove: FnRemove,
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

        let abi: FnAbi = resolve(handle, "limnium_fp_domain_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumFileProviderDomain ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }

        Ok(Symbols {
            status: resolve(handle, "limnium_fp_domain_status")?,
            add: resolve(handle, "limnium_fp_domain_add")?,
            remove: resolve(handle, "limnium_fp_domain_remove")?,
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
        // `limnium_fp_domain_*` C functions from the shim, whose signature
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

    /// Copy a NUL-terminated string returned by the loader.
    fn c_string(pointer: *const c_char) -> String {
        if pointer.is_null() {
            return String::new();
        }
        // SAFETY: `pointer` is a NUL-terminated string returned by
        // `dlerror`; it is copied immediately.
        unsafe { CStr::from_ptr(pointer).to_string_lossy().into_owned() }
    }
}

pub(crate) use imp::DomainRuntime;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_summaries_describe_registration_states() {
        assert!(DomainStatus::Registered
            .summary()
            .contains("Finder browsing enabled"));
        assert!(DomainStatus::Registered.is_registered());
        assert!(!DomainStatus::NotRegistered.is_registered());
        assert!(DomainStatus::NotRegistered
            .summary()
            .contains("not enabled"));
        let unavailable = DomainStatus::Unavailable("no shim".to_string());
        assert!(!unavailable.is_registered());
        assert!(unavailable.summary().contains("no shim"));
        let failed = DomainStatus::Failed("boom".to_string());
        assert!(!failed.is_registered());
        assert!(failed.summary().contains("boom"));
    }

    #[test]
    fn interpret_status_maps_shim_outcomes() {
        assert_eq!(interpret_status(Ok(true)), DomainStatus::Registered);
        assert_eq!(interpret_status(Ok(false)), DomainStatus::NotRegistered);
        assert_eq!(
            interpret_status(Err("denied".to_string())),
            DomainStatus::Failed("denied".to_string())
        );
    }

    #[test]
    fn shim_errors_are_bounded_and_trimmed() {
        let mut buffer = [0u8; 32];
        buffer[..9].copy_from_slice(b"denied !\0");
        assert_eq!(format_shim_error(&buffer, -3), "denied ! (code -3)");
        let empty = [0u8; 32];
        assert_eq!(
            format_shim_error(&empty, -2),
            "File Provider shim failed (code -2)"
        );
        let full = [b'x'; 32];
        assert!(format_shim_error(&full, -1).starts_with("xxxxxxxx"));
    }

    #[test]
    fn missing_shim_degrades_gracefully() {
        // Cargo tests never ship a Contents/Frameworks shim next to the
        // test binary, so the runtime reports unavailable/failed and never
        // calls the real File Provider APIs.
        let status = status();
        assert!(!status.is_registered());
        assert!(
            matches!(
                status,
                DomainStatus::Unavailable(_) | DomainStatus::Failed(_)
            ),
            "unexpected status: {status:?}"
        );
        let error = add_domain().expect_err("no bundled shim in tests");
        assert!(
            error.contains("unavailable") || error.contains("failed"),
            "unexpected add error: {error}"
        );
        let error = remove_domain().expect_err("no bundled shim in tests");
        assert!(
            error.contains("unavailable") || error.contains("failed"),
            "unexpected remove error: {error}"
        );
    }
}
