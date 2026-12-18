//! Runtime loader for the bundled Sparkle 2 shim (`LimniumSparkle.dylib`).
//!
//! The shim is compiled from `packaging/macos/sparkle/LimniumSparkle.m` by
//! `scripts/package-macos-app.sh` and embedded in
//! `Limnium.app/Contents/Frameworks/`. It exposes a small C ABI that wraps
//! `SPUStandardUpdaterController` / `SPUUpdater`.
//!
//! The Rust app has no link-time dependency on Sparkle or Objective-C: the
//! shim is loaded with `dlopen()` at startup and every entry point degrades
//! to an `Err` when the library is absent or a symbol is missing. All raw
//! FFI lives in the `ffi` module below (the only place in the app that
//! permits `unsafe`, matching the workspace lint's audited-allow policy).

#[cfg(not(target_os = "macos"))]
#[allow(clippy::unused_self)]
mod imp {
    use std::path::Path;

    /// Stub for non-macOS builds: the Sparkle shim only exists on macOS.
    pub(crate) struct SparkleRuntime;

    impl SparkleRuntime {
        pub(crate) fn load(_shim_path: &Path) -> Result<Self, String> {
            Err("Sparkle updater runtime is only supported on macOS".to_string())
        }

        pub(crate) fn start(&self) -> Result<(), String> {
            Err("Sparkle updater runtime is only supported on macOS".to_string())
        }

        pub(crate) fn request_check(&self) -> Result<(), String> {
            Err("Sparkle updater runtime is only supported on macOS".to_string())
        }

        pub(crate) fn set_automatic_checks(&self, _enabled: bool) -> Result<(), String> {
            Err("Sparkle updater runtime is only supported on macOS".to_string())
        }

        pub(crate) fn automatic_checks(&self) -> Result<bool, String> {
            Err("Sparkle updater runtime is only supported on macOS".to_string())
        }

        pub(crate) fn check_interval(&self) -> Result<f64, String> {
            Err("Sparkle updater runtime is only supported on macOS".to_string())
        }

        pub(crate) fn version(&self) -> String {
            String::new()
        }

        pub(crate) fn feed_url(&self) -> String {
            String::new()
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::path::Path;

    use super::ffi;

    /// Handle to the loaded Sparkle shim. Cheap to hold for the process
    /// lifetime; the underlying `dlopen` handle is intentionally never
    /// closed.
    pub(crate) struct SparkleRuntime {
        symbols: ffi::Symbols,
    }

    impl SparkleRuntime {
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

        pub(crate) fn start(&self) -> Result<(), String> {
            let code = (self.symbols.start)();
            match code {
                0 | 1 => Ok(()),
                _ => Err(self.error_for("Sparkle failed to start", code)),
            }
        }

        pub(crate) fn request_check(&self) -> Result<(), String> {
            let code = (self.symbols.check)();
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("Sparkle check failed", code))
            }
        }

        pub(crate) fn set_automatic_checks(&self, enabled: bool) -> Result<(), String> {
            let code = (self.symbols.set_auto)(i32::from(enabled));
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("Sparkle automatic-checks update failed", code))
            }
        }

        pub(crate) fn automatic_checks(&self) -> Result<bool, String> {
            match (self.symbols.get_auto)() {
                0 => Ok(false),
                1 => Ok(true),
                code => Err(self.error_for("Sparkle automatic-checks query failed", code)),
            }
        }

        pub(crate) fn check_interval(&self) -> Result<f64, String> {
            let seconds = (self.symbols.interval)();
            if seconds >= 0.0 {
                Ok(seconds)
            } else {
                Err(self.error_for(
                    "Sparkle check-interval query failed",
                    seconds.round() as i32,
                ))
            }
        }

        pub(crate) fn version(&self) -> String {
            ffi::c_string((self.symbols.version)())
        }

        pub(crate) fn feed_url(&self) -> String {
            ffi::c_string((self.symbols.feed_url)())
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
    // dynamic loader. Every `unsafe` block below is a thin wrapper around
    // `dlopen(3)` / `dlsym(3)` / `CStr` with the pointer validity documented
    // at each call site. The resolved function pointers target the fixed
    // C ABI declared by `packaging/macos/sparkle/LimniumSparkle.m`; callers
    // in `imp` invoke them on the main thread, where Sparkle requires all
    // of its objects to be used.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;

    type FnStart = extern "C" fn() -> c_int;
    type FnCheck = extern "C" fn() -> c_int;
    type FnSetAuto = extern "C" fn(c_int) -> c_int;
    type FnGetAuto = extern "C" fn() -> c_int;
    type FnInterval = extern "C" fn() -> f64;
    type FnVersion = extern "C" fn() -> *const c_char;
    type FnFeedUrl = extern "C" fn() -> *const c_char;
    type FnLastError = extern "C" fn() -> *const c_char;
    type FnAbi = extern "C" fn() -> c_int;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        pub(super) start: FnStart,
        pub(super) check: FnCheck,
        pub(super) set_auto: FnSetAuto,
        pub(super) get_auto: FnGetAuto,
        pub(super) interval: FnInterval,
        pub(super) version: FnVersion,
        pub(super) feed_url: FnFeedUrl,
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

        let abi: FnAbi = resolve(handle, "limnium_sparkle_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumSparkle ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }

        Ok(Symbols {
            start: resolve(handle, "limnium_sparkle_start")?,
            check: resolve(handle, "limnium_sparkle_check_for_updates")?,
            set_auto: resolve(handle, "limnium_sparkle_set_automatic_checks")?,
            get_auto: resolve(handle, "limnium_sparkle_automatic_checks")?,
            interval: resolve(handle, "limnium_sparkle_check_interval")?,
            version: resolve(handle, "limnium_sparkle_version")?,
            feed_url: resolve(handle, "limnium_sparkle_feed_url")?,
            last_error: resolve(handle, "limnium_sparkle_last_error")?,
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
        // SAFETY: the requested symbol is one of the fixed `limnium_sparkle_*`
        // C functions from the shim, whose signature matches `T` at each
        // call site in `imp` (same ABI; pointers and function pointers are
        // pointer-sized on macOS).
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

pub(crate) use imp::SparkleRuntime;
