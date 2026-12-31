//! macOS Apple Vision OCR backend (#212).
//!
//! Uses `VNRecognizeTextRequest` through the `LimniumOcr.dylib` Swift
//! shim (`packaging/macos/ocr/LimniumOCR.swift`), loaded with `dlopen`
//! so cargo builds have no link-time dependency on `Vision` or
//! `Foundation`. The shim is compiled into `OUT_DIR` by
//! `limnium-core/build.rs` and copied into `Contents/Frameworks/` by
//! `scripts/package-macos-app.sh`.

use std::ffi::CString;
use std::path::PathBuf;
use std::sync::OnceLock;

const SHIM_FILE: &str = "LimniumOcr.dylib";
const RETURN_UNAVAILABLE: i32 = 1;
const RETURN_BUFFER_TOO_SMALL: i32 = 4;
const ERROR_BUFFER_LEN: usize = 512;
const INITIAL_TEXT_CAPACITY: usize = 64 * 1024;

static SHIM: OnceLock<Result<ffi::Symbols, String>> = OnceLock::new();

fn shim_path() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("LIMNIUM_OCR_SHIM") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join("..").join("Frameworks").join(SHIM_FILE);
            if bundled.is_file() {
                return Some(bundled);
            }
            let sibling = dir.join(SHIM_FILE);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let built = PathBuf::from(concat!(env!("OUT_DIR"), "/").to_string() + SHIM_FILE);
    built.is_file().then_some(built)
}

fn symbols() -> Result<&'static ffi::Symbols, String> {
    SHIM.get_or_init(|| {
        let Some(path) = shim_path() else {
            return Err(format!(
                "{SHIM_FILE} is not available (build the Swift shim or run the packaged app)"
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

/// True when the shim loads and Vision reports text recognition support.
pub(super) fn available() -> bool {
    symbols().is_ok_and(|symbols| symbols.available() == 1)
}

/// Human-readable reason OCR is unavailable on this host.
pub(super) fn unavailable_reason() -> String {
    match symbols() {
        Err(message) => format!("macOS Vision OCR is unavailable: {message}"),
        Ok(symbols) if symbols.available() != 1 => {
            "macOS Vision text recognition is not available on this system".to_string()
        }
        Ok(_) => "macOS Vision OCR is unavailable".to_string(),
    }
}

/// Recognize text in encoded image bytes, bounded to `max_text_bytes`.
pub(super) fn recognize(image: &[u8], max_text_bytes: usize) -> Result<String, String> {
    let symbols = symbols()?;
    let mut out = vec![0u8; INITIAL_TEXT_CAPACITY.min(max_text_bytes.max(1))];
    let mut out_len = 0usize;
    let mut error = [0u8; ERROR_BUFFER_LEN];
    let mut code = symbols.recognize(image, &mut out, &mut out_len, &mut error);
    if code == RETURN_BUFFER_TOO_SMALL {
        if out_len > max_text_bytes {
            return Err(format!(
                "recognized text is {out_len} bytes (limit {max_text_bytes})"
            ));
        }
        out = vec![0u8; out_len.max(1)];
        code = symbols.recognize(image, &mut out, &mut out_len, &mut error);
    }
    if code != 0 {
        return Err(error_text(code, &error));
    }
    if out_len > out.len() {
        return Err("OCR shim returned an out-of-range byte count".to_string());
    }
    Ok(String::from_utf8_lossy(&out[..out_len]).into_owned())
}

fn error_text(code: i32, message: &[u8]) -> String {
    let detail = String::from_utf8_lossy(message)
        .trim_end_matches('\0')
        .to_string();
    if detail.is_empty() {
        if code == RETURN_UNAVAILABLE {
            "macOS Vision text recognition is unavailable".to_string()
        } else {
            format!("macOS Vision OCR shim returned code {code}")
        }
    } else {
        detail
    }
}

#[allow(unsafe_code)]
mod ffi {
    // SAFETY-REVIEWED: this module is the core crate's single boundary
    // to macOS's dynamic loader for the Vision OCR shim. Every
    // `unsafe` block is a thin wrapper around `dlopen(3)` / `dlsym(3)` /
    // `CStr` with pointer validity documented at each call site. The
    // resolved function pointers target the fixed C ABI declared by
    // `packaging/macos/ocr/LimniumOCR.swift`; the shim reads the
    // caller-owned image buffer and copies UTF-8 text into the
    // caller-owned output buffer, writing a NUL-terminated error message
    // on failure.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;
    const ERROR_BUFFER_LEN: usize = 512;

    type FnAbi = extern "C" fn() -> c_int;
    type FnAvailable = extern "C" fn() -> c_int;
    type FnRecognize =
        extern "C" fn(*const u8, usize, *mut u8, usize, *mut usize, *mut c_char, usize) -> c_int;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        available: FnAvailable,
        recognize: FnRecognize,
    }

    /// Load the shim and resolve its C entry points. The `dlopen`
    /// handle is deliberately leaked: the shim stays loaded for the
    /// process lifetime so the function pointers remain valid.
    pub(super) fn load(path: &CString) -> Result<Symbols, String> {
        // SAFETY: `path` is a valid NUL-terminated C string. `dlopen`
        // returns a handle or null; on null we read the loader error.
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() {
            return Err(match last_loader_error() {
                Some(message) => format!("dlopen failed: {message}"),
                None => "dlopen failed".to_string(),
            });
        }
        let abi: FnAbi = resolve(handle, "limnium_ocr_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumOcr ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }
        Ok(Symbols {
            available: resolve(handle, "limnium_ocr_available")?,
            recognize: resolve(handle, "limnium_ocr_recognize")?,
        })
    }

    fn resolve<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
        let c_name = CString::new(name).map_err(|_| format!("invalid symbol name {name}"))?;
        // SAFETY: `handle` is a live handle from `dlopen`; `c_name` is
        // NUL-terminated. `dlsym` returns the symbol address or null.
        let pointer = unsafe { dlsym(handle, c_name.as_ptr()) };
        if pointer.is_null() {
            return Err(match last_loader_error() {
                Some(message) => format!("missing symbol {name}: {message}"),
                None => format!("missing symbol {name}"),
            });
        }
        // SAFETY: the requested symbol is one of the fixed
        // `limnium_ocr_*` C functions whose signature matches `T` at
        // each call site (pointer and function pointers are
        // pointer-sized on macOS).
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&pointer) })
    }

    fn last_loader_error() -> Option<String> {
        // SAFETY: `dlerror` returns a thread-local NUL-terminated string
        // or null; the pointer is read immediately and copied.
        let pointer = unsafe { dlerror() };
        if pointer.is_null() {
            None
        } else {
            // SAFETY: non-null implies a valid NUL-terminated C string.
            Some(unsafe { CStr::from_ptr(pointer).to_string_lossy().into_owned() })
        }
    }

    impl Symbols {
        pub(super) fn available(&self) -> i32 {
            (self.available)()
        }

        pub(super) fn recognize(
            &self,
            image: &[u8],
            out: &mut [u8],
            out_len: &mut usize,
            error: &mut [u8; ERROR_BUFFER_LEN],
        ) -> i32 {
            // SAFETY: `image` is readable for its length; `out` is
            // writable for its length; `out_len` and `error` are valid
            // out pointers. The shim reads at most `image.len()` bytes,
            // writes at most `out.len()` bytes and at most
            // `ERROR_BUFFER_LEN - 1` error bytes plus a NUL terminator.
            // The resolved symbol targets the fixed C ABI in
            // packaging/macos/ocr/LimniumOCR.swift.
            (self.recognize)(
                image.as_ptr(),
                image.len(),
                out.as_mut_ptr(),
                out.len(),
                out_len,
                error.as_mut_ptr().cast(),
                ERROR_BUFFER_LEN,
            )
        }
    }
}
