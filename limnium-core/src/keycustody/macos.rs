//! macOS Secure Enclave key custody backend (#204).
//!
//! Uses `CryptoKit`'s `SecureEnclave.P256.KeyAgreement` through the
//! `LimniumEnclave.dylib` Swift shim
//! (`packaging/macos/enclave/LimniumEnclave.swift`), loaded with
//! `dlopen` so cargo builds have no link-time dependency on `CryptoKit`
//! or `Security.framework`. The shim is built next to cargo test/CLI
//! binaries by `limnium-core/build.rs` (`OUT_DIR`) and copied into
//! `Contents/Frameworks/` by `scripts/package-macos-app.sh`.
//!
//! The P-256 private key is non-exportable (Secure Enclave token): the
//! only persisted material is `CryptoKit`'s opaque `dataRepresentation`,
//! which is bound to this device's Secure Enclave and stored in
//! `keys/state.json` as the custody key blob.

use std::ffi::CString;
use std::path::PathBuf;
use std::sync::OnceLock;

use super::{
    CustodyError, HardwareKey, HardwareKeyBackend, HardwareProvider, P256_PUBLIC_KEY_LEN,
    SHARED_SECRET_LEN,
};

const SHIM_FILE: &str = "LimniumEnclave.dylib";
const RETURN_UNAVAILABLE: i32 = 1;
const RETURN_BUFFER_TOO_SMALL: i32 = 4;
const INITIAL_BLOB_CAPACITY: usize = 4096;
const ERROR_BUFFER_LEN: usize = 512;

static SHIM: OnceLock<Result<ffi::Symbols, String>> = OnceLock::new();

fn shim_path() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("LIMNIUM_ENCLAVE_SHIM") {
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

fn symbols() -> Result<&'static ffi::Symbols, CustodyError> {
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
    .map_err(|message| {
        CustodyError::Unavailable(format!("macOS Secure Enclave is unavailable: {message}"))
    })
}

/// macOS Secure Enclave backend.
pub struct EnclaveBackend {
    symbols: &'static ffi::Symbols,
}

impl EnclaveBackend {
    /// Load the Secure Enclave shim.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unavailable`] when the shim is missing or cannot
    /// be loaded.
    pub fn new() -> Result<Self, CustodyError> {
        Ok(Self {
            symbols: symbols()?,
        })
    }

    fn error_text(code: i32, message: &[u8]) -> CustodyError {
        let detail = String::from_utf8_lossy(message)
            .trim_end_matches('\0')
            .to_string();
        let detail = if detail.is_empty() {
            format!("Secure Enclave shim returned code {code}")
        } else {
            detail
        };
        if code == RETURN_UNAVAILABLE {
            CustodyError::Unavailable(detail)
        } else {
            CustodyError::Backend(detail)
        }
    }
}

impl HardwareKeyBackend for EnclaveBackend {
    fn provider(&self) -> HardwareProvider {
        HardwareProvider::Enclave
    }

    fn check_available(&self) -> Result<(), CustodyError> {
        if self.symbols.available() == 1 {
            Ok(())
        } else {
            Err(CustodyError::Unavailable(
                "Secure Enclave is not available on this device".to_string(),
            ))
        }
    }

    fn create_key(&self, label: &str) -> Result<HardwareKey, CustodyError> {
        let mut blob = vec![0u8; INITIAL_BLOB_CAPACITY];
        let mut blob_len = 0usize;
        let mut public_key = vec![0u8; P256_PUBLIC_KEY_LEN];
        let mut error = [0u8; ERROR_BUFFER_LEN];
        let mut code = self
            .symbols
            .create(&mut blob, &mut blob_len, &mut public_key, &mut error);
        if code == RETURN_BUFFER_TOO_SMALL && blob_len > blob.len() {
            blob = vec![0u8; blob_len];
            code = self
                .symbols
                .create(&mut blob, &mut blob_len, &mut public_key, &mut error);
        }
        if code != 0 {
            return Err(Self::error_text(code, &error));
        }
        if blob_len == 0 || blob_len > blob.len() || public_key.len() != P256_PUBLIC_KEY_LEN {
            return Err(CustodyError::Backend(
                "Secure Enclave shim returned a malformed key".to_string(),
            ));
        }
        blob.truncate(blob_len);
        Ok(HardwareKey {
            reference: format!("enclave:{label}"),
            public_key,
            key_blob: Some(blob),
        })
    }

    fn ecdh(&self, key: &HardwareKey, peer_public: &[u8]) -> Result<[u8; 32], CustodyError> {
        let blob = key.key_blob.as_deref().ok_or_else(|| {
            CustodyError::Corrupt("Secure Enclave custody key has no key blob".to_string())
        })?;
        if peer_public.len() != P256_PUBLIC_KEY_LEN || peer_public[0] != 0x04 {
            return Err(CustodyError::Corrupt(format!(
                "peer P-256 public key must be {P256_PUBLIC_KEY_LEN}-byte uncompressed SEC1"
            )));
        }
        let mut shared = [0u8; SHARED_SECRET_LEN];
        let mut error = [0u8; ERROR_BUFFER_LEN];
        let code = self
            .symbols
            .ecdh(blob, peer_public, &mut shared, &mut error);
        if code != 0 {
            return Err(Self::error_text(code, &error));
        }
        Ok(shared)
    }

    fn delete_key(&self, _key: &HardwareKey) -> Result<(), CustodyError> {
        // The Secure Enclave key exists only as the opaque
        // `dataRepresentation` blob in the vault's custody record;
        // clearing that record on unbind removes every reference.
        Ok(())
    }
}

#[allow(unsafe_code)]
mod ffi {
    // SAFETY-REVIEWED: this module is the core crate's single boundary
    // to macOS's dynamic loader for the Secure Enclave shim. Every
    // `unsafe` block is a thin wrapper around `dlopen(3)` / `dlsym(3)` /
    // `CStr` with pointer validity documented at each call site. The
    // resolved function pointers target the fixed C ABI declared by
    // `packaging/macos/enclave/LimniumEnclave.swift`; the shim copies
    // into caller-owned buffers and writes a NUL-terminated error
    // message on failure.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;
    const ERROR_BUFFER_LEN: usize = 512;

    type FnAbi = extern "C" fn() -> c_int;
    type FnAvailable = extern "C" fn() -> c_int;
    type FnCreate =
        extern "C" fn(*mut u8, usize, *mut usize, *mut u8, usize, *mut c_char, usize) -> c_int;
    type FnEcdh =
        extern "C" fn(*const u8, usize, *const u8, usize, *mut u8, *mut c_char, usize) -> c_int;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        available: FnAvailable,
        create: FnCreate,
        ecdh: FnEcdh,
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
        let abi: FnAbi = resolve(handle, "limnium_enclave_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumEnclave ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }
        Ok(Symbols {
            available: resolve(handle, "limnium_enclave_available")?,
            create: resolve(handle, "limnium_enclave_create")?,
            ecdh: resolve(handle, "limnium_enclave_ecdh")?,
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
        // `limnium_enclave_*` C functions whose signature matches `T`
        // at each call site (pointer and function pointers are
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

        pub(super) fn create(
            &self,
            blob: &mut [u8],
            blob_len: &mut usize,
            public_key: &mut [u8],
            error: &mut [u8; ERROR_BUFFER_LEN],
        ) -> i32 {
            // SAFETY: all buffers are valid for the lengths passed; the
            // shim writes at most `blob.len()` / `public_key.len()`
            // bytes and at most `ERROR_BUFFER_LEN - 1` error bytes plus
            // a NUL terminator. The resolved symbol targets the fixed
            // C ABI in packaging/macos/enclave/LimniumEnclave.swift.
            (self.create)(
                blob.as_mut_ptr(),
                blob.len(),
                blob_len,
                public_key.as_mut_ptr(),
                public_key.len(),
                error.as_mut_ptr().cast(),
                ERROR_BUFFER_LEN,
            )
        }

        pub(super) fn ecdh(
            &self,
            blob: &[u8],
            peer_public: &[u8],
            shared: &mut [u8; 32],
            error: &mut [u8; ERROR_BUFFER_LEN],
        ) -> i32 {
            // SAFETY: `blob`/`peer_public` are readable for their
            // lengths; `shared` is a 32-byte out buffer; `error` is a
            // 512-byte out buffer. The resolved symbol targets the
            // fixed C ABI in packaging/macos/enclave/LimniumEnclave.swift.
            (self.ecdh)(
                blob.as_ptr(),
                blob.len(),
                peer_public.as_ptr(),
                peer_public.len(),
                shared.as_mut_ptr(),
                error.as_mut_ptr().cast(),
                ERROR_BUFFER_LEN,
            )
        }
    }
}
