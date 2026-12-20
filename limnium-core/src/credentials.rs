//! Credential references and OS keychain backends.
//!
//! Secrets are never stored in vault metadata (`providers.json`, `ai.json`,
//! `targets.json`, `policy.json`, `daemon.json`). Configuration stores only a
//! *credential reference*:
//!
//! * `env:VAR` — read the value from an environment variable.
//! * `file:PATH` — read the value from a file (the resolved value is trimmed).
//! * `keychain:SERVICE/ACCOUNT` — read a generic-password entry from the OS
//!   keychain.
//!
//! References are validated by [`CredentialRef::parse`]: raw secret values and
//! malformed/ambiguous references are refused. Resolved values are wrapped in
//! [`SecretString`], whose `Debug` and `Display` output is `<redacted>`;
//! error messages name references, variables, paths, and platform status
//! codes only — never a secret value.
//!
//! # Platform keychain backends
//!
//! * **macOS** — the user's login Keychain through
//!   `packaging/macos/keychain/LimniumKeychain.m` (`Security.framework`
//!   `SecItemCopyMatching` / `SecItemAdd` / `SecItemUpdate` /
//!   `SecItemDelete` for generic passwords), compiled into
//!   `Contents/Frameworks/LimniumKeychain.dylib` and loaded at runtime with
//!   `dlopen()` (so cargo builds and tests have no link-time dependency on
//!   Security.framework). The shim is embedded next to the `Limnium` app and
//!   the bundled `limnium`/`limniumd` helpers.
//! * **Linux** — the freedesktop.org Secret Service
//!   (`org.freedesktop.secrets`) over the session D-Bus using `zbus` 5
//!   (pure Rust). Items are stored in the default collection with attributes
//!   `service` and `account`. When no session bus or Secret Service provider
//!   is running, resolution fails with a clear unavailable error — there is
//!   no plaintext fallback.
//! * **Windows** — the Credential Manager (`CredReadW` / `CredWriteW` /
//!   `CredDeleteW`) for generic credentials whose target name is
//!   `limnium:SERVICE/ACCOUNT` and whose user name is `ACCOUNT`.
//! * **Other platforms** — return an explicit unavailable error.
//!
//! Tests never touch a real OS keychain: every path is exercised through
//! [`resolve_reference_with`], [`store_with_backend`], and
//! [`delete_with_backend`] with [`MemoryKeychain`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Prefix for an environment-variable credential reference.
pub const CREDENTIAL_REF_ENV_PREFIX: &str = "env:";
/// Prefix for a file credential reference.
pub const CREDENTIAL_REF_FILE_PREFIX: &str = "file:";
/// Prefix for an OS-keychain credential reference.
pub const CREDENTIAL_REF_KEYCHAIN_PREFIX: &str = "keychain:";
/// File name of the macOS Keychain shim embedded in `Contents/Frameworks/`.
pub const KEYCHAIN_SHIM_FILE: &str = "LimniumKeychain.dylib";

/// A parsed credential reference. Contains only non-secret locators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialRef {
    /// `env:VAR` — environment variable `name`.
    Env {
        /// Environment variable name.
        name: String,
    },
    /// `file:PATH` — file whose trimmed contents are the secret.
    File {
        /// Path to read the secret from.
        path: PathBuf,
    },
    /// `keychain:SERVICE/ACCOUNT` — OS keychain generic-password entry.
    Keychain {
        /// Service (or target) name.
        service: String,
        /// Account name.
        account: String,
    },
}

impl fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Env { name } => write!(f, "{CREDENTIAL_REF_ENV_PREFIX}{name}"),
            Self::File { path } => {
                write!(f, "{CREDENTIAL_REF_FILE_PREFIX}{}", path.display())
            }
            Self::Keychain { service, account } => {
                write!(f, "{CREDENTIAL_REF_KEYCHAIN_PREFIX}{service}/{account}")
            }
        }
    }
}

impl CredentialRef {
    /// Parse and validate a credential reference.
    ///
    /// Accepted forms (after trimming surrounding whitespace):
    /// `env:VAR` (ASCII letters, digits, `_`; no leading digit),
    /// `file:PATH` (non-empty path), and `keychain:SERVICE/ACCOUNT`
    /// (both parts non-empty, no `/`, no control characters, no
    /// leading/trailing whitespace). Anything else — including raw secret
    /// values and unknown schemes — is refused.
    pub fn parse(reference: &str) -> Result<Self, CredentialError> {
        let trimmed = reference.trim();
        if trimmed.is_empty() {
            return Err(CredentialError::Invalid(
                "credential reference is empty (expected env:NAME, file:PATH, or \
                 keychain:SERVICE/ACCOUNT)"
                    .to_string(),
            ));
        }
        if let Some(name) = trimmed.strip_prefix(CREDENTIAL_REF_ENV_PREFIX) {
            if valid_env_name(name) {
                return Ok(Self::Env {
                    name: name.to_string(),
                });
            }
            return Err(CredentialError::Invalid(format!(
                "invalid env credential reference `{trimmed}` (expected env:NAME)"
            )));
        }
        if let Some(path) = trimmed.strip_prefix(CREDENTIAL_REF_FILE_PREFIX) {
            if !path.trim().is_empty() {
                return Ok(Self::File {
                    path: PathBuf::from(path),
                });
            }
            return Err(CredentialError::Invalid(format!(
                "invalid file credential reference `{trimmed}` (expected file:PATH)"
            )));
        }
        if let Some(rest) = trimmed.strip_prefix(CREDENTIAL_REF_KEYCHAIN_PREFIX) {
            let Some((service, account)) = rest.split_once('/') else {
                return Err(keychain_error(trimmed));
            };
            if !valid_keychain_part(service)
                || !valid_keychain_part(account)
                || account.contains('/')
            {
                return Err(keychain_error(trimmed));
            }
            return Ok(Self::Keychain {
                service: service.to_string(),
                account: account.to_string(),
            });
        }
        Err(CredentialError::Invalid(
            "credential reference must be `env:NAME`, `file:PATH`, or \
             `keychain:SERVICE/ACCOUNT` — never a secret value"
                .to_string(),
        ))
    }

    /// Parse a credential *slot* value: an explicit reference (`env:`,
    /// `file:`, `keychain:`) or a legacy bare environment variable name.
    ///
    /// Used by S3/WebDAV credential fields whose historical values were
    /// bare environment variable names. Raw secrets with characters outside
    /// an environment variable name are refused.
    pub fn parse_slot(value: &str) -> Result<Self, CredentialError> {
        let trimmed = value.trim();
        if trimmed.starts_with(CREDENTIAL_REF_ENV_PREFIX)
            || trimmed.starts_with(CREDENTIAL_REF_FILE_PREFIX)
            || trimmed.starts_with(CREDENTIAL_REF_KEYCHAIN_PREFIX)
        {
            return Self::parse(trimmed);
        }
        if valid_env_name(trimmed) {
            return Ok(Self::Env {
                name: trimmed.to_string(),
            });
        }
        Err(CredentialError::Invalid(
            "invalid credential reference or environment variable name (expected env:VAR, \
             file:PATH, keychain:SERVICE/ACCOUNT, or a bare environment variable name — \
             never a secret value)"
                .to_string(),
        ))
    }

    /// The keychain `(service, account)` pair, when this is a keychain ref.
    #[must_use]
    pub fn keychain_parts(&self) -> Option<(&str, &str)> {
        match self {
            Self::Keychain { service, account } => Some((service, account)),
            _ => None,
        }
    }
}

fn keychain_error(reference: &str) -> CredentialError {
    CredentialError::Invalid(format!(
        "invalid keychain credential reference `{reference}` (expected \
         keychain:SERVICE/ACCOUNT with no '/' in either part)"
    ))
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

fn valid_keychain_part(part: &str) -> bool {
    !part.is_empty()
        && part.trim() == part
        && !part
            .chars()
            .any(|c| c.is_control() || c == '\0' || c == '/')
}

/// Validate a credential reference (without resolving it).
pub fn validate_reference(reference: &str) -> Result<(), CredentialError> {
    CredentialRef::parse(reference).map(|_| ())
}

/// Validate a credential slot (explicit reference or bare env var name).
pub fn validate_slot(value: &str) -> Result<(), CredentialError> {
    CredentialRef::parse_slot(value).map(|_| ())
}

/// Build a `keychain:SERVICE/ACCOUNT` reference from validated parts.
pub fn keychain_ref(service: &str, account: &str) -> Result<String, CredentialError> {
    let reference = format!("{CREDENTIAL_REF_KEYCHAIN_PREFIX}{service}/{account}");
    CredentialRef::parse(&reference).map(|_| reference)
}

/// A secret value whose `Debug` and `Display` output is `<redacted>`.
///
/// Call [`SecretString::expose`] only at the point where the secret is
/// handed to the transport that needs it.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a resolved secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Borrow the raw secret value.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Credential reference/resolution errors. Messages never include secret
/// values (references, environment variable names, paths, and OS status
/// details only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialError {
    /// The reference syntax is invalid (raw secrets are refused).
    Invalid(String),
    /// The referenced environment variable is not set.
    Unset(String),
    /// The referenced file cannot be read.
    Unreadable(String),
    /// The reference resolved to an empty value.
    Empty(String),
    /// The referenced keychain entry does not exist.
    NotFound(String),
    /// No usable OS keychain backend is available (or the entry is locked).
    Unavailable(String),
    /// The platform keychain backend failed.
    Backend(String),
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message)
            | Self::Unset(message)
            | Self::Unreadable(message)
            | Self::Empty(message)
            | Self::NotFound(message)
            | Self::Unavailable(message)
            | Self::Backend(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CredentialError {}

/// Pluggable OS keychain backend. The production implementation is
/// [`SystemKeychain`]; tests inject [`MemoryKeychain`] or a failing stub.
pub trait KeychainBackend: Send + Sync {
    /// Look up a generic-password entry. `Ok(None)` means "not found";
    /// `Err` carries unavailability/backend failures.
    fn get(&self, service: &str, account: &str) -> Result<Option<SecretString>, CredentialError>;
    /// Store (create or replace) a generic-password entry.
    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), CredentialError>;
    /// Delete an entry, returning whether one existed.
    fn delete(&self, service: &str, account: &str) -> Result<bool, CredentialError>;
}

/// The platform keychain backend (macOS Keychain, Linux Secret Service,
/// Windows Credential Manager; explicit unavailable error elsewhere).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemKeychain;

impl KeychainBackend for SystemKeychain {
    fn get(&self, service: &str, account: &str) -> Result<Option<SecretString>, CredentialError> {
        platform::get(service, account)
    }

    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), CredentialError> {
        platform::set(service, account, secret)
    }

    fn delete(&self, service: &str, account: &str) -> Result<bool, CredentialError> {
        platform::delete(service, account)
    }
}

/// In-memory keychain backend for tests (never persisted, never wired to
/// configuration). Its `Debug` output lists keys only, never secret values.
#[derive(Default)]
pub struct MemoryKeychain {
    entries: Mutex<std::collections::BTreeMap<(String, String), String>>,
}

impl fmt::Debug for MemoryKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<(String, String)> = self
            .entries
            .lock()
            .map(|entries| entries.keys().cloned().collect())
            .unwrap_or_default();
        f.debug_struct("MemoryKeychain")
            .field("keys", &keys)
            .finish()
    }
}

impl MemoryKeychain {
    /// Empty in-memory backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// In-memory backend preloaded with one entry.
    #[must_use]
    pub fn with_entry(service: &str, account: &str, secret: &str) -> Self {
        let backend = Self::new();
        let _ = backend.set(service, account, secret);
        backend
    }
}

impl KeychainBackend for MemoryKeychain {
    fn get(&self, service: &str, account: &str) -> Result<Option<SecretString>, CredentialError> {
        let entries = self.entries.lock().map_err(|_| {
            CredentialError::Backend("in-memory keychain lock poisoned".to_string())
        })?;
        Ok(entries
            .get(&(service.to_string(), account.to_string()))
            .map(|value| SecretString::new(value.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), CredentialError> {
        let mut entries = self.entries.lock().map_err(|_| {
            CredentialError::Backend("in-memory keychain lock poisoned".to_string())
        })?;
        entries.insert(
            (service.to_string(), account.to_string()),
            secret.to_string(),
        );
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<bool, CredentialError> {
        let mut entries = self.entries.lock().map_err(|_| {
            CredentialError::Backend("in-memory keychain lock poisoned".to_string())
        })?;
        Ok(entries
            .remove(&(service.to_string(), account.to_string()))
            .is_some())
    }
}

/// Resolve a credential reference through the system backends
/// (`std::env::var`, `std::fs::read_to_string`, [`SystemKeychain`]).
pub fn resolve_reference(reference: &str) -> Result<SecretString, CredentialError> {
    resolve_reference_with(
        reference,
        &SystemKeychain,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
}

/// Resolve a credential reference with injectable environment, file, and
/// keychain backends (used by tests and by wrappers that forward an
/// injected backend).
pub fn resolve_reference_with(
    reference: &str,
    backend: &dyn KeychainBackend,
    env_lookup: impl Fn(&str) -> Option<String>,
    read_file: impl Fn(&Path) -> std::io::Result<String>,
) -> Result<SecretString, CredentialError> {
    let parsed = CredentialRef::parse(reference)?;
    let raw = match parsed {
        CredentialRef::Env { name } => env_lookup(&name).ok_or_else(|| {
            CredentialError::Unset(format!(
                "credential reference env:{name} is not set in the environment"
            ))
        })?,
        CredentialRef::File { path } => read_file(&path).map_err(|error| {
            CredentialError::Unreadable(format!(
                "credential reference file:{} is unreadable: {error}",
                path.display()
            ))
        })?,
        CredentialRef::Keychain { service, account } => {
            let found = backend.get(&service, &account)?;
            let found = found.ok_or_else(|| {
                CredentialError::NotFound(format!(
                    "credential reference keychain:{service}/{account} is not set in the OS \
                     keychain"
                ))
            })?;
            found.expose().to_string()
        }
    };
    let value = raw.trim();
    if value.is_empty() {
        return Err(CredentialError::Empty(format!(
            "credential reference `{}` resolved to an empty secret",
            reference.trim()
        )));
    }
    Ok(SecretString::new(value))
}

/// Resolve a credential slot (`env:VAR`, `file:PATH`,
/// `keychain:SERVICE/ACCOUNT`, or a legacy bare environment variable name).
///
/// For the S3/WebDAV shape, an unset environment variable (bare or `env:`)
/// yields `Ok(None)` so callers can fall back to an INI credentials file;
/// explicit `file:` and `keychain:` references must resolve.
pub fn resolve_slot_with(
    value: &str,
    backend: &dyn KeychainBackend,
    env_lookup: impl Fn(&str) -> Option<String>,
    read_file: impl Fn(&Path) -> std::io::Result<String>,
) -> Result<Option<SecretString>, CredentialError> {
    let parsed = CredentialRef::parse_slot(value)?;
    match parsed {
        CredentialRef::Env { name } => Ok(env_lookup(&name)
            .filter(|value| !value.is_empty())
            .map(SecretString::new)),
        CredentialRef::File { .. } | CredentialRef::Keychain { .. } => {
            resolve_reference_with(value, backend, env_lookup, read_file).map(Some)
        }
    }
}

/// Resolve a credential slot through the system backends.
pub fn resolve_slot(value: &str) -> Result<Option<SecretString>, CredentialError> {
    resolve_slot_with(
        value,
        &SystemKeychain,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
}

/// Store a secret in the OS keychain for a `keychain:SERVICE/ACCOUNT`
/// reference (system backend).
pub fn store_keychain_reference(reference: &str, secret: &str) -> Result<(), CredentialError> {
    store_with_backend(reference, secret, &SystemKeychain)
}

/// Store a secret through an injected keychain backend.
///
/// Only `keychain:SERVICE/ACCOUNT` references are writable; `env:`/`file:`
/// references are read-only and an empty secret is refused.
pub fn store_with_backend(
    reference: &str,
    secret: &str,
    backend: &dyn KeychainBackend,
) -> Result<(), CredentialError> {
    let parsed = CredentialRef::parse(reference)?;
    let (service, account) = parsed.keychain_parts().ok_or_else(|| {
        CredentialError::Invalid(
            "only keychain:SERVICE/ACCOUNT references can be stored in the OS keychain \
             (env: and file: references are read-only)"
                .to_string(),
        )
    })?;
    if secret.trim().is_empty() {
        return Err(CredentialError::Empty(format!(
            "refusing to store an empty secret for {reference}"
        )));
    }
    backend.set(service, account, secret)
}

/// Delete the OS keychain entry for a `keychain:SERVICE/ACCOUNT` reference
/// (system backend). Returns whether an entry was deleted.
pub fn delete_keychain_reference(reference: &str) -> Result<bool, CredentialError> {
    delete_with_backend(reference, &SystemKeychain)
}

/// Delete a keychain entry through an injected keychain backend.
pub fn delete_with_backend(
    reference: &str,
    backend: &dyn KeychainBackend,
) -> Result<bool, CredentialError> {
    let parsed = CredentialRef::parse(reference)?;
    let (service, account) = parsed.keychain_parts().ok_or_else(|| {
        CredentialError::Invalid(
            "only keychain:SERVICE/ACCOUNT references can be deleted from the OS keychain"
                .to_string(),
        )
    })?;
    backend.delete(service, account)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::CString;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use super::{CredentialError, SecretString, KEYCHAIN_SHIM_FILE};

    static SHIM: OnceLock<Result<ffi::Symbols, String>> = OnceLock::new();

    fn shim_path() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let bundled = dir.join("..").join("Frameworks").join(KEYCHAIN_SHIM_FILE);
        if bundled.is_file() {
            return Some(bundled);
        }
        let sibling = dir.join(KEYCHAIN_SHIM_FILE);
        sibling.is_file().then_some(sibling)
    }

    fn symbols() -> Result<&'static ffi::Symbols, CredentialError> {
        SHIM.get_or_init(|| {
            let Some(path) = shim_path() else {
                return Err(format!(
                    "{KEYCHAIN_SHIM_FILE} is not embedded in this build"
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
            CredentialError::Unavailable(format!("macOS Keychain is unavailable: {message}"))
        })
    }

    fn c_string_arg(value: &str, label: &str) -> Result<CString, CredentialError> {
        CString::new(value)
            .map_err(|_| CredentialError::Backend(format!("{label} contains a NUL byte")))
    }

    pub(super) fn get(
        service: &str,
        account: &str,
    ) -> Result<Option<SecretString>, CredentialError> {
        let symbols = symbols()?;
        let c_service = c_string_arg(service, "keychain service")?;
        let c_account = c_string_arg(account, "keychain account")?;
        let value = symbols
            .read_secret(&c_service, &c_account)
            .map_err(CredentialError::Backend)?;
        match value {
            None => Ok(None),
            Some(bytes) => String::from_utf8(bytes)
                .map(|text| Some(SecretString::new(text)))
                .map_err(|_| {
                    CredentialError::Backend(
                        "macOS Keychain item is not valid UTF-8 text".to_string(),
                    )
                }),
        }
    }

    pub(super) fn set(service: &str, account: &str, secret: &str) -> Result<(), CredentialError> {
        let symbols = symbols()?;
        let c_service = c_string_arg(service, "keychain service")?;
        let c_account = c_string_arg(account, "keychain account")?;
        symbols
            .write_secret(&c_service, &c_account, secret.as_bytes())
            .map_err(CredentialError::Backend)
    }

    pub(super) fn delete(service: &str, account: &str) -> Result<bool, CredentialError> {
        let symbols = symbols()?;
        let c_service = c_string_arg(service, "keychain service")?;
        let c_account = c_string_arg(account, "keychain account")?;
        symbols
            .delete_secret(&c_service, &c_account)
            .map_err(CredentialError::Backend)
    }

    #[allow(unsafe_code)]
    mod ffi {
        // SAFETY-REVIEWED: this module is the core crate's single boundary to
        // macOS's dynamic loader for the Keychain shim. Every `unsafe` block
        // below is a thin wrapper around `dlopen(3)` / `dlsym(3)` /
        // `CStr`/`slice::from_raw_parts` with pointer validity documented at
        // each call site. The resolved function pointers target the fixed C
        // ABI declared by `packaging/macos/keychain/LimniumKeychain.m`; the
        // shim catches its own errors, returns malloc'd buffers freed exactly
        // once through `limnium_keychain_free`, and keeps last-error text in a
        // thread-local buffer.

        use std::ffi::{c_char, c_int, c_void, CStr, CString};

        const RTLD_NOW: c_int = 2;
        const RTLD_LOCAL: c_int = 4;
        const SHIM_ABI_VERSION: c_int = 1;

        type FnAbi = extern "C" fn() -> c_int;
        type FnGet = extern "C" fn(*const c_char, *const c_char, *mut *mut u8, *mut usize) -> c_int;
        type FnFree = extern "C" fn(*mut c_void);
        type FnSet = extern "C" fn(*const c_char, *const c_char, *const u8, usize) -> c_int;
        type FnDelete = extern "C" fn(*const c_char, *const c_char) -> c_int;
        type FnLastError = extern "C" fn() -> *const c_char;

        extern "C" {
            fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
            fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
            fn dlerror() -> *const c_char;
        }

        pub(super) struct Symbols {
            get: FnGet,
            free: FnFree,
            set: FnSet,
            delete: FnDelete,
            last_error: FnLastError,
        }

        /// Load the shim and resolve its C entry points. The `dlopen` handle
        /// is deliberately leaked: the shim must stay loaded for the process
        /// lifetime so the returned function pointers remain valid.
        pub(super) fn load(path: &CString) -> Result<Symbols, String> {
            // SAFETY: `path` is a valid NUL-terminated C string. `dlopen`
            // returns a handle or null; on null we read the thread-local
            // loader error before returning.
            let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
            if handle.is_null() {
                return Err(match last_loader_error() {
                    Some(message) => format!("dlopen failed: {message}"),
                    None => "dlopen failed".to_string(),
                });
            }

            let abi: FnAbi = resolve(handle, "limnium_keychain_abi_version")?;
            let abi_version = abi();
            if abi_version != SHIM_ABI_VERSION {
                return Err(format!(
                    "unsupported LimniumKeychain ABI {abi_version} (expected {SHIM_ABI_VERSION})"
                ));
            }

            Ok(Symbols {
                get: resolve(handle, "limnium_keychain_get")?,
                free: resolve(handle, "limnium_keychain_free")?,
                set: resolve(handle, "limnium_keychain_set")?,
                delete: resolve(handle, "limnium_keychain_delete")?,
                last_error: resolve(handle, "limnium_keychain_last_error")?,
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
            // `limnium_keychain_*` C functions from the shim, whose signature
            // matches `T` at each call site below (same ABI; pointers and
            // function pointers are pointer-sized on macOS).
            Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&pointer) })
        }

        fn last_loader_error() -> Option<String> {
            // SAFETY: `dlerror` returns a thread-local NUL-terminated string
            // or null; the pointer is only read immediately here.
            let pointer = unsafe { dlerror() };
            if pointer.is_null() {
                None
            } else {
                Some(c_string(pointer))
            }
        }

        fn c_string(pointer: *const c_char) -> String {
            if pointer.is_null() {
                return String::new();
            }
            // SAFETY: the shim returns a thread-local NUL-terminated string
            // valid until the next shim call on this thread; it is copied
            // immediately.
            unsafe { CStr::from_ptr(pointer).to_string_lossy().into_owned() }
        }

        impl Symbols {
            fn detail(&self) -> String {
                c_string((self.last_error)())
            }

            fn failure(&self, action: &str, code: c_int) -> String {
                let detail = self.detail();
                if detail.is_empty() {
                    format!("macOS Keychain {action} failed (code {code})")
                } else {
                    format!("macOS Keychain {action} failed: {detail} (code {code})")
                }
            }

            pub(super) fn read_secret(
                &self,
                service: &CString,
                account: &CString,
            ) -> Result<Option<Vec<u8>>, String> {
                let mut data: *mut u8 = std::ptr::null_mut();
                let mut len: usize = 0;
                // SAFETY: `service`/`account` are NUL-terminated; `data`/`len`
                // are valid out-pointers. The shim returns 0 (found, with a
                // malloc'd buffer and length), 1 (not found), or negative.
                let code = (self.get)(
                    service.as_ptr(),
                    account.as_ptr(),
                    &raw mut data,
                    &raw mut len,
                );
                if code == 1 {
                    return Ok(None);
                }
                if code != 0 {
                    return Err(self.failure("lookup", code));
                }
                if len == 0 {
                    if !data.is_null() {
                        // SAFETY: `data` is the shim's malloc'd buffer; freed
                        // exactly once here.
                        (self.free)(data.cast());
                    }
                    return Ok(Some(Vec::new()));
                }
                if data.is_null() {
                    return Err("macOS Keychain shim returned no data".to_string());
                }
                // SAFETY: on success with len > 0 the shim returns a malloc'd
                // buffer of `len` readable bytes valid until freed.
                let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
                // SAFETY: `data` is the malloc'd buffer returned by the shim;
                // freed exactly once here after copying.
                (self.free)(data.cast());
                Ok(Some(bytes))
            }

            pub(super) fn write_secret(
                &self,
                service: &CString,
                account: &CString,
                secret: &[u8],
            ) -> Result<(), String> {
                // SAFETY: `service`/`account` are NUL-terminated; `secret`
                // points to `secret.len()` readable bytes for the duration of
                // the call.
                let code = (self.set)(
                    service.as_ptr(),
                    account.as_ptr(),
                    secret.as_ptr(),
                    secret.len(),
                );
                if code == 0 {
                    Ok(())
                } else {
                    Err(self.failure("store", code))
                }
            }

            pub(super) fn delete_secret(
                &self,
                service: &CString,
                account: &CString,
            ) -> Result<bool, String> {
                // SAFETY: `service`/`account` are NUL-terminated C strings.
                let code = (self.delete)(service.as_ptr(), account.as_ptr());
                match code {
                    0 => Ok(true),
                    1 => Ok(false),
                    _ => Err(self.failure("delete", code)),
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::BTreeMap;

    use zbus::blocking::Connection;
    use zbus::zvariant::{Dict, OwnedObjectPath, OwnedValue, Value};

    use super::{CredentialError, SecretString};

    const SECRETS_SERVICE: &str = "org.freedesktop.secrets";
    const SECRETS_PATH: &str = "/org/freedesktop/secrets";
    const SECRETS_INTERFACE: &str = "org.freedesktop.Secret.Service";
    const COLLECTION_PATH: &str = "/org/freedesktop/secrets/aliases/default";
    const COLLECTION_INTERFACE: &str = "org.freedesktop.Secret.Collection";
    const ITEM_INTERFACE: &str = "org.freedesktop.Secret.Item";
    const SESSION_INTERFACE: &str = "org.freedesktop.Secret.Session";
    const DBUS_SERVICE: &str = "org.freedesktop.DBus";
    const DBUS_PATH: &str = "/org/freedesktop/DBus";
    const DBUS_INTERFACE: &str = "org.freedesktop.DBus";
    const ATTRIBUTE_SERVICE: &str = "service";
    const ATTRIBUTE_ACCOUNT: &str = "account";

    fn unavailable(detail: impl AsRef<str>) -> CredentialError {
        CredentialError::Unavailable(format!(
            "Linux Secret Service is unavailable: {}",
            detail.as_ref()
        ))
    }

    fn classify_error(action: &str, error: zbus::Error) -> CredentialError {
        let text = error.to_string();
        if text.contains("ServiceUnknown")
            || text.contains("NameHasNoOwner")
            || text.contains("not provided by any .service files")
        {
            return unavailable(format!(
                "{SECRETS_SERVICE} is not running on the session bus"
            ));
        }
        if text.contains("IsLocked") {
            return unavailable("the login keyring is locked; unlock it and retry");
        }
        CredentialError::Backend(format!("Linux Secret Service {action} failed: {text}"))
    }

    fn protocol_error(action: &str, error: impl std::fmt::Display) -> CredentialError {
        CredentialError::Backend(format!(
            "Linux Secret Service {action} returned an unexpected reply: {error}"
        ))
    }

    fn session_connection() -> Result<Connection, CredentialError> {
        let connection = Connection::session().map_err(|error| {
            unavailable(format!("cannot connect to the session D-Bus ({error})"))
        })?;
        let reply = connection
            .call_method(
                Some(DBUS_SERVICE),
                DBUS_PATH,
                Some(DBUS_INTERFACE),
                "NameHasOwner",
                &(SECRETS_SERVICE,),
            )
            .map_err(|error| unavailable(format!("cannot query the session D-Bus ({error})")))?;
        let owned: bool = reply
            .body()
            .deserialize()
            .map_err(|error| protocol_error("NameHasOwner", error))?;
        if !owned {
            return Err(unavailable(format!(
                "{SECRETS_SERVICE} is not running on the session bus"
            )));
        }
        Ok(connection)
    }

    fn attributes(service: &str, account: &str) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert(ATTRIBUTE_SERVICE.to_string(), service.to_string());
        map.insert(ATTRIBUTE_ACCOUNT.to_string(), account.to_string());
        map
    }

    fn sort_paths(paths: &mut [OwnedObjectPath]) {
        paths.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    }

    fn open_session(connection: &Connection) -> Result<OwnedObjectPath, CredentialError> {
        let reply = connection
            .call_method(
                Some(SECRETS_SERVICE),
                SECRETS_PATH,
                Some(SECRETS_INTERFACE),
                "OpenSession",
                &("plain", Value::from("")),
            )
            .map_err(|error| classify_error("OpenSession", error))?;
        let (_output, session): (OwnedValue, OwnedObjectPath) = reply
            .body()
            .deserialize()
            .map_err(|error| protocol_error("OpenSession", error))?;
        Ok(session)
    }

    fn close_session(connection: &Connection, session: &OwnedObjectPath) {
        let _ = connection.call_method(
            Some(SECRETS_SERVICE),
            session.as_str(),
            Some(SESSION_INTERFACE),
            "Close",
            &(),
        );
    }

    fn search_items(
        connection: &Connection,
        service: &str,
        account: &str,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), CredentialError> {
        let reply = connection
            .call_method(
                Some(SECRETS_SERVICE),
                SECRETS_PATH,
                Some(SECRETS_INTERFACE),
                "SearchItems",
                &(attributes(service, account),),
            )
            .map_err(|error| classify_error("SearchItems", error))?;
        reply
            .body()
            .deserialize()
            .map_err(|error| protocol_error("SearchItems", error))
    }

    /// `Ok(None)` means unlocking requires an interactive prompt (cannot be
    /// completed without a desktop session UI).
    fn unlock_items(
        connection: &Connection,
        items: &[OwnedObjectPath],
    ) -> Result<Option<Vec<OwnedObjectPath>>, CredentialError> {
        let reply = connection
            .call_method(
                Some(SECRETS_SERVICE),
                SECRETS_PATH,
                Some(SECRETS_INTERFACE),
                "Unlock",
                &(items.to_vec(),),
            )
            .map_err(|error| classify_error("Unlock", error))?;
        let (unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = reply
            .body()
            .deserialize()
            .map_err(|error| protocol_error("Unlock", error))?;
        if prompt.as_str() != "/" {
            return Ok(None);
        }
        Ok(Some(unlocked))
    }

    pub(super) fn get(
        service: &str,
        account: &str,
    ) -> Result<Option<SecretString>, CredentialError> {
        let connection = session_connection()?;
        let (mut unlocked, mut locked) = search_items(&connection, service, account)?;
        sort_paths(&mut unlocked);
        sort_paths(&mut locked);
        if unlocked.is_empty() && locked.is_empty() {
            return Ok(None);
        }
        let session = open_session(&connection)?;
        if unlocked.is_empty() && !locked.is_empty() {
            match unlock_items(&connection, &locked)? {
                Some(mut paths) => {
                    sort_paths(&mut paths);
                    unlocked = paths;
                }
                None => {
                    close_session(&connection, &session);
                    return Err(unavailable(format!(
                        "keychain entry keychain:{service}/{account} is locked; unlock the \
                         login keyring and retry"
                    )));
                }
            }
        }
        let Some(item) = unlocked.first() else {
            close_session(&connection, &session);
            return Ok(None);
        };
        let reply = connection
            .call_method(
                Some(SECRETS_SERVICE),
                item.as_str(),
                Some(ITEM_INTERFACE),
                "GetSecret",
                &(session.clone(),),
            )
            .map_err(|error| classify_error("GetSecret", error));
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                close_session(&connection, &session);
                return Err(error);
            }
        };
        let parsed: (OwnedObjectPath, Vec<u8>, Vec<u8>, String) = reply
            .body()
            .deserialize()
            .map_err(|error| protocol_error("GetSecret", error))?;
        close_session(&connection, &session);
        let text = String::from_utf8(parsed.2).map_err(|_| {
            CredentialError::Backend(
                "Linux Secret Service item is not valid UTF-8 text".to_string(),
            )
        })?;
        Ok(Some(SecretString::new(text)))
    }

    pub(super) fn set(service: &str, account: &str, secret: &str) -> Result<(), CredentialError> {
        let connection = session_connection()?;
        let session = open_session(&connection)?;
        let mut properties: BTreeMap<String, OwnedValue> = BTreeMap::new();
        let label = Value::from(format!("Limnium {service}/{account}"));
        properties.insert(
            "org.freedesktop.Secret.Item.Label".to_string(),
            OwnedValue::try_from(label).map_err(|error| protocol_error("CreateItem", error))?,
        );
        let attributes_dict: Dict<'static, 'static> = attributes(service, account).into();
        properties.insert(
            "org.freedesktop.Secret.Item.Attributes".to_string(),
            OwnedValue::try_from(Value::from(attributes_dict))
                .map_err(|error| protocol_error("CreateItem", error))?,
        );
        let secret_tuple = (
            session.clone(),
            Vec::<u8>::new(),
            secret.as_bytes().to_vec(),
            "text/plain".to_string(),
        );
        let reply = connection
            .call_method(
                Some(SECRETS_SERVICE),
                COLLECTION_PATH,
                Some(COLLECTION_INTERFACE),
                "CreateItem",
                &(properties, secret_tuple, true),
            )
            .map_err(|error| classify_error("CreateItem", error));
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                close_session(&connection, &session);
                return Err(error);
            }
        };
        let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = reply
            .body()
            .deserialize()
            .map_err(|error| protocol_error("CreateItem", error))?;
        close_session(&connection, &session);
        if item.as_str() == "/" {
            if prompt.as_str() != "/" {
                return Err(unavailable(
                    "the login keyring is locked; unlock it and retry",
                ));
            }
            return Err(CredentialError::Backend(
                "Linux Secret Service did not create the item".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn delete(service: &str, account: &str) -> Result<bool, CredentialError> {
        let connection = session_connection()?;
        let (mut unlocked, locked) = search_items(&connection, service, account)?;
        sort_paths(&mut unlocked);
        if unlocked.is_empty() && !locked.is_empty() {
            match unlock_items(&connection, &locked)? {
                Some(mut paths) => {
                    sort_paths(&mut paths);
                    unlocked = paths;
                }
                None => {
                    return Err(unavailable(format!(
                        "keychain entry keychain:{service}/{account} is locked; unlock the \
                         login keyring and retry"
                    )));
                }
            }
        }
        if unlocked.is_empty() {
            return Ok(false);
        }
        let mut deleted = false;
        for item in unlocked {
            let reply = connection
                .call_method(
                    Some(SECRETS_SERVICE),
                    item.as_str(),
                    Some(ITEM_INTERFACE),
                    "Delete",
                    &(),
                )
                .map_err(|error| classify_error("Delete", error))?;
            let prompt: OwnedObjectPath = reply
                .body()
                .deserialize()
                .map_err(|error| protocol_error("Delete", error))?;
            if prompt.as_str() != "/" {
                return Err(unavailable(
                    "the login keyring is locked; unlock it and retry",
                ));
            }
            deleted = true;
        }
        Ok(deleted)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    // SAFETY-REVIEWED: this module is the core crate's single boundary to
    // Windows Credential Manager. The only `unsafe` operations are
    // `CredReadW` / `CredFree` / `CredWriteW` / `CredDeleteW` on
    // NUL-terminated UTF-16 buffers and a `CREDENTIALW` whose pointers
    // reference live local buffers for the duration of each call. Blob
    // memory is wiped after writing.

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_NOT_FOUND, FILETIME};
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_FLAGS,
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    use super::{CredentialError, SecretString};

    const TARGET_PREFIX: &str = "limnium:";
    /// `CRED_MAX_CREDENTIAL_BLOB_SIZE` (5 * 512 bytes).
    const MAX_BLOB_BYTES: usize = 2560;

    fn target_name(service: &str, account: &str) -> String {
        format!("{TARGET_PREFIX}{service}/{account}")
    }

    fn encode_wide(text: &str, label: &str) -> Result<Vec<u16>, CredentialError> {
        if text.contains('\0') {
            return Err(CredentialError::Backend(format!(
                "{label} contains a NUL character"
            )));
        }
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        Ok(wide)
    }

    fn is_not_found(error: &windows::core::Error) -> bool {
        error.code().0 == (0x8007_0000u32 | ERROR_NOT_FOUND.0) as i32
    }

    struct CredentialGuard(*mut CREDENTIALW);

    impl Drop for CredentialGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is the pointer returned by `CredReadW`
                // on success and is freed exactly once here.
                unsafe { CredFree(self.0.cast()) };
            }
        }
    }

    pub(super) fn get(
        service: &str,
        account: &str,
    ) -> Result<Option<SecretString>, CredentialError> {
        let target = encode_wide(&target_name(service, account), "credential target")?;
        let mut credential: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `target` is a NUL-terminated UTF-16 buffer; `credential`
        // is a valid out-pointer. On success `CredReadW` returns an
        // allocated CREDENTIALW freed by CredentialGuard.
        let result = unsafe {
            CredReadW(
                PCWSTR(target.as_ptr()),
                CRED_TYPE_GENERIC,
                0,
                &raw mut credential,
            )
        };
        if let Err(error) = result {
            if is_not_found(&error) {
                return Ok(None);
            }
            return Err(CredentialError::Backend(format!(
                "Windows Credential Manager lookup failed: {error}"
            )));
        }
        let guard = CredentialGuard(credential);
        if guard.0.is_null() {
            return Err(CredentialError::Backend(
                "Windows Credential Manager returned no credential".to_string(),
            ));
        }
        // SAFETY: `guard.0` is non-null and valid until the guard drops at
        // the end of this function; all reads happen before that.
        let entry = unsafe { &*guard.0 };
        let size = entry.CredentialBlobSize as usize;
        if size == 0 {
            return Ok(Some(SecretString::new(String::new())));
        }
        if entry.CredentialBlob.is_null() {
            return Err(CredentialError::Backend(
                "Windows Credential Manager returned an empty blob pointer".to_string(),
            ));
        }
        // SAFETY: `CredentialBlob` points to `CredentialBlobSize` readable
        // bytes owned by the credential entry until `CredFree`.
        let bytes = unsafe { std::slice::from_raw_parts(entry.CredentialBlob, size) };
        let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
            CredentialError::Backend(
                "stored Windows credential is not valid UTF-8 text".to_string(),
            )
        })?;
        Ok(Some(SecretString::new(text)))
    }

    pub(super) fn set(service: &str, account: &str, secret: &str) -> Result<(), CredentialError> {
        if secret.len() > MAX_BLOB_BYTES {
            return Err(CredentialError::Backend(format!(
                "Windows Credential Manager limits credential values to {MAX_BLOB_BYTES} \
                     bytes (got {})",
                secret.len()
            )));
        }
        let mut target = encode_wide(&target_name(service, account), "credential target")?;
        let mut user = encode_wide(account, "credential account")?;
        let mut comment = encode_wide("Limnium credential", "credential comment")?;
        let mut blob = secret.as_bytes().to_vec();
        let blob_size = u32::try_from(blob.len()).unwrap_or(u32::MAX);
        let credential = CREDENTIALW {
            Flags: CRED_FLAGS(0),
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR(target.as_mut_ptr()),
            Comment: PWSTR(comment.as_mut_ptr()),
            LastWritten: FILETIME::default(),
            CredentialBlobSize: blob_size,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: PWSTR::null(),
            UserName: PWSTR(user.as_mut_ptr()),
        };
        // SAFETY: every pointer field in `credential` references a live,
        // NUL-terminated or length-delimited local buffer for the duration
        // of the call; `CredWriteW` only reads the structure and buffers.
        let result = unsafe { CredWriteW(&raw const credential, 0) };
        blob.fill(0);
        result.map_err(|error| {
            CredentialError::Backend(format!("Windows Credential Manager write failed: {error}"))
        })
    }

    pub(super) fn delete(service: &str, account: &str) -> Result<bool, CredentialError> {
        let target = encode_wide(&target_name(service, account), "credential target")?;
        // SAFETY: `target` is a NUL-terminated UTF-16 buffer.
        let result = unsafe { CredDeleteW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, 0) };
        match result {
            Ok(()) => Ok(true),
            Err(error) if is_not_found(&error) => Ok(false),
            Err(error) => Err(CredentialError::Backend(format!(
                "Windows Credential Manager delete failed: {error}"
            ))),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod platform {
    use super::{CredentialError, SecretString};

    fn unavailable() -> CredentialError {
        CredentialError::Unavailable(format!(
            "OS keychain is not supported on {}",
            std::env::consts::OS
        ))
    }

    pub(super) fn get(
        _service: &str,
        _account: &str,
    ) -> Result<Option<SecretString>, CredentialError> {
        Err(unavailable())
    }

    pub(super) fn set(
        _service: &str,
        _account: &str,
        _secret: &str,
    ) -> Result<(), CredentialError> {
        Err(unavailable())
    }

    pub(super) fn delete(_service: &str, _account: &str) -> Result<bool, CredentialError> {
        Err(unavailable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct UnavailableKeychain;

    impl KeychainBackend for UnavailableKeychain {
        fn get(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Option<SecretString>, CredentialError> {
            Err(CredentialError::Unavailable(
                "test keychain is unavailable".to_string(),
            ))
        }

        fn set(
            &self,
            _service: &str,
            _account: &str,
            _secret: &str,
        ) -> Result<(), CredentialError> {
            Err(CredentialError::Unavailable(
                "test keychain is unavailable".to_string(),
            ))
        }

        fn delete(&self, _service: &str, _account: &str) -> Result<bool, CredentialError> {
            Err(CredentialError::Unavailable(
                "test keychain is unavailable".to_string(),
            ))
        }
    }

    #[test]
    fn parses_env_file_and_keychain_references() {
        assert_eq!(
            CredentialRef::parse("env:LIMNIUM_TOKEN").expect("env"),
            CredentialRef::Env {
                name: "LIMNIUM_TOKEN".to_string()
            }
        );
        assert_eq!(
            CredentialRef::parse("  file:/tmp/token.txt  ").expect("file"),
            CredentialRef::File {
                path: PathBuf::from("/tmp/token.txt")
            }
        );
        assert_eq!(
            CredentialRef::parse("keychain:limnium/s3-secret").expect("keychain"),
            CredentialRef::Keychain {
                service: "limnium".to_string(),
                account: "s3-secret".to_string()
            }
        );
        assert_eq!(
            CredentialRef::parse("keychain:limnium/s3-secret")
                .expect("keychain")
                .to_string(),
            "keychain:limnium/s3-secret"
        );
        assert_eq!(
            CredentialRef::parse("keychain:limnium/s3-secret")
                .expect("keychain")
                .keychain_parts(),
            Some(("limnium", "s3-secret"))
        );

        for (bad, needle) in [
            ("", "empty"),
            ("env:", "invalid env"),
            ("env:1BAD", "invalid env"),
            ("env:BAD-NAME", "invalid env"),
            ("file:", "invalid file"),
            ("file:   ", "invalid file"),
            ("keychain:", "invalid keychain"),
            ("keychain:service", "invalid keychain"),
            ("keychain:/account", "invalid keychain"),
            ("keychain:service/", "invalid keychain"),
            ("keychain:a/b/c", "invalid keychain"),
            ("keychain: service/account", "invalid keychain"),
            ("keychain:service/account\nline", "invalid keychain"),
            ("raw-secret-value", "never a secret value"),
            ("https://user:pass@host/x", "never a secret value"),
        ] {
            let error = CredentialRef::parse(bad).expect_err("invalid reference");
            assert!(
                error.to_string().contains(needle),
                "{bad:?} error {error} missing {needle:?}"
            );
        }
        // Raw secret values are never echoed back in errors.
        let error = CredentialRef::parse("sk-live-SUPERSECRET")
            .expect_err("raw secret refused")
            .to_string();
        assert!(!error.contains("SUPERSECRET"), "{error}");
    }

    #[test]
    fn parse_slot_accepts_legacy_env_names_and_explicit_references() {
        assert_eq!(
            CredentialRef::parse_slot("AWS_ACCESS_KEY_ID").expect("bare env"),
            CredentialRef::Env {
                name: "AWS_ACCESS_KEY_ID".to_string()
            }
        );
        assert_eq!(
            CredentialRef::parse_slot("env:AWS_ACCESS_KEY_ID").expect("env ref"),
            CredentialRef::Env {
                name: "AWS_ACCESS_KEY_ID".to_string()
            }
        );
        assert_eq!(
            CredentialRef::parse_slot("keychain:limnium/s3-access").expect("keychain ref"),
            CredentialRef::Keychain {
                service: "limnium".to_string(),
                account: "s3-access".to_string()
            }
        );
        assert!(CredentialRef::parse_slot("raw secret with spaces").is_err());
        assert!(CredentialRef::parse_slot("sk-raw-secret").is_err());
        validate_slot("keychain:limnium/s3-access").expect("valid slot");
        validate_reference("keychain:limnium/s3-access").expect("valid ref");
        assert_eq!(
            keychain_ref("limnium", "s3-access").expect("keychain ref"),
            "keychain:limnium/s3-access"
        );
        assert!(keychain_ref("", "x").is_err());
        assert!(keychain_ref("a/b", "x").is_err());
    }

    #[test]
    fn secret_debug_and_display_never_expose_the_value() {
        let secret = SecretString::new("TOP-SECRET-VALUE");
        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert_eq!(format!("{secret}"), "<redacted>");
        assert_eq!(secret.expose(), "TOP-SECRET-VALUE");
        assert!(!format!("{secret:?}").contains("TOP-SECRET"));
        assert!(!format!("{secret}").contains("TOP-SECRET"));

        let backend = MemoryKeychain::with_entry("limnium", "acct", "MEMORY-SECRET");
        let debug = format!("{backend:?}");
        assert!(!debug.contains("MEMORY-SECRET"), "{debug}");
        assert!(debug.contains("limnium"), "{debug}");
    }

    #[test]
    fn resolve_reference_with_uses_env_file_and_keychain_backends() {
        let backend = MemoryKeychain::with_entry("limnium", "api-key", "keychain-secret\n");
        let env = |name: &str| (name == "MY_TOKEN").then(|| "env-secret".to_string());
        let read_file = |path: &Path| {
            if path == Path::new("/tmp/token.txt") {
                Ok("file-secret\n".to_string())
            } else {
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"))
            }
        };

        let from_env =
            resolve_reference_with("env:MY_TOKEN", &backend, env, read_file).expect("resolve env");
        assert_eq!(from_env.expose(), "env-secret");
        let from_file = resolve_reference_with("file:/tmp/token.txt", &backend, env, read_file)
            .expect("resolve file");
        assert_eq!(from_file.expose(), "file-secret");
        let from_keychain =
            resolve_reference_with("keychain:limnium/api-key", &backend, env, read_file)
                .expect("resolve keychain");
        assert_eq!(from_keychain.expose(), "keychain-secret");

        let missing_env = resolve_reference_with("env:UNSET", &backend, env, read_file)
            .expect_err("unset env")
            .to_string();
        assert!(missing_env.contains("is not set"), "{missing_env}");
        let missing_file = resolve_reference_with("file:/tmp/missing", &backend, env, read_file)
            .expect_err("missing file")
            .to_string();
        assert!(missing_file.contains("unreadable"), "{missing_file}");
        let missing_keychain =
            resolve_reference_with("keychain:limnium/missing", &backend, env, read_file)
                .expect_err("missing keychain entry")
                .to_string();
        assert!(
            missing_keychain.contains("keychain:limnium/missing"),
            "{missing_keychain}"
        );
        assert!(
            missing_keychain.contains("not set in the OS keychain"),
            "{missing_keychain}"
        );

        let empty_backend = MemoryKeychain::with_entry("limnium", "empty", "   ");
        let empty =
            resolve_reference_with("keychain:limnium/empty", &empty_backend, env, read_file)
                .expect_err("empty keychain value")
                .to_string();
        assert!(empty.contains("empty secret"), "{empty}");

        let unavailable = resolve_reference_with(
            "keychain:limnium/api-key",
            &UnavailableKeychain,
            env,
            read_file,
        )
        .expect_err("unavailable backend")
        .to_string();
        assert!(unavailable.contains("unavailable"), "{unavailable}");
    }

    #[test]
    fn resolve_slot_with_keeps_env_optional_and_keychain_required() {
        let backend = MemoryKeychain::with_entry("limnium", "slot", "slot-secret");
        let env = |name: &str| (name == "PRESENT").then(|| "present-value".to_string());
        let read_file = |_path: &Path| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "x"));

        let missing_bare = resolve_slot_with("MISSING_NAME", &backend, env, read_file)
            .expect("missing bare env is optional");
        assert!(missing_bare.is_none(), "missing env slot is None");
        let present_bare = resolve_slot_with("PRESENT", &backend, env, read_file)
            .expect("present bare env")
            .expect("value");
        assert_eq!(present_bare.expose(), "present-value");
        let keychain = resolve_slot_with("keychain:limnium/slot", &backend, env, read_file)
            .expect("keychain slot")
            .expect("value");
        assert_eq!(keychain.expose(), "slot-secret");
        let missing_keychain = resolve_slot_with("keychain:limnium/none", &backend, env, read_file)
            .expect_err("missing keychain slot is an error");
        assert!(missing_keychain
            .to_string()
            .contains("keychain:limnium/none"));
        assert!(resolve_slot_with("raw secret value", &backend, env, read_file).is_err());
    }

    #[test]
    fn store_and_delete_with_memory_backend() {
        let backend = MemoryKeychain::new();
        store_with_backend("keychain:limnium/s3-secret", "STORED-SECRET", &backend).expect("store");
        let stored = backend
            .get("limnium", "s3-secret")
            .expect("get")
            .expect("value");
        assert_eq!(stored.expose(), "STORED-SECRET");

        let debug = format!("{backend:?}");
        assert!(!debug.contains("STORED-SECRET"), "{debug}");

        assert!(delete_with_backend("keychain:limnium/s3-secret", &backend).expect("delete"));
        assert!(
            !delete_with_backend("keychain:limnium/s3-secret", &backend).expect("second delete"),
            "second delete reports not found"
        );

        let error = store_with_backend("env:MY_TOKEN", "value", &backend)
            .expect_err("env refs are read-only")
            .to_string();
        assert!(error.contains("only keychain"), "{error}");
        let error = store_with_backend("file:/tmp/key", "value", &backend)
            .expect_err("file refs are read-only")
            .to_string();
        assert!(error.contains("only keychain"), "{error}");
        let error = store_with_backend("keychain:limnium/empty", "  \n", &backend)
            .expect_err("empty secret refused")
            .to_string();
        assert!(error.contains("empty secret"), "{error}");
        let error = delete_with_backend("env:MY_TOKEN", &backend)
            .expect_err("env refs cannot be deleted")
            .to_string();
        assert!(error.contains("only keychain"), "{error}");
        let error = store_with_backend("raw secret with space", "value", &backend)
            .expect_err("raw ref refused")
            .to_string();
        assert!(error.contains("never a secret value"), "{error}");
        assert!(
            backend.get("limnium", "s3-secret").expect("get").is_none(),
            "deleted entry is gone"
        );
    }
}
