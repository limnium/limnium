//! Windows CNG platform-TPM key custody backend (#204).
//!
//! SAFETY-REVIEWED: this module is the core crate's single boundary to
//! `ncrypt.dll`. Every `unsafe` block is a thin call to a fixed ABI
//! `NCrypt` entry point with pointers to live, length-checked buffers and
//! handles owned by [`NcryptHandle`] guards (freed exactly once).
//!
//! Creates a persisted P-256 ECDH key in the Microsoft Platform Crypto
//! Provider (TPM-backed CNG key storage) through `windows-sys` `NCrypt`
//! bindings — no C dependencies. The private key is generated in and
//! never leaves the TPM; the persisted key is identified by its name
//! (`cng:<label>` in the custody record) and ECDH runs through
//! `NCryptSecretAgreement` + `NCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)`.
//!
//! CNG's `BCRYPT_KDF_RAW_SECRET` returns the P-256 shared secret in
//! **little-endian** byte order (unlike SEC 1 / RFC 5903); the 32
//! bytes are reversed at this boundary so the derived scalar matches
//! the big-endian `Z.x` produced by every other backend.

use std::ptr;

use windows_sys::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptDeleteKey, NCryptDeriveKey, NCryptExportKey, NCryptFinalizeKey,
    NCryptFreeObject, NCryptGetProperty, NCryptImportKey, NCryptIsAlgSupported, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSecretAgreement, NCryptSetProperty, BCRYPT_ECCKEY_BLOB,
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_KDF_RAW_SECRET,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ECDH_P256_ALGORITHM, NCRYPT_EXPORT_POLICY_PROPERTY,
    NCRYPT_IMPL_HARDWARE_FLAG, NCRYPT_IMPL_TYPE_PROPERTY, NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE,
    NCRYPT_SECRET_HANDLE,
};

use super::{
    CustodyError, HardwareKey, HardwareKeyBackend, HardwareProvider, P256_PUBLIC_KEY_LEN,
    SHARED_SECRET_LEN,
};

const EC_P256_COORD_LEN: usize = 32;
const ECC_PUBLIC_BLOB_HEADER_LEN: usize = 8;

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn hresult_text(hr: i32) -> String {
    format!("HRESULT 0x{:08X}", hr as u32)
}

fn check_status(hr: i32, action: &str) -> Result<(), String> {
    if hr >= 0 {
        Ok(())
    } else {
        Err(format!("{action} failed ({})", hresult_text(hr)))
    }
}

/// Owns a CNG object handle and frees it on drop.
struct NcryptHandle<T: Copy + Into<usize>> {
    handle: T,
}

impl<T: Copy + Into<usize>> NcryptHandle<T> {
    fn new(handle: T) -> Self {
        Self { handle }
    }

    fn get(&self) -> T {
        self.handle
    }
}

impl<T: Copy + Into<usize>> Drop for NcryptHandle<T> {
    fn drop(&mut self) {
        let handle: usize = self.handle.into();
        if handle != 0 {
            // SAFETY: `handle` is a live NCrypt object handle owned by
            // this guard; `NCryptFreeObject` releases it exactly once.
            unsafe {
                NCryptFreeObject(handle);
            }
        }
    }
}

fn open_provider() -> Result<NcryptHandle<NCRYPT_PROV_HANDLE>, CustodyError> {
    let mut provider: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: `provider` is a valid out-pointer; the provider name is a
    // static NUL-terminated wide string.
    let hr =
        unsafe { NCryptOpenStorageProvider(&raw mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if hr < 0 || provider == 0 {
        return Err(CustodyError::Unavailable(format!(
            "Windows CNG platform TPM provider is unavailable ({})",
            hresult_text(hr)
        )));
    }
    Ok(NcryptHandle::new(provider))
}

fn open_persisted_key(
    provider: NCRYPT_PROV_HANDLE,
    reference: &str,
) -> Result<NcryptHandle<NCRYPT_KEY_HANDLE>, CustodyError> {
    let name = reference
        .strip_prefix("cng:")
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            CustodyError::Corrupt(format!(
                "CNG custody key reference `{reference}` is not `cng:<name>`"
            ))
        })?;
    let wide = to_wide(name);
    let mut key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: `provider` is live; `wide` is a NUL-terminated UTF-16
    // buffer; `key` is a valid out-pointer.
    let hr = unsafe { NCryptOpenKey(provider, &raw mut key, wide.as_ptr(), 0, 0) };
    if hr < 0 || key == 0 {
        return Err(CustodyError::Backend(format!(
            "NCryptOpenKey failed for TPM custody key ({})",
            hresult_text(hr)
        )));
    }
    Ok(NcryptHandle::new(key))
}

fn export_public_key(key: NCRYPT_KEY_HANDLE) -> Result<Vec<u8>, String> {
    let mut size: u32 = 0;
    // SAFETY: size query with a null output buffer; `size` is a valid
    // out-pointer.
    let hr = unsafe {
        NCryptExportKey(
            key,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            ptr::null_mut(),
            0,
            &raw mut size,
            0,
        )
    };
    // CNG reports the required size through `size`; a negative status
    // on the size query is expected.
    if size == 0 {
        return Err(format!(
            "NCryptExportKey size probe failed ({})",
            hresult_text(hr)
        ));
    }
    let mut blob = vec![0u8; size as usize];
    // SAFETY: `blob` has `size` writable bytes; `size` is a valid
    // out-pointer for the actual length.
    let hr = unsafe {
        NCryptExportKey(
            key,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            blob.as_mut_ptr(),
            size,
            &raw mut size,
            0,
        )
    };
    check_status(hr, "NCryptExportKey")?;
    blob.truncate(size as usize);
    if blob.len() < ECC_PUBLIC_BLOB_HEADER_LEN + 2 * EC_P256_COORD_LEN {
        return Err("NCryptExportKey returned a truncated ECC public blob".to_string());
    }
    // BCRYPT_ECCKEY_BLOB { dwMagic: u32, cbKey: u32 } is little-endian.
    let header = unsafe { ptr::read_unaligned(blob.as_ptr().cast::<BCRYPT_ECCKEY_BLOB>()) };
    if header.dwMagic != BCRYPT_ECDH_PUBLIC_P256_MAGIC || header.cbKey as usize != EC_P256_COORD_LEN
    {
        return Err(format!(
            "unexpected CNG ECC public blob (magic 0x{:08X}, cbKey {})",
            header.dwMagic, header.cbKey
        ));
    }
    let point = &blob[ECC_PUBLIC_BLOB_HEADER_LEN..ECC_PUBLIC_BLOB_HEADER_LEN + 64];
    let mut sec1 = Vec::with_capacity(P256_PUBLIC_KEY_LEN);
    sec1.push(0x04);
    sec1.extend_from_slice(point);
    Ok(sec1)
}

fn peer_public_blob(peer_public: &[u8]) -> Result<Vec<u8>, CustodyError> {
    if peer_public.len() != P256_PUBLIC_KEY_LEN || peer_public[0] != 0x04 {
        return Err(CustodyError::Corrupt(format!(
            "peer P-256 public key must be {P256_PUBLIC_KEY_LEN}-byte uncompressed SEC1"
        )));
    }
    let mut blob = Vec::with_capacity(ECC_PUBLIC_BLOB_HEADER_LEN + 64);
    blob.extend_from_slice(&BCRYPT_ECDH_PUBLIC_P256_MAGIC.to_le_bytes());
    blob.extend_from_slice(&u32::try_from(EC_P256_COORD_LEN).expect("32").to_le_bytes());
    blob.extend_from_slice(&peer_public[1..]);
    Ok(blob)
}

fn ecdh_raw(
    provider: NCRYPT_PROV_HANDLE,
    private_key: NCRYPT_KEY_HANDLE,
    peer_public: &[u8],
) -> Result<[u8; SHARED_SECRET_LEN], String> {
    let blob = peer_public_blob(peer_public).map_err(|error| error.to_string())?;
    let mut peer_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: `provider` is live; `blob` is readable for its length;
    // `peer_key` is a valid out-pointer.
    let hr = unsafe {
        NCryptImportKey(
            provider,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            &raw mut peer_key,
            blob.as_ptr(),
            u32::try_from(blob.len()).expect("peer blob fits u32"),
            0,
        )
    };
    check_status(hr, "NCryptImportKey")?;
    let peer_key = NcryptHandle::new(peer_key);

    let mut secret: NCRYPT_SECRET_HANDLE = 0;
    // SAFETY: both key handles are live NCrypt key handles of the same
    // provider; `secret` is a valid out-pointer.
    let hr = unsafe { NCryptSecretAgreement(private_key, peer_key.get(), &raw mut secret, 0) };
    check_status(hr, "NCryptSecretAgreement")?;
    let secret = NcryptHandle::new(secret);

    let mut shared = [0u8; SHARED_SECRET_LEN];
    let mut result: u32 = 0;
    // SAFETY: `shared` is a 32-byte writable buffer; `result` is a
    // valid out-pointer; NULL parameters are allowed by
    // BCRYPT_KDF_RAW_SECRET.
    let hr = unsafe {
        NCryptDeriveKey(
            secret.get(),
            BCRYPT_KDF_RAW_SECRET,
            ptr::null(),
            shared.as_mut_ptr(),
            u32::try_from(SHARED_SECRET_LEN).expect("32"),
            &raw mut result,
            0,
        )
    };
    check_status(hr, "NCryptDeriveKey")?;
    if result as usize != SHARED_SECRET_LEN {
        return Err(format!(
            "NCryptDeriveKey returned {result} bytes, expected {SHARED_SECRET_LEN}"
        ));
    }
    // CNG's BCRYPT_KDF_RAW_SECRET returns the shared secret little-endian;
    // reverse to the big-endian RFC 5903 / SEC 1 Z coordinate.
    shared.reverse();
    Ok(shared)
}

/// Windows CNG platform-TPM backend.
#[derive(Debug, Default)]
pub struct CngBackend;

impl CngBackend {
    /// Construct the Windows platform-TPM backend.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unavailable`] when the Microsoft Platform Crypto
    /// Provider cannot be opened.
    pub fn new() -> Result<Self, CustodyError> {
        let provider = open_provider()?;
        drop(provider);
        Ok(Self)
    }
}

impl HardwareKeyBackend for CngBackend {
    fn provider(&self) -> HardwareProvider {
        HardwareProvider::Cng
    }

    fn check_available(&self) -> Result<(), CustodyError> {
        let provider = open_provider()?;
        let mut value: u32 = 0;
        let mut result: u32 = 0;
        // SAFETY: `provider` is live; `value` is a 4-byte writable
        // buffer; `result` is a valid out-pointer.
        let hr = unsafe {
            NCryptGetProperty(
                provider.get(),
                NCRYPT_IMPL_TYPE_PROPERTY,
                (&raw mut value).cast(),
                u32::try_from(std::mem::size_of::<u32>()).expect("4"),
                &raw mut result,
                0,
            )
        };
        if hr >= 0 && result as usize == std::mem::size_of::<u32>() {
            if value & NCRYPT_IMPL_HARDWARE_FLAG == 0 {
                return Err(CustodyError::Unavailable(
                    "Microsoft Platform Crypto Provider reports no TPM-backed hardware key storage"
                        .to_string(),
                ));
            }
            return Ok(());
        }
        // The property is optional; confirm ECDH P-256 is supported by
        // the provider as a fallback liveness check.
        // SAFETY: `provider` is live; the algorithm name is a static
        // NUL-terminated wide string.
        let hr = unsafe { NCryptIsAlgSupported(provider.get(), NCRYPT_ECDH_P256_ALGORITHM, 0) };
        check_status(hr, "NCryptIsAlgSupported").map_err(|error| {
            CustodyError::Unavailable(format!("Windows CNG TPM unavailable: {error}"))
        })
    }

    fn create_key(&self, label: &str) -> Result<HardwareKey, CustodyError> {
        let provider = open_provider()?;
        let name = format!("limnium-{label}");
        let wide = to_wide(&name);
        let mut key: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: `provider` is live; `wide` is NUL-terminated.
        let hr = unsafe {
            NCryptCreatePersistedKey(
                provider.get(),
                &raw mut key,
                NCRYPT_ECDH_P256_ALGORITHM,
                wide.as_ptr(),
                0,
                0,
            )
        };
        if hr < 0 || key == 0 {
            return Err(CustodyError::Unavailable(format!(
                "Windows CNG platform TPM cannot create a persisted ECDH P-256 key ({})",
                hresult_text(hr)
            )));
        }
        let key = NcryptHandle::new(key);
        // Export policy 0: non-exportable (the TPM enforces this too).
        let export_policy: u32 = 0;
        // SAFETY: `key` is live; `export_policy` is a 4-byte readable
        // buffer.
        let hr = unsafe {
            NCryptSetProperty(
                key.get(),
                NCRYPT_EXPORT_POLICY_PROPERTY,
                (&raw const export_policy).cast(),
                u32::try_from(std::mem::size_of::<u32>()).expect("4"),
                0,
            )
        };
        if hr < 0 {
            return Err(CustodyError::Unavailable(format!(
                "Windows CNG platform TPM refused the non-exportable key policy ({})",
                hresult_text(hr)
            )));
        }
        // SAFETY: `key` is a live persisted-key handle.
        let hr = unsafe { NCryptFinalizeKey(key.get(), 0) };
        if hr < 0 {
            return Err(CustodyError::Unavailable(format!(
                "Windows CNG platform TPM key finalization failed ({})",
                hresult_text(hr)
            )));
        }
        let public_key = export_public_key(key.get()).map_err(|error| {
            CustodyError::Backend(format!("Windows CNG TPM public key export failed: {error}"))
        })?;
        Ok(HardwareKey {
            reference: format!("cng:{name}"),
            public_key,
            key_blob: None,
        })
    }

    fn ecdh(&self, key: &HardwareKey, peer_public: &[u8]) -> Result<[u8; 32], CustodyError> {
        let provider = open_provider()?;
        let private_key = open_persisted_key(provider.get(), &key.reference)?;
        ecdh_raw(provider.get(), private_key.get(), peer_public)
            .map_err(|error| CustodyError::Backend(format!("Windows CNG TPM ECDH failed: {error}")))
    }

    fn delete_key(&self, key: &HardwareKey) -> Result<(), CustodyError> {
        let provider = open_provider()?;
        let private_key = open_persisted_key(provider.get(), &key.reference)?;
        // SAFETY: `private_key` is a live persisted-key handle;
        // NCryptDeleteKey frees the handle on success.
        let hr = unsafe { NCryptDeleteKey(private_key.get(), 0) };
        if hr < 0 {
            return Err(CustodyError::Backend(format!(
                "NCryptDeleteKey failed for TPM custody key ({})",
                hresult_text(hr)
            )));
        }
        // The handle was freed by NCryptDeleteKey; prevent double-free.
        std::mem::forget(private_key);
        Ok(())
    }
}
