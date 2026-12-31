//! Pure-Rust TPM 2.0 command layer for hardware key custody (#204).
//!
//! A TPM 2.0 ECC P-256 key is created under a deterministic
//! owner-hierarchy storage primary:
//!
//! 1. `TPM2_CreatePrimary(TPM_RH_OWNER)` loads the storage primary
//!    defined by [`primary_storage_template`] (TCG ECC SRK shape,
//!    P-256, AES-128-CFB, restricted decryption). The primary is
//!    deterministic for the hierarchy seed, so it is recreated on every
//!    operation and flushed afterwards — no TPM NV slot is consumed.
//! 2. `TPM2_Create` derives a P-256 ECDH child key
//!    (`fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth |
//!    noDA | decrypt`) from that primary. The TPM returns the
//!    `TPM2B_PRIVATE` / `TPM2B_PUBLIC` blobs, which the product stores
//!    opaquely in `keys/state.json` ([`TpmKeyBlob`]). The private blob
//!    is encrypted and authenticated by the TPM parent seed; it is
//!    useless on any other TPM or after a TPM clear.
//! 3. `TPM2_Load` + `TPM2_ECDH_ZGen` compute the P-256 ECDH shared
//!    secret (`Z.x`) between the loaded child key and the ephemeral
//!    peer point; only the 32-byte `x` coordinate leaves the TPM.
//!
//! All commands use the `TPM_RS_PW` password pseudo-session with empty
//! authorization (TPM owner hierarchy auth must be empty, the factory
//! default). Marshaling follows TPM 2.0 Part 2 (big-endian).
//!
//! The transport is abstracted by [`TpmTransport`]: production opens
//! `/dev/tpmrm0` (falling back to `/dev/tpm0`, or `$LIMNIUM_TPM_DEVICE`);
//! tests drive the same command layer against `swtpm` over a TCP socket
//! or a canned mock.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::keycustody::{
    CustodyError, HardwareKey, HardwareKeyBackend, HardwareProvider, P256_PUBLIC_KEY_LEN,
};

/// `TPM_ST_NO_SESSIONS` response tag.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS` command/response tag.
pub const TPM_ST_SESSIONS: u16 = 0x8002;

/// `TPM_RH_OWNER` hierarchy handle.
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
/// `TPM_RS_PW` password pseudo-session handle.
pub const TPM_RS_PW: u32 = 0x4000_0009;

/// `TPM_CC_CreatePrimary`.
pub const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
/// `TPM_CC_Create`.
pub const TPM_CC_CREATE: u32 = 0x0000_0153;
/// `TPM_CC_Load`.
pub const TPM_CC_LOAD: u32 = 0x0000_0157;
/// `TPM_CC_ECDH_ZGen`.
pub const TPM_CC_ECDH_Z_GEN: u32 = 0x0000_0154;
/// `TPM_CC_FlushContext`.
pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
/// `TPM_CC_GetCapability`.
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;

/// `TPM_ALG_NULL`.
pub const TPM_ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_SHA256`.
pub const TPM_ALG_SHA256: u16 = 0x000B;
/// `TPM_ALG_AES`.
pub const TPM_ALG_AES: u16 = 0x0006;
/// `TPM_ALG_CFB`.
pub const TPM_ALG_CFB: u16 = 0x0043;
/// `TPM_ALG_ECC`.
pub const TPM_ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_ECDH`.
pub const TPM_ALG_ECDH: u16 = 0x0018;
/// `TPM_ECC_NIST_P256`.
pub const TPM_ECC_NIST_P256: u16 = 0x0003;

/// `TPMA_OBJECT`: fixedTPM.
pub const TPM_OA_FIXED_TPM: u32 = 0x0000_0002;
/// `TPMA_OBJECT`: fixedParent.
pub const TPM_OA_FIXED_PARENT: u32 = 0x0000_0010;
/// `TPMA_OBJECT`: sensitiveDataOrigin.
pub const TPM_OA_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
/// `TPMA_OBJECT`: userWithAuth.
pub const TPM_OA_USER_WITH_AUTH: u32 = 0x0000_0040;
/// `TPMA_OBJECT`: noDA.
pub const TPM_OA_NO_DA: u32 = 0x0000_0400;
/// `TPMA_OBJECT`: restricted.
pub const TPM_OA_RESTRICTED: u32 = 0x0001_0000;
/// `TPMA_OBJECT`: decrypt.
pub const TPM_OA_DECRYPT: u32 = 0x0002_0000;

/// `TPM_CAP_TPM_PROPERTIES`.
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
/// `TPM_PT_FAMILY_INDICATOR`.
pub const TPM_PT_FAMILY_INDICATOR: u32 = 0x0000_0100;
/// TPM 2.0 family indicator value (`"2.0\0"`).
pub const TPM_FAMILY_INDICATOR_20: u32 = 0x322E_3000;

/// Largest TPM response accepted from a transport (TPM 2.0 Part 1
/// bounds response size; generous cap for ECC/name data).
pub const MAX_RESPONSE_LEN: usize = 65_536;

/// Storage primary P-256 template (TCG ECC SRK shape): restricted
/// decryption key, AES-128-CFB, no scheme, NIST P-256, NULL KDF.
#[must_use]
pub fn primary_storage_template() -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, TPM_ALG_ECC);
    push_u16(&mut out, TPM_ALG_SHA256);
    push_u32(
        &mut out,
        TPM_OA_FIXED_TPM
            | TPM_OA_FIXED_PARENT
            | TPM_OA_SENSITIVE_DATA_ORIGIN
            | TPM_OA_USER_WITH_AUTH
            | TPM_OA_NO_DA
            | TPM_OA_RESTRICTED
            | TPM_OA_DECRYPT,
    );
    push_u16(&mut out, 0); // authPolicy: empty
                           // TPMS_ECC_PARMS.symmetric = AES-128-CFB
    push_u16(&mut out, TPM_ALG_AES);
    push_u16(&mut out, 128);
    push_u16(&mut out, TPM_ALG_CFB);
    // scheme = TPM_ALG_NULL, curve = NIST P-256, kdf = TPM_ALG_NULL
    push_u16(&mut out, TPM_ALG_NULL);
    push_u16(&mut out, TPM_ECC_NIST_P256);
    push_u16(&mut out, TPM_ALG_NULL);
    // unique: empty ECC point (recommended zero-size template form)
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    out
}

/// P-256 ECDH child key template: unrestricted decryption key over
/// NIST P-256 with NULL scheme (`TPM2_ECDH_ZGen` accepts NULL or ECDH),
/// no symmetric cipher, NULL KDF.
#[must_use]
pub fn ecdh_key_template() -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, TPM_ALG_ECC);
    push_u16(&mut out, TPM_ALG_SHA256);
    push_u32(
        &mut out,
        TPM_OA_FIXED_TPM
            | TPM_OA_FIXED_PARENT
            | TPM_OA_SENSITIVE_DATA_ORIGIN
            | TPM_OA_USER_WITH_AUTH
            | TPM_OA_NO_DA
            | TPM_OA_DECRYPT,
    );
    push_u16(&mut out, 0); // authPolicy: empty
                           // symmetric = TPM_ALG_NULL (not a restricted decryption key)
    push_u16(&mut out, TPM_ALG_NULL);
    // scheme = TPMT_ECC_SCHEME { TPM_ALG_NULL }
    push_u16(&mut out, TPM_ALG_NULL);
    push_u16(&mut out, TPM_ECC_NIST_P256);
    push_u16(&mut out, TPM_ALG_NULL); // kdf
                                      // unique: empty ECC point
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    out
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_tpm2b(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u16::try_from(bytes.len()).expect("TPM2B length fits u16");
    push_u16(out, len);
    out.extend_from_slice(bytes);
}

/// Build a TPM command with an optional single `TPM_RS_PW` password
/// session (empty auth) and the given handles/parameters.
#[must_use]
pub fn build_command(handles: &[u32], auth: bool, command_code: u32, params: &[u8]) -> Vec<u8> {
    let tag = if auth {
        TPM_ST_SESSIONS
    } else {
        TPM_ST_NO_SESSIONS
    };
    let auth_len = if auth { 4 + 9 } else { 0 };
    let mut out = Vec::with_capacity(10 + handles.len() * 4 + auth_len + params.len());
    push_u16(&mut out, tag);
    push_u32(&mut out, 0); // size patched below
    push_u32(&mut out, command_code);
    for handle in handles {
        push_u32(&mut out, *handle);
    }
    if auth {
        // Authorization area: one TPM_RS_PW session, empty nonce and HMAC.
        push_u32(&mut out, 9);
        push_u32(&mut out, TPM_RS_PW);
        push_u16(&mut out, 0); // nonceCaller: empty
        out.push(0); // sessionAttributes
        push_u16(&mut out, 0); // hmac: empty (empty password)
    }
    out.extend_from_slice(params);
    let size = u32::try_from(out.len()).expect("TPM command length fits u32");
    out[2..6].copy_from_slice(&size.to_be_bytes());
    out
}

/// `TPMS_SENSITIVE_CREATE` wrapped in `TPM2B_SENSITIVE_CREATE`: empty user
/// auth and empty data (matching `sensitiveDataOrigin`).
fn sensitive_create_params(in_public: &[u8]) -> Vec<u8> {
    let mut params = Vec::new();
    // TPM2B_SENSITIVE_CREATE: size 4 = userAuth(0) + data(0)
    push_u16(&mut params, 4);
    push_u16(&mut params, 0);
    push_u16(&mut params, 0);
    push_tpm2b(&mut params, in_public);
    push_tpm2b(&mut params, &[]); // outsideInfo
    push_u32(&mut params, 0); // creationPCR: empty TPML_PCR_SELECTION
    params
}

/// `TPM2_CreatePrimary` command creating the deterministic owner SRK.
#[must_use]
pub fn create_primary_command() -> Vec<u8> {
    let params = sensitive_create_params(&primary_storage_template());
    build_command(&[TPM_RH_OWNER], true, TPM_CC_CREATE_PRIMARY, &params)
}

/// `TPM2_Create` command deriving the ECDH child key under `parent`.
#[must_use]
pub fn create_command(parent: u32) -> Vec<u8> {
    let params = sensitive_create_params(&ecdh_key_template());
    build_command(&[parent], true, TPM_CC_CREATE, &params)
}

/// `TPM2_Load` command loading an opaque blob pair under `parent`.
#[must_use]
pub fn load_command(parent: u32, private: &[u8], public: &[u8]) -> Vec<u8> {
    let mut params = Vec::new();
    push_tpm2b(&mut params, private);
    push_tpm2b(&mut params, public);
    build_command(&[parent], true, TPM_CC_LOAD, &params)
}

/// `TPM2_ECDH_ZGen` command for `key` and the peer ECC point `(x, y)`.
#[must_use]
pub fn ecdh_zgen_command(key: u32, x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut point = Vec::with_capacity(68);
    push_tpm2b(&mut point, x);
    push_tpm2b(&mut point, y);
    let mut params = Vec::with_capacity(2 + point.len());
    push_tpm2b(&mut params, &point);
    build_command(&[key], true, TPM_CC_ECDH_Z_GEN, &params)
}

/// `TPM2_FlushContext` command (no session) for a transient handle.
#[must_use]
pub fn flush_context_command(handle: u32) -> Vec<u8> {
    build_command(&[handle], false, TPM_CC_FLUSH_CONTEXT, &[])
}

/// `TPM2_GetCapability` probe for `TPM_PT_FAMILY_INDICATOR`.
#[must_use]
pub fn get_capability_command() -> Vec<u8> {
    let mut params = Vec::with_capacity(12);
    push_u32(&mut params, TPM_CAP_TPM_PROPERTIES);
    push_u32(&mut params, TPM_PT_FAMILY_INDICATOR);
    push_u32(&mut params, 1);
    build_command(&[], false, TPM_CC_GET_CAPABILITY, &params)
}

/// Parsed TPM response header and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmResponse {
    /// Response tag (`TPM_ST_NO_SESSIONS` or `TPM_ST_SESSIONS`).
    pub tag: u16,
    /// Response code (zero on success).
    pub rc: u32,
    /// Bytes after the 10-byte header (handles, parameters, auth area).
    pub body: Vec<u8>,
}

/// Parse and validate a raw TPM response, failing on a non-zero
/// response code.
///
/// # Errors
///
/// [`CustodyError::Backend`] for a short/malformed response or a TPM
/// error code.
pub fn parse_response(bytes: &[u8]) -> Result<TpmResponse, CustodyError> {
    if bytes.len() < 10 {
        return Err(CustodyError::Backend(format!(
            "TPM response is truncated ({} bytes)",
            bytes.len()
        )));
    }
    let tag = u16::from_be_bytes([bytes[0], bytes[1]]);
    let size = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    let rc = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
    if size < 10 || size > bytes.len() {
        return Err(CustodyError::Backend(format!(
            "TPM response size field {size} does not match {} received bytes",
            bytes.len()
        )));
    }
    if rc != 0 {
        return Err(CustodyError::Backend(format!(
            "TPM command failed: TPM_RC 0x{rc:08X}{}",
            tpm_rc_hint(rc)
        )));
    }
    Ok(TpmResponse {
        tag,
        rc,
        body: bytes[10..size].to_vec(),
    })
}

fn tpm_rc_hint(rc: u32) -> &'static str {
    // Format-one TPM_RC codes (TPM 2.0 Part 2 §6.6).
    match rc & 0x0000_0FFF {
        0x001 => " (TPM_RC_INITIALIZE: TPM not started)",
        0x084 => " (TPM_RC_VALUE)",
        0x08F => " (TPM_RC_AUTH_FAIL: wrong hierarchy/auth)",
        0x09A => " (TPM_RC_SCHEME)",
        0x09B => " (TPM_RC_SIZE)",
        0x09C => " (TPM_RC_SYMMETRIC)",
        0x09D => " (TPM_RC_TAG)",
        0x09E => " (TPM_RC_SELECTOR)",
        0x09F => " (TPM_RC_INSUFFICIENT)",
        0x0A0 => " (TPM_RC_SIGNATURE)",
        0x0A1 => " (TPM_RC_KEY_NOT_FOUND)",
        0x0A2 => " (TPM_RC_HANDLE)",
        0x0A3 => " (TPM_RC_KDF)",
        0x0A4 => " (TPM_RC_WARN)",
        0x0A5 => " (TPM_RC_INTEGRITY)",
        0x0A6 => " (TPM_RC_TICKET)",
        0x0A7 => " (TPM_RC_RESERVED_BITS)",
        0x0A8 => " (TPM_RC_BAD_AUTH)",
        _ => "",
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], CustodyError> {
        if self.pos + len > self.bytes.len() {
            return Err(CustodyError::Corrupt(format!(
                "TPM structure is truncated (needed {len} bytes, {} remain)",
                self.remaining()
            )));
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, CustodyError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, CustodyError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, CustodyError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn tpm2b(&mut self) -> Result<&'a [u8], CustodyError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

/// Extract the response handle area (if any) and the parameters area
/// from a response to a command that used a session. Works for
/// `TPM_ST_SESSIONS` (parameter-size prefix) and `TPM_ST_NO_SESSIONS`.
fn response_params(
    response: &TpmResponse,
    handle_count: usize,
) -> Result<(Vec<u32>, Vec<u8>), CustodyError> {
    let mut cursor = Cursor::new(&response.body);
    let mut handles = Vec::with_capacity(handle_count);
    for _ in 0..handle_count {
        handles.push(cursor.u32()?);
    }
    let params = if response.tag == TPM_ST_SESSIONS {
        let size = cursor.u32()? as usize;
        cursor.take(size)?.to_vec()
    } else {
        cursor.take(cursor.remaining())?.to_vec()
    };
    Ok((handles, params))
}

fn coordinate_32(bytes: &[u8]) -> Result<[u8; 32], CustodyError> {
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(CustodyError::Corrupt(format!(
            "TPM ECC coordinate must be 1..=32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

/// Parse the `x`/`y` coordinates out of a `TPM2B_PUBLIC` body for an
/// ECC P-256 key.
fn parse_ecc_public_key(public_area: &[u8]) -> Result<([u8; 32], [u8; 32]), CustodyError> {
    let mut cursor = Cursor::new(public_area);
    let key_type = cursor.u16()?;
    if key_type != TPM_ALG_ECC {
        return Err(CustodyError::Corrupt(format!(
            "TPM public key type 0x{key_type:04X} is not ECC"
        )));
    }
    let _name_alg = cursor.u16()?;
    let _attributes = cursor.u32()?;
    let _policy = cursor.tpm2b()?;
    // TPMS_ECC_PARMS.symmetric
    let symmetric = cursor.u16()?;
    if symmetric != TPM_ALG_NULL {
        let _key_bits = cursor.u16()?;
        let _mode = cursor.u16()?;
    }
    // scheme (TPMT_ECC_SCHEME): ECDH/ECDSA carry a hash algorithm.
    let scheme = cursor.u16()?;
    match scheme {
        TPM_ALG_NULL | TPM_ALG_ECDH => {
            if scheme != TPM_ALG_NULL {
                let _hash_alg = cursor.u16()?;
            }
        }
        other => {
            return Err(CustodyError::Corrupt(format!(
                "TPM public key scheme 0x{other:04X} is not ECDH"
            )));
        }
    }
    let curve = cursor.u16()?;
    if curve != TPM_ECC_NIST_P256 {
        return Err(CustodyError::Corrupt(format!(
            "TPM public key curve 0x{curve:04X} is not NIST P-256"
        )));
    }
    let kdf = cursor.u16()?;
    if kdf != TPM_ALG_NULL {
        let _hash_alg = cursor.u16()?;
    }
    let x = coordinate_32(cursor.tpm2b()?)?;
    let y = coordinate_32(cursor.tpm2b()?)?;
    Ok((x, y))
}

/// Opaque TPM key material stored in the custody record: the
/// `TPM2B_PRIVATE` and `TPM2B_PUBLIC` blobs returned by `TPM2_Create`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmKeyBlob {
    /// `TPM2B_PRIVATE` contents (encrypted/authenticated by the TPM).
    pub private: Vec<u8>,
    /// `TPM2B_PUBLIC` contents (the ECDH key template plus public point).
    pub public: Vec<u8>,
}

impl TpmKeyBlob {
    /// Encode as `len(private) u32 BE | private | len(public) u32 BE | public`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.private.len() + self.public.len());
        push_u32(
            &mut out,
            u32::try_from(self.private.len()).unwrap_or(u32::MAX),
        );
        out.extend_from_slice(&self.private);
        push_u32(
            &mut out,
            u32::try_from(self.public.len()).unwrap_or(u32::MAX),
        );
        out.extend_from_slice(&self.public);
        out
    }

    /// Decode a blob encoded by [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`CustodyError::Corrupt`] for truncated or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CustodyError> {
        let mut cursor = Cursor::new(bytes);
        let private_len = cursor.u32()? as usize;
        let private = cursor.take(private_len)?.to_vec();
        let public_len = cursor.u32()? as usize;
        let public = cursor.take(public_len)?.to_vec();
        if cursor.remaining() != 0 {
            return Err(CustodyError::Corrupt(format!(
                "TPM custody key blob has {} trailing bytes",
                cursor.remaining()
            )));
        }
        if private.is_empty() || public.is_empty() {
            return Err(CustodyError::Corrupt(
                "TPM custody key blob is empty".to_string(),
            ));
        }
        Ok(Self { private, public })
    }
}

/// TPM command transport (one request/response exchange).
pub trait TpmTransport: Send {
    /// Send one TPM command and return its raw response.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unavailable`] or [`CustodyError::Backend`] for
    /// device/transport failures.
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>, CustodyError>;
}

fn transact(transport: &mut dyn TpmTransport, command: &[u8]) -> Result<TpmResponse, CustodyError> {
    let raw = transport.transact(command)?;
    parse_response(&raw)
}

/// Probe that the transport reaches a TPM 2.0 device.
///
/// # Errors
///
/// [`CustodyError::Unavailable`] when no TPM responds or it is not TPM 2.0.
pub fn probe(transport: &mut dyn TpmTransport) -> Result<(), CustodyError> {
    let response = transact(transport, &get_capability_command()).map_err(|error| {
        CustodyError::Unavailable(format!("TPM 2.0 device did not answer: {error}"))
    })?;
    let mut cursor = Cursor::new(&response.body);
    let _more = cursor.u8()?;
    let capability = cursor.u32()?;
    if capability != TPM_CAP_TPM_PROPERTIES {
        return Err(CustodyError::Unavailable(format!(
            "unexpected TPM capability 0x{capability:08X}"
        )));
    }
    let count = cursor.u32()?;
    if count == 0 {
        return Err(CustodyError::Unavailable(
            "TPM returned no capability properties".to_string(),
        ));
    }
    let _property = cursor.u32()?;
    let family = cursor.u32()?;
    if family != TPM_FAMILY_INDICATOR_20 {
        return Err(CustodyError::Unavailable(format!(
            "TPM family indicator 0x{family:08X} is not TPM 2.0"
        )));
    }
    Ok(())
}

struct CreatedKey {
    private: Vec<u8>,
    public: Vec<u8>,
    x: [u8; 32],
    y: [u8; 32],
}

fn create_primary(transport: &mut dyn TpmTransport) -> Result<u32, CustodyError> {
    let response = transact(transport, &create_primary_command()).map_err(|error| {
        CustodyError::Backend(format!(
            "TPM2_CreatePrimary failed (owner hierarchy auth must be empty): {error}"
        ))
    })?;
    let (handles, _params) = response_params(&response, 1)?;
    handles
        .first()
        .copied()
        .ok_or_else(|| CustodyError::Backend("TPM2_CreatePrimary returned no handle".to_string()))
}

fn flush(transport: &mut dyn TpmTransport, handle: u32) {
    let _ = transact(transport, &flush_context_command(handle));
}

fn create_ecdh_key(transport: &mut dyn TpmTransport) -> Result<CreatedKey, CustodyError> {
    let primary = create_primary(transport)?;
    let result = (|| {
        let response = transact(transport, &create_command(primary))?;
        let (_, params) = response_params(&response, 0)?;
        let mut cursor = Cursor::new(&params);
        let private = cursor.tpm2b()?.to_vec();
        let public = cursor.tpm2b()?;
        if private.is_empty() || public.is_empty() {
            return Err(CustodyError::Backend(
                "TPM2_Create returned an empty key blob".to_string(),
            ));
        }
        let (x, y) = parse_ecc_public_key(public)?;
        Ok(CreatedKey {
            private,
            public: public.to_vec(),
            x,
            y,
        })
    })();
    flush(transport, primary);
    result
}

fn ecdh_zgen(
    transport: &mut dyn TpmTransport,
    blob: &TpmKeyBlob,
    peer_public: &[u8],
) -> Result<[u8; 32], CustodyError> {
    if peer_public.len() != P256_PUBLIC_KEY_LEN || peer_public[0] != 0x04 {
        return Err(CustodyError::Corrupt(format!(
            "peer P-256 public key must be {P256_PUBLIC_KEY_LEN}-byte uncompressed SEC1"
        )));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&peer_public[1..33]);
    let mut y = [0u8; 32];
    y.copy_from_slice(&peer_public[33..65]);

    let primary = create_primary(transport)?;
    let result = (|| {
        let response = transact(
            transport,
            &load_command(primary, &blob.private, &blob.public),
        )
        .map_err(|error| {
            CustodyError::Backend(format!(
                "TPM2_Load failed (the custody blob is bound to this TPM state): {error}"
            ))
        })?;
        let (handles, _params) = response_params(&response, 1)?;
        let key = handles
            .first()
            .copied()
            .ok_or_else(|| CustodyError::Backend("TPM2_Load returned no handle".to_string()))?;
        let inner = (|| {
            let response = transact(transport, &ecdh_zgen_command(key, &x, &y))?;
            let (_, params) = response_params(&response, 0)?;
            let mut cursor = Cursor::new(&params);
            let point = cursor.tpm2b()?;
            let mut point_cursor = Cursor::new(point);
            let z_x = point_cursor.tpm2b()?;
            let _z_y = point_cursor.tpm2b()?;
            coordinate_32(z_x)
        })();
        flush(transport, key);
        inner
    })();
    flush(transport, primary);
    result
}

/// `/dev/tpmrm0` (or `$LIMNIUM_TPM_DEVICE`) character-device transport.
pub struct DevTpmTransport {
    path: PathBuf,
    file: std::fs::File,
}

impl DevTpmTransport {
    /// Open a TPM character device for read/write.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unavailable`] when the device cannot be opened.
    pub fn open(path: &Path) -> Result<Self, CustodyError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|error| {
                CustodyError::Unavailable(format!(
                    "cannot open TPM device {}: {error}",
                    path.display()
                ))
            })?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    /// Path of the opened device.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for DevTpmTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevTpmTransport")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl TpmTransport for DevTpmTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>, CustodyError> {
        use std::io::{Read as _, Write as _};
        self.file.write_all(command).map_err(|error| {
            CustodyError::Backend(format!("TPM device {} write: {error}", self.path.display()))
        })?;
        let mut header = [0u8; 10];
        self.file.read_exact(&mut header).map_err(|error| {
            CustodyError::Backend(format!("TPM device {} read: {error}", self.path.display()))
        })?;
        let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
        if !(10..=MAX_RESPONSE_LEN).contains(&size) {
            return Err(CustodyError::Backend(format!(
                "TPM device {} returned invalid response size {size}",
                self.path.display()
            )));
        }
        let mut response = Vec::with_capacity(size);
        response.extend_from_slice(&header);
        let rest = size - 10;
        if rest > 0 {
            let mut body = vec![0u8; rest];
            self.file.read_exact(&mut body).map_err(|error| {
                CustodyError::Backend(format!("TPM device {} read: {error}", self.path.display()))
            })?;
            response.extend_from_slice(&body);
        }
        Ok(response)
    }
}

/// Resolve the TPM device path: `$LIMNIUM_TPM_DEVICE`, else
/// `/dev/tpmrm0`, else `/dev/tpm0`.
///
/// # Errors
///
/// [`CustodyError::Unavailable`] when no device path exists.
pub fn system_device_path() -> Result<PathBuf, CustodyError> {
    if let Ok(value) = std::env::var("LIMNIUM_TPM_DEVICE") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    for candidate in ["/dev/tpmrm0", "/dev/tpm0"] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return Ok(path);
        }
    }
    Err(CustodyError::Unavailable(
        "no TPM 2.0 device found (/dev/tpmrm0 is missing; set LIMNIUM_TPM_DEVICE or run \
         on a machine with a TPM 2.0; swtpm can emulate one for tests)"
            .to_string(),
    ))
}

/// TPM 2.0 custody backend. Holds a transport for the lifetime of the
/// backend; the key material lives in the opaque [`TpmKeyBlob`] inside
/// the vault's custody state (no TPM NV slots are consumed).
pub struct TpmBackend {
    transport: Mutex<Box<dyn TpmTransport>>,
}

impl TpmBackend {
    /// Open the system TPM device (`$LIMNIUM_TPM_DEVICE` or
    /// `/dev/tpmrm0` / `/dev/tpm0`).
    ///
    /// # Errors
    ///
    /// [`CustodyError::Unavailable`] when no device is present.
    pub fn system() -> Result<Self, CustodyError> {
        let path = system_device_path()?;
        let transport = DevTpmTransport::open(&path)?;
        Ok(Self {
            transport: Mutex::new(Box::new(transport)),
        })
    }

    /// Build a backend over an injected transport (tests: `swtpm`).
    #[must_use]
    pub fn with_transport(transport: Box<dyn TpmTransport>) -> Self {
        Self {
            transport: Mutex::new(transport),
        }
    }

    fn run<T>(
        &self,
        action: impl FnOnce(&mut dyn TpmTransport) -> Result<T, CustodyError>,
    ) -> Result<T, CustodyError> {
        let mut guard = self
            .transport
            .lock()
            .map_err(|_| CustodyError::Backend("TPM transport lock poisoned".to_string()))?;
        action(guard.as_mut())
    }
}

impl fmt::Debug for TpmBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmBackend").finish_non_exhaustive()
    }
}

impl HardwareKeyBackend for TpmBackend {
    fn provider(&self) -> HardwareProvider {
        HardwareProvider::Tpm
    }

    fn check_available(&self) -> Result<(), CustodyError> {
        self.run(probe)
    }

    fn create_key(&self, label: &str) -> Result<HardwareKey, CustodyError> {
        let created = self.run(create_ecdh_key)?;
        let blob = TpmKeyBlob {
            private: created.private,
            public: created.public,
        }
        .to_bytes();
        let mut public_key = Vec::with_capacity(P256_PUBLIC_KEY_LEN);
        public_key.push(0x04);
        public_key.extend_from_slice(&created.x);
        public_key.extend_from_slice(&created.y);
        Ok(HardwareKey {
            reference: format!("tpm:{label}"),
            public_key,
            key_blob: Some(blob),
        })
    }

    fn ecdh(&self, key: &HardwareKey, peer_public: &[u8]) -> Result<[u8; 32], CustodyError> {
        let blob_bytes = key
            .key_blob
            .as_deref()
            .ok_or_else(|| CustodyError::Corrupt("TPM custody key has no key blob".to_string()))?;
        let blob = TpmKeyBlob::from_bytes(blob_bytes)?;
        self.run(|transport| ecdh_zgen(transport, &blob, peer_public))
    }

    fn delete_key(&self, _key: &HardwareKey) -> Result<(), CustodyError> {
        // TPM custody keys are transient children of the deterministic
        // storage primary; only the opaque blob in the vault's custody
        // record holds them. Clearing that record on unbind removes
        // every reference, so there is no TPM NV slot to delete.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_match_tpm2_wire_layout() {
        let primary = primary_storage_template();
        // type(2) nameAlg(2) attrs(4) policy(2) symmetric(6) scheme(2)
        // curve(2) kdf(2) unique(4) = 26 bytes
        assert_eq!(primary.len(), 26);
        assert_eq!(&primary[0..2], &TPM_ALG_ECC.to_be_bytes());
        assert_eq!(&primary[2..4], &TPM_ALG_SHA256.to_be_bytes());
        assert_eq!(&primary[4..8], &0x0003_0472u32.to_be_bytes());
        assert_eq!(&primary[8..10], &0u16.to_be_bytes());
        assert_eq!(&primary[10..12], &TPM_ALG_AES.to_be_bytes());
        assert_eq!(&primary[12..14], &128u16.to_be_bytes());
        assert_eq!(&primary[14..16], &TPM_ALG_CFB.to_be_bytes());
        assert_eq!(&primary[16..18], &TPM_ALG_NULL.to_be_bytes());
        assert_eq!(&primary[18..20], &TPM_ECC_NIST_P256.to_be_bytes());
        assert_eq!(&primary[20..22], &TPM_ALG_NULL.to_be_bytes());
        assert_eq!(&primary[22..26], &[0, 0, 0, 0]);

        let ecdh = ecdh_key_template();
        // type(2) nameAlg(2) attrs(4) policy(2) symmetric(2) scheme(2)
        // curve(2) kdf(2) unique(4) = 22 bytes
        assert_eq!(ecdh.len(), 22);
        assert_eq!(&ecdh[4..8], &0x0002_0472u32.to_be_bytes());
        assert_eq!(&ecdh[10..12], &TPM_ALG_NULL.to_be_bytes());
        assert_eq!(&ecdh[12..14], &TPM_ALG_NULL.to_be_bytes());
        assert_eq!(&ecdh[14..16], &TPM_ECC_NIST_P256.to_be_bytes());
        assert_eq!(&ecdh[16..18], &TPM_ALG_NULL.to_be_bytes());
        assert_eq!(&ecdh[18..22], &[0, 0, 0, 0]);
    }

    #[test]
    fn create_primary_command_has_password_session_and_size() {
        let command = create_primary_command();
        let tag = u16::from_be_bytes([command[0], command[1]]);
        let size = u32::from_be_bytes([command[2], command[3], command[4], command[5]]);
        let cc = u32::from_be_bytes([command[6], command[7], command[8], command[9]]);
        assert_eq!(tag, TPM_ST_SESSIONS);
        assert_eq!(size as usize, command.len());
        assert_eq!(cc, TPM_CC_CREATE_PRIMARY);
        // Handle TPM_RH_OWNER
        assert_eq!(&command[10..14], &TPM_RH_OWNER.to_be_bytes());
        // authorizationSize = 9, TPM_RS_PW, empty nonce, attrs 0, empty hmac
        assert_eq!(&command[14..18], &9u32.to_be_bytes());
        assert_eq!(&command[18..22], &TPM_RS_PW.to_be_bytes());
        assert_eq!(&command[22..27], &[0, 0, 0, 0, 0]);
        // TPM2B_SENSITIVE_CREATE size 4 (empty userAuth + empty data)
        assert_eq!(&command[27..33], &[0, 4, 0, 0, 0, 0]);
        // inPublic TPM2B size = template length
        let in_public_len = usize::from(u16::from_be_bytes([command[33], command[34]]));
        assert_eq!(in_public_len, primary_storage_template().len());
        let tail = 35 + in_public_len;
        // outsideInfo (2 bytes) + creationPCR count (4 bytes)
        assert_eq!(&command[tail..tail + 6], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(command.len(), tail + 6);
    }

    #[test]
    fn ecdh_zgen_and_load_commands_match_wire_layout() {
        let x = [0x11u8; 32];
        let y = [0x22u8; 32];
        let command = ecdh_zgen_command(0x8000_0000, &x, &y);
        assert_eq!(&command[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(&command[10..14], &0x8000_0000u32.to_be_bytes());
        assert_eq!(&command[14..18], &9u32.to_be_bytes());
        // inPoint TPM2B_ECC_POINT: size 68, x size 32, x, y size 32, y
        let params = &command[27..];
        assert_eq!(&params[0..2], &68u16.to_be_bytes());
        assert_eq!(&params[2..4], &32u16.to_be_bytes());
        assert_eq!(&params[4..36], &x);
        assert_eq!(&params[36..38], &32u16.to_be_bytes());
        assert_eq!(&params[38..70], &y);
        assert_eq!(params.len(), 70);

        let load = load_command(0x8000_0001, &[1, 2, 3], &[4, 5]);
        assert_eq!(&load[10..14], &0x8000_0001u32.to_be_bytes());
        assert_eq!(&load[27..], &[0, 3, 1, 2, 3, 0, 2, 4, 5]);

        let flush = flush_context_command(0x8000_0002);
        assert_eq!(&flush[0..2], &TPM_ST_NO_SESSIONS.to_be_bytes());
        assert_eq!(flush.len(), 14);
        assert_eq!(&flush[10..14], &0x8000_0002u32.to_be_bytes());
    }

    #[test]
    fn response_parser_extracts_handles_and_params() {
        // TPM_ST_SESSIONS response: 1 handle, 4 param bytes, 5 auth bytes.
        let mut bytes = Vec::new();
        push_u16(&mut bytes, TPM_ST_SESSIONS);
        let total = 10 + 4 + 4 + 4 + 5;
        push_u32(&mut bytes, u32::try_from(total).unwrap());
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0x8000_0000);
        push_u32(&mut bytes, 4);
        bytes.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        bytes.extend_from_slice(&[0, 0, 1, 0, 0]);
        let response = parse_response(&bytes).expect("parse");
        let (handles, params) = response_params(&response, 1).expect("params");
        assert_eq!(handles, vec![0x8000_0000]);
        assert_eq!(params, vec![0xAA, 0xBB, 0xCC, 0xDD]);

        // Non-zero TPM_RC surfaces as a readable backend error.
        let mut error = bytes.clone();
        error[6..10].copy_from_slice(&0x0000_008Fu32.to_be_bytes());
        let error = parse_response(&error).expect_err("error rc");
        assert!(error.to_string().contains("AUTH_FAIL"), "{error}");

        // Truncated / inconsistent sizes fail closed.
        assert!(parse_response(&bytes[..8]).is_err());
        let mut bad = bytes.clone();
        bad[2..6].copy_from_slice(&999u32.to_be_bytes());
        assert!(parse_response(&bad).is_err());
    }

    fn ecc_public_area(x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut public_area = Vec::new();
        push_u16(&mut public_area, TPM_ALG_ECC);
        push_u16(&mut public_area, TPM_ALG_SHA256);
        push_u32(&mut public_area, 0x0002_0472);
        push_u16(&mut public_area, 0); // authPolicy
        push_u16(&mut public_area, TPM_ALG_NULL); // symmetric
        push_u16(&mut public_area, TPM_ALG_ECDH);
        push_u16(&mut public_area, TPM_ALG_SHA256);
        push_u16(&mut public_area, TPM_ECC_NIST_P256);
        push_u16(&mut public_area, TPM_ALG_NULL);
        push_tpm2b(&mut public_area, x);
        push_tpm2b(&mut public_area, y);
        public_area
    }

    #[test]
    fn ecc_public_key_parser_round_trips_and_pads_short_coordinates() {
        let x = [0x0Au8; 32];
        let y = [0x0Bu8; 32];
        let public_area = ecc_public_area(&x, &y);
        let (parsed_x, parsed_y) = parse_ecc_public_key(&public_area).expect("parse");
        assert_eq!(parsed_x, x);
        assert_eq!(parsed_y, y);

        // A TPM may return a coordinate with leading zero bytes trimmed;
        // it is left-padded back to 32 bytes.
        let short_x = [0x0Au8];
        let short_y = [0x0Bu8; 3];
        let short_area = ecc_public_area(&short_x, &short_y);
        let (parsed_x, parsed_y) = parse_ecc_public_key(&short_area).expect("short coords");
        assert_eq!(parsed_x[0], 0);
        assert_eq!(parsed_x[30], 0);
        assert_eq!(parsed_x[31], 0x0A);
        assert_eq!(parsed_y[0], 0);
        assert_eq!(&parsed_y[29..32], &[0x0B, 0x0B, 0x0B]);

        // Wrong key type / curve fails closed.
        let mut bad = public_area.clone();
        bad[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        assert!(parse_ecc_public_key(&bad).is_err());
        let mut bad = public_area.clone();
        bad[18..20].copy_from_slice(&0x0004u16.to_be_bytes());
        assert!(parse_ecc_public_key(&bad).is_err());
    }

    #[test]
    fn tpm_key_blob_round_trips_and_rejects_malformed() {
        let blob = TpmKeyBlob {
            private: vec![1, 2, 3, 4],
            public: vec![5, 6],
        };
        let bytes = blob.to_bytes();
        assert_eq!(TpmKeyBlob::from_bytes(&bytes).expect("decode"), blob);
        assert!(TpmKeyBlob::from_bytes(&bytes[..3]).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(TpmKeyBlob::from_bytes(&trailing).is_err());
        assert!(TpmKeyBlob::from_bytes(&[0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }
}
