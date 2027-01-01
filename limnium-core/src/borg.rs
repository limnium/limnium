//! Read-only Borg 1.x repository reader (#205 phase 2).
//!
//! Pure-Rust reader for Borg 1.x (1.0–1.4) repositories: repository
//! config, append-only segments (PUT/DELETE/COMMIT log replay), key files
//! and repokeys (`PBKDF2-HMAC-SHA256` + AES-256-CTR), every encryption
//! mode (`none`, `keyfile`, `repokey`, `keyfile-blake2`, `repokey-blake2`,
//! `authenticated`, `authenticated-blake2`, and the legacy `passphrase`
//! mode), chunk compression (`none`, `lz4`, `zlib`, `lzma`, `zstd`, and
//! `obfuscate`), metadata authentication (TAM), msgpack manifest/archive/
//! item streams, and file/directory/symlink/hardlink restore.
//!
//! Open a repository with [`BorgRepo::open`], list archives with
//! [`BorgRepo::snapshots`], and browse/restore content through
//! [`BorgRepo::ls`], [`BorgRepo::read_file`], [`BorgRepo::walk_snapshot`],
//! [`BorgRepo::find`], and [`BorgRepo::restore`].
//!
//! Every object is authenticated before use (AES-256-CTR + HMAC-SHA256 or
//! `BLAKE2b` for encrypted modes; ID hash check for every mode) and the
//! manifest/archive metadata TAM is verified when present. Untrusted
//! repository data is bounded: segment entry/object sizes, msgpack depth
//! and node counts, archive/item stream sizes, decompressed chunk output,
//! and item paths (no absolute paths, `..`, NUL, or backslashes) are
//! validated before use.

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use aes::cipher::{KeyIvInit as _, StreamCipher as _};
use base64::Engine as _;
use blake2::digest::{Update as _, VariableOutput as _};
use blake2::Blake2bVar;
use ctr::Ctr128BE;
use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256, Sha512};

use crate::error::{Result, VaultError};

type Aes256Ctr = Ctr128BE<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// Borg `MAX_OBJECT_SIZE` (20 MiB including the 41-byte PUT header).
const MAX_OBJECT_SIZE: u32 = 20 * 1024 * 1024;
/// Borg `MAX_DATA_SIZE` (plaintext chunk upper bound).
const MAX_DATA_SIZE: usize = 20_971_479;
const MAX_KEY_MATERIAL_BYTES: usize = 64 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 1 << 20;
const MAX_ITEM_STREAM_BYTES: usize = 512 << 20;
const MAX_ARCHIVES: usize = 100_000;
const MAX_ITEMS: usize = 2_000_000;
const MAX_ITEM_CHUNKS_PER_FILE: usize = 1_000_000;
const MAX_MSGPACK_DEPTH: usize = 48;
const MAX_MSGPACK_NODES: usize = 4_000_000;
const MAX_MSGPACK_CONTAINER: usize = 2_000_000;
const MAX_SEGMENTS: usize = 1_000_000;
const MAX_HARDLINK_DEPTH: usize = 16;
const MAX_PBKDF2_ITERATIONS: u64 = 10_000_000;
const MAX_KEYFILE_SCAN: usize = 4096;
const SEGMENT_MAGIC: &[u8; 8] = b"BORG_SEG";
const TAG_PUT: u8 = 0;
const TAG_DELETE: u8 = 1;
const TAG_COMMIT: u8 = 2;
const PUT_HEADER_LEN: u32 = 41;
const HEADER_LEN: u32 = 9;

const TYPE_KEYFILE: u8 = 0x00;
const TYPE_PASSPHRASE: u8 = 0x01;
const TYPE_PLAINTEXT: u8 = 0x02;
const TYPE_REPOKEY: u8 = 0x03;
const TYPE_KEYFILE_BLAKE2: u8 = 0x04;
const TYPE_REPOKEY_BLAKE2: u8 = 0x05;
const TYPE_AUTH_BLAKE2: u8 = 0x06;
const TYPE_AUTH: u8 = 0x07;

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("borg: {}", message.into()))
}

// ---------------------------------------------------------------------
// Minimal bounded msgpack decoder
// ---------------------------------------------------------------------

/// A decoded msgpack value. Borg 1.x writes the pre-2.0 "raw" format, so
/// both `str` and `bin` families decode to [`Mp::Bytes`].
#[derive(Clone, Debug, PartialEq)]
enum Mp {
    Nil,
    Bool(bool),
    Int(i128),
    Bytes(Vec<u8>),
    Array(Vec<Mp>),
    Map(Vec<(Mp, Mp)>),
}

impl Mp {
    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Mp]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&[(Mp, Mp)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(value) => u64::try_from(*value).ok(),
            _ => None,
        }
    }
}

fn mp_get<'a>(map: &'a [(Mp, Mp)], key: &[u8]) -> Option<&'a Mp> {
    map.iter()
        .find(|(candidate, _)| candidate.as_bytes() == Some(key))
        .map(|(_, value)| value)
}

fn mp_bytes_string(value: &Mp, label: &str) -> Result<String> {
    let bytes = value
        .as_bytes()
        .ok_or_else(|| corrupt(format!("{label} is not a msgpack string")))?;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn mp_u32(value: &Mp, label: &str) -> Result<u32> {
    let number = value
        .as_u64()
        .ok_or_else(|| corrupt(format!("{label} is not a non-negative integer")))?;
    u32::try_from(number).map_err(|_| corrupt(format!("{label} does not fit in u32")))
}

struct MpParser<'a> {
    data: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> MpParser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            nodes: 0,
        }
    }

    fn parse_single(data: &'a [u8]) -> Result<Mp> {
        let mut parser = Self::new(data);
        let value = parser.parse_one(0)?;
        if parser.pos != data.len() {
            return Err(corrupt(format!(
                "trailing bytes after msgpack value at offset {}",
                parser.pos
            )));
        }
        Ok(value)
    }

    fn parse_all(data: &'a [u8]) -> Result<Vec<Mp>> {
        let mut parser = Self::new(data);
        let mut values = Vec::new();
        while parser.pos < data.len() {
            values.push(parser.parse_one(0)?);
            if values.len() > MAX_ITEMS {
                return Err(corrupt(format!(
                    "msgpack stream exceeds {MAX_ITEMS} values"
                )));
            }
        }
        Ok(values)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let remaining = self.data.len().saturating_sub(self.pos);
        if len > remaining {
            return Err(corrupt(format!(
                "truncated msgpack value at offset {} (need {len} bytes, {remaining} left)",
                self.pos
            )));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_be(&mut self, len: usize) -> Result<u64> {
        let bytes = self.take(len)?;
        let mut value = 0u64;
        for byte in bytes {
            value = (value << 8) | u64::from(*byte);
        }
        Ok(value)
    }

    fn read_len(&mut self, len_bytes: usize) -> Result<usize> {
        let raw = self.read_be(len_bytes)?;
        let len =
            usize::try_from(raw).map_err(|_| corrupt("msgpack length does not fit in memory"))?;
        // Every array/map element takes at least one byte; reject lengths
        // that cannot possibly fit in the remaining input before allocating.
        if len > self.data.len().saturating_sub(self.pos) {
            return Err(corrupt(format!(
                "msgpack length {len} exceeds remaining input at offset {}",
                self.pos
            )));
        }
        if len > MAX_MSGPACK_CONTAINER {
            return Err(corrupt(format!(
                "msgpack container length {len} exceeds {MAX_MSGPACK_CONTAINER}"
            )));
        }
        Ok(len)
    }

    fn parse_bytes_len(&mut self, len_bytes: usize) -> Result<Mp> {
        let raw = self.read_be(len_bytes)?;
        let len = usize::try_from(raw)
            .map_err(|_| corrupt("msgpack string length does not fit in memory"))?;
        Ok(Mp::Bytes(self.take(len)?.to_vec()))
    }

    #[allow(clippy::too_many_lines)]
    fn parse_one(&mut self, depth: usize) -> Result<Mp> {
        if depth > MAX_MSGPACK_DEPTH {
            return Err(corrupt(format!(
                "msgpack nesting exceeds {MAX_MSGPACK_DEPTH} levels"
            )));
        }
        self.nodes += 1;
        if self.nodes > MAX_MSGPACK_NODES {
            return Err(corrupt(format!(
                "msgpack document exceeds {MAX_MSGPACK_NODES} values"
            )));
        }
        let tag = self.read_u8()?;
        match tag {
            0x00..=0x7f => Ok(Mp::Int(i128::from(tag))),
            0x80..=0x8f => self.parse_map(depth, usize::from(tag & 0x0f)),
            0x90..=0x9f => self.parse_array(depth, usize::from(tag & 0x0f)),
            0xa0..=0xbf => {
                let len = usize::from(tag & 0x1f);
                Ok(Mp::Bytes(self.take(len)?.to_vec()))
            }
            0xc0 => Ok(Mp::Nil),
            0xc1 => Err(corrupt("reserved msgpack tag 0xc1")),
            0xc2 => Ok(Mp::Bool(false)),
            0xc3 => Ok(Mp::Bool(true)),
            0xc4 => {
                let len = usize::from(self.read_u8()?);
                Ok(Mp::Bytes(self.take(len)?.to_vec()))
            }
            0xc5 | 0xda => self.parse_bytes_len(2),
            0xc6 | 0xdb => self.parse_bytes_len(4),
            0xc7..=0xcb | 0xd4..=0xd8 => Err(corrupt("unsupported msgpack float/ext type")),
            0xcc => Ok(Mp::Int(i128::from(self.read_u8()?))),
            0xcd => Ok(Mp::Int(i128::from(self.read_be(2)?))),
            0xce => Ok(Mp::Int(i128::from(self.read_be(4)?))),
            0xcf => Ok(Mp::Int(i128::from(self.read_be(8)?))),
            0xd0 => Ok(Mp::Int(i128::from(self.read_u8()? as i8))),
            0xd1 => Ok(Mp::Int(i128::from(self.read_be(2)? as u16 as i16))),
            0xd2 => Ok(Mp::Int(i128::from(self.read_be(4)? as u32 as i32))),
            0xd3 => Ok(Mp::Int(i128::from(self.read_be(8)? as i64))),
            0xd9 => self.parse_bytes_len(1),
            0xdc => {
                let len = usize::try_from(self.read_be(2)?).unwrap_or(0);
                self.parse_array(depth, len)
            }
            0xdd => {
                let len = self.read_len(4)?;
                self.parse_array(depth, len)
            }
            0xde => {
                let len = usize::try_from(self.read_be(2)?).unwrap_or(0);
                self.parse_map(depth, len)
            }
            0xdf => {
                let len = self.read_len(4)?;
                self.parse_map(depth, len)
            }
            0xe0..=0xff => Ok(Mp::Int(i128::from(tag as i8))),
        }
    }

    fn parse_array(&mut self, depth: usize, len: usize) -> Result<Mp> {
        if len > self.data.len().saturating_sub(self.pos) {
            return Err(corrupt(format!(
                "msgpack array length {len} exceeds remaining input at offset {}",
                self.pos
            )));
        }
        if len > MAX_MSGPACK_CONTAINER {
            return Err(corrupt(format!(
                "msgpack array length {len} exceeds {MAX_MSGPACK_CONTAINER}"
            )));
        }
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(self.parse_one(depth + 1)?);
        }
        Ok(Mp::Array(items))
    }

    fn parse_map(&mut self, depth: usize, len: usize) -> Result<Mp> {
        if len > self.data.len().saturating_sub(self.pos) {
            return Err(corrupt(format!(
                "msgpack map length {len} exceeds remaining input at offset {}",
                self.pos
            )));
        }
        if len > MAX_MSGPACK_CONTAINER {
            return Err(corrupt(format!(
                "msgpack map length {len} exceeds {MAX_MSGPACK_CONTAINER}"
            )));
        }
        let mut entries = Vec::with_capacity(len);
        for _ in 0..len {
            let key = self.parse_one(depth + 1)?;
            let value = self.parse_one(depth + 1)?;
            entries.push((key, value));
        }
        Ok(Mp::Map(entries))
    }
}

// ---------------------------------------------------------------------
// Key material and repository crypto
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnvelopeKind {
    Plaintext,
    Authenticated,
    Aes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdKind {
    Sha256,
    HmacSha256,
    Blake2b,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacKind {
    HmacSha256,
    Blake2b,
}

#[derive(Clone)]
struct BorgKey {
    key_type: u8,
    envelope: EnvelopeKind,
    id_kind: IdKind,
    mac_kind: MacKind,
    enc_key: [u8; 32],
    enc_hmac_key: Vec<u8>,
    id_key: Vec<u8>,
    #[allow(dead_code)]
    chunk_seed: i32,
    tam_required: bool,
}

impl std::fmt::Debug for BorgKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BorgKey")
            .field("key_type", &self.key_type)
            .field("envelope", &self.envelope)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TamInfo {
    suite: String,
    hmac: Vec<u8>,
    salt: Vec<u8>,
}

#[derive(Clone, Debug)]
struct KeyMaterial {
    enc_key: [u8; 32],
    enc_hmac_key: Vec<u8>,
    id_key: Vec<u8>,
    chunk_seed: i32,
    tam_required: Option<bool>,
}

#[derive(Clone, Debug)]
struct EncryptedKeyBlob {
    salt: Vec<u8>,
    iterations: u32,
    hash: Vec<u8>,
    data: Vec<u8>,
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex(text: &str, label: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(corrupt(format!("invalid hex in {label}")));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0);
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0);
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn id_from_bytes(bytes: &[u8], label: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| corrupt(format!("{label} must be 32 bytes, got {}", bytes.len())))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|error| corrupt(format!("invalid HMAC key: {error}")))?;
    for part in parts {
        hmac::Mac::update(&mut mac, part);
    }
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha512::new_from_slice(key)
        .map_err(|error| corrupt(format!("invalid HMAC-SHA512 key: {error}")))?;
    hmac::Mac::update(&mut mac, data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn blake2b_256(parts: &[&[u8]]) -> Result<[u8; 32]> {
    let mut hasher =
        Blake2bVar::new(32).map_err(|error| corrupt(format!("blake2b init failed: {error}")))?;
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    hasher
        .finalize_variable(&mut out)
        .map_err(|error| corrupt(format!("blake2b finalize failed: {error}")))?;
    Ok(out)
}

fn aes256_ctr_apply(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let mut cipher = Aes256Ctr::new(key.into(), iv.into());
    cipher.apply_keystream(data);
}

impl BorgKey {
    fn plaintext() -> Self {
        Self {
            key_type: TYPE_PLAINTEXT,
            envelope: EnvelopeKind::Plaintext,
            id_kind: IdKind::Sha256,
            mac_kind: MacKind::HmacSha256,
            enc_key: [0u8; 32],
            enc_hmac_key: Vec::new(),
            id_key: Vec::new(),
            chunk_seed: 0,
            tam_required: false,
        }
    }

    fn is_repokey(&self) -> bool {
        matches!(
            self.key_type,
            TYPE_REPOKEY | TYPE_REPOKEY_BLAKE2 | TYPE_AUTH | TYPE_AUTH_BLAKE2
        )
    }

    fn accepts_envelope_type(&self, envelope_type: u8) -> bool {
        if envelope_type == self.key_type {
            return true;
        }
        // RepoKey accepts the legacy passphrase envelope type (0x01) as
        // well (borg's PassphraseKey migration path).
        self.is_repokey() && envelope_type == TYPE_PASSPHRASE
    }

    fn id_hash(&self, data: &[u8]) -> Result<Vec<u8>> {
        match self.id_kind {
            IdKind::Sha256 => Ok(Sha256::digest(data).to_vec()),
            IdKind::HmacSha256 => hmac_sha256(&self.id_key[..self.id_key.len().min(32)], &[data]),
            IdKind::Blake2b => Ok(blake2b_256(&[&self.id_key, data])?.to_vec()),
        }
    }

    fn verify_id(&self, expected: &[u8; 32], data: &[u8]) -> Result<()> {
        let computed = self.id_hash(data)?;
        if !constant_time_eq(&computed, expected) {
            return Err(corrupt(format!(
                "object {} ID hash mismatch",
                hex_encode(expected)
            )));
        }
        Ok(())
    }

    fn tam_key(&self, salt: &[u8], context: &str) -> Result<Vec<u8>> {
        if self.envelope == EnvelopeKind::Plaintext {
            let mut key = salt.to_vec();
            key.extend_from_slice(context.as_bytes());
            return Ok(key);
        }
        let mut ikm =
            Vec::with_capacity(self.id_key.len() + self.enc_key.len() + self.enc_hmac_key.len());
        ikm.extend_from_slice(&self.id_key);
        ikm.extend_from_slice(&self.enc_key);
        ikm.extend_from_slice(&self.enc_hmac_key);
        let prk = hmac_sha512(salt, &ikm)?;
        let mut info = b"borg-metadata-authentication-".to_vec();
        info.extend_from_slice(context.as_bytes());
        info.push(1);
        hmac_sha512(&prk, &info)
    }

    fn verify_tam(&self, plaintext: &[u8], tam: Option<&TamInfo>, context: &str) -> Result<()> {
        let Some(tam) = tam else {
            if self.tam_required {
                return Err(corrupt(format!(
                    "{context} metadata has no TAM and TAM is required for this key"
                )));
            }
            return Ok(());
        };
        if tam.suite != "HKDF_HMAC_SHA512" {
            if self.tam_required {
                return Err(corrupt(format!(
                    "unsupported {context} TAM suite `{}`",
                    tam.suite
                )));
            }
            return Ok(());
        }
        if tam.hmac.len() != 64 || tam.salt.is_empty() || tam.salt.len() > 1024 {
            return Err(corrupt(format!("invalid {context} TAM fields")));
        }
        let offset = plaintext
            .windows(tam.hmac.len())
            .position(|window| window == tam.hmac.as_slice())
            .ok_or_else(|| corrupt(format!("{context} TAM HMAC not found in metadata")))?;
        let mut zeroed = plaintext.to_vec();
        zeroed[offset..offset + tam.hmac.len()].fill(0);
        let key = self.tam_key(&tam.salt, context)?;
        let computed = hmac_sha512(&key, &zeroed)?;
        if !constant_time_eq(&computed, &tam.hmac) {
            return Err(corrupt(format!("{context} TAM verification failed")));
        }
        Ok(())
    }

    fn verify_envelope_mac(&self, envelope: &[u8]) -> Result<()> {
        if envelope.len() < 41 {
            return Err(corrupt(format!(
                "encrypted object too short ({} bytes)",
                envelope.len()
            )));
        }
        let mac = &envelope[1..33];
        let signed = &envelope[33..];
        let computed = match self.mac_kind {
            MacKind::HmacSha256 => hmac_sha256(
                &self.enc_hmac_key[..self.enc_hmac_key.len().min(32)],
                &[signed],
            )?,
            MacKind::Blake2b => blake2b_256(&[&self.enc_hmac_key, signed])?.to_vec(),
        };
        if !constant_time_eq(&computed, mac) {
            return Err(corrupt("object MAC verification failed"));
        }
        Ok(())
    }

    fn decrypt_envelope(&self, envelope: &[u8], expected_id: Option<&[u8; 32]>) -> Result<Vec<u8>> {
        let Some(&envelope_type) = envelope.first() else {
            return Err(corrupt("empty object envelope"));
        };
        if !self.accepts_envelope_type(envelope_type) {
            return Err(corrupt(format!(
                "object envelope type 0x{envelope_type:02x} does not match key type 0x{:02x}",
                self.key_type
            )));
        }
        let payload = match self.envelope {
            EnvelopeKind::Plaintext | EnvelopeKind::Authenticated => &envelope[1..],
            EnvelopeKind::Aes => {
                self.verify_envelope_mac(envelope)?;
                let mut iv = [0u8; 16];
                iv[8..16].copy_from_slice(&envelope[33..41]);
                let mut plaintext = envelope[41..].to_vec();
                aes256_ctr_apply(&self.enc_key, &iv, &mut plaintext);
                return self.finish_payload(&plaintext, expected_id);
            }
        };
        let decompressed = decompress_payload(payload, 0)?;
        if let Some(id) = expected_id {
            self.verify_id(id, &decompressed)?;
        }
        Ok(decompressed)
    }

    fn finish_payload(&self, compressed: &[u8], expected_id: Option<&[u8; 32]>) -> Result<Vec<u8>> {
        let decompressed = decompress_payload(compressed, 0)?;
        if let Some(id) = expected_id {
            self.verify_id(id, &decompressed)?;
        }
        Ok(decompressed)
    }
}

#[allow(clippy::too_many_lines)]
fn decompress_payload(data: &[u8], depth: usize) -> Result<Vec<u8>> {
    if depth > 4 {
        return Err(corrupt("compression wrapper nesting too deep"));
    }
    let Some(&first) = data.first() else {
        return Err(corrupt("empty compressed payload"));
    };
    if first & 0x0f == 8 {
        if data.len() < 2 {
            return Err(corrupt("truncated zlib header"));
        }
        let combined = (u16::from(data[0]) << 8) | u16::from(data[1]);
        if combined % 31 == 0 {
            let mut decoder = flate2::read::ZlibDecoder::new(data)
                .take(u64::try_from(MAX_DATA_SIZE + 1).unwrap_or(u64::MAX));
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|error| corrupt(format!("zlib decompression failed: {error}")))?;
            if out.len() > MAX_DATA_SIZE {
                return Err(corrupt(format!(
                    "zlib output exceeds {MAX_DATA_SIZE} bytes"
                )));
            }
            return Ok(out);
        }
    }
    let Some(&second) = data.get(1) else {
        return Err(corrupt("truncated compression header"));
    };
    let payload = &data[2..];
    match (first, second) {
        (0x00, 0x00) => {
            if payload.len() > MAX_DATA_SIZE {
                return Err(corrupt(format!(
                    "uncompressed payload exceeds {MAX_DATA_SIZE} bytes"
                )));
            }
            Ok(payload.to_vec())
        }
        (0x01, 0x00) => {
            let mut capacity = payload
                .len()
                .saturating_mul(4)
                .clamp(64 * 1024, MAX_DATA_SIZE);
            loop {
                let mut out = vec![0u8; capacity];
                match lz4_flex::block::decompress_into(payload, &mut out) {
                    Ok(written) => {
                        out.truncate(written);
                        return Ok(out);
                    }
                    Err(lz4_flex::block::DecompressError::OutputTooSmall { expected, .. }) => {
                        if expected > MAX_DATA_SIZE || capacity >= MAX_DATA_SIZE {
                            return Err(corrupt(format!(
                                "lz4 output exceeds {MAX_DATA_SIZE} bytes"
                            )));
                        }
                        capacity = expected
                            .max(capacity.saturating_mul(2))
                            .clamp(64 * 1024, MAX_DATA_SIZE);
                    }
                    Err(error) => {
                        return Err(corrupt(format!("lz4 decompression failed: {error}")));
                    }
                }
            }
        }
        (0x02, 0x00) => {
            struct LimitedWriter {
                buf: Vec<u8>,
                limit: usize,
            }
            impl std::io::Write for LimitedWriter {
                fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                    if self.buf.len().saturating_add(bytes.len()) > self.limit {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "xz output exceeds limit",
                        ));
                    }
                    self.buf.extend_from_slice(bytes);
                    Ok(bytes.len())
                }

                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            let mut writer = LimitedWriter {
                buf: Vec::new(),
                limit: MAX_DATA_SIZE,
            };
            lzma_rs::xz_decompress(&mut std::io::Cursor::new(payload), &mut writer)
                .map_err(|error| corrupt(format!("xz decompression failed: {error}")))?;
            Ok(writer.buf)
        }
        (0x03, 0x00) => {
            let out = omnizip::zstd::decompress(payload, 0)
                .map_err(|error| corrupt(format!("zstd decompression failed: {error}")))?;
            if out.len() > MAX_DATA_SIZE {
                return Err(corrupt(format!(
                    "zstd output exceeds {MAX_DATA_SIZE} bytes"
                )));
            }
            Ok(out)
        }
        (0x04, 0x00) => {
            let Some(header) = payload.get(..4) else {
                return Err(corrupt("truncated obfuscate header"));
            };
            let compressed_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
            let compressed_len = usize::try_from(compressed_len)
                .map_err(|_| corrupt("obfuscated length does not fit in memory"))?;
            let start = 4usize;
            let end = start
                .checked_add(compressed_len)
                .ok_or_else(|| corrupt("obfuscated length overflow"))?;
            if end > payload.len() {
                return Err(corrupt("obfuscated inner data exceeds payload"));
            }
            decompress_payload(&payload[start..end], depth + 1)
        }
        _ => Err(corrupt(format!(
            "unsupported compression header 0x{first:02x}{second:02x}"
        ))),
    }
}

fn decode_b64_whitespace(text: &str, max_encoded: usize) -> Result<Vec<u8>> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    if cleaned.len() > max_encoded {
        return Err(corrupt(format!(
            "base64 key data exceeds {max_encoded} characters"
        )));
    }
    base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|error| corrupt(format!("invalid base64 in borg key data: {error}")))
}

fn parse_encrypted_key_blob(blob: &[u8]) -> Result<EncryptedKeyBlob> {
    let value = MpParser::parse_single(blob)?;
    let map = value
        .as_map()
        .ok_or_else(|| corrupt("encrypted key blob is not a msgpack map"))?;
    let version = mp_get(map, b"version")
        .and_then(Mp::as_u64)
        .ok_or_else(|| corrupt("encrypted key blob has no version"))?;
    if version != 1 {
        return Err(corrupt(format!(
            "unsupported encrypted key version {version}"
        )));
    }
    let salt = mp_get(map, b"salt")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("encrypted key blob has no salt"))?
        .to_vec();
    if salt.is_empty() || salt.len() > 1024 {
        return Err(corrupt("invalid key-file salt length"));
    }
    let iterations = mp_get(map, b"iterations")
        .and_then(Mp::as_u64)
        .ok_or_else(|| corrupt("encrypted key blob has no iterations"))?;
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(corrupt(format!(
            "key-file PBKDF2 iterations {iterations} outside 1..={MAX_PBKDF2_ITERATIONS}"
        )));
    }
    let algorithm = mp_get(map, b"algorithm")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("encrypted key blob has no algorithm"))?;
    if algorithm != b"sha256" {
        return Err(corrupt(format!(
            "unsupported key derivation algorithm `{}`",
            String::from_utf8_lossy(algorithm)
        )));
    }
    let hash = mp_get(map, b"hash")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("encrypted key blob has no hash"))?
        .to_vec();
    if hash.len() != 32 {
        return Err(corrupt("encrypted key blob hash must be 32 bytes"));
    }
    let data = mp_get(map, b"data")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("encrypted key blob has no data"))?
        .to_vec();
    if data.len() > MAX_KEY_MATERIAL_BYTES {
        return Err(corrupt("encrypted key blob data is too large"));
    }
    let iterations =
        u32::try_from(iterations).map_err(|_| corrupt("PBKDF2 iterations overflow"))?;
    Ok(EncryptedKeyBlob {
        salt,
        iterations,
        hash,
        data,
    })
}

fn decrypt_key_blob(blob: &[u8], password: &str, repo_id: &[u8; 32]) -> Result<KeyMaterial> {
    let encrypted = parse_encrypted_key_blob(blob)?;
    let mut kek = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        &encrypted.salt,
        encrypted.iterations,
        &mut kek,
    );
    let mut plaintext = encrypted.data;
    aes256_ctr_apply(&kek, &[0u8; 16], &mut plaintext);
    let expected = hmac_sha256(&kek, &[&plaintext])?;
    if !constant_time_eq(&expected, &encrypted.hash) {
        return Err(VaultError::InvalidInput(
            "wrong password for borg key".to_string(),
        ));
    }
    let value = MpParser::parse_single(&plaintext)?;
    let map = value
        .as_map()
        .ok_or_else(|| corrupt("decrypted key material is not a msgpack map"))?;
    let version = mp_get(map, b"version")
        .and_then(Mp::as_u64)
        .ok_or_else(|| corrupt("key material has no version"))?;
    if version != 1 {
        return Err(corrupt(format!(
            "unsupported key material version {version}"
        )));
    }
    let key_repo_id = mp_get(map, b"repository_id")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("key material has no repository_id"))?;
    if key_repo_id != repo_id {
        return Err(corrupt(format!(
            "key repository_id {} does not match repository id {}",
            hex_encode(key_repo_id),
            hex_encode(repo_id)
        )));
    }
    let enc_key_bytes = mp_get(map, b"enc_key")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("key material has no enc_key"))?;
    let enc_key: [u8; 32] = enc_key_bytes
        .try_into()
        .map_err(|_| corrupt("key material enc_key must be 32 bytes"))?;
    let enc_hmac_key = mp_get(map, b"enc_hmac_key")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("key material has no enc_hmac_key"))?
        .to_vec();
    if enc_hmac_key.len() != 32 && enc_hmac_key.len() != 128 {
        return Err(corrupt(format!(
            "key material enc_hmac_key length {} is invalid",
            enc_hmac_key.len()
        )));
    }
    let id_key = mp_get(map, b"id_key")
        .and_then(Mp::as_bytes)
        .ok_or_else(|| corrupt("key material has no id_key"))?
        .to_vec();
    if id_key.len() != 32 && id_key.len() != 128 {
        return Err(corrupt(format!(
            "key material id_key length {} is invalid",
            id_key.len()
        )));
    }
    let chunk_seed_raw = mp_get(map, b"chunk_seed")
        .and_then(|value| match value {
            Mp::Int(number) => i64::try_from(*number).ok(),
            _ => None,
        })
        .ok_or_else(|| corrupt("key material has no valid chunk_seed"))?;
    let chunk_seed = i32::try_from(chunk_seed_raw)
        .map_err(|_| corrupt("key material chunk_seed does not fit in i32"))?;
    let tam_required = mp_get(map, b"tam_required").and_then(Mp::as_bool);
    Ok(KeyMaterial {
        enc_key,
        enc_hmac_key,
        id_key,
        chunk_seed,
        tam_required,
    })
}

fn key_from_material(
    key_type: u8,
    material: KeyMaterial,
    default_tam_required: bool,
) -> Result<BorgKey> {
    let blake2 = matches!(
        key_type,
        TYPE_KEYFILE_BLAKE2 | TYPE_REPOKEY_BLAKE2 | TYPE_AUTH_BLAKE2
    );
    let (id_kind, mac_kind) = if blake2 {
        (IdKind::Blake2b, MacKind::Blake2b)
    } else {
        (IdKind::HmacSha256, MacKind::HmacSha256)
    };
    if blake2 {
        if material.id_key.len() != 128 || material.enc_hmac_key.len() != 128 {
            return Err(corrupt(
                "blake2 key material requires 128-byte id_key and enc_hmac_key",
            ));
        }
    } else if material.id_key.len() != 32 || material.enc_hmac_key.len() != 32 {
        return Err(corrupt(
            "HMAC key material requires 32-byte id_key and enc_hmac_key",
        ));
    }
    let envelope = match key_type {
        TYPE_AUTH | TYPE_AUTH_BLAKE2 => EnvelopeKind::Authenticated,
        _ => EnvelopeKind::Aes,
    };
    Ok(BorgKey {
        key_type,
        envelope,
        id_kind,
        mac_kind,
        enc_key: material.enc_key,
        enc_hmac_key: material.enc_hmac_key,
        id_key: material.id_key,
        chunk_seed: material.chunk_seed,
        tam_required: material.tam_required.unwrap_or(default_tam_required),
    })
}

fn derive_passphrase_key(password: &str, repo_id: &[u8; 32]) -> Result<(BorgKey, KeyMaterial)> {
    // Legacy Borg "passphrase" mode (type 0x01): 100-byte key material is
    // PBKDF2-HMAC-SHA256(passphrase, repository id, 100000).
    let mut material = [0u8; 100];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), repo_id, 100_000, &mut material);
    let enc_key: [u8; 32] = material[0..32].try_into().expect("32 bytes");
    let enc_hmac_key = material[32..64].to_vec();
    let id_key = material[64..96].to_vec();
    let chunk_seed = i32::from_le_bytes([material[96], material[97], material[98], material[99]]);
    let material = KeyMaterial {
        enc_key,
        enc_hmac_key,
        id_key,
        chunk_seed,
        tam_required: Some(false),
    };
    let key = key_from_material(TYPE_PASSPHRASE, material.clone(), false)?;
    Ok((key, material))
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| corrupt(format!("cannot stat {}: {error}", path.display())))?;
    if metadata.len() > cap {
        return Err(corrupt(format!(
            "{} is {} bytes (limit {cap})",
            path.display(),
            metadata.len()
        )));
    }
    std::fs::read(path).map_err(|error| corrupt(format!("cannot read {}: {error}", path.display())))
}

fn load_key_file(path: &Path, repo_id: &[u8; 32]) -> Result<Vec<u8>> {
    let raw = read_capped(path, MAX_KEY_FILE_BYTES)?;
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.lines();
    let header = lines
        .next()
        .ok_or_else(|| corrupt(format!("key file {} is empty", path.display())))?;
    let header = header.trim();
    let id_hex = header.strip_prefix("BORG_KEY ").ok_or_else(|| {
        corrupt(format!(
            "key file {} has no BORG_KEY header",
            path.display()
        ))
    })?;
    let expected = hex_encode(repo_id);
    if !id_hex.eq_ignore_ascii_case(&expected) {
        return Err(corrupt(format!(
            "key file {} is for repository {id_hex}, not {expected}",
            path.display()
        )));
    }
    let b64: String = lines.collect::<Vec<_>>().join("");
    decode_b64_whitespace(&b64, MAX_KEY_MATERIAL_BYTES * 4)
}

#[allow(clippy::too_many_lines)]
fn resolve_default_key_file(root: &Path, repo_id: &[u8; 32]) -> Result<PathBuf> {
    if let Ok(path) = std::env::var("BORG_KEY_FILE") {
        if !path.is_empty() {
            let path = PathBuf::from(path);
            if !path.is_file() {
                return Err(VaultError::InvalidInput(format!(
                    "BORG_KEY_FILE `{}` does not exist",
                    path.display()
                )));
            }
            return Ok(path);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(dir) = std::env::var("BORG_KEYS_DIR") {
        if !dir.is_empty() {
            candidates.push(PathBuf::from(dir));
        }
    }
    if candidates.is_empty() {
        if let Ok(dir) = std::env::var("BORG_CONFIG_DIR") {
            if !dir.is_empty() {
                candidates.push(PathBuf::from(dir).join("keys"));
            }
        }
    }
    if candidates.is_empty() {
        if let Ok(base) = std::env::var("BORG_BASE_DIR") {
            if !base.is_empty() {
                candidates.push(
                    PathBuf::from(base)
                        .join(".config")
                        .join("borg")
                        .join("keys"),
                );
            }
        }
    }
    if candidates.is_empty() {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                candidates.push(PathBuf::from(xdg).join("borg").join("keys"));
            }
        }
    }
    if candidates.is_empty() {
        if let Some(home) = std::env::var_os("HOME") {
            candidates.push(
                PathBuf::from(home)
                    .join(".config")
                    .join("borg")
                    .join("keys"),
            );
        }
    }
    let dir = candidates
        .into_iter()
        .find(|candidate| candidate.is_dir())
        .ok_or_else(|| {
            VaultError::InvalidInput(format!(
                "borg key file for repository `{}` not found; pass --key-file or set BORG_KEYS_DIR",
                root.display()
            ))
        })?;
    let expected = hex_encode(repo_id);
    let entries = std::fs::read_dir(&dir)
        .map_err(|error| corrupt(format!("cannot list keys dir {}: {error}", dir.display())))?;
    let mut scanned = 0usize;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| corrupt(format!("cannot read keys dir: {error}")))?;
        scanned += 1;
        if scanned > MAX_KEYFILE_SCAN {
            return Err(corrupt(format!(
                "keys dir {} exceeds {MAX_KEYFILE_SCAN} entries",
                dir.display()
            )));
        }
        let file_type = entry
            .file_type()
            .map_err(|error| corrupt(format!("cannot stat key file entry: {error}")))?;
        if file_type.is_file() {
            paths.push(entry.path());
        }
    }
    paths.sort();
    for path in paths {
        let Ok(raw) = read_capped(&path, MAX_KEY_FILE_BYTES) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        if let Some(first) = text.lines().next() {
            if let Some(candidate_id) = first.trim().strip_prefix("BORG_KEY ") {
                if candidate_id.eq_ignore_ascii_case(&expected) {
                    return Ok(path);
                }
            }
        }
    }
    Err(VaultError::InvalidInput(format!(
        "borg key file for repository `{}` ({expected}) not found in {}",
        root.display(),
        dir.display()
    )))
}

// ---------------------------------------------------------------------
// Repository config and segment index
// ---------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct RepoConfig {
    segments_per_dir: u32,
    id: [u8; 32],
    key_blob: Option<String>,
}

fn parse_ini(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut section = String::new();
    let mut last_key: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].to_string();
            last_key = None;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(key) = &last_key {
                if let Some(current) = sections
                    .get_mut(&section)
                    .and_then(|values| values.get_mut(key))
                {
                    current.push('\n');
                    current.push_str(trimmed);
                }
            }
            continue;
        }
        let Some(split_at) = trimmed.find(['=', ':']) else {
            continue;
        };
        let key = trimmed[..split_at].trim().to_lowercase();
        let value = trimmed[split_at + 1..].trim().to_string();
        sections
            .entry(section.clone())
            .or_default()
            .insert(key.clone(), value);
        last_key = Some(key);
    }
    sections
}

fn load_repo_config(root: &Path) -> Result<RepoConfig> {
    if !root.join("config").is_file() && root.join("packs").is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "unsupported borg repository format: `{}` looks like a Borg 2 repository (only Borg 1.x are supported)",
            root.display()
        )));
    }
    let config_path = root.join("config");
    let raw = read_capped(&config_path, MAX_KEY_FILE_BYTES)?;
    let text = String::from_utf8_lossy(&raw);
    let sections = parse_ini(&text);
    let repository = sections
        .get("repository")
        .ok_or_else(|| corrupt("config has no [repository] section"))?;
    let version: u32 = repository
        .get("version")
        .ok_or_else(|| corrupt("config has no repository version"))?
        .parse()
        .map_err(|_| corrupt("config repository version is not an integer"))?;
    if version != 1 {
        return Err(VaultError::InvalidInput(format!(
            "unsupported borg repository version {version} (only Borg 1.x repositories are supported)"
        )));
    }
    let segments_per_dir: u32 = repository
        .get("segments_per_dir")
        .map_or(Ok(1000), |value| {
            value
                .parse()
                .map_err(|_| corrupt("config segments_per_dir is not an integer"))
        })?;
    if segments_per_dir == 0 {
        return Err(corrupt("config segments_per_dir must be positive"));
    }
    let id_text = repository
        .get("id")
        .ok_or_else(|| corrupt("config has no repository id"))?
        .trim();
    let id_bytes = decode_hex(id_text, "repository id")?;
    let id = id_from_bytes(&id_bytes, "repository id")?;
    let key_blob = repository.get("key").cloned();
    Ok(RepoConfig {
        segments_per_dir,
        id,
        key_blob,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Location {
    segment: u64,
    offset: u64,
    size: u32,
}

fn list_segments(root: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let data_dir = root.join("data");
    if !data_dir.is_dir() {
        return Err(corrupt(format!(
            "repository `{}` has no data directory",
            root.display()
        )));
    }
    let mut segments = Vec::new();
    let top = std::fs::read_dir(&data_dir)
        .map_err(|error| corrupt(format!("cannot list {}: {error}", data_dir.display())))?;
    for entry in top {
        let entry = entry.map_err(|error| corrupt(format!("cannot read data dir: {error}")))?;
        let file_type = entry
            .file_type()
            .map_err(|error| corrupt(format!("cannot stat data entry: {error}")))?;
        if !file_type.is_dir() {
            continue;
        }
        let dir_name = entry.file_name();
        let Some(dir_name) = dir_name.to_str() else {
            continue;
        };
        if dir_name.is_empty() || !dir_name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let inner = std::fs::read_dir(entry.path()).map_err(|error| {
            corrupt(format!(
                "cannot list segment directory {}: {error}",
                entry.path().display()
            ))
        })?;
        for segment_entry in inner {
            let segment_entry = segment_entry
                .map_err(|error| corrupt(format!("cannot read segment dir: {error}")))?;
            let segment_type = segment_entry
                .file_type()
                .map_err(|error| corrupt(format!("cannot stat segment file: {error}")))?;
            if !segment_type.is_file() {
                continue;
            }
            let name = segment_entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
                continue;
            }
            let Ok(segment) = name.parse::<u64>() else {
                continue;
            };
            segments.push((segment, segment_entry.path()));
            if segments.len() > MAX_SEGMENTS {
                return Err(corrupt(format!(
                    "repository exceeds {MAX_SEGMENTS} segment files"
                )));
            }
        }
    }
    segments.sort_by_key(|(segment, _)| *segment);
    for pair in segments.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(corrupt(format!(
                "duplicate borg segment number {}",
                pair[0].0
            )));
        }
    }
    Ok(segments)
}

fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[allow(clippy::too_many_lines)]
fn scan_segments(root: &Path) -> Result<BTreeMap<[u8; 32], Location>> {
    let segments = list_segments(root)?;
    let mut index: BTreeMap<[u8; 32], Location> = BTreeMap::new();
    let mut pending: Vec<([u8; 32], Option<Location>)> = Vec::new();
    for (segment, path) in segments {
        let mut file = std::fs::File::open(&path)
            .map_err(|error| corrupt(format!("cannot open segment {}: {error}", path.display())))?;
        let len = file
            .metadata()
            .map_err(|error| corrupt(format!("cannot stat segment {}: {error}", path.display())))?
            .len();
        if len == 0 {
            // Borg treats zero-length segments as deleted/nonexistent.
            continue;
        }
        if len < 8 {
            return Err(corrupt(format!(
                "segment {segment} is truncated (no magic header)"
            )));
        }
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)
            .map_err(|error| corrupt(format!("cannot read segment {segment} magic: {error}")))?;
        if &magic != SEGMENT_MAGIC {
            return Err(corrupt(format!(
                "segment {segment} has invalid magic (expected BORG_SEG)"
            )));
        }
        let mut offset: u64 = 8;
        while offset < len {
            let remaining = len - offset;
            if remaining < u64::from(HEADER_LEN) {
                return Err(corrupt(format!(
                    "segment {segment} has truncated entry header at offset {offset}"
                )));
            }
            file.seek(SeekFrom::Start(offset)).map_err(|error| {
                corrupt(format!(
                    "cannot seek segment {segment} at {offset}: {error}"
                ))
            })?;
            let mut header = [0u8; HEADER_LEN as usize];
            file.read_exact(&mut header).map_err(|error| {
                corrupt(format!(
                    "cannot read segment {segment} entry header at {offset}: {error}"
                ))
            })?;
            let size = read_u32_le(&header[4..8]);
            let tag = header[8];
            if !(HEADER_LEN..=MAX_OBJECT_SIZE).contains(&size) {
                return Err(corrupt(format!(
                    "segment {segment} entry at offset {offset} has invalid size {size}"
                )));
            }
            let end = offset
                .checked_add(u64::from(size))
                .ok_or_else(|| corrupt(format!("segment {segment} entry size overflow")))?;
            if end > len {
                return Err(corrupt(format!(
                    "segment {segment} entry at offset {offset} extends past end of segment"
                )));
            }
            match tag {
                TAG_PUT => {
                    if size < PUT_HEADER_LEN {
                        return Err(corrupt(format!(
                            "segment {segment} PUT entry at offset {offset} is too small ({size})"
                        )));
                    }
                    file.seek(SeekFrom::Start(offset + u64::from(HEADER_LEN)))
                        .map_err(|error| {
                            corrupt(format!("cannot seek segment {segment}: {error}"))
                        })?;
                    let mut key_bytes = [0u8; 32];
                    file.read_exact(&mut key_bytes).map_err(|error| {
                        corrupt(format!("cannot read segment {segment} entry key: {error}"))
                    })?;
                    pending.push((
                        key_bytes,
                        Some(Location {
                            segment,
                            offset,
                            size,
                        }),
                    ));
                }
                TAG_DELETE => {
                    if size != PUT_HEADER_LEN {
                        return Err(corrupt(format!(
                            "segment {segment} DELETE entry at offset {offset} has size {size} (expected {PUT_HEADER_LEN})"
                        )));
                    }
                    file.seek(SeekFrom::Start(offset + u64::from(HEADER_LEN)))
                        .map_err(|error| {
                            corrupt(format!("cannot seek segment {segment}: {error}"))
                        })?;
                    let mut key_bytes = [0u8; 32];
                    file.read_exact(&mut key_bytes).map_err(|error| {
                        corrupt(format!("cannot read segment {segment} entry key: {error}"))
                    })?;
                    pending.push((key_bytes, None));
                }
                TAG_COMMIT => {
                    if size != HEADER_LEN {
                        return Err(corrupt(format!(
                            "segment {segment} COMMIT entry at offset {offset} has size {size} (expected {HEADER_LEN})"
                        )));
                    }
                    for (key, location) in pending.drain(..) {
                        match location {
                            Some(location) => {
                                index.insert(key, location);
                            }
                            None => {
                                index.remove(&key);
                            }
                        }
                    }
                }
                other => {
                    return Err(corrupt(format!(
                        "segment {segment} entry at offset {offset} has unknown tag {other}"
                    )));
                }
            }
            offset = end;
        }
    }
    // Any pending PUT/DELETE not followed by a COMMIT belongs to an
    // uncommitted transaction and is discarded (borg's replay rule).
    Ok(index)
}

// ---------------------------------------------------------------------
// Manifest, archive metadata, and item stream parsing
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ArchiveRef {
    id: [u8; 32],
    time: String,
}

#[derive(Clone, Debug)]
struct ManifestData {
    #[allow(dead_code)]
    version: u64,
    #[allow(dead_code)]
    timestamp: Option<String>,
    archives: BTreeMap<String, ArchiveRef>,
    #[allow(dead_code)]
    item_keys: Vec<String>,
    tam: Option<TamInfo>,
}

fn parse_tam(value: &Mp) -> Result<Option<TamInfo>> {
    if matches!(value, Mp::Nil) {
        return Ok(None);
    }
    let map = value
        .as_map()
        .ok_or_else(|| corrupt("TAM metadata is not a map"))?;
    let suite = mp_get(map, b"type")
        .map(|value| mp_bytes_string(value, "TAM type"))
        .transpose()?
        .unwrap_or_else(|| "<none>".to_string());
    let hmac = match mp_get(map, b"hmac") {
        Some(value) => value
            .as_bytes()
            .ok_or_else(|| corrupt("TAM hmac is not bytes"))?
            .to_vec(),
        None => Vec::new(),
    };
    let salt = match mp_get(map, b"salt") {
        Some(value) => value
            .as_bytes()
            .ok_or_else(|| corrupt("TAM salt is not bytes"))?
            .to_vec(),
        None => Vec::new(),
    };
    Ok(Some(TamInfo { suite, hmac, salt }))
}

fn message_has_unsupported_features(config: &[(Mp, Mp)]) -> Result<bool> {
    let Some(flags) = mp_get(config, b"feature_flags") else {
        return Ok(false);
    };
    let flags = flags
        .as_map()
        .ok_or_else(|| corrupt("manifest feature_flags is not a map"))?;
    if let Some(read) = mp_get(flags, b"read") {
        let read = read
            .as_map()
            .ok_or_else(|| corrupt("manifest feature_flags.read is not a map"))?;
        if let Some(mandatory) = mp_get(read, b"mandatory") {
            let mandatory = mandatory
                .as_array()
                .ok_or_else(|| corrupt("manifest feature_flags.read.mandatory is not an array"))?;
            if !mandatory.is_empty() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn parse_manifest_value(value: &Mp) -> Result<ManifestData> {
    let map = value
        .as_map()
        .ok_or_else(|| corrupt("manifest is not a msgpack map"))?;
    let version = mp_get(map, b"version")
        .and_then(Mp::as_u64)
        .ok_or_else(|| corrupt("manifest has no version"))?;
    if version != 1 && version != 2 {
        return Err(corrupt(format!("unsupported manifest version {version}")));
    }
    if let Some(config) = mp_get(map, b"config") {
        let config = config
            .as_map()
            .ok_or_else(|| corrupt("manifest config is not a map"))?;
        if message_has_unsupported_features(config)? {
            return Err(VaultError::InvalidInput(
                "unsupported borg repository feature flags required for read access".to_string(),
            ));
        }
    }
    let timestamp = mp_get(map, b"timestamp")
        .map(|value| mp_bytes_string(value, "manifest timestamp"))
        .transpose()?;
    let mut archives = BTreeMap::new();
    if let Some(archives_value) = mp_get(map, b"archives") {
        let archives_map = archives_value
            .as_map()
            .ok_or_else(|| corrupt("manifest archives is not a map"))?;
        if archives_map.len() > MAX_ARCHIVES {
            return Err(corrupt(format!(
                "manifest has {} archives (limit {MAX_ARCHIVES})",
                archives_map.len()
            )));
        }
        for (name_value, info_value) in archives_map {
            let name = mp_bytes_string(name_value, "archive name")?;
            if name.len() > 255 {
                return Err(corrupt("archive name exceeds 255 bytes"));
            }
            let info = info_value
                .as_map()
                .ok_or_else(|| corrupt(format!("archive `{name}` info is not a map")))?;
            let id_bytes = mp_get(info, b"id")
                .and_then(Mp::as_bytes)
                .ok_or_else(|| corrupt(format!("archive `{name}` has no id")))?;
            let id = id_from_bytes(id_bytes, &format!("archive `{name}` id"))?;
            let time = mp_get(info, b"time")
                .map(|value| mp_bytes_string(value, &format!("archive `{name}` time")))
                .transpose()?
                .unwrap_or_default();
            archives.insert(name, ArchiveRef { id, time });
        }
    }
    let mut item_keys = Vec::new();
    if let Some(keys_value) = mp_get(map, b"item_keys") {
        let keys = keys_value
            .as_array()
            .ok_or_else(|| corrupt("manifest item_keys is not an array"))?;
        if keys.len() > 1000 {
            return Err(corrupt("manifest item_keys is too large"));
        }
        for key in keys {
            item_keys.push(mp_bytes_string(key, "item_keys entry")?);
        }
    }
    let tam = match mp_get(map, b"tam") {
        Some(value) => parse_tam(value)?,
        None => None,
    };
    Ok(ManifestData {
        version,
        timestamp,
        archives,
        item_keys,
        tam,
    })
}

#[derive(Clone, Debug)]
struct ArchiveData {
    name: String,
    items: Vec<[u8; 32]>,
    time: String,
    time_end: Option<String>,
    hostname: String,
    username: String,
    comment: String,
    nfiles: u64,
    size: u64,
    csize: u64,
    tam: Option<TamInfo>,
}

fn mp_opt_string(map: &[(Mp, Mp)], key: &[u8], label: &str) -> Result<Option<String>> {
    match mp_get(map, key) {
        Some(value) => Ok(Some(mp_bytes_string(value, label)?)),
        None => Ok(None),
    }
}

fn mp_opt_u64(map: &[(Mp, Mp)], key: &[u8], label: &str) -> Result<Option<u64>> {
    match mp_get(map, key) {
        Some(Mp::Nil) | None => Ok(None),
        Some(value) => Ok(Some(value.as_u64().ok_or_else(|| {
            corrupt(format!("{label} is not a non-negative integer"))
        })?)),
    }
}

fn parse_archive_value(value: &Mp) -> Result<ArchiveData> {
    let map = value
        .as_map()
        .ok_or_else(|| corrupt("archive metadata is not a msgpack map"))?;
    let version = mp_get(map, b"version")
        .and_then(Mp::as_u64)
        .ok_or_else(|| corrupt("archive metadata has no version"))?;
    if version != 1 {
        return Err(corrupt(format!(
            "unsupported archive metadata version {version}"
        )));
    }
    let name = mp_opt_string(map, b"name", "archive name")?.unwrap_or_default();
    let items_value = mp_get(map, b"items")
        .ok_or_else(|| corrupt(format!("archive `{name}` has no items list")))?;
    let items_array = items_value
        .as_array()
        .ok_or_else(|| corrupt(format!("archive `{name}` items is not an array")))?;
    if items_array.len() > 1_000_000 {
        return Err(corrupt(format!(
            "archive `{name}` has too many item chunks ({})",
            items_array.len()
        )));
    }
    let mut items = Vec::with_capacity(items_array.len());
    for item in items_array {
        let bytes = item
            .as_bytes()
            .ok_or_else(|| corrupt(format!("archive `{name}` item chunk id is not bytes")))?;
        items.push(id_from_bytes(
            bytes,
            &format!("archive `{name}` item chunk id"),
        )?);
    }
    let time = mp_opt_string(map, b"time", "archive time")?.unwrap_or_default();
    let time_end = mp_opt_string(map, b"time_end", "archive time_end")?;
    let hostname = mp_opt_string(map, b"hostname", "archive hostname")?.unwrap_or_default();
    let username = mp_opt_string(map, b"username", "archive username")?.unwrap_or_default();
    let comment = mp_opt_string(map, b"comment", "archive comment")?.unwrap_or_default();
    let nfiles = mp_opt_u64(map, b"nfiles", "archive nfiles")?.unwrap_or(0);
    let size = mp_opt_u64(map, b"size", "archive size")?.unwrap_or(0);
    let csize = mp_opt_u64(map, b"csize", "archive csize")?.unwrap_or(0);
    let tam = match mp_get(map, b"tam") {
        Some(value) => parse_tam(value)?,
        None => None,
    };
    Ok(ArchiveData {
        name,
        items,
        time,
        time_end,
        hostname,
        username,
        comment,
        nfiles,
        size,
        csize,
        tam,
    })
}

// ---------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl ItemKind {
    fn from_mode(mode: u32) -> Self {
        match mode & 0o170_000 {
            0o100_000 => Self::File,
            0o040_000 => Self::Dir,
            0o120_000 => Self::Symlink,
            _ => Self::Other,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::File => "File",
            Self::Dir => "Dir",
            Self::Symlink => "Symlink",
            Self::Other => "Other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChunkRef {
    id: [u8; 32],
    size: u64,
}

#[derive(Clone, Debug)]
struct BorgItem {
    path: String,
    is_root: bool,
    kind: ItemKind,
    mode: u32,
    uid: u32,
    gid: u32,
    user: Option<String>,
    group: Option<String>,
    mtime_ns: Option<i64>,
    atime_ns: Option<i64>,
    size: Option<u64>,
    chunks: Vec<ChunkRef>,
    has_chunks: bool,
    damaged_chunks: bool,
    source: Option<String>,
}

fn mp_time_to_ns(value: &Mp, label: &str) -> Result<i64> {
    match value {
        Mp::Int(number) => {
            i64::try_from(*number).map_err(|_| corrupt(format!("{label} does not fit in i64")))
        }
        Mp::Bytes(bytes) => {
            if bytes.is_empty() || bytes.len() > 16 {
                return Err(corrupt(format!(
                    "{label} bigint has invalid length {}",
                    bytes.len()
                )));
            }
            let mut buf = [0u8; 16];
            buf[..bytes.len()].copy_from_slice(bytes);
            if bytes.last().is_some_and(|last| last & 0x80 != 0) {
                buf[bytes.len()..].fill(0xff);
            }
            let value = i128::from_le_bytes(buf);
            i64::try_from(value).map_err(|_| corrupt(format!("{label} does not fit in i64")))
        }
        _ => Err(corrupt(format!("{label} is not an integer"))),
    }
}

fn parse_item_path(raw: &[u8]) -> Result<(String, bool)> {
    let path = String::from_utf8_lossy(raw);
    if path == "." {
        return Ok((".".to_string(), true));
    }
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return Err(corrupt(format!("unsafe item path `{path}`")));
    }
    for part in path.split('/') {
        validate_path_component(part, &path)?;
    }
    Ok((path.into_owned(), false))
}

fn validate_path_component(part: &str, context: &str) -> Result<()> {
    if part.is_empty() || part == "." || part == ".." || part.contains('\\') || part.contains('\0')
    {
        return Err(corrupt(format!(
            "unsafe path component `{part}` in `{context}`"
        )));
    }
    Ok(())
}

fn split_request_path(path: &str) -> Result<Vec<String>> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() {
            continue;
        }
        if component == "."
            || component == ".."
            || component.contains('\\')
            || component.contains('\0')
        {
            return Err(VaultError::InvalidInput(format!(
                "invalid borg path `{path}`: `.`, `..`, backslashes, and NUL are not allowed"
            )));
        }
        parts.push(component.to_string());
    }
    Ok(parts)
}

fn parse_chunks(list: &Mp, label: &str) -> Result<Vec<ChunkRef>> {
    let array = list
        .as_array()
        .ok_or_else(|| corrupt(format!("{label} is not an array")))?;
    if array.len() > MAX_ITEM_CHUNKS_PER_FILE {
        return Err(corrupt(format!(
            "{label} has {} entries (limit {MAX_ITEM_CHUNKS_PER_FILE})",
            array.len()
        )));
    }
    let mut chunks = Vec::with_capacity(array.len());
    for entry in array {
        let tuple = entry
            .as_array()
            .ok_or_else(|| corrupt(format!("{label} entry is not an array")))?;
        if tuple.len() != 2 && tuple.len() != 3 {
            return Err(corrupt(format!(
                "{label} entry has {} fields (expected 2 or 3)",
                tuple.len()
            )));
        }
        let id_bytes = tuple[0]
            .as_bytes()
            .ok_or_else(|| corrupt(format!("{label} entry id is not bytes")))?;
        let id = id_from_bytes(id_bytes, &format!("{label} entry id"))?;
        let size = tuple[1]
            .as_u64()
            .ok_or_else(|| corrupt(format!("{label} entry size is not a non-negative integer")))?;
        if size > u64::try_from(MAX_DATA_SIZE).unwrap_or(u64::MAX) {
            return Err(corrupt(format!(
                "{label} entry size {size} exceeds {MAX_DATA_SIZE}"
            )));
        }
        chunks.push(ChunkRef { id, size });
    }
    Ok(chunks)
}

fn parse_item_value(value: &Mp) -> Result<Option<BorgItem>> {
    let map = value
        .as_map()
        .ok_or_else(|| corrupt("item is not a msgpack map"))?;
    if mp_get(map, b"part").is_some() {
        // Borg marks partial-file items with `part`; default listing and
        // extraction ignore them.
        return Ok(None);
    }
    let path_value = mp_get(map, b"path").ok_or_else(|| corrupt("item has no path"))?;
    let path_bytes = path_value
        .as_bytes()
        .ok_or_else(|| corrupt("item path is not bytes"))?;
    let (path, is_root) = parse_item_path(path_bytes)?;
    let mode = match mp_get(map, b"mode") {
        Some(value) => mp_u32(value, "item mode")?,
        None => 0,
    };
    let kind = ItemKind::from_mode(mode);
    let uid = mp_get(map, b"uid").map_or(Ok(0), |value| mp_u32(value, "item uid"))?;
    let gid = mp_get(map, b"gid").map_or(Ok(0), |value| mp_u32(value, "item gid"))?;
    let user = mp_opt_string(map, b"user", "item user")?;
    let group = mp_opt_string(map, b"group", "item group")?;
    let mtime_ns = match mp_get(map, b"mtime") {
        Some(value) => Some(mp_time_to_ns(value, "item mtime")?),
        None => None,
    };
    let atime_ns = match mp_get(map, b"atime") {
        Some(value) => Some(mp_time_to_ns(value, "item atime")?),
        None => None,
    };
    let size = mp_opt_u64(map, b"size", "item size")?;
    let (chunks, has_chunks) = match mp_get(map, b"chunks") {
        Some(value) => (parse_chunks(value, "item chunks")?, true),
        None => (Vec::new(), false),
    };
    let damaged_chunks = mp_get(map, b"chunks_healthy").is_some();
    let source = mp_opt_string(map, b"source", "item source")?;
    Ok(Some(BorgItem {
        path,
        is_root,
        kind,
        mode,
        uid,
        gid,
        user,
        group,
        mtime_ns,
        atime_ns,
        size,
        chunks,
        has_chunks,
        damaged_chunks,
        source,
    }))
}

fn parse_items_stream(bytes: &[u8]) -> Result<Vec<BorgItem>> {
    let values = MpParser::parse_all(bytes)?;
    let mut items = Vec::new();
    for value in &values {
        if let Some(item) = parse_item_value(value)? {
            items.push(item);
            if items.len() > MAX_ITEMS {
                return Err(corrupt(format!("archive exceeds {MAX_ITEMS} items")));
            }
        }
    }
    Ok(items)
}

#[derive(Clone, Debug, Default)]
struct ItemIndex {
    items: Vec<BorgItem>,
    by_path: BTreeMap<String, usize>,
}

impl ItemIndex {
    fn from_items(items: Vec<BorgItem>) -> Result<Self> {
        let mut by_path = BTreeMap::new();
        for (index, item) in items.iter().enumerate() {
            if item.is_root {
                continue;
            }
            if by_path.insert(item.path.clone(), index).is_some() {
                return Err(corrupt(format!(
                    "duplicate item path `{}` in archive",
                    item.path
                )));
            }
        }
        Ok(Self { items, by_path })
    }

    fn get(&self, path: &str) -> Option<&BorgItem> {
        self.by_path
            .get(path)
            .and_then(|index| self.items.get(*index))
    }
}

// ---------------------------------------------------------------------
// Public API types
// ---------------------------------------------------------------------

/// Archive (snapshot) metadata as listed in `limnium snapshots` /
/// attached listings.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BorgSnapshot {
    /// Full 64-hex archive object ID.
    pub id: String,
    /// Archive name.
    pub name: String,
    /// ISO-8601 archive creation timestamp.
    pub time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_end: Option<String>,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub nfiles: u64,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub csize: u64,
}

/// One entry returned by [`BorgRepo::ls`] and [`BorgRepo::walk_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BorgEntry {
    /// Archive-relative path with forward slashes (no leading slash).
    pub path: String,
    pub name: String,
    /// `File`, `Dir`, `Symlink`, or `Other`.
    pub kind: String,
    pub size: u64,
    pub mode: u32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

/// Outcome of restoring a Borg archive or subtree to a directory.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BorgRestoreReport {
    /// Full 64-hex archive ID restored.
    pub snapshot: String,
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    #[serde(default)]
    pub hardlinks: u64,
    pub bytes: u64,
    #[serde(default)]
    pub skipped: Vec<String>,
}

/// Search filters for [`BorgRepo::find`]; mirrors the vault `find`
/// semantics.
#[derive(Clone, Debug, Default)]
pub struct BorgFindQuery {
    pub query: String,
    pub tag: Option<String>,
    pub source: Option<String>,
    pub path: Option<String>,
    pub extension: Option<String>,
    pub kind: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub exclude: Vec<String>,
    pub metadata: bool,
    pub content: bool,
    pub include_secrets: bool,
    pub limit: Option<usize>,
    pub content_max_file_bytes: Option<u64>,
    pub content_budget_bytes: Option<u64>,
}

/// One search hit returned by [`BorgRepo::find`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BorgFindHit {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub source: String,
    pub first_seq: u64,
    pub first_seen_ms: u64,
    pub last_seq: u64,
    pub last_seen_ms: u64,
    pub snapshots: Vec<u64>,
    pub snapshot_count: u64,
    pub change: String,
    pub previous_size: Option<u64>,
    pub delta_bytes: i64,
    pub score: u32,
    pub matched: Vec<String>,
    pub snippet: Option<String>,
    pub content_truncated: bool,
    pub borg_snapshot: String,
}

/// Search report returned by [`BorgRepo::find`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BorgFindReport {
    pub query: String,
    pub snapshots_total: usize,
    pub snapshots_scanned: usize,
    pub total_hits: usize,
    pub returned: usize,
    pub limit: usize,
    pub truncated: bool,
    pub hits: Vec<BorgFindHit>,
    pub content_enabled: bool,
    pub content_max_file_bytes: u64,
    pub content_budget_bytes: u64,
    pub content_scanned_files: usize,
    pub content_scanned_bytes: u64,
    pub content_redacted_files: usize,
    pub content_skipped_binary: usize,
    pub content_truncated: bool,
}

// ---------------------------------------------------------------------
// Repository handle
// ---------------------------------------------------------------------

/// Open, read-only Borg 1.x repository.
pub struct BorgRepo {
    root: PathBuf,
    segments_per_dir: u32,
    repo_id: [u8; 32],
    key: BorgKey,
    index: BTreeMap<[u8; 32], Location>,
    manifest: ManifestData,
}

impl std::fmt::Debug for BorgRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BorgRepo")
            .field("root", &self.root)
            .field("repo_id", &hex_encode(&self.repo_id))
            .field("segments_indexed", &self.index.len())
            .field("archives", &self.manifest.archives.len())
            .finish_non_exhaustive()
    }
}

impl BorgRepo {
    /// Open a local Borg 1.x repository.
    ///
    /// `password` is the passphrase (empty for `none` repositories);
    /// `key_file` overrides key-file discovery for `keyfile` /
    /// `keyfile-blake2` repositories.
    ///
    /// # Errors
    ///
    /// Returns an error when the repository layout is invalid or
    /// unsupported, the key cannot be unlocked, or the manifest fails
    /// authentication.
    #[allow(clippy::too_many_lines)]
    pub fn open(root: &Path, password: &str, key_file: Option<&Path>) -> Result<Self> {
        if !root.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "borg repository `{}` is not a directory",
                root.display()
            )));
        }
        let config = load_repo_config(root)?;
        let index = scan_segments(root)?;
        let manifest_envelope =
            read_entry_with_index(root, config.segments_per_dir, &index, &[0u8; 32])?;
        let manifest_type = *manifest_envelope
            .first()
            .ok_or_else(|| corrupt("manifest object is empty"))?;
        let key = load_key(root, &config, manifest_type, password, key_file)?;
        let manifest_plain = key.decrypt_envelope(&manifest_envelope, None)?;
        let manifest_value = MpParser::parse_single(&manifest_plain)?;
        let manifest = parse_manifest_value(&manifest_value)?;
        key.verify_tam(&manifest_plain, manifest.tam.as_ref(), "manifest")?;
        Ok(Self {
            root: root.to_path_buf(),
            segments_per_dir: config.segments_per_dir,
            repo_id: config.id,
            key,
            index,
            manifest,
        })
    }

    /// Repository path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Repository format version (1 for Borg 1.x).
    #[must_use]
    pub fn version(&self) -> u32 {
        1
    }

    /// Repository ID from the config file (64-hex).
    #[must_use]
    pub fn repository_id(&self) -> String {
        hex_encode(&self.repo_id)
    }

    /// All archives, sorted deterministically by `(time, id)`.
    ///
    /// # Errors
    ///
    /// Returns an error when any archive metadata object fails
    /// authentication, TAM verification, or parsing.
    pub fn snapshots(&self) -> Result<Vec<BorgSnapshot>> {
        let mut snapshots = Vec::with_capacity(self.manifest.archives.len());
        for (name, archive_ref) in &self.manifest.archives {
            let archive = self.load_archive_meta(&archive_ref.id)?;
            let time = if archive.time.is_empty() {
                archive_ref.time.clone()
            } else {
                archive.time.clone()
            };
            snapshots.push(BorgSnapshot {
                id: hex_encode(&archive_ref.id),
                name: if archive.name.is_empty() {
                    name.clone()
                } else {
                    archive.name
                },
                time,
                time_end: archive.time_end,
                hostname: archive.hostname,
                username: archive.username,
                comment: archive.comment,
                nfiles: archive.nfiles,
                size: archive.size,
                csize: archive.csize,
            });
        }
        snapshots.sort_by(|left, right| {
            left.time
                .cmp(&right.time)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(snapshots)
    }

    /// Resolve an archive by name, full ID, or unique hex prefix (at
    /// least 4 characters; optional `borg:` prefix accepted).
    ///
    /// # Errors
    ///
    /// Returns an error when no archive matches or the prefix is
    /// ambiguous.
    pub fn find_snapshot(&self, selector: &str) -> Result<BorgSnapshot> {
        let snapshots = self.snapshots()?;
        if let Some(exact) = snapshots.iter().find(|snapshot| snapshot.name == selector) {
            return Ok(exact.clone());
        }
        let prefix = normalize_selector(selector)?;
        let matches: Vec<BorgSnapshot> = snapshots
            .into_iter()
            .filter(|snapshot| snapshot.id.starts_with(&prefix))
            .collect();
        match matches.len() {
            0 => Err(VaultError::InvalidInput(format!(
                "borg snapshot `{selector}` not found"
            ))),
            1 => Ok(matches.into_iter().next().expect("one match")),
            count => Err(VaultError::InvalidInput(format!(
                "borg snapshot prefix `{selector}` is ambiguous ({count} matches)"
            ))),
        }
    }

    /// List one directory level (or a single file) of an archive.
    ///
    /// # Errors
    ///
    /// Returns an error when the archive or path does not exist or the
    /// item stream is corrupt.
    pub fn ls(&self, selector: &str, path: Option<&str>) -> Result<Vec<BorgEntry>> {
        let (_snapshot, index) = self.open_archive(selector)?;
        let parts = split_request_path(path.unwrap_or(""))?;
        if parts.is_empty() {
            return Ok(Self::root_children(&index));
        }
        let key = parts.join("/");
        if let Some(item) = index.get(&key) {
            if item.kind != ItemKind::Dir {
                return Ok(vec![Self::entry_for(&index, item)]);
            }
        } else if !index
            .by_path
            .keys()
            .any(|candidate| candidate.starts_with(&format!("{key}/")))
        {
            return Err(VaultError::PathNotFound(key));
        }
        Ok(Self::children_of(&index, &key))
    }

    /// Every item in an archive (directories, files, symlinks), sorted
    /// by path; the root `.` entry is excluded.
    ///
    /// # Errors
    ///
    /// Returns an error when the archive is missing or its items are
    /// corrupt.
    pub fn walk_snapshot(&self, selector: &str) -> Result<Vec<BorgEntry>> {
        let (_snapshot, index) = self.open_archive(selector)?;
        Ok(Self::entries_for(&index))
    }

    /// Read a regular file from an archive.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is not a regular file, chunk
    /// authentication/ID verification fails, or the decoded size does not
    /// match the item metadata.
    pub fn read_file(&self, selector: &str, path: &str) -> Result<Vec<u8>> {
        let (_snapshot, index) = self.open_archive(selector)?;
        let parts = split_request_path(path)?;
        if parts.is_empty() {
            return Err(VaultError::InvalidInput(
                "borg file path must not be empty".to_string(),
            ));
        }
        let key = parts.join("/");
        let item = index
            .get(&key)
            .ok_or_else(|| VaultError::PathNotFound(key.clone()))?;
        if item.kind != ItemKind::File {
            return Err(VaultError::NotARegularFile(key));
        }
        let chunks = resolve_chunks(&index, item)?;
        let mut out = Vec::new();
        for chunk in &chunks {
            let bytes = self.load_chunk(chunk)?;
            out.extend_from_slice(&bytes);
        }
        if let Some(size) = item.size {
            if u64::try_from(out.len()).unwrap_or(u64::MAX) != size {
                return Err(corrupt(format!(
                    "file `{key}` size mismatch: item says {size} bytes, decoded {} bytes",
                    out.len()
                )));
            }
        }
        Ok(out)
    }

    /// Restore an archive (or one subtree / file) into `dest`.
    ///
    /// With `subpath` unset the archive's stored paths are materialized
    /// under `dest`. With `subpath` set, a directory's children are
    /// restored directly under `dest`, and a file is written as
    /// `dest/<name>`.
    ///
    /// # Errors
    ///
    /// Returns an error on missing paths, corrupt chunks, or I/O
    /// failures.
    #[allow(clippy::too_many_lines)]
    pub fn restore(
        &self,
        selector: &str,
        subpath: Option<&str>,
        dest: &Path,
        overwrite: bool,
    ) -> Result<BorgRestoreReport> {
        let (snapshot, index) = self.open_archive(selector)?;
        std::fs::create_dir_all(dest)?;
        let mut report = BorgRestoreReport {
            snapshot: snapshot.id.clone(),
            ..BorgRestoreReport::default()
        };
        let parts = split_request_path(subpath.unwrap_or(""))?;
        let selection: Vec<(usize, String)> = if parts.is_empty() {
            index
                .items
                .iter()
                .enumerate()
                .filter(|(_, item)| !item.is_root)
                .map(|(position, item)| (position, item.path.clone()))
                .collect()
        } else {
            let key = parts.join("/");
            if let Some(item) = index.get(&key) {
                if item.kind == ItemKind::Dir {
                    let prefix = format!("{key}/");
                    index
                        .items
                        .iter()
                        .enumerate()
                        .filter_map(|(position, candidate)| {
                            if candidate.is_root {
                                return None;
                            }
                            candidate
                                .path
                                .strip_prefix(&prefix)
                                .filter(|rest| !rest.is_empty())
                                .map(|rest| (position, rest.to_string()))
                        })
                        .collect()
                } else {
                    let name = key.rsplit('/').next().unwrap_or(&key).to_string();
                    vec![(index.by_path[&key], name)]
                }
            } else {
                let prefix = format!("{key}/");
                let selection: Vec<(usize, String)> = index
                    .items
                    .iter()
                    .enumerate()
                    .filter_map(|(position, candidate)| {
                        if candidate.is_root {
                            return None;
                        }
                        candidate
                            .path
                            .strip_prefix(&prefix)
                            .filter(|rest| !rest.is_empty())
                            .map(|rest| (position, rest.to_string()))
                    })
                    .collect();
                if selection.is_empty() {
                    return Err(VaultError::PathNotFound(key));
                }
                selection
            }
        };
        // Archive-absolute path -> destination-relative path for the
        // selected items; used to resolve hardlink masters within the
        // selection.
        let mut selected_rel: BTreeMap<&str, &str> = BTreeMap::new();
        for (position, rel) in &selection {
            let item = &index.items[*position];
            if !item.is_root {
                selected_rel.insert(item.path.as_str(), rel.as_str());
            }
        }
        let mut directories: Vec<(PathBuf, &BorgItem)> = Vec::new();
        let mut materialized: BTreeMap<String, PathBuf> = BTreeMap::new();
        for (position, rel) in &selection {
            let item = &index.items[*position];
            let out_path = rel
                .split('/')
                .fold(dest.to_path_buf(), |path, part| path.join(part));
            match item.kind {
                ItemKind::Dir => {
                    std::fs::create_dir_all(&out_path)?;
                    directories.push((out_path, item));
                    report.directories += 1;
                }
                ItemKind::Symlink => {
                    let target = item
                        .source
                        .as_deref()
                        .ok_or_else(|| corrupt(format!("symlink `{rel}` has no target")))?;
                    if prepare_output(&out_path, overwrite)? {
                        match create_symlink(target, &out_path) {
                            Ok(()) => {
                                apply_item_times(&out_path, item, true);
                                report.symlinks += 1;
                            }
                            // ERROR_PRIVILEGE_NOT_HELD: Windows without
                            // Developer Mode cannot create symlinks.
                            Err(error) if cfg!(windows) && error.raw_os_error() == Some(1314) => {
                                report
                                    .skipped
                                    .push(format!("{rel} (symlink privilege not held)"));
                            }
                            Err(error) => {
                                return Err(corrupt(format!(
                                    "symlink restore `{rel}` failed: {error}"
                                )));
                            }
                        }
                    } else {
                        report.skipped.push(rel.clone());
                    }
                }
                ItemKind::File => {
                    let mut linked = false;
                    if let Some(source) = &item.source {
                        let master_key = parse_item_path(source.as_bytes())?.0;
                        if selected_rel.contains_key(master_key.as_str()) {
                            if let Some(master_dest) = materialized.get(&master_key) {
                                if prepare_output(&out_path, overwrite)? {
                                    if std::fs::hard_link(master_dest, &out_path).is_ok() {
                                        report.files += 1;
                                        report.hardlinks += 1;
                                        materialized.insert(item.path.clone(), out_path.clone());
                                        linked = true;
                                    }
                                } else {
                                    report.skipped.push(rel.clone());
                                    linked = true;
                                }
                            }
                        }
                    }
                    if linked {
                        continue;
                    }
                    if prepare_output(&out_path, overwrite)? {
                        let chunks = resolve_chunks(&index, item)?;
                        let mut file = std::fs::File::create(&out_path)?;
                        let mut written = 0u64;
                        for chunk in &chunks {
                            let bytes = self.load_chunk(chunk)?;
                            file.write_all(&bytes)?;
                            written = written
                                .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                                .ok_or_else(|| corrupt("restored file size overflow"))?;
                        }
                        file.flush()?;
                        drop(file);
                        if let Some(size) = item.size {
                            if written != size {
                                let _ = std::fs::remove_file(&out_path);
                                return Err(corrupt(format!(
                                    "file `{rel}` size mismatch: item says {size} bytes, decoded {written} bytes"
                                )));
                            }
                        }
                        set_file_mode(&out_path, item.mode);
                        apply_item_times(&out_path, item, false);
                        report.files += 1;
                        report.bytes = report.bytes.saturating_add(written);
                        materialized.insert(item.path.clone(), out_path);
                    } else {
                        report.skipped.push(rel.clone());
                    }
                }
                ItemKind::Other => report.skipped.push(rel.clone()),
            }
        }
        for (path, item) in directories.into_iter().rev() {
            set_file_mode(&path, item.mode);
            apply_item_times(&path, item, false);
        }
        Ok(report)
    }

    /// Search one archive for names/paths/metadata (and optionally
    /// content prefixes). Filters follow the vault `find` semantics.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty query or when the archive cannot be
    /// read.
    #[allow(clippy::too_many_lines)]
    pub fn find(&self, selector: &str, query: &BorgFindQuery) -> Result<BorgFindReport> {
        let text = query.query.trim();
        if text.is_empty() {
            return Err(VaultError::InvalidSearch(
                "query must not be empty".to_string(),
            ));
        }
        let (snapshot, index) = self.open_archive(selector)?;
        let limit = query
            .limit
            .unwrap_or(crate::search::DEFAULT_SEARCH_LIMIT)
            .max(1);
        let content_max = query
            .content_max_file_bytes
            .unwrap_or(crate::search::DEFAULT_CONTENT_MAX_FILE_BYTES);
        let content_budget = query
            .content_budget_bytes
            .unwrap_or(crate::search::DEFAULT_CONTENT_BUDGET_BYTES);
        let source_label = format!("borg:{}", snapshot.id);
        let mut report = BorgFindReport {
            query: query.query.clone(),
            snapshots_total: 1,
            snapshots_scanned: 0,
            total_hits: 0,
            returned: 0,
            limit,
            truncated: false,
            hits: Vec::new(),
            content_enabled: query.content,
            content_max_file_bytes: content_max,
            content_budget_bytes: content_budget,
            content_scanned_files: 0,
            content_scanned_bytes: 0,
            content_redacted_files: 0,
            content_skipped_binary: 0,
            content_truncated: false,
        };
        if let Some(tag) = &query.tag {
            if snapshot.name != *tag {
                return Ok(report);
            }
        }
        if let Some(source) = &query.source {
            let name = &snapshot.name;
            let matches_source = name.to_lowercase().starts_with(&source.to_lowercase())
                || (has_glob(source) && glob_match_ci(source, name));
            if !matches_source {
                return Ok(report);
            }
        }
        report.snapshots_scanned = 1;
        let entries = Self::entries_for(&index);
        let mut budget_left = content_budget;
        let mut hits = Vec::new();
        for entry in entries {
            if !entry_matches_filters(&entry, query) {
                continue;
            }
            let mut matched = Vec::new();
            let mut score = 0u32;
            let name_match = if has_glob(text) {
                glob_match_ci(text, &entry.name)
            } else {
                entry.name.to_lowercase().contains(&text.to_lowercase())
            };
            if name_match {
                matched.push("filename".to_string());
                score = score.saturating_add(crate::search::SCORE_NAME_EXACT);
            }
            let path_match = if has_glob(text) {
                glob_match_ci(text, &entry.path)
            } else {
                entry.path.to_lowercase().contains(&text.to_lowercase())
            };
            if path_match {
                matched.push("path".to_string());
                score = score.saturating_add(crate::search::SCORE_PATH_MATCH);
            }
            let item = index.get(&entry.path);
            if query.metadata {
                let metadata = metadata_text(&entry, item, &snapshot, &source_label);
                if metadata.to_lowercase().contains(&text.to_lowercase()) {
                    matched.push("metadata".to_string());
                    score = score.saturating_add(crate::search::SCORE_METADATA_MATCH);
                }
            }
            let mut snippet = None;
            let mut content_truncated = false;
            if query.content
                && matched.is_empty()
                && entry.kind == "File"
                && !is_excluded(&entry.path, &query.exclude)
            {
                let secret = crate::search::DEFAULT_CONTENT_EXCLUDES
                    .iter()
                    .any(|pattern| path_matches(pattern, &entry.path));
                if secret && !query.include_secrets {
                    report.content_redacted_files += 1;
                } else if budget_left > 0 {
                    if let Some(item) = item {
                        let chunks = resolve_chunks(&index, item)?;
                        let max = content_max.min(budget_left).min(entry.size);
                        let (prefix, truncated) = self.read_chunks_prefix(&chunks, max)?;
                        budget_left = budget_left.saturating_sub(prefix_len_budget(&prefix, max));
                        report.content_scanned_files += 1;
                        report.content_scanned_bytes +=
                            u64::try_from(prefix.len()).unwrap_or(u64::MAX);
                        if truncated {
                            report.content_truncated = true;
                        }
                        if prefix.contains(&0) {
                            report.content_skipped_binary += 1;
                        } else {
                            let haystack = String::from_utf8_lossy(&prefix);
                            if let Some(index) = haystack.to_lowercase().find(&text.to_lowercase())
                            {
                                matched.push("content".to_string());
                                score = score.saturating_add(crate::search::SCORE_CONTENT_MATCH);
                                snippet = Some(excerpt(&haystack, index, text.len()));
                                content_truncated = truncated;
                            }
                        }
                    }
                } else {
                    report.content_truncated = true;
                }
            }
            if matched.is_empty() {
                continue;
            }
            hits.push(BorgFindHit {
                path: entry.path.clone(),
                name: entry.name,
                kind: entry.kind,
                size: entry.size,
                source: source_label.clone(),
                first_seq: 0,
                first_seen_ms: 0,
                last_seq: 0,
                last_seen_ms: 0,
                snapshots: Vec::new(),
                snapshot_count: 1,
                change: "Added".to_string(),
                previous_size: None,
                delta_bytes: 0,
                score,
                matched,
                snippet,
                content_truncated,
                borg_snapshot: snapshot.id.clone(),
            });
        }
        hits.sort_by(|left, right| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| left.path.cmp(&right.path))
        });
        report.total_hits = hits.len();
        hits.truncate(limit);
        report.returned = hits.len();
        report.truncated = report.total_hits > report.returned;
        report.hits = hits;
        Ok(report)
    }

    // -----------------------------------------------------------------
    // Internal repository/object access
    // -----------------------------------------------------------------

    fn load_archive_meta(&self, id: &[u8; 32]) -> Result<ArchiveData> {
        let envelope = self.read_entry(id)?;
        let plain = self.key.decrypt_envelope(&envelope, Some(id))?;
        let value = MpParser::parse_single(&plain)?;
        let archive = parse_archive_value(&value)?;
        self.key
            .verify_tam(&plain, archive.tam.as_ref(), "archive")?;
        Ok(archive)
    }

    fn open_archive(&self, selector: &str) -> Result<(BorgSnapshot, ItemIndex)> {
        let snapshot = self.find_snapshot(selector)?;
        let id = parse_hex_id(&snapshot.id, "archive id")?;
        let archive = self.load_archive_meta(&id)?;
        let mut stream = Vec::new();
        for chunk_id in &archive.items {
            let envelope = self.read_entry(chunk_id)?;
            let plain = self.key.decrypt_envelope(&envelope, Some(chunk_id))?;
            let new_len = stream
                .len()
                .checked_add(plain.len())
                .ok_or_else(|| corrupt("item stream size overflow"))?;
            if new_len > MAX_ITEM_STREAM_BYTES {
                return Err(corrupt(format!(
                    "item stream exceeds {MAX_ITEM_STREAM_BYTES} bytes"
                )));
            }
            stream.extend_from_slice(&plain);
        }
        let items = parse_items_stream(&stream)?;
        Ok((snapshot, ItemIndex::from_items(items)?))
    }

    fn read_entry(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        read_entry_with_index(&self.root, self.segments_per_dir, &self.index, key)
    }

    fn load_chunk(&self, chunk: &ChunkRef) -> Result<Vec<u8>> {
        let envelope = self.read_entry(&chunk.id)?;
        let plain = self.key.decrypt_envelope(&envelope, Some(&chunk.id))?;
        if u64::try_from(plain.len()).unwrap_or(u64::MAX) != chunk.size {
            return Err(corrupt(format!(
                "chunk {} size mismatch: record says {} bytes, decoded {} bytes",
                hex_encode(&chunk.id),
                chunk.size,
                plain.len()
            )));
        }
        Ok(plain)
    }

    fn read_chunks_prefix(&self, chunks: &[ChunkRef], max: u64) -> Result<(Vec<u8>, bool)> {
        let cap = usize::try_from(max).unwrap_or(usize::MAX);
        let total: u64 = chunks
            .iter()
            .fold(0u64, |sum, chunk| sum.saturating_add(chunk.size));
        let mut out = Vec::new();
        for chunk in chunks {
            if out.len() >= cap {
                break;
            }
            let bytes = self.load_chunk(chunk)?;
            let remaining = cap - out.len();
            if bytes.len() > remaining {
                out.extend_from_slice(&bytes[..remaining]);
                break;
            }
            out.extend_from_slice(&bytes);
        }
        Ok((out, total > max))
    }

    fn entry_size(index: &ItemIndex, item: &BorgItem) -> u64 {
        if item.kind == ItemKind::File {
            if let Ok(chunks) = resolve_chunks(index, item) {
                let total: u64 = chunks
                    .iter()
                    .fold(0u64, |sum, chunk| sum.saturating_add(chunk.size));
                if total > 0 || item.size.is_none() {
                    return total;
                }
            }
        }
        item.size.unwrap_or(0)
    }

    fn entry_for(index: &ItemIndex, item: &BorgItem) -> BorgEntry {
        let name = item
            .path
            .rsplit('/')
            .next()
            .unwrap_or(item.path.as_str())
            .to_string();
        BorgEntry {
            path: item.path.clone(),
            name,
            kind: item.kind.label().to_string(),
            size: Self::entry_size(index, item),
            mode: item.mode & 0o7777,
            uid: item.uid,
            gid: item.gid,
            mtime: item.mtime_ns.map(format_rfc3339_ns),
            link_target: match item.kind {
                ItemKind::Symlink => item.source.clone(),
                _ => None,
            },
        }
    }

    fn entries_for(index: &ItemIndex) -> Vec<BorgEntry> {
        let mut entries: Vec<BorgEntry> = index
            .items
            .iter()
            .filter(|item| !item.is_root)
            .map(|item| Self::entry_for(index, item))
            .collect();
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        entries
    }

    fn root_children(index: &ItemIndex) -> Vec<BorgEntry> {
        let mut entries: Vec<BorgEntry> = index
            .items
            .iter()
            .filter(|item| !item.is_root && !item.path.contains('/'))
            .map(|item| Self::entry_for(index, item))
            .collect();
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        entries
    }

    fn children_of(index: &ItemIndex, dir_path: &str) -> Vec<BorgEntry> {
        let prefix = format!("{dir_path}/");
        let mut entries: Vec<BorgEntry> = index
            .items
            .iter()
            .filter(|item| {
                !item.is_root
                    && item
                        .path
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
            })
            .map(|item| Self::entry_for(index, item))
            .collect();
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        entries
    }
}

fn metadata_text(
    entry: &BorgEntry,
    item: Option<&BorgItem>,
    snapshot: &BorgSnapshot,
    source: &str,
) -> String {
    let extension = Path::new(&entry.name)
        .extension()
        .map(|ext| ext.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {}",
        entry.name,
        entry.kind,
        extension,
        entry.mode,
        entry.uid,
        entry.gid,
        item.and_then(|value| value.user.as_deref()).unwrap_or(""),
        item.and_then(|value| value.group.as_deref()).unwrap_or(""),
        entry.size,
        entry.mtime.as_deref().unwrap_or(""),
        source,
        snapshot.name,
        snapshot.comment
    )
}

fn resolve_chunks(index: &ItemIndex, item: &BorgItem) -> Result<Vec<ChunkRef>> {
    let mut current = item;
    for _ in 0..MAX_HARDLINK_DEPTH {
        if current.damaged_chunks {
            return Err(corrupt(format!(
                "file `{}` has damaged chunks (chunks_healthy present)",
                current.path
            )));
        }
        if current.kind != ItemKind::File {
            return Err(corrupt(format!(
                "item `{}` is not a regular file",
                current.path
            )));
        }
        if let Some(source) = &current.source {
            let (master_path, is_root) = parse_item_path(source.as_bytes())?;
            if is_root {
                return Err(corrupt(format!(
                    "hardlink `{}` has invalid master path `.`",
                    current.path
                )));
            }
            let master = index.get(&master_path).ok_or_else(|| {
                corrupt(format!(
                    "hardlink `{}` master `{master_path}` not found in archive",
                    current.path
                ))
            })?;
            current = master;
            continue;
        }
        if !current.has_chunks {
            if current.size.is_none() || current.size == Some(0) {
                return Ok(Vec::new());
            }
            return Err(corrupt(format!(
                "file `{}` has no chunk list",
                current.path
            )));
        }
        return Ok(current.chunks.clone());
    }
    Err(corrupt(format!(
        "hardlink chain for `{}` exceeds {MAX_HARDLINK_DEPTH} links",
        item.path
    )))
}

fn tam_required_from_security_dir(repo_id: &[u8; 32]) -> bool {
    // Borg records whether manifest TAM is required in a client-side
    // security directory for repositories whose key blob predates the
    // `tam_required` field. A missing file means TAM is not required.
    let mut roots = Vec::new();
    if let Ok(dir) = std::env::var("BORG_SECURITY_DIR") {
        if !dir.is_empty() {
            roots.push(PathBuf::from(dir));
        }
    }
    if roots.is_empty() {
        if let Ok(dir) = std::env::var("BORG_CONFIG_DIR") {
            if !dir.is_empty() {
                roots.push(PathBuf::from(dir).join("security"));
            }
        }
    }
    if roots.is_empty() {
        if let Ok(base) = std::env::var("BORG_BASE_DIR") {
            if !base.is_empty() {
                roots.push(
                    PathBuf::from(base)
                        .join(".config")
                        .join("borg")
                        .join("security"),
                );
            }
        }
    }
    if roots.is_empty() {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                roots.push(PathBuf::from(xdg).join("borg").join("security"));
            }
        }
    }
    if roots.is_empty() {
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(
                PathBuf::from(home)
                    .join(".config")
                    .join("borg")
                    .join("security"),
            );
        }
    }
    let id = hex_encode(repo_id);
    roots
        .iter()
        .any(|root| root.join(&id).join("tam_required").is_file())
}

fn load_key(
    root: &Path,
    config: &RepoConfig,
    manifest_type: u8,
    password: &str,
    key_file: Option<&Path>,
) -> Result<BorgKey> {
    match manifest_type {
        TYPE_PLAINTEXT => Ok(BorgKey::plaintext()),
        TYPE_PASSPHRASE => Ok(derive_passphrase_key(password, &config.id)?.0),
        TYPE_KEYFILE | TYPE_KEYFILE_BLAKE2 => {
            let path = match key_file {
                Some(path) => path.to_path_buf(),
                None => resolve_default_key_file(root, &config.id)?,
            };
            let blob = load_key_file(&path, &config.id)?;
            let material = decrypt_key_blob(&blob, password, &config.id)?;
            key_from_material(
                manifest_type,
                material,
                tam_required_from_security_dir(&config.id),
            )
        }
        TYPE_REPOKEY | TYPE_REPOKEY_BLAKE2 | TYPE_AUTH | TYPE_AUTH_BLAKE2 => {
            let encoded = config
                .key_blob
                .as_deref()
                .ok_or_else(|| corrupt("repository config has no repokey `key` entry"))?;
            let blob = decode_b64_whitespace(encoded, MAX_KEY_MATERIAL_BYTES * 4)?;
            let material = decrypt_key_blob(&blob, password, &config.id)?;
            key_from_material(
                manifest_type,
                material,
                tam_required_from_security_dir(&config.id),
            )
        }
        other => Err(corrupt(format!(
            "unsupported borg key/envelope type 0x{other:02x}"
        ))),
    }
}

fn read_entry_with_index(
    root: &Path,
    segments_per_dir: u32,
    index: &BTreeMap<[u8; 32], Location>,
    key: &[u8; 32],
) -> Result<Vec<u8>> {
    let location = index.get(key).ok_or_else(|| {
        corrupt(format!(
            "object {} not found in repository",
            hex_encode(key)
        ))
    })?;
    let path = segment_path(root, segments_per_dir, location.segment);
    let mut file = std::fs::File::open(&path)
        .map_err(|error| corrupt(format!("cannot open segment {}: {error}", path.display())))?;
    file.seek(SeekFrom::Start(location.offset))
        .map_err(|error| corrupt(format!("cannot seek segment {}: {error}", path.display())))?;
    let mut header = [0u8; PUT_HEADER_LEN as usize];
    file.read_exact(&mut header).map_err(|error| {
        corrupt(format!(
            "cannot read object {} header from segment {}: {error}",
            hex_encode(key),
            path.display()
        ))
    })?;
    let crc = read_u32_le(&header[0..4]);
    let size = read_u32_le(&header[4..8]);
    let tag = header[8];
    if tag != TAG_PUT || size != location.size || size < PUT_HEADER_LEN {
        return Err(corrupt(format!(
            "object {} segment entry header mismatch (tag {tag}, size {size}, expected {})",
            hex_encode(key),
            location.size
        )));
    }
    if header[9..41] != *key {
        return Err(corrupt(format!(
            "object {} segment entry key mismatch",
            hex_encode(key)
        )));
    }
    let data_len = usize::try_from(size - PUT_HEADER_LEN)
        .map_err(|_| corrupt("object size does not fit in memory"))?;
    let mut data = vec![0u8; data_len];
    file.read_exact(&mut data).map_err(|error| {
        corrupt(format!(
            "cannot read object {} data from segment {}: {error}",
            hex_encode(key),
            path.display()
        ))
    })?;
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&header[4..PUT_HEADER_LEN as usize]);
    hasher.update(&data);
    if hasher.finalize() != crc {
        return Err(corrupt(format!(
            "object {} segment entry CRC32 mismatch",
            hex_encode(key)
        )));
    }
    Ok(data)
}

fn segment_path(root: &Path, segments_per_dir: u32, segment: u64) -> PathBuf {
    root.join("data")
        .join((segment / u64::from(segments_per_dir)).to_string())
        .join(segment.to_string())
}

fn normalize_selector(text: &str) -> Result<String> {
    let raw = text.strip_prefix("borg:").unwrap_or(text);
    let lower = raw.to_ascii_lowercase();
    if !(4..=64).contains(&lower.len()) || !lower.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(VaultError::InvalidInput(format!(
            "invalid borg snapshot selector `{text}`"
        )));
    }
    Ok(lower)
}

fn parse_hex_id(text: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = decode_hex(text, label)?;
    id_from_bytes(&bytes, label)
}

fn prepare_output(out_path: &Path, overwrite: bool) -> Result<bool> {
    if out_path.symlink_metadata().is_ok() {
        if !overwrite {
            return Ok(false);
        }
        let metadata = std::fs::symlink_metadata(out_path)?;
        if metadata.is_dir() {
            return Err(corrupt(format!(
                "cannot replace directory {} with a file",
                out_path.display()
            )));
        }
        std::fs::remove_file(out_path)?;
    }
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(true)
}

fn set_file_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let unix_mode = mode & 0o7777;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(unix_mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

// `filetime`'s path-based helpers are deprecated in favour of
// `std::fs::set_times_nofollow`, which is unavailable on the MSRV toolchain.
#[allow(deprecated)]
fn apply_item_times(path: &Path, item: &BorgItem, symlink: bool) {
    let Some(mtime_ns) = item.mtime_ns else {
        return;
    };
    let atime_ns = item.atime_ns.unwrap_or(mtime_ns);
    let mtime = filetime_from_ns(mtime_ns);
    let atime = filetime_from_ns(atime_ns);
    if symlink {
        #[cfg(unix)]
        {
            let _ = filetime::set_symlink_file_times(path, atime, mtime);
        }
        #[cfg(not(unix))]
        {
            let _ = (path, atime, mtime);
        }
        return;
    }
    let _ = filetime::set_file_times(path, atime, mtime);
}

fn filetime_from_ns(ns: i64) -> filetime::FileTime {
    let seconds = ns.div_euclid(1_000_000_000);
    let nanos = u32::try_from(ns.rem_euclid(1_000_000_000)).unwrap_or(0);
    filetime::FileTime::from_unix_time(seconds, nanos)
}

fn create_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
            .or_else(|_| std::os::windows::fs::symlink_dir(target, link))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks are not supported on this platform",
        ))
    }
}

fn format_rfc3339_ns(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let nanos = ns.rem_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    let second_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

fn entry_matches_filters(entry: &BorgEntry, query: &BorgFindQuery) -> bool {
    if let Some(kind) = &query.kind {
        let wanted = match kind.as_str() {
            "file" => "File",
            "dir" => "Dir",
            other => other,
        };
        if entry.kind != wanted {
            return false;
        }
    }
    if let Some(path) = &query.path {
        if !path_matches(path, &entry.path) {
            return false;
        }
    }
    if let Some(extension) = &query.extension {
        let wanted = extension.trim_start_matches('.').to_lowercase();
        let actual = Path::new(&entry.name)
            .extension()
            .map(|ext| ext.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if actual != wanted {
            return false;
        }
    }
    if query.min_size.is_some_and(|min| entry.size < min) {
        return false;
    }
    if query.max_size.is_some_and(|max| entry.size > max) {
        return false;
    }
    if is_excluded(&entry.path, &query.exclude) {
        return false;
    }
    true
}

fn excerpt(haystack: &str, match_index: usize, match_len: usize) -> String {
    const WINDOW: usize = 48;
    let chars: Vec<char> = haystack.chars().collect();
    let char_index = haystack[..match_index.min(haystack.len())].chars().count();
    let match_chars = haystack
        .get(match_index..match_index.saturating_add(match_len))
        .map_or(match_len, |slice| slice.chars().count());
    let start = char_index.saturating_sub(WINDOW);
    let end = (char_index + match_chars + WINDOW).min(chars.len());
    chars[start..end].iter().collect()
}

fn prefix_len_budget(prefix: &[u8], max: u64) -> u64 {
    u64::try_from(prefix.len()).unwrap_or(u64::MAX).min(max)
}

fn has_glob(text: &str) -> bool {
    text.contains('*') || text.contains('?')
}

fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let mut prev = vec![false; text.len() + 1];
    prev[0] = true;
    for token in &pattern {
        let mut cur = vec![false; text.len() + 1];
        if *token == '*' {
            cur[0] = prev[0];
        }
        for (index, candidate) in text.iter().enumerate() {
            cur[index + 1] = match token {
                '*' => prev[index + 1] || cur[index],
                '?' => prev[index],
                literal => prev[index] && literal == candidate,
            };
        }
        prev = cur;
    }
    prev[text.len()]
}

fn path_matches(pattern: &str, path: &str) -> bool {
    let trimmed = pattern.trim_matches('/');
    if has_glob(pattern) {
        return glob_match_ci(trimmed, path) || glob_match_ci(pattern, path);
    }
    if trimmed.is_empty() {
        return true;
    }
    let path_lower = path.to_lowercase();
    let pattern_lower = trimmed.to_lowercase();
    path_lower == pattern_lower
        || path_lower.starts_with(&format!("{pattern_lower}/"))
        || path_lower.starts_with(&format!("{pattern_lower}."))
}

fn is_excluded(path: &str, excludes: &[String]) -> bool {
    excludes
        .iter()
        .any(|pattern| path_matches(pattern, path) || glob_match_ci(pattern, path))
}

// ---------------------------------------------------------------------
// Fuzz/security wrappers
// ---------------------------------------------------------------------

/// Fuzz wrapper: parse arbitrary manifest metadata bytes with production
/// limits; returns the archive count.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted manifest would
/// produce.
pub fn parse_manifest_for_fuzz(bytes: &[u8]) -> Result<usize> {
    let value = MpParser::parse_single(bytes)?;
    Ok(parse_manifest_value(&value)?.archives.len())
}

/// Fuzz wrapper: parse arbitrary archive metadata bytes with production
/// limits; returns the item-chunk count.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted archive metadata
/// object would produce.
pub fn parse_archive_for_fuzz(bytes: &[u8]) -> Result<usize> {
    let value = MpParser::parse_single(bytes)?;
    Ok(parse_archive_value(&value)?.items.len())
}

/// Fuzz wrapper: parse an arbitrary item stream with production limits;
/// returns the item count.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted item stream would
/// produce.
pub fn parse_items_for_fuzz(bytes: &[u8]) -> Result<usize> {
    Ok(parse_items_stream(bytes)?.len())
}

/// Fuzz wrapper: parse an arbitrary encrypted key blob (outer msgpack
/// envelope) with production limits.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted key blob would
/// produce.
pub fn parse_key_blob_for_fuzz(bytes: &[u8]) -> Result<()> {
    let blob = parse_encrypted_key_blob(bytes)?;
    let _ = (
        blob.salt.len(),
        blob.iterations,
        blob.hash.len(),
        blob.data.len(),
    );
    Ok(())
}

/// Fuzz wrapper: decompress an arbitrary Borg chunk payload with
/// production bounds; returns the output length.
///
/// # Errors
///
/// Returns the decompression/validation error an untrusted chunk would
/// produce.
pub fn decompress_for_fuzz(bytes: &[u8]) -> Result<usize> {
    Ok(decompress_payload(bytes, 0)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> Vec<u8> {
        b"limnium borg compression vector ".repeat(30)
    }

    fn decode_hex_fixture(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
        decode_hex(&cleaned, "test vector").expect("hex")
    }

    #[test]
    fn decompresses_every_borg_compression_kind() {
        // Vectors produced by Borg 1.4.1's borg.compress for payload().
        let mut none = vec![0x00, 0x00];
        none.extend_from_slice(&payload());
        assert_eq!(decompress_payload(&none, 0).expect("none"), payload());
        let lz4 = decode_hex_fixture("0100ff116c696d6e69756d20626f726720636f6d7072657373696f6e20766563746f72202000ffffff8b5063746f7220");
        assert_eq!(decompress_payload(&lz4, 0).expect("lz4"), payload());
        let zlib = decode_hex_fixture("789ccbc9cccdcb2ccd5548ca2f4a5748cecf2d284a2d2ececccf53284b4d2ec92f52c819951f951f951fb4f2008391747c");
        assert_eq!(decompress_payload(&zlib, 0).expect("zlib"), payload());
        let lzma = decode_hex_fixture("0200fd377a585a000000ff12d9410200210116000000742fe5a3e003bf002b5d00361a49fbb846c3c473497e9aff6b51e1464e9d0b2fc92b550aa9fb6dda755aeff261afd603f7f80e3d9a00000000013fc007000000c7b1bb42a8000afc020000000000595a");
        assert_eq!(decompress_payload(&lzma, 0).expect("lzma"), payload());
        let zstd = decode_hex_fixture("030028b52ffd60c0024d010004026c696d6e69756d20626f726720636f6d7072657373696f6e20766563746f72200100e83c2af504");
        assert_eq!(decompress_payload(&zstd, 0).expect("zstd"), payload());
        let obfuscated = decode_hex_fixture("0400000000300100ff116c696d6e69756d20626f726720636f6d7072657373696f6e20766563746f72202000ffffff8b5063746f722000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
        assert_eq!(
            decompress_payload(&obfuscated, 0).expect("obfuscate"),
            payload()
        );
    }

    #[test]
    fn msgpack_parser_rejects_malformed_input() {
        assert!(MpParser::parse_single(&[0xc1]).is_err());
        assert!(MpParser::parse_single(&[0xc4, 0x05, 0x01]).is_err());
        assert!(MpParser::parse_single(&[0x01, 0x02]).is_err());
        let deep = {
            let mut bytes = vec![0x91; MAX_MSGPACK_DEPTH + 2];
            bytes.push(0x01);
            bytes
        };
        assert!(MpParser::parse_single(&deep).is_err());
        assert!(parse_items_for_fuzz(&[0x81, 0x01]).is_err());
    }

    #[test]
    fn unsafe_item_paths_are_refused() {
        assert_eq!(
            parse_item_path(b".").expect("root"),
            (".".to_string(), true)
        );
        assert_eq!(
            parse_item_path(b"docs/notes.md").expect("path"),
            ("docs/notes.md".to_string(), false)
        );
        for bad in [
            &b""[..],
            &b"/etc/passwd"[..],
            &b"../escape"[..],
            &b"a/../b"[..],
            &b"a/./b"[..],
            &b"a//b"[..],
            &b"a\\b"[..],
        ] {
            assert!(parse_item_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn borg2_repository_layout_is_rejected_clearly() {
        let dir = std::env::temp_dir().join(format!("limnium-borg2-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("packs")).expect("fake borg2 dir");
        let error = BorgRepo::open(&dir, "", None).expect_err("borg2 rejected");
        assert!(error.to_string().contains("Borg 2"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timestamps_format_correctly() {
        assert_eq!(format_rfc3339_ns(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            format_rfc3339_ns(1_798_550_677_002_000_000),
            "2026-12-29T13:24:37.002000000Z"
        );
    }

    #[test]
    fn legacy_passphrase_kdf_matches_borg() {
        // Reference values from Python hashlib.pbkdf2_hmac("sha256", ...)
        // over repository id bytes 0..32 with 100000 iterations.
        let mut repo_id = [0u8; 32];
        for (index, byte) in repo_id.iter_mut().enumerate() {
            *byte = u8::try_from(index).expect("byte");
        }
        let (key, material) =
            derive_passphrase_key("limnium-passphrase-vector", &repo_id).expect("derive");
        assert_eq!(
            hex_encode(&key.enc_key),
            "894e9d7a1618f3781a50a2b32a6dd46bea997b435f8ef363cbd3fffda7a2d438"
        );
        assert_eq!(
            hex_encode(&key.enc_hmac_key),
            "19933b76ce33114709d30cc18dfc4d8089ef201e872485878e1609e6fb5fe1f9"
        );
        assert_eq!(
            hex_encode(&key.id_key),
            "e7411ef2f05a49358335d5dd6c021a998697ae33284a51c754288c4c8f5e7e64"
        );
        assert_eq!(key.chunk_seed, 722_759_327);
        assert!(!key.tam_required);
        assert_eq!(hex_encode(&material.enc_key), hex_encode(&key.enc_key));
    }

    #[test]
    fn selectors_validate() {
        assert_eq!(normalize_selector("borg:ABCD").expect("ok"), "abcd");
        assert!(normalize_selector("abc").is_err());
        assert!(normalize_selector("zzzz").is_err());
    }
}
