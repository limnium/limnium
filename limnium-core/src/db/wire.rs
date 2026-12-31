#![allow(dead_code)]
//! Low-level byte helpers shared by the pure-Rust database clients and
//! their wire-protocol mocks: bounds-checked readers, big/little-endian
//! writers, hex, SHA-256, CRC32 (IEEE, MySQL binlog checksums) and
//! CRC32C (PostgreSQL WAL) checksums. Nothing here allocates from an
//! untrusted length without a bound.

use crate::error::{Result, VaultError};
use sha2::{Digest as _, Sha256};

/// Bounds-checked big-endian byte reader.
#[derive(Clone)]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[must_use]
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[must_use]
    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    #[must_use]
    pub(crate) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let out = &self.data[self.pos.min(self.data.len())..];
        self.pos = self.data.len();
        out
    }

    pub(crate) fn peek_rest(&self) -> &'a [u8] {
        &self.data[self.pos.min(self.data.len())..]
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.remaining() < len {
            return Err(VaultError::Corrupt(format!(
                "wire: truncated input (need {len} bytes, have {})",
                self.remaining()
            )));
        }
        let out = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16_be(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u16_le(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32_be(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn u32_le(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn i32_be(&mut self) -> Result<i32> {
        Ok(self.u32_be()? as i32)
    }

    pub(crate) fn i32_le(&mut self) -> Result<i32> {
        Ok(self.u32_le()? as i32)
    }

    pub(crate) fn u64_be(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(crate) fn u64_le(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(crate) fn i64_be(&mut self) -> Result<i64> {
        Ok(self.u64_be()? as i64)
    }

    pub(crate) fn i64_le(&mut self) -> Result<i64> {
        Ok(self.u64_le()? as i64)
    }

    /// NUL-terminated byte string (bounds-checked; NUL consumed).
    pub(crate) fn cstring(&mut self) -> Result<&'a [u8]> {
        let rest = &self.data[self.pos.min(self.data.len())..];
        let Some(end) = rest.iter().position(|&b| b == 0) else {
            return Err(VaultError::Corrupt(
                "wire: unterminated NUL string".to_string(),
            ));
        };
        let out = &rest[..end];
        self.pos += end + 1;
        Ok(out)
    }

    /// NUL-terminated UTF-8 string.
    pub(crate) fn cstring_utf8(&mut self) -> Result<String> {
        let bytes = self.cstring()?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| VaultError::Corrupt("wire: invalid UTF-8 in NUL string".to_string()))
    }
}

/// Big-endian byte writer.
#[derive(Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[must_use]
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    #[must_use]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[must_use]
    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub(crate) fn u16_be(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u16_le(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn u32_be(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u32_le(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn i32_be(&mut self, value: i32) {
        self.u32_be(value as u32);
    }

    pub(crate) fn i32_le(&mut self, value: i32) {
        self.u32_le(value as u32);
    }

    pub(crate) fn u64_be(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn i64_be(&mut self, value: i64) {
        self.u64_be(value as u64);
    }

    pub(crate) fn u64_le(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    pub(crate) fn cstring(&mut self, value: &str) {
        self.bytes(value.as_bytes());
        self.u8(0);
    }
}

/// Lowercase hex encoding.
#[must_use]
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decode lowercase/uppercase hex.
pub(crate) fn unhex(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim();
    if trimmed.len() % 2 != 0 {
        return Err(VaultError::Corrupt(format!(
            "hex: odd length ({})",
            trimmed.len()
        )));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(VaultError::Corrupt(format!(
            "hex: invalid character `{}`",
            char::from(other)
        ))),
    }
}

/// SHA-256 digest (32 bytes).
#[must_use]
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lowercase SHA-256 hex digest.
#[must_use]
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&sha256(bytes))
}

/// CRC32 (IEEE 802.3 polynomial, as used by MySQL binlog checksums).
#[must_use]
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes)
}

/// CRC32C (Castagnoli polynomial, as used by PostgreSQL WAL records).
#[must_use]
pub(crate) fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = !0;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

/// Cryptographically random bytes (OS RNG via `getrandom`).
pub(crate) fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf)
        .map_err(|error| VaultError::Corrupt(format!("getrandom: {error}")))?;
    Ok(buf)
}

/// Parse a decimal or `0x`-prefixed hexadecimal integer.
pub(crate) fn parse_u64(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    if let Some(hex_digits) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_digits, 16)
            .map_err(|_| VaultError::InvalidInput(format!("not a hex integer: `{text}`")))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| VaultError::InvalidInput(format!("not an integer: `{text}`")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_bounds_and_endianness() {
        let mut r = Reader::new(&[0x01, 0x02, 0x03, 0x04, 0x05]);
        assert_eq!(r.u8().expect("u8"), 1);
        assert_eq!(r.u16_be().expect("u16"), 0x0203);
        assert_eq!(r.remaining(), 2);
        assert!(r.u32_be().is_err());
        assert!(r.take(3).is_err());
        let mut w = Writer::new();
        w.u32_le(0x0102_0304);
        w.cstring("hi");
        assert_eq!(w.as_slice(), &[4, 3, 2, 1, b'h', b'i', 0]);
    }

    #[test]
    fn hex_and_hashes() {
        assert_eq!(hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(
            unhex("DEADbeef").expect("unhex"),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert!(unhex("abc").is_err());
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // CRC32 IEEE of "123456789" is 0xCBF43926; CRC32C is 0xE3069283.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }
}
