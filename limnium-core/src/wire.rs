//! Minimal SSH/SFTP wire encoding (RFC 4251 data types).
//!
//! Shared by the pure-Rust SSH-2 client ([`crate::ssh`]) and the SFTP v3
//! client ([`crate::sftp`]). Decoding is bounds-checked everywhere:
//! malformed peer input returns an error instead of panicking or
//! over-allocating.

/// Writer for SSH binary data types.
pub(crate) struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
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

    pub(crate) fn bool(&mut self, value: bool) {
        self.u8(u8::from(value));
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    /// Length-prefixed byte string.
    pub(crate) fn string(&mut self, value: &[u8]) {
        self.u32(u32::try_from(value.len()).unwrap_or(u32::MAX));
        self.bytes(value);
    }

    /// Length-prefixed UTF-8/ASCII name.
    pub(crate) fn name(&mut self, value: &str) {
        self.string(value.as_bytes());
    }

    /// SSH `mpint`: two's-complement big-endian integer with a length
    /// prefix. The input is interpreted as an unsigned big-endian
    /// integer.
    pub(crate) fn mpint(&mut self, raw: &[u8]) {
        let value = mpint_value(raw);
        self.string(&value);
    }
}

/// Encode unsigned big-endian bytes as an `mpint` value (without the
/// length prefix).
#[must_use]
pub(crate) fn mpint_value(raw: &[u8]) -> Vec<u8> {
    let mut start = 0usize;
    while start < raw.len() && raw[start] == 0 {
        start += 1;
    }
    let significant = &raw[start..];
    if significant.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(significant.len() + 1);
    if significant[0] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(significant);
    out
}

/// Bounds-checked reader for SSH binary data types.
pub(crate) struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    #[must_use]
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[must_use]
    pub(crate) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    #[must_use]
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.data[self.pos.min(self.data.len())..]
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| "truncated SSH wire field".to_string())?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn bool(&mut self) -> Result<bool, String> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid SSH boolean value {other}")),
        }
    }

    pub(crate) fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, String> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub(crate) fn string(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.u32()?).map_err(|_| "SSH string length overflow")?;
        self.take(len)
    }

    pub(crate) fn name(&mut self) -> Result<&'a str, String> {
        let bytes = self.string()?;
        std::str::from_utf8(bytes).map_err(|_| "SSH name is not valid UTF-8".to_string())
    }

    pub(crate) fn finish(&self) -> Result<(), String> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} trailing byte(s) after SSH field",
                self.remaining()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip_and_mpint_zero_high_bit_rules() {
        let mut writer = WireWriter::new();
        writer.u8(7);
        writer.bool(true);
        writer.u32(0x0102_0304);
        writer.u64(0x0102_0304_0506_0708);
        writer.string(b"lake");
        writer.mpint(&[0x00, 0x80, 0x01]);
        writer.mpint(&[0x00, 0x00]);
        let bytes = writer.into_vec();
        let mut reader = WireReader::new(&bytes);
        assert_eq!(reader.u8().expect("u8"), 7);
        assert!(reader.bool().expect("bool"));
        assert_eq!(reader.u32().expect("u32"), 0x0102_0304);
        assert_eq!(reader.u64().expect("u64"), 0x0102_0304_0506_0708);
        assert_eq!(reader.string().expect("string"), b"lake");
        assert_eq!(
            reader.string().expect("mpint high bit"),
            &[0x00, 0x80, 0x01]
        );
        assert_eq!(
            reader.string().expect("mpint zero"),
            Vec::<u8>::new().as_slice()
        );
        reader.finish().expect("no trailing bytes");
        assert!(reader.u8().is_err(), "reader at end must fail");
        assert_eq!(mpint_value(&[0x7f]), vec![0x7f]);
        assert_eq!(mpint_value(&[0xff]), vec![0x00, 0xff]);
        assert!(mpint_value(&[0, 0, 0]).is_empty(), "zero mpint is empty");
        let mut malformed = WireReader::new(&[0, 0, 0, 9, 1, 2]);
        assert!(malformed.string().is_err(), "length beyond buffer");
        let mut bad_bool = WireReader::new(&[2]);
        assert!(bad_bool.bool().is_err(), "boolean must be 0 or 1");
    }
}
