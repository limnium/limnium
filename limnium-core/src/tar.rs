//! Minimal deterministic USTAR TAR writer (#207, #214).
//!
//! Shared by the Docker volume export and the browser restore portal:
//! POSIX USTAR headers (512 bytes, hex-free octal fields, valid
//! checksums, `ustar\0` + `00` magic), deterministic zero mtime/uid/gid,
//! long paths split into the 155-byte prefix + 100-byte name fields,
//! and the standard 1024-byte end-of-archive trailer.

use std::io::{Read, Write};

use crate::error::{Result, VaultError};

fn octal_field(value: u64, width: usize) -> Vec<u8> {
    let digits = width - 1;
    let text = format!("{value:0digits$o}");
    let mut out = text.into_bytes();
    out.truncate(digits);
    out.push(0);
    out
}

/// Build one 512-byte USTAR header for a regular file.
///
/// # Errors
///
/// Returns an error when the path is too long for the name + prefix
/// fields.
pub fn tar_header(name: &str, size: u64) -> Result<[u8; 512]> {
    let full = name.replace('\\', "/");
    let (prefix, file_name) = if full.len() <= 100 {
        (String::new(), full)
    } else {
        let mut split = None;
        for (index, ch) in full.char_indices() {
            if ch == '/' && index <= 155 && full.len() - index - 1 <= 100 {
                split = Some(index);
            }
        }
        match split {
            Some(index) => (full[..index].to_string(), full[index + 1..].to_string()),
            None => {
                return Err(VaultError::InvalidInput(format!(
                    "archive path too long for TAR: {name}"
                )));
            }
        }
    };
    let mut header = [0u8; 512];
    header[..file_name.len()].copy_from_slice(file_name.as_bytes());
    header[100..108].copy_from_slice(&octal_field(0o644, 8));
    header[108..116].copy_from_slice(&octal_field(0, 8));
    header[116..124].copy_from_slice(&octal_field(0, 8));
    header[124..136].copy_from_slice(&octal_field(size, 12));
    header[136..148].copy_from_slice(&octal_field(0, 12));
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[329..337].copy_from_slice(&octal_field(0, 8));
    header[337..345].copy_from_slice(&octal_field(0, 8));
    header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(text.as_bytes());
    Ok(header)
}

fn padding(size: u64) -> u64 {
    (512 - (size % 512)) % 512
}

/// Streaming USTAR writer: append files from memory or from a reader,
/// then call [`Self::finish`] for the end-of-archive trailer.
pub struct TarWriter<W: Write> {
    out: W,
}

impl<W: Write> TarWriter<W> {
    /// Wrap `out`.
    pub fn new(out: W) -> Self {
        Self { out }
    }

    /// Append one regular file from memory.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid path or an I/O failure.
    pub fn append(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let header = tar_header(name, data.len() as u64)?;
        self.out.write_all(&header)?;
        self.out.write_all(data)?;
        self.out
            .write_all(&vec![0u8; padding(data.len() as u64) as usize])?;
        Ok(())
    }

    /// Append one regular file of `size` bytes read from `reader`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid path, a reader shorter than
    /// `size`, or an I/O failure.
    pub fn append_reader<R: Read>(&mut self, name: &str, size: u64, reader: &mut R) -> Result<()> {
        let header = tar_header(name, size)?;
        self.out.write_all(&header)?;
        let copied = std::io::copy(reader, &mut self.out)?;
        if copied != size {
            return Err(VaultError::Corrupt(format!(
                "archive source for {name} read {copied} bytes, expected {size}"
            )));
        }
        self.out.write_all(&vec![0u8; padding(size) as usize])?;
        Ok(())
    }

    /// Write the 1024-byte end-of-archive trailer and return the inner
    /// writer.
    ///
    /// # Errors
    ///
    /// Returns an error on an I/O failure.
    pub fn finish(mut self) -> Result<W> {
        self.out.write_all(&[0u8; 1024])?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// Build an in-memory USTAR archive from `(name, bytes)` pairs.
///
/// # Errors
///
/// Returns an error for an invalid path or a write failure.
pub fn build_tar(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut writer = TarWriter::new(Vec::new());
    for (name, data) in files {
        writer.append(name, data)?;
    }
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ustar_headers_have_valid_checksums_and_long_path_prefixes() {
        let tar =
            build_tar(&[("docs/notes.txt".to_string(), b"hello lake".to_vec())]).expect("tar");
        assert_eq!(tar.len(), 512 + 512 + 1024);
        assert_eq!(&tar[257..263], b"ustar\0");
        let stored = std::str::from_utf8(&tar[148..156])
            .expect("ascii")
            .trim_end_matches(['\0', ' ']);
        let expected = u32::from_str_radix(stored, 8).expect("octal");
        let mut copy = tar[..512].to_vec();
        copy[148..156].copy_from_slice(b"        ");
        let actual: u32 = copy.iter().map(|b| u32::from(*b)).sum();
        assert_eq!(actual, expected);
        let long = format!("{}/{}", "d".repeat(60), "f".repeat(60));
        let header = tar_header(&long, 0).expect("header");
        assert_eq!(&header[345..405], "d".repeat(60).as_bytes());
        assert_eq!(&header[..60], "f".repeat(60).as_bytes());
        assert!(tar_header(&"x".repeat(300), 0).is_err());
    }

    #[test]
    fn append_reader_streams_and_rejects_short_readers() {
        let mut out = TarWriter::new(Vec::new());
        let mut reader = std::io::Cursor::new(b"streamed".to_vec());
        out.append_reader("a.txt", 8, &mut reader).expect("append");
        let tar = out.finish().expect("finish");
        assert_eq!(tar.len(), 512 + 512 + 1024);
        let mut out = TarWriter::new(Vec::new());
        let mut short = std::io::Cursor::new(b"abc".to_vec());
        assert!(out.append_reader("b.txt", 8, &mut short).is_err());
    }
}
