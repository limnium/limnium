//! Parsers over bytes Limnium does not control (#200).
//!
//! Every function here is a thin, safe wrapper around a parser that
//! consumes untrusted input in production — `WebDAV` `PROPFIND` requests and
//! multistatus replies, HTTP status lines, headers, and chunked bodies,
//! SSH version lines and `KEXINIT` payloads, SFTP packets, `ssh_config`
//! files, bandwidth pause windows, the media headers behind perceptual
//! hashing, `policy.json`, and catalog anchors. The wrappers return
//! counts, booleans, or errors so no private type leaks into the public
//! API. They exist so the `fuzz/` crate (and a security reviewer) can
//! drive each parser directly with arbitrary bytes; the product code
//! paths call the same parsers.
//!
//! Ready-made public parsers that need no wrapper: `ssh_config::SshConfig::parse`,
//! `ratelimit::parse_pause_window`, `policy::Policy::parse`,
//! `parse_catalog_anchor`, and `duplicates::perceptual_hash_bytes`.

use crate::sftp::SftpError;
use crate::ssh::SshError;
use crate::Result;

/// Parse a `WebDAV` `PROPFIND` multistatus body; returns the number of
/// `<response>` entries found.
#[must_use]
pub fn webdav_multistatus_entries(body: &str) -> usize {
    crate::webdav_client::parse_response_entries(body).len()
}

/// Parse a `WebDAV` `PROPFIND` request body; returns the number of
/// requested properties (`0` when the body is not a propfind).
#[must_use]
pub fn webdav_propfind_props(body: &[u8]) -> usize {
    crate::webdav::requested_props(body).map_or(0, |props| props.len())
}

/// Read one SSH identification line (`SSH-2.0-…\r\n`) from raw bytes.
///
/// # Errors
///
/// Returns the transport/protocol error the handshake would surface.
pub fn ssh_version_line(bytes: &[u8]) -> std::result::Result<String, SshError> {
    crate::ssh::read_version_line(&mut &bytes[..])
}

/// Parse an SSH `KEXINIT` payload; returns the total number of algorithm
/// names across all eight name-lists.
///
/// # Errors
///
/// Returns the protocol error the handshake would surface.
pub fn ssh_kexinit_algorithm_count(payload: &[u8]) -> std::result::Result<usize, SshError> {
    crate::ssh::parse_kexinit(payload).map(|init| init.algorithm_count())
}

/// Decode one SFTP packet frame (`u32` length + type + payload); returns
/// the message type.
///
/// # Errors
///
/// Returns the protocol error the transfer would surface.
pub fn sftp_packet_type(frame: &[u8]) -> std::result::Result<u8, SftpError> {
    crate::sftp::decode_packet(frame).map(|(kind, _)| kind)
}

/// Parse an SFTP `STATUS` body; returns the message length in bytes.
///
/// # Errors
///
/// Returns the protocol error the transfer would surface.
pub fn sftp_status_body_len(body: &[u8]) -> std::result::Result<usize, SftpError> {
    crate::sftp::parse_status_body(body).map(|(_, message)| message.len())
}

/// Parse an SFTP `NAME` body; returns the number of entries.
///
/// # Errors
///
/// Returns the protocol error the transfer would surface.
pub fn sftp_name_entries(body: &[u8]) -> std::result::Result<usize, SftpError> {
    crate::sftp::parse_name_entries(body).map(|entries| entries.len())
}

/// Parse an HTTP status line plus headers from raw head bytes; returns
/// the status code and the header count.
///
/// # Errors
///
/// Returns the error the HTTP client would surface.
pub fn http_status_and_headers(head: &[u8]) -> Result<(u16, usize)> {
    crate::http::read_status_and_headers(&mut &head[..])
        .map(|(status, headers)| (status, headers.len()))
}

/// Decode an HTTP chunked body; returns the decoded length in bytes.
///
/// # Errors
///
/// Returns the I/O error the HTTP client would surface.
pub fn http_chunked_body_len(body: &[u8]) -> std::io::Result<usize> {
    crate::http::read_chunked_body(&mut &body[..]).map(|decoded| decoded.len())
}

/// Parse Matroska track entries from EBML bytes; returns the track count.
///
/// # Errors
///
/// Returns the parse error the perceptual hasher would surface.
pub fn matroska_track_count(data: &[u8]) -> std::result::Result<usize, String> {
    crate::matroska::parse_tracks(data).map(|tracks| tracks.len())
}

/// True when the image-format sniffer recognizes the leading magic bytes
/// (PNG, JPEG, GIF, WebP, BMP, PNM, TIFF, HEIF/ISOBMFF, …).
#[must_use]
pub fn image_format_recognized(data: &[u8]) -> bool {
    crate::duplicates::sniff_image_format(data).is_some()
}

/// Sniff an audio container from its leading bytes (`wav`, `flac`, `ogg`,
/// `mp3`, `m4a`, …), as the perceptual hasher does.
#[must_use]
pub fn audio_extension(data: &[u8]) -> Option<&'static str> {
    crate::perceptual_audio::sniff_audio_extension(data)
}

/// Fingerprint audio bytes for a given extension; returns `Ok(())` when a
/// hash was produced.
///
/// # Errors
///
/// Returns the error the perceptual hasher would surface.
pub fn audio_fingerprint(data: &[u8], extension: &str) -> std::result::Result<(), String> {
    crate::perceptual_audio::audio_fingerprint(data, extension).map(|_| ())
}

/// Parse a `policy.json` document; returns the number of configured
/// sources. Same parser and validation as `limnium policy validate`.
///
/// # Errors
///
/// Returns the parse or validation error the CLI would surface.
pub fn policy_source_count(text: &str) -> Result<usize> {
    crate::policy::Policy::parse(text).map(|policy| policy.sources.len())
}

/// Parse a `catalog.anchor.json` document; returns the snapshot count it
/// records.
///
/// # Errors
///
/// Returns the parse error `limnium anchor verify --file` would surface.
pub fn catalog_anchor_snapshots(bytes: &[u8]) -> Result<u64> {
    crate::catalog_anchor::parse_catalog_anchor(bytes).map(|anchor| anchor.snapshots)
}

/// Parse an `ssh_config` file; returns the number of `Host` blocks.
///
/// # Errors
///
/// Returns the parse error the SFTP provider would surface.
pub fn ssh_config_host_count(
    text: &str,
) -> std::result::Result<usize, crate::ssh_config::SshConfigError> {
    crate::ssh_config::SshConfig::parse(text).map(|config| config.block_count())
}

/// Parse a bandwidth pause window (`HH:MM-HH:MM`, day-scoped forms).
///
/// # Errors
///
/// Returns the parse error `limnium schedule --pause-window` would surface.
pub fn pause_window(text: &str) -> Result<()> {
    crate::ratelimit::parse_pause_window(text).map(|_| ())
}

/// Drive every restic foreign-repository parser (#205) over arbitrary
/// bytes: tree JSON, snapshot JSON, index JSON, and key-file JSON.
/// Returns the number of tree nodes parsed when the input is a valid
/// tree (0 otherwise).
#[must_use]
pub fn restic_untrusted_parsers(bytes: &[u8]) -> usize {
    let tree_nodes = crate::restic::parse_tree_for_fuzz(bytes).unwrap_or(0);
    let _ = crate::restic::parse_snapshot_for_fuzz(bytes);
    let _ = crate::restic::parse_index_for_fuzz(bytes);
    let _ = crate::restic::parse_key_file_for_fuzz(bytes);
    tree_nodes
}

/// Drive every Borg 1.x foreign-repository parser (#205) over arbitrary
/// bytes: manifest/archive metadata msgpack, item stream, encrypted key
/// blob, and chunk decompression. Returns the item count when the bytes
/// are a valid item stream (0 otherwise).
#[must_use]
pub fn borg_untrusted_parsers(bytes: &[u8]) -> usize {
    let _ = crate::borg::parse_manifest_for_fuzz(bytes);
    let _ = crate::borg::parse_archive_for_fuzz(bytes);
    let _ = crate::borg::parse_key_blob_for_fuzz(bytes);
    let _ = crate::borg::decompress_for_fuzz(bytes);
    crate::borg::parse_items_for_fuzz(bytes).unwrap_or(0)
}

/// Drive every Time Machine foreign-backup parser (#205 phase 3) over
/// arbitrary bytes: XML/binary plists, snapshot directory names, HFS+
/// volume headers, B-tree nodes, and catalog records. Returns the decoded
/// catalog record name length when the bytes are a valid catalog record
/// (0 otherwise).
#[must_use]
pub fn time_machine_untrusted_parsers(bytes: &[u8]) -> usize {
    let _ = crate::time_machine::parse_plist_for_fuzz(bytes);
    let _ = crate::time_machine::parse_snapshot_name_for_fuzz(bytes);
    let _ = crate::time_machine::parse_hfs_volume_header_for_fuzz(bytes);
    let _ = crate::time_machine::parse_hfs_btree_node_for_fuzz(bytes);
    crate::time_machine::parse_hfs_catalog_record_for_fuzz(bytes).unwrap_or(0)
}

/// Drive the QCOW2 header/L1/L2 parser and cluster reader (#251) over
/// arbitrary bytes; returns the number of virtual bytes read when the
/// bytes open as a qcow2 image (0 when rejected).
#[must_use]
pub fn device_qcow2_probe(bytes: &[u8]) -> usize {
    crate::device::probe_qcow2_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webdav_parsers_count_entries_and_props() {
        let body = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/d/a.txt</d:href><d:getcontentlength>3</d:getcontentlength></d:response><d:response><d:href>/d/b.txt</d:href></d:response></d:multistatus>"#;
        assert_eq!(webdav_multistatus_entries(body), 2);
        assert_eq!(webdav_multistatus_entries(""), 0);
        assert_eq!(
            webdav_propfind_props(
                b"<D:propfind><D:prop><D:getcontentlength/></D:prop></D:propfind>"
            ),
            1
        );
        assert_eq!(webdav_propfind_props(b"junk"), 0);
    }

    #[test]
    fn ssh_parsers_accept_a_handshake_and_reject_garbage() {
        let line = ssh_version_line(b"SSH-2.0-OpenSSH_9.6\r\n").expect("version line");
        assert_eq!(line, "SSH-2.0-OpenSSH_9.6");
        assert!(ssh_version_line(b"no newline").is_err());

        let mut kexinit = vec![20_u8];
        kexinit.extend_from_slice(&[0_u8; 16]);
        // Eight algorithm name-lists plus the two language name-lists.
        for list in [
            "curve25519-sha256",
            "ssh-ed25519",
            "chacha20-poly1305@openssh.com",
            "aes128-ctr",
            "hmac-sha2-256",
            "hmac-sha2-512",
            "none",
            "none",
            "",
            "",
        ] {
            kexinit.extend_from_slice(&u32::try_from(list.len()).unwrap().to_be_bytes());
            kexinit.extend_from_slice(list.as_bytes());
        }
        // first_kex_packet_follows = false, reserved = 0.
        kexinit.push(0);
        kexinit.extend_from_slice(&0_u32.to_be_bytes());
        assert_eq!(ssh_kexinit_algorithm_count(&kexinit).expect("kexinit"), 8);
        assert!(ssh_kexinit_algorithm_count(&[20, 0]).is_err());
        assert!(ssh_kexinit_algorithm_count(&[0]).is_err());
    }

    #[test]
    fn sftp_parsers_decode_packets() {
        let frame = [0, 0, 0, 2, 101, 0];
        assert_eq!(sftp_packet_type(&frame).expect("type"), 101);
        assert!(sftp_packet_type(&[0, 0]).is_err());
        assert!(sftp_packet_type(&[0, 0, 0, 9, 101]).is_err());

        let mut status = 1_u32.to_be_bytes().to_vec();
        status.extend_from_slice(&2_u32.to_be_bytes());
        status.extend_from_slice(b"ok");
        assert_eq!(sftp_status_body_len(&status).expect("status"), 2);
        assert!(sftp_status_body_len(&[0, 0]).is_err());

        // count, then per entry: filename, longname, attrs (flags = 0).
        let mut names = 1_u32.to_be_bytes().to_vec();
        names.extend_from_slice(&3_u32.to_be_bytes());
        names.extend_from_slice(b"abc");
        names.extend_from_slice(&3_u32.to_be_bytes());
        names.extend_from_slice(b"abc");
        names.extend_from_slice(&0_u32.to_be_bytes());
        assert_eq!(sftp_name_entries(&names).expect("names"), 1);
        assert!(sftp_name_entries(&[255; 2]).is_err());
    }

    #[test]
    fn http_parsers_read_heads_and_chunked_bodies() {
        let head = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-2/3\r\nContent-Length: 3\r\n\r\n";
        assert_eq!(http_status_and_headers(head).expect("head"), (206, 2));
        assert!(http_status_and_headers(b"garbage\r\n\r\n").is_err());
        assert_eq!(
            http_chunked_body_len(b"3\r\nabc\r\n0\r\n\r\n").expect("chunked"),
            3
        );
        assert!(http_chunked_body_len(b"zz\r\n").is_err());
    }

    #[test]
    fn media_sniffers_recognize_magic_bytes() {
        assert!(image_format_recognized(b"\x89PNG\r\n\x1a\nrest"));
        assert!(image_format_recognized(b"II\x2A\x00\x08\x00\x00\x00"));
        let mut ftyp = vec![0, 0, 0, 0x18];
        ftyp.extend_from_slice(b"ftypheic");
        ftyp.extend_from_slice(&[0; 4]);
        ftyp.extend_from_slice(b"mif1");
        assert!(image_format_recognized(&ftyp));
        assert!(!image_format_recognized(b"not an image"));
        assert_eq!(audio_extension(b"RIFF....WAVEfmt "), Some("wav"));
        assert_eq!(audio_extension(b"fLaC"), Some("flac"));
        assert_eq!(audio_extension(b"OggS"), Some("ogg"));
        assert_eq!(audio_extension(b"????"), None);
        assert!(audio_fingerprint(b"RIFF....WAVEfmt ", "wav").is_err());
    }

    #[test]
    fn document_parsers_share_the_cli_validation() {
        assert_eq!(policy_source_count("{}").expect("empty policy"), 0);
        assert!(policy_source_count("{").is_err());
        let anchor =
            br#"{"version":1,"catalog_digest":"00","snapshots":7,"max_seq":7,"created_ms":0}"#;
        assert_eq!(catalog_anchor_snapshots(anchor).expect("anchor"), 7);
        assert!(catalog_anchor_snapshots(b"{}").is_err());
        let ssh = "Host nas\n  HostName example.net\n  User alice\n\nHost *\n  Port 22\n";
        assert_eq!(ssh_config_host_count(ssh).expect("ssh config"), 2);
        assert!(ssh_config_host_count("Host\n").is_err());
        pause_window("22:00-06:00").expect("window");
        assert!(pause_window("25:00-26:00").is_err());
    }

    #[test]
    fn matroska_tracks_parser_reports_errors() {
        assert!(matroska_track_count(&[0; 8]).is_err());
        assert!(matroska_track_count(b"not matroska").is_err());
    }

    #[test]
    fn borg_parser_wrapper_accepts_items_and_rejects_junk() {
        // msgpack map {"path": "a"} is one ext-less item.
        let item = [0x81, 0xa4, b'p', b'a', b't', b'h', 0xa1, b'a'];
        assert_eq!(borg_untrusted_parsers(&item), 1);
        assert_eq!(borg_untrusted_parsers(b"\xc1"), 0);
    }

    #[test]
    fn time_machine_parser_wrapper_rejects_junk_without_panicking() {
        assert_eq!(time_machine_untrusted_parsers(b"not a plist"), 0);
        assert_eq!(time_machine_untrusted_parsers(b""), 0);
        assert_eq!(time_machine_untrusted_parsers(b"\xff\xfe\x00"), 0);
        let valid_xml = b"<plist><dict><key>A</key><string>b</string></dict></plist>";
        assert_eq!(time_machine_untrusted_parsers(valid_xml), 0);
    }

    #[test]
    fn qcow2_probe_rejects_junk_without_panicking() {
        assert_eq!(device_qcow2_probe(b""), 0);
        assert_eq!(device_qcow2_probe(b"QFI\xfb"), 0);
        assert_eq!(device_qcow2_probe(b"not a qcow2 image at all"), 0);
        let mut giant = vec![0u8; 64];
        giant[..4].copy_from_slice(b"QFI\xfb");
        giant[4..8].copy_from_slice(&3u32.to_be_bytes());
        giant[20..24].copy_from_slice(&9u32.to_be_bytes());
        giant[24..32].copy_from_slice(&u64::MAX.to_be_bytes());
        giant[36..40].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(device_qcow2_probe(&giant), 0);
    }

    #[test]
    fn wrappers_are_reachable_through_the_crate_root() {
        let _: fn(&str) -> usize = crate::untrusted::webdav_multistatus_entries;
        let _: fn(&[u8]) -> Result<u64> = crate::untrusted::catalog_anchor_snapshots;
    }
}
