# Fuzzing Limnium's untrusted-input parsers (#200)

`cargo +nightly fuzz run <target>` drives every parser that consumes bytes
Limnium does not control. Each target is a thin harness over
`limnium_core::untrusted` (the same parsers the product uses):

| Target | Parser surface |
|---|---|
| `webdav_xml` | WebDAV `PROPFIND` multistatus XML |
| `webdav_propfind` | WebDAV `PROPFIND` request bodies |
| `ssh_handshake` | SSH identification lines + `KEXINIT` payloads |
| `sftp` | SFTP frames, `STATUS` bodies, `NAME` entries |
| `ssh_config` | `~/.ssh/config` |
| `http_headers` | HTTP status lines, headers, chunked bodies |
| `ratelimit_window` | bandwidth pause windows |
| `mkv_ebml` | Matroska/EBML track headers |
| `isobmff` | `ftyp`/HEIF boxes + perceptual hashing |
| `tiff_sniff` | TIFF/BigTIFF magic + perceptual hashing |
| `audio_sniff` | audio container sniffing + fingerprinting |
| `policy_file` | `policy.json` |
| `anchor_json` | `catalog.anchor.json` |
| `restic_repo` | restic tree, snapshot, index, and key-file JSON (#205) |
| `borg_repo` | Borg 1.x manifest/archive/items msgpack, key blob, chunk decompression (#205) |
| `device_qcow2` | QCOW2 header, L1/L2 tables, and compressed cluster reads (#251) |

Seeds live in `corpus/<target>/`, magic-byte dictionaries in `dict/<target>.dict`,
and per-target `-max_len` in `fuzz_targets/<target>.options`. There is no
`smb` target: the SMB client delegates all wire parsing to the `smb2`
crate, and `webdav_client_headers` is covered by `http_headers` (the
WebDAV client reuses the same HTTP reader).

The nightly workflow runs every target for a bounded time on Linux and
macOS and attaches crash artifacts; findings are handled per
[`SECURITY.md`](../SECURITY.md). Reproduce locally with
`cargo +nightly fuzz run <target> fuzz/artifacts/<crash-file>`.
