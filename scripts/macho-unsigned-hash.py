#!/usr/bin/env python3
"""Hash an unsigned Mach-O while ignoring signature-dependent padding.

`codesign --remove-signature` removes the signature blob but leaves the
`__LINKEDIT` segment's `vmsize` at the page-rounded size it had when the
binary was signed (Developer ID signatures, ad-hoc signatures, and the
linker's own ad-hoc signature can round differently). That single header
field is the only difference observed between an unsigned build and the
same build after signing + signature removal.

This helper zeroes the `__LINKEDIT` `vmsize` field (and any remaining
`LC_CODE_SIGNATURE` load command) in a copy before computing SHA-256, so
`reproduce-release.sh` can compare code content. It prints the hex digest.
"""

import hashlib
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D


def normalize(data):
    buf = bytearray(data)
    if len(buf) < 32:
        raise ValueError("file too small to be a Mach-O")
    (magic,) = struct.unpack_from("<I", buf, 0)
    if magic != MH_MAGIC_64:
        raise ValueError("not a little-endian 64-bit Mach-O (magic 0x%x)" % magic)
    ncmds, sizeofcmds = struct.unpack_from("<II", buf, 16)
    offset = 32
    end = min(len(buf), 32 + sizeofcmds)
    for _ in range(ncmds):
        if offset + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", buf, offset)
        if cmdsize < 8 or offset + cmdsize > len(buf):
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 56:
            segname = bytes(buf[offset + 8 : offset + 24]).rstrip(b"\x00")
            if segname == b"__LINKEDIT":
                # 64-bit segment_command_64: vmsize is the fifth 8-byte field
                # after cmd/cmdsize (segname 16, vmaddr 8, vmsize 8).
                struct.pack_into("<Q", buf, offset + 32, 0)
        elif cmd == LC_CODE_SIGNATURE:
            # cmd + cmdsize + dataoff + datasize -> zero the command bytes.
            buf[offset : offset + cmdsize] = b"\x00" * cmdsize
        offset += cmdsize
    return bytes(buf)


def main():
    if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
        sys.stderr.write("usage: %s <macho-file>\n" % sys.argv[0])
        return 2
    with open(sys.argv[1], "rb") as fh:
        data = fh.read()
    digest = hashlib.sha256(normalize(data)).hexdigest()
    print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
