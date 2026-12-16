#!/usr/bin/env python3
"""SquashFS amplification harness (#15, limnifs/limnifs#281).

Measures **bytes decompressed per useful byte** for cold 4 KiB random
reads into a zstd-15 SquashFS image versus seekable-frame storage at
block sizes 128 KiB / 512 KiB / 1 MiB, warm + cold, single-threaded and
4 threads.

Methodology (disclosed in the report):

* One deterministic synthetic corpus file (mixed structured text and
  pseudo-random bytes) is written once and shared by every backend.
* **SquashFS (zstd-15)**: `mksquashfs` builds a real image with
  `-comp zstd -Xcompression-level 15 -b <block> -no-fragments`; the
  image is validated with `unsquashfs -stat` and by extracting the file.
  The harness parses the SquashFS 4 superblock, inode and directory
  metadata, and the file's block-size table, then decompresses the one
  covering data block with the `zstd` CLI for each 4 KiB random read.
  Bytes decompressed = the decoded block length (`block_size` for a
  full block).
* **Limni seekable frames (model)**: the same corpus is split into
  independently compressed zstd-15 frames of `<block>` plaintext bytes
  with an LMSK-style footer index (the engine's format contract, spec
  §5.12 / LMSK v2). A cold read decompresses only the frame covering
  the requested offset, by construction. The product engine 0.3.67
  writer fixes its frame target at 256 KiB (`SEEKABLE_FRAME_SIZE`);
  the per-block rows are a frame-size sweep of that contract.
* **Limni engine (actual LMSK v2)** (when the `limnium` binary can
  produce a seekable container): the harness scans a real vault slab
  for an LMSK footer, reads the frame table and decompresses one frame
  for a random 4 KiB read. Reported separately as
  `limni-engine-lmsk`.
* Warm reads reuse a decoded-frame cache (no decompression on a hit);
  cold reads use a fresh cache. 4-thread runs dispatch independent
  frame decodes on a thread pool.
* Metadata decompression is excluded from the SquashFS data-block
  measurement (it is cached after first lookup); the 4 KiB read window
  is chosen wholly inside a full data block.
* Anything whose tool is absent is recorded as **skipped** (never
  fabricated). If `zstd` or `mksquashfs`/`unsquashfs` are missing the
  harness emits clearly-labelled *synthetic* formula rows
  (`block_bytes / 4096`) only, with `measured=False`.
"""

import concurrent.futures
import ctypes
import ctypes.util
import os
import random
import shutil
import struct
import subprocess
import tempfile
import threading
import time

BLOCK_SIZES = (128 * 1024, 512 * 1024, 1024 * 1024)
READ_SIZE = 4096
READS = 64
ZSTD_LEVEL = 15
SEED = 20261216
SQUASHFS_ZSTD = 6
SQUASHFS_MAGIC = 0x73717368  # "hsqs" little-endian


def _which(name):
    return shutil.which(name)


def tool_versions():
    """Return (versions dict, availability flags)."""
    out = {}
    for name, args in (
        ("mksquashfs", ("-version",)),
        ("unsquashfs", ("-version",)),
        ("zstd", ("--version",)),
    ):
        exe = _which(name)
        if not exe:
            out[name] = None
            continue
        try:
            proc = subprocess.run(
                [exe, *args], capture_output=True, text=True, timeout=30
            )
            text = (proc.stdout or proc.stderr).strip().splitlines()
            out[name] = text[0] if text else "present"
        except Exception as exc:  # noqa: BLE001 - report, never crash the bench
            out[name] = f"present (version failed: {exc})"
    return out


def make_corpus(path, total_bytes):
    """Write a deterministic single-file corpus (structured + random)."""
    rng = random.Random(SEED)
    block = 1024 * 1024
    written = 0
    segment = 0
    with open(path, "wb") as f:
        while written < total_bytes:
            pieces = []
            for _ in range(3):
                lines = []
                for i in range(4096):
                    lines.append(
                        f"{segment:04x}{i:04x} the quick brown limnium fox jumps over the lazy lake; squashfs amplification probe line\n".encode()
                    )
                pieces.append(b"".join(lines)[:block])
            pieces.append(rng.randbytes(block))
            data = b"".join(pieces)
            need = min(len(data), total_bytes - written)
            f.write(data[:need])
            written += need
            segment += 1
    return total_bytes


# ---------------------------------------------------------------------------
# zstd CLI helpers
# ---------------------------------------------------------------------------


def zstd_decompress(data, zstd_exe="zstd"):
    proc = subprocess.run(
        [zstd_exe, "-d", "-q", "-c"],
        input=data,
        capture_output=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"zstd -d failed: {proc.stderr.decode(errors='replace').strip()[:200]}"
        )
    return proc.stdout


def zstd_compress(data, zstd_exe="zstd"):
    proc = subprocess.run(
        [zstd_exe, f"-{ZSTD_LEVEL}", "-q", "-c"],
        input=data,
        capture_output=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"zstd -{ZSTD_LEVEL} failed: {proc.stderr.decode(errors='replace').strip()[:200]}"
        )
    return proc.stdout


class ZstdCodec:
    """In-process libzstd via ctypes, falling back to the zstd CLI.

    Using the library keeps per-frame decode timing meaningful (no
    process-spawn overhead) while remaining dependency-free.
    """

    def __init__(self, zstd_exe=None):
        self.exe = zstd_exe or _which("zstd")
        self.lib = None
        self.cctx = None
        self.backend = "cli"
        if self.exe:
            for path in self._candidate_libs():
                try:
                    lib = ctypes.CDLL(path)
                    lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
                    lib.ZSTD_compressBound.restype = ctypes.c_size_t
                    lib.ZSTD_compress.argtypes = [
                        ctypes.c_void_p,
                        ctypes.c_size_t,
                        ctypes.c_void_p,
                        ctypes.c_size_t,
                        ctypes.c_int,
                    ]
                    lib.ZSTD_compress.restype = ctypes.c_size_t
                    lib.ZSTD_createCCtx.restype = ctypes.c_void_p
                    lib.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
                    lib.ZSTD_compressCCtx.argtypes = [
                        ctypes.c_void_p,
                        ctypes.c_void_p,
                        ctypes.c_size_t,
                        ctypes.c_void_p,
                        ctypes.c_size_t,
                        ctypes.c_int,
                    ]
                    lib.ZSTD_compressCCtx.restype = ctypes.c_size_t
                    lib.ZSTD_decompress.argtypes = [
                        ctypes.c_void_p,
                        ctypes.c_size_t,
                        ctypes.c_void_p,
                        ctypes.c_size_t,
                    ]
                    lib.ZSTD_decompress.restype = ctypes.c_size_t
                    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
                    lib.ZSTD_isError.restype = ctypes.c_uint
                    lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
                    lib.ZSTD_getErrorName.restype = ctypes.c_char_p
                    self.lib = lib
                    self.cctx = lib.ZSTD_createCCtx()
                    self.backend = f"libzstd({path})"
                    break
                except OSError:
                    continue

    def _candidate_libs(self):
        out = []
        found = ctypes.util.find_library("zstd")
        if found:
            out.append(found)
        if self.exe:
            prefix = os.path.dirname(os.path.dirname(os.path.realpath(self.exe)))
            for name in ("libzstd.dylib", "libzstd.so", "libzstd.so.1"):
                out.append(os.path.join(prefix, "lib", name))
        out.extend(
            [
                "/opt/homebrew/lib/libzstd.dylib",
                "/usr/local/lib/libzstd.dylib",
                "/usr/lib/x86_64-linux-gnu/libzstd.so.1",
                "/usr/lib/aarch64-linux-gnu/libzstd.so.1",
                "/usr/lib64/libzstd.so.1",
                "/usr/lib/libzstd.so.1",
            ]
        )
        return out

    def compress(self, data):
        # Use the CLI for compression: on macOS libzstd 1.6.0's
        # single-shot level-15 path showed erratic 0.3-1.8 s stalls
        # per 128 KiB frame, while the CLI is a steady ~45 ms.
        if self.exe:
            return zstd_compress(data, self.exe)
        if self.lib is None:
            raise RuntimeError("no zstd compressor available")
        bound = self.lib.ZSTD_compressBound(len(data))
        dest = ctypes.create_string_buffer(bound)
        src = ctypes.create_string_buffer(data, len(data))
        res = self.lib.ZSTD_compressCCtx(
            self.cctx, dest, bound, src, len(data), ZSTD_LEVEL
        )
        if self.lib.ZSTD_isError(res):
            raise RuntimeError(
                f"ZSTD_compress: {self.lib.ZSTD_getErrorName(res).decode()}"
            )
        return bytes(dest.raw[:res])

    def decompress(self, data, expected_len):
        if self.lib is None:
            out = zstd_decompress(data, self.exe)
            if len(out) != expected_len:
                raise RuntimeError(
                    f"zstd -d returned {len(out)} bytes, expected {expected_len}"
                )
            return out
        dest = ctypes.create_string_buffer(expected_len)
        src = ctypes.create_string_buffer(data, len(data))
        res = self.lib.ZSTD_decompress(dest, expected_len, src, len(data))
        if self.lib.ZSTD_isError(res):
            raise RuntimeError(
                f"ZSTD_decompress: {self.lib.ZSTD_getErrorName(res).decode()}"
            )
        if res != expected_len:
            raise RuntimeError(
                f"ZSTD_decompress returned {res} bytes, expected {expected_len}"
            )
        return bytes(dest.raw[:res])


# ---------------------------------------------------------------------------
# SquashFS v4 single-file reader (enough for the bench image)
# ---------------------------------------------------------------------------


def _squashfs_meta_blob(data, offset, zstd_exe):
    if offset + 2 > len(data):
        raise RuntimeError("squashfs metadata offset out of range")
    header = struct.unpack_from("<H", data, offset)[0]
    length = header & 0x7FFF
    raw = data[offset + 2 : offset + 2 + length]
    if len(raw) != length:
        raise RuntimeError("squashfs metadata truncated")
    # Bit 15 set marks an uncompressed metadata block.
    if header & 0x8000:
        return raw
    return zstd_decompress(raw, zstd_exe)


def parse_squashfs_file(img_path, zstd_exe):
    """Parse a single-regular-file SquashFS image into its data blocks."""
    data = open(img_path, "rb").read()
    fields = struct.unpack_from("<IIIIIHHHHHHQQQQQQQQ", data, 0)
    (
        magic,
        _inodes,
        _mkfs_time,
        block_size,
        _fragments,
        compression,
        _block_log,
        _flags,
        _no_ids,
        major,
        _minor,
        root_inode,
        _bytes_used,
        _id_table_start,
        _xattr_id_table_start,
        inode_table_start,
        dir_table_start,
        _frag_table_start,
        _lookup_table_start,
    ) = fields
    if magic != SQUASHFS_MAGIC:
        raise RuntimeError("not a SquashFS 4 image (bad magic)")
    if major != 4:
        raise RuntimeError(f"unsupported SquashFS major version {major}")
    if compression != SQUASHFS_ZSTD:
        raise RuntimeError(f"expected zstd compression id, got {compression}")

    root_block = root_inode >> 16
    root_off = root_inode & 0xFFFF
    if root_block != 0:
        raise RuntimeError("root inode outside first metadata block")
    inode_blob = _squashfs_meta_blob(data, inode_table_start, zstd_exe)
    root_type = struct.unpack_from("<H", inode_blob, root_off)[0]
    if root_type != 1:
        raise RuntimeError(f"root inode is not a directory (type {root_type})")
    # Directory inode: base(16) + start_block(u32) + nlink(u32) +
    # file_size(u16) + offset(u16) + parent(u32)
    d_start_block, _nlink, _file_size, d_off, _parent = struct.unpack_from(
        "<IIHHI", inode_blob, root_off + 16
    )
    dir_blob = _squashfs_meta_blob(data, dir_table_start + d_start_block, zstd_exe)
    count, _dir_start_block, _inode_number = struct.unpack_from("<III", dir_blob, d_off)
    pos = d_off + 12
    file_inode_off = None
    for _ in range(count + 1):
        entry_off, _delta, etype, name_size = struct.unpack_from("<HhHH", dir_blob, pos)
        pos += 8
        name = dir_blob[pos : pos + name_size + 1]
        pos += name_size + 1
        if etype == 2:  # regular file
            file_inode_off = entry_off
            break
    if file_inode_off is None:
        raise RuntimeError("no regular file in SquashFS root directory")

    itype = struct.unpack_from("<H", inode_blob, file_inode_off)[0]
    if itype != 2:
        raise RuntimeError(f"expected regular file inode, got type {itype}")
    start_block, fragment, _frag_off, file_size = struct.unpack_from(
        "<IIII", inode_blob, file_inode_off + 16
    )
    if fragment != 0xFFFFFFFF:
        raise RuntimeError("file uses SquashFS fragments; build with -no-fragments")
    block_count = (file_size + block_size - 1) // block_size
    raw_sizes = struct.unpack_from(
        f"<{block_count}I", inode_blob, file_inode_off + 32
    )

    blocks = []
    pos = start_block
    for i, entry in enumerate(raw_sizes):
        uncompressed = bool(entry & (1 << 24))
        length = entry & ~(1 << 24)
        expected = min(block_size, file_size - i * block_size)
        blocks.append(
            {
                "file_offset": pos,
                "compressed_len": length,
                "stored_uncompressed": uncompressed,
                "uncompressed_len": expected,
            }
        )
        pos += length
    if pos > len(data):
        raise RuntimeError("file data extends past image")
    return {
        "data": data,
        "block_size": block_size,
        "file_size": file_size,
        "blocks": blocks,
    }


class FrameReader:
    """Uniform frame reader: one decompression unit per frame."""

    def __init__(self, frames, label):
        self.label = label
        # frames: list of dicts with uncompressed_len and a
        # decompress(cache_key) closure.
        self.frames = frames

    def frame_lens(self):
        return [f["uncompressed_len"] for f in self.frames]

    def read_frame(self, index, cache, cache_lock):
        if cache is not None:
            with cache_lock:
                hit = cache.get(index)
            if hit is not None:
                return 0, hit
        frame = self.frames[index]
        decoded = frame["decompress"]()
        if len(decoded) != frame["uncompressed_len"]:
            raise RuntimeError(
                f"{self.label}: frame {index} decompressed to {len(decoded)}, "
                f"expected {frame['uncompressed_len']}"
            )
        if cache is not None:
            with cache_lock:
                cache[index] = decoded
        return len(decoded), decoded


class SquashfsFrameReader(FrameReader):
    def __init__(self, parsed, codec):
        self.data = parsed["data"]
        frames = []
        for block in parsed["blocks"]:
            start = block["file_offset"]
            raw = self.data[start : start + block["compressed_len"]]
            expected = block["uncompressed_len"]
            if block["stored_uncompressed"]:
                decoded = raw
                frames.append(
                    {
                        "uncompressed_len": expected,
                        "decompress": lambda decoded=decoded: decoded,
                    }
                )
            else:
                frames.append(
                    {
                        "uncompressed_len": expected,
                        "decompress": lambda raw=raw, expected=expected: codec.decompress(
                            raw, expected
                        ),
                    }
                )
        super().__init__(frames, "squashfs")


def build_limni_model_reader(corpus_path, block_size, codec):
    plaintext = open(corpus_path, "rb").read()
    frames = []
    comp_total = 0
    for start in range(0, len(plaintext), block_size):
        chunk = plaintext[start : start + block_size]
        uncomp = len(chunk)
        comp = codec.compress(chunk)
        comp_total += len(comp)
        frames.append(
            {
                "uncompressed_len": uncomp,
                "decompress": lambda comp=comp, uncomp=uncomp: codec.decompress(
                    comp, uncomp
                ),
            }
        )
    # LMSK v2 footer cost: 40 bytes/frame + 10-byte tail (disclosed only;
    # amplification is unaffected by footer bytes).
    footer = 40 * len(frames) + 10
    reader = FrameReader(frames, f"limni-frames-{block_size}")
    reader.container_bytes = comp_total + footer
    reader.plaintext_bytes = len(plaintext)
    return reader


# ---------------------------------------------------------------------------
# Measurement
# ---------------------------------------------------------------------------


def pick_frame_reads(frame_lens, seed=SEED, count=READS):
    """Pick `count` distinct full-4K frames + an in-frame aligned offset."""
    eligible = [i for i, length in enumerate(frame_lens) if length >= READ_SIZE]
    if not eligible:
        return []
    rng = random.Random(seed)
    k = min(count, len(eligible))
    chosen = rng.sample(eligible, k)
    reads = []
    for idx in chosen:
        length = frame_lens[idx]
        slots = max(1, length // READ_SIZE)
        slot = rng.randrange(slots)
        reads.append((idx, slot * READ_SIZE))
    return reads


def _run_reads(reader, reads, threads, cache):
    if not reads:
        return 0, 0, 0.0
    cache_lock = threading.Lock()
    decompressed = 0
    useful = len(reads) * READ_SIZE

    def one(read):
        idx, _off = read
        return reader.read_frame(idx, cache, cache_lock)[0]

    start = time.monotonic()
    if threads <= 1:
        for read in reads:
            decompressed += one(read)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
            for bytes_out in pool.map(one, reads):
                decompressed += bytes_out
    wall = time.monotonic() - start
    return decompressed, useful, wall


def measure_reader(reader, format_name, block_label, measured=True, notes=""):
    reads = pick_frame_reads(reader.frame_lens())
    if not reads:
        return [
            {
                "format": format_name,
                "block": block_label,
                "threads": 1,
                "cache_state": "n/a",
                "reads": 0,
                "useful_bytes": 0,
                "decompressed_bytes": 0,
                "amplification": None,
                "wall_s": 0.0,
                "measured": measured,
                "notes": notes or "no frames large enough for a 4 KiB read",
            }
        ]
    rows = []
    for threads in (1, 4):
        # Independent cold cache per thread configuration.
        cold_cache = {}
        decompressed, useful, wall = _run_reads(reader, reads, threads, cold_cache)
        rows.append(
            {
                "format": format_name,
                "block": block_label,
                "threads": threads,
                "cache_state": "cold",
                "reads": len(reads),
                "useful_bytes": useful,
                "decompressed_bytes": decompressed,
                "amplification": decompressed / useful if useful else None,
                "wall_s": wall,
                "measured": measured,
                "notes": notes,
            }
        )
        # Warm: same cache, same reads.
        decompressed_w, useful_w, wall_w = _run_reads(reader, reads, threads, cold_cache)
        rows.append(
            {
                "format": format_name,
                "block": block_label,
                "threads": threads,
                "cache_state": "warm",
                "reads": len(reads),
                "useful_bytes": useful_w,
                "decompressed_bytes": decompressed_w,
                "amplification": decompressed_w / useful_w if useful_w else None,
                "wall_s": wall_w,
                "measured": measured,
                "notes": notes,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Actual engine LMSK container scan (optional supplementary measurement)
# ---------------------------------------------------------------------------


def _scan_lmsk_container(slab_bytes):
    """Return parsed LMSK footer info for the largest valid container."""
    best = None
    pos = 0
    while True:
        pos = slab_bytes.find(b"LMSK", pos)
        if pos < 0:
            break
        if pos + 10 <= len(slab_bytes):
            version, count = struct.unpack_from("<HI", slab_bytes, pos + 4)
            if version in (1, 2) and 0 < count <= 1_000_000:
                entry_len = 40 if version == 2 else 8
                table_start = pos - count * entry_len
                if table_start >= 0:
                    entries = []
                    valid = True
                    cursor = table_start
                    for _ in range(count):
                        if version == 2:
                            uncomp, comp = struct.unpack_from("<II", slab_bytes, cursor)
                            cursor += 40
                        else:
                            uncomp, comp = struct.unpack_from("<II", slab_bytes, cursor)
                            cursor += 8
                        if uncomp == 0 or uncomp > 64 * 1024 * 1024:
                            valid = False
                            break
                        entries.append((uncomp, comp))
                    if valid and cursor == pos:
                        body_len = sum(comp for _, comp in entries)
                        container_start = table_start - body_len
                        if container_start >= 0:
                            if best is None or body_len > best["body_len"]:
                                best = {
                                    "version": version,
                                    "count": count,
                                    "container_start": container_start,
                                    "body_len": body_len,
                                    "entries": entries,
                                    "ends_at": pos + 10,
                                }
        pos += 4
    return best


def measure_engine_lmsk(limnium_bin, codec, work_root):
    """Measure a real Limnium vault's LMSK v2 seekable frames."""
    if not limnium_bin or not os.path.exists(limnium_bin):
        return [], "limnium binary not found — skipped"
    if codec is None:
        return [], "zstd CLI not found — skipped"
    vault = os.path.join(work_root, "amp-vault")
    src = os.path.join(work_root, "amp-src")
    os.makedirs(src, exist_ok=True)
    # 3 MiB file: above the engine's 256 KiB per-chunk seekable-emission
    # threshold, so the writer emits LMSK v2 seekable containers.
    corpus = os.path.join(src, "probe.bin")
    make_corpus(corpus, 3 * 1024 * 1024)
    env = {**os.environ, "LIMNIUM_VAULT": vault}
    for args in (
        ["init"],
        ["backup", src, "--tag", "amp", "--json"],
    ):
        proc = subprocess.run(
            [limnium_bin, *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )
        if proc.returncode != 0:
            return (
                [],
                f"limnium {' '.join(args)} failed: {proc.stderr.strip()[:200]} — skipped",
            )
    best = None
    best_file = None
    for name in sorted(os.listdir(vault)):
        path = os.path.join(vault, name)
        if not os.path.isfile(path):
            continue
        ext = os.path.splitext(name)[1].lower()
        if ext in {".json", ".lim", ".log", ".idx", ".wal", ".lock", ".tmp"}:
            continue
        try:
            blob = open(path, "rb").read()
        except OSError:
            continue
        candidate = _scan_lmsk_container(blob)
        if candidate and (best is None or candidate["body_len"] > best["body_len"]):
            best = candidate
            best_file = path
    if best is None:
        return (
            [],
            "no LMSK seekable container found in the vault slab (writer may have "
            "chosen a non-seekable drop) — skipped",
        )
    blob = open(best_file, "rb").read()
    container = blob[
        best["container_start"] : best["container_start"] + best["body_len"]
    ]
    frames = []
    cursor = 0
    zstd_like = 0
    for uncomp, comp in best["entries"]:
        frame = container[cursor : cursor + comp]
        cursor += comp
        if frame[:4] == b"\x28\xb5\x2f\xfd":
            zstd_like += 1
        frames.append(
            {
                "uncompressed_len": uncomp,
                "decompress": lambda f=frame, u=uncomp: codec.decompress(f, u),
            }
        )
    if zstd_like != len(frames):
        return (
            [],
            f"LMSK v{best['version']} container ({best['count']} frames) is not "
            "zstd-coded — decompression not measured here; skipped",
        )
    reader = FrameReader(frames, "limni-engine-lmsk")
    lens = reader.frame_lens()
    block_label = f"{sum(lens) / len(lens):.0f} B avg ({min(lens)}..{max(lens)})"
    rows = measure_reader(
        reader,
        "limni-engine-lmsk",
        block_label,
        measured=True,
        notes=(
            f"actual vault slab {os.path.basename(best_file)}: LMSK v{best['version']}, "
            f"{best['count']} frames, default profile"
        ),
    )
    return rows, "measured from a real vault slab"


def synthetic_rows(block_sizes):
    """Clearly-labelled formula rows when measurement tools are absent."""
    rows = []
    for block in block_sizes:
        for backend in ("squashfs-zstd15", "limni-frames-model"):
            for threads in (1, 4):
                for state in ("cold", "warm"):
                    amp = (block / READ_SIZE) if state == "cold" else 0.0
                    rows.append(
                        {
                            "format": backend,
                            "block": f"{block // 1024}K",
                            "threads": threads,
                            "cache_state": state,
                            "reads": 0,
                            "useful_bytes": 0,
                            "decompressed_bytes": 0,
                            "amplification": amp,
                            "wall_s": 0.0,
                            "measured": False,
                            "notes": "synthetic formula (measurement tools absent)",
                        }
                    )
    return rows


def run(limnium_bin=None, corpus_mb=None, log=print):
    """Run the harness and return a result dict with rows/versions/notes."""
    corpus_mb = int(
        corpus_mb
        if corpus_mb is not None
        else os.environ.get("BENCH_SQFS_CORPUS_MB", "16")
    )
    versions = tool_versions()
    mksquashfs = _which("mksquashfs")
    unsquashfs = _which("unsquashfs")
    zstd_exe = _which("zstd")
    work_root = tempfile.mkdtemp(prefix="limnium-amp-")
    rows = []
    notes = []
    skipped = []
    try:
        corpus_path = os.path.join(work_root, "corpus.bin")
        make_corpus(corpus_path, corpus_mb * 1024 * 1024)
        corpus_bytes = os.path.getsize(corpus_path)
        notes.append(
            f"corpus: one deterministic {corpus_bytes / (1024 * 1024):.1f} MiB file "
            f"(structured text + seeded pseudo-random bytes, seed {SEED})"
        )
        notes.append(
            "read pattern: up to "
            f"{READS} distinct frames, one aligned {READ_SIZE} B window inside each "
            "full frame; cold = fresh decoded-frame cache; warm = repeat against "
            "the populated cache (0 bytes decompressed on a hit)"
        )
        notes.append(
            "squashfs zstd-15 images built with mksquashfs -comp zstd "
            f"-Xcompression-level {ZSTD_LEVEL} -no-fragments; metadata "
            "decompression is excluded from the data-block number"
        )
        notes.append(
            "limni frame rows are a seekable-frame model (independent zstd-15 "
            "frames + LMSK-style footer); the 0.3.67 engine writer's frame target "
            "is 256 KiB (SEEKABLE_FRAME_SIZE) and it emits LMSK containers for "
            "drops over 256 KiB, so the 128K/512K/1M axis is a frame-size sweep "
            "of the same contract"
        )

        codec = ZstdCodec(zstd_exe) if zstd_exe else None
        have_squashfs = bool(mksquashfs and unsquashfs and codec is not None)
        if not have_squashfs:
            missing = [
                n
                for n, present in (
                    ("mksquashfs", mksquashfs),
                    ("unsquashfs", unsquashfs),
                    ("zstd", zstd_exe),
                )
                if not present
            ]
            msg = f"squashfs measurement skipped — missing tool(s): {', '.join(missing)}"
            skipped.append(msg)
            notes.append(msg)
            rows.extend(synthetic_rows(BLOCK_SIZES))
        else:
            for block in BLOCK_SIZES:
                label = f"{block // 1024}K"
                # --- SquashFS zstd-15 -------------------------------------
                src_dir = os.path.join(work_root, "sqfs-src")
                os.makedirs(src_dir, exist_ok=True)
                corpus_copy = os.path.join(src_dir, "doc.bin")
                if not os.path.exists(corpus_copy):
                    shutil.copyfile(corpus_path, corpus_copy)
                img = os.path.join(work_root, f"img-{label}.sqfs")
                proc = subprocess.run(
                    [
                        mksquashfs,
                        src_dir,
                        img,
                        "-noappend",
                        "-comp",
                        "zstd",
                        "-Xcompression-level",
                        str(ZSTD_LEVEL),
                        "-b",
                        str(block),
                        "-no-fragments",
                        "-no-progress",
                        "-quiet",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
                if proc.returncode != 0:
                    rows.append(
                        {
                            "format": "squashfs-zstd15",
                            "block": block,
                            "threads": 1,
                            "cache_state": "n/a",
                            "reads": 0,
                            "useful_bytes": 0,
                            "decompressed_bytes": 0,
                            "amplification": None,
                            "wall_s": 0.0,
                            "measured": False,
                            "notes": f"mksquashfs failed: {proc.stderr.strip()[:160]}",
                        }
                    )
                    skipped.append(f"squashfs {label}: mksquashfs failed")
                    continue
                # Validate with unsquashfs: superblock block size + extract.
                stat = subprocess.run(
                    [unsquashfs, "-stat", img],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                stat_text = stat.stdout + stat.stderr
                if "Block size " + str(block) not in stat_text:
                    raise RuntimeError(
                        f"unsquashfs -stat did not confirm block size {block}: "
                        f"{stat_text[:200]}"
                    )
                extract_dir = os.path.join(work_root, f"check-{label}")
                shutil.rmtree(extract_dir, ignore_errors=True)
                check = subprocess.run(
                    [unsquashfs, "-d", extract_dir, img, "doc.bin"],
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
                if check.returncode != 0:
                    raise RuntimeError(
                        f"unsquashfs validation failed: {(check.stderr or check.stdout)[:200]}"
                    )
                parsed = parse_squashfs_file(img, zstd_exe)
                if parsed["block_size"] != block:
                    raise RuntimeError(
                        f"parsed block size {parsed['block_size']} != requested {block}"
                    )
                reader = SquashfsFrameReader(parsed, codec)
                rows.extend(
                    measure_reader(
                        reader,
                        "squashfs-zstd15",
                        label,
                        measured=True,
                        notes=f"image {os.path.getsize(img)} B, {len(parsed['blocks'])} blocks",
                    )
                )

                # --- Limni seekable-frame model ----------------------------
                frame_reader = build_limni_model_reader(corpus_path, block, codec)
                ratio = (
                    frame_reader.container_bytes / frame_reader.plaintext_bytes
                    if frame_reader.plaintext_bytes
                    else 0.0
                )
                rows.extend(
                    measure_reader(
                        frame_reader,
                        "limni-frames-model",
                        label,
                        measured=True,
                        notes=(
                            f"container {frame_reader.container_bytes} B / "
                            f"{frame_reader.plaintext_bytes} B plaintext "
                            f"({ratio * 100:.2f}%)"
                        ),
                    )
                )
                log(f"squashfs-amplification: {label} measured")

        # --- Actual engine LMSK container (supplementary) ---------------
        engine_rows, engine_note = measure_engine_lmsk(limnium_bin, codec, work_root)
        if codec is not None:
            notes.append(f"zstd decompression backend: {codec.backend}")
        rows.extend(engine_rows)
        if engine_rows:
            notes.append(f"limni-engine-lmsk: {engine_note}")
        else:
            skipped.append(f"limni-engine-lmsk: {engine_note}")
            notes.append(f"limni-engine-lmsk: {engine_note}")

        return {
            "rows": rows,
            "versions": versions,
            "notes": notes,
            "skipped": skipped,
            "corpus_bytes": corpus_bytes,
        }
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
